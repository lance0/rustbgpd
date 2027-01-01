//! The first response to Route Refresh must already face the candidate's
//! inbound limits, even while another member holds the generation open.
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;

pub(super) fn config(limit: Option<u32>, action: &str, chain: &str) -> Config {
    let bound = limit.map_or_else(String::new, |max| {
        format!("max_prefixes_ipv4_unicast = {max}\nmax_prefix_action = \"{action}\"\n")
    });
    load_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
log_format = "json"
[policy.definitions.permit-all]
default_action = "permit"
[policy.definitions.deny-target]
default_action = "permit"
[[policy.definitions.deny-target.statements]]
action = "deny"
prefix = "203.0.113.0/24"
[peer_groups.edge]
hold_time = 90
import_policy_chain = ["{chain}"]
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
peer_group = "edge"
{bound}
[[neighbors]]
address = "127.0.0.9"
remote_asn = 65002
peer_group = "edge"
"#
    ))
}

async fn fixture(initial: &Config) -> (Retained, TcpStream) {
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let cfg = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    Box::pin(established_source_on(mgr, rib, task, cfg, open)).await
}

fn sibling_hold(
    mgr: &mut PeerManager,
    old_import: Option<PolicyChain>,
) -> mpsc::UnboundedReceiver<
    oneshot::Sender<
        Result<rustbgpd_transport::RefreshAnswer, rustbgpd_transport::PeerCommandError>,
    >,
> {
    let (tx, mut rx) = mpsc::channel(8);
    let (gate, held) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(REFUSING, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    gate.send(reply).expect("one held refresh");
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
    mgr.peers.get_mut(&key(REFUSING)).unwrap().import_policy = old_import;
    held
}

async fn reload(mgr: &mut PeerManager, candidate: Config) -> ReloadGenerationOutcome {
    let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    Box::pin(mgr.apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default()))
        .await
}

#[tokio::test]
async fn candidate_chain_cannot_admit_before_the_lowered_block_bound() {
    let initial = config(None, "shutdown", "deny-target");
    let candidate = config(Some(1), "block", "permit-all");
    let (mut f, mut source) = Box::pin(fixture(&initial)).await;
    let old_import = f.mgr.peers[&key(SOURCE)].import_policy.clone();
    let mut held = sibling_hold(&mut f.mgr, old_import);
    let commands = f.mgr.peers[&key(SOURCE)].handle().commands_sender();

    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let reload = reload(&mut f.mgr, candidate);
        let drive = async {
            let mut buf = BytesMut::new();
            loop {
                let msg = read_bgp_message(&mut source, &mut buf).await;
                if matches!(msg, Message::RouteRefresh(_)) {
                    break;
                }
            }
            let before = PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                .await
                .unwrap()
                .import_policy_routes_permitted;
            send_bgp_message(&mut source, &peer_update([203, 0, 113, 0], None)).await;
            // Wait for evaluation, not for the bug (a second RIB row).
            loop {
                let state = PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                    .await
                    .unwrap();
                if state.import_policy_routes_permitted > before {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let reply = held.recv().await.expect("sibling refresh is held");
            reply
                .send(Ok(rustbgpd_transport::RefreshAnswer::Requested))
                .unwrap();
        };
        tokio::join!(reload, drive)
    })
    .await
    .expect("the generation completes");
    let outcome = result.0;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    // Block never prunes an already accepted identity, even on a replay.
    let before = PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
        .await
        .expect("source answers state")
        .import_policy_routes_permitted;
    send_bgp_message(&mut source, &peer_update([203, 0, 113, 0], None)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let state = PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                .await
                .expect("source answers state");
            if state.import_policy_routes_permitted > before {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the refresh replay is evaluated");
    assert_eq!(
        loc_rib_count(&f.rib_tx).await,
        1,
        "203.0.113.0/24 was admitted under the candidate chain before the lowered Block bound; both complete configs reject it and the replay leaves it in the RIB"
    );
    f.rib_task.abort();
}

#[tokio::test]
async fn narrowing_replay_drains_inherited_shutdown_excess_without_a_reset() {
    let (mut f, mut source) = Box::pin(fixture(&config(None, "shutdown", "permit-all"))).await;
    send_bgp_message(&mut source, &peer_update([203, 0, 113, 0], None)).await;
    await_loc_rib_count(&f.rib_tx, 2).await;
    let outcome = reload(&mut f.mgr, config(Some(1), "shutdown", "deny-target")).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(
        metrics::peer_counter_labeled_value(
            &f.mgr.metrics,
            "bgp_max_prefix_exceeded_total",
            "127.0.0.7",
            "ipv4_unicast",
            "accepted",
        ),
        Some(0.0),
        "a limit installed with the new import chain must start at zero"
    );
    // The survivor can arrive before the route now denied.
    for prefix in [[198, 51, 100, 0], [203, 0, 113, 0]] {
        send_bgp_message(&mut source, &peer_update(prefix, None)).await;
    }
    await_loc_rib_count(&f.rib_tx, 1).await;
    let commands = f.mgr.peers[&key(SOURCE)].handle().commands_sender();
    let state = PeerHandle::query_state_with(commands, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(state.fsm_state, SessionState::Established);
    assert_eq!(state.import_policy_routes_denied, 1);
    assert!(
        state
            .max_prefix
            .scopes
            .iter()
            .any(|scope| scope.family == "ipv4_unicast" && (scope.usage, scope.limit) == (1, 1))
    );
    f.rib_task.abort();
}

#[tokio::test]
async fn set_peer_group_narrows_import_with_the_aggregate_shutdown_limit() {
    let initial = config(None, "shutdown", "permit-all");
    let (mut f, mut source) = Box::pin(fixture(&initial)).await;
    let prior = f.mgr.peers[&key(SOURCE)].import_policy.clone();
    let _ = install_reset_recording_peer_at(&mut f.mgr, &key(REFUSING), true, 0, prior);
    send_bgp_message(&mut source, &peer_update([203, 0, 113, 0], None)).await;
    await_loc_rib_count(&f.rib_tx, 2).await;
    let mut definition =
        crate::policy_admin::config_peer_group_to_api(&initial.peer_groups["edge"]);
    definition.max_prefixes = Some(1);
    definition.import_policy_chain = vec!["deny-target".to_owned()];
    let outcome = api_pairing::set_peer_group(&mut f, definition).await;
    assert!(
        matches!(
            outcome,
            rustbgpd_api::peer_types::OwnedCatalogMutationOutcome::Success
        ),
        "{outcome:?}"
    );
    for prefix in [[198, 51, 100, 0], [203, 0, 113, 0]] {
        send_bgp_message(&mut source, &peer_update(prefix, None)).await;
    }
    await_loc_rib_count(&f.rib_tx, 1).await;
    let commands = f.mgr.peers[&key(SOURCE)].handle().commands_sender();
    let state = PeerHandle::query_state_with(commands, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(state.fsm_state, SessionState::Established);
    assert!(
        state
            .max_prefix
            .scopes
            .iter()
            .any(|scope| scope.family == "aggregate" && (scope.usage, scope.limit) == (1, 1))
    );
    f.rib_task.abort();
}

#[tokio::test]
async fn late_refusal_restores_the_prior_import_and_its_block_bound() {
    let (mut f, mut source) = Box::pin(fixture(&config(Some(1), "block", "permit-all"))).await;
    let prior = f.mgr.peers[&key(SOURCE)].import_policy.clone();
    let _ = install_reset_recording_peer_at(&mut f.mgr, &key(REFUSING), true, 0, prior);
    f.mgr.inject_hot_update_refusals.insert(key(REFUSING));
    let mut candidate = config(None, "shutdown", "deny-target");
    candidate.neighbors[1].max_prefixes = Some(100);
    let outcome = reload(&mut f.mgr, candidate).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
        "{outcome:?}"
    );
    let managed = &f.mgr.peers[&key(SOURCE)];
    assert_eq!(managed.transport_config.max_prefixes_ipv4, Some(1));
    let commands = managed.handle().commands_sender();
    send_bgp_message(&mut source, &peer_update([203, 0, 113, 0], None)).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let state = PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                .await
                .unwrap();
            if state
                .max_prefix
                .scopes
                .iter()
                .any(|scope| scope.family == "ipv4_unicast" && scope.blocking && scope.limit == 1)
            {
                assert_eq!(state.import_policy_routes_denied, 0);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("restored policy permits the route but the restored bound blocks it");
    assert_eq!(loc_rib_count(&f.rib_tx).await, 1);
    f.rib_task.abort();
}

#[tokio::test]
async fn control_old_chain_denies_target() {
    let initial = config(None, "shutdown", "deny-target");
    let (f, mut source) = Box::pin(fixture(&initial)).await;
    send_bgp_message(&mut source, &peer_update([203, 0, 113, 0], None)).await;
    let commands = f.mgr.peers[&key(SOURCE)].handle().commands_sender();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let state = PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                .await
                .expect("source answers state");
            if state.import_policy_routes_denied >= 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the old chain denies the target");
    assert_eq!(loc_rib_count(&f.rib_tx).await, 1);
    f.rib_task.abort();
}

#[tokio::test]
async fn control_candidate_block_bound_withholds_target_after_reload() {
    let initial = config(None, "shutdown", "deny-target");
    let candidate = config(Some(1), "block", "permit-all");
    let (mut f, mut source) = Box::pin(fixture(&initial)).await;
    let outcome = reload(&mut f.mgr, candidate).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    send_bgp_message(&mut source, &peer_update([203, 0, 113, 0], None)).await;
    let commands = f.mgr.peers[&key(SOURCE)].handle().commands_sender();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let state = PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                .await
                .expect("source answers state");
            let blocking = state
                .max_prefix
                .scopes
                .iter()
                .any(|scope| scope.family == "ipv4_unicast" && scope.blocking);
            if blocking {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the candidate Block bound withholds the net-new prefix");
    assert_eq!(loc_rib_count(&f.rib_tx).await, 1);
    f.rib_task.abort();
}
