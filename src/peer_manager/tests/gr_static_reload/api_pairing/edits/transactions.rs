//! Config transactions through the real controller, peer-manager run loop, RIB
//! and session, with only the config file replaced.
use super::*;
use crate::config_transaction_control::ConfigTransactionController;
use crate::fib_table_control::FibTableControlDeps;
use rustbgpd_api::peer_types::{
    ConfigEvent, ConfigPersistAck, ConfigPersistCommitOutcome, PeerInfo,
};
use rustbgpd_api::proto;
use rustbgpd_api::server::ConfigTransactionApplyError;

/// A daemon with one Established client.
pub(super) struct Daemon {
    pub(super) peers: mpsc::Sender<PeerManagerCommand>,
    pub(super) controller: ConfigTransactionController,
    pub(super) persist: mpsc::Receiver<ConfigEvent>,
    pub(super) rib_tx: mpsc::Sender<RibUpdate>,
    pub(super) rib_task: tokio::task::JoinHandle<()>,
    observer: Observer,
    source_peer: PeerId,
}

pub(super) fn run(f: Retained) -> Daemon {
    let Retained {
        mut mgr,
        rib_tx,
        rib_task,
        observer,
        source_peer,
    } = f;
    let (peers, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(4);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    tokio::spawn(mgr.run());
    let (config_tx, persist) = mpsc::channel(4);
    let deps = FibTableControlDeps {
        local_forwarding_state: None,
        fib_cmd_tx: None,
        peer_mgr_tx: peers.clone(),
        rib_tx: None,
        config_tx: Some(config_tx),
        lock: crate::RuntimeConfigCoordinator::new(),
        config_mutation_gate: None,
        startup_tables: Vec::new(),
        confirm_journal_path: None,
        config_history_dir: None,
        accepted_rx: None,
    };
    let controller =
        ConfigTransactionController::new(deps, BgpMetrics::new()).with_preloaded_planner(internal);
    Daemon {
        peers,
        controller,
        persist,
        rib_tx,
        rib_task,
        observer,
        source_peer,
    }
}

impl Daemon {
    pub(super) async fn token(&self, candidate_toml: &str) -> String {
        let (reply, plan) = oneshot::channel();
        let command = PeerManagerCommand::PlanConfigTransaction {
            candidate_toml: candidate_toml.to_owned(),
            expected_runtime_snapshot_token: None,
            verify_external_inputs: true,
            operator_sources: true,
            reply,
        };
        self.peers.send(command).await.unwrap();
        plan.await.unwrap().unwrap().runtime_snapshot_token
    }

    /// Apply `next`. `before_publish` runs after every runtime change and
    /// before the file is replaced; it returns whether that succeeds.
    async fn apply<F: Future<Output = bool>>(
        &mut self,
        next: &Config,
        confirm_id: &str,
        before_publish: F,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        let candidate_toml = crate::config::persisted_config_document(next).unwrap();
        let request = proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: self.token(&candidate_toml).await,
            candidate_toml,
            confirm_id: confirm_id.to_owned(),
            confirm_timeout_seconds: if confirm_id.is_empty() { 0 } else { 60 },
            ..Default::default()
        };
        let apply = self.controller.clone().apply(request);
        let save = persist(&mut self.persist, before_publish);
        let (result, ()) = tokio::join!(apply, save);
        result
    }

    async fn commit(&mut self, next: &Config) {
        let response = self.apply(next, "", async { true }).await.unwrap();
        assert_eq!(
            response.status,
            proto::ConfigTransactionPlanStatus::Committable as i32,
            "{response:?}"
        );
    }

    async fn info(&self) -> PeerInfo {
        let (reply, info) = oneshot::channel();
        let peer = key(SOURCE);
        let command = PeerManagerCommand::GetPeerState { peer, reply };
        self.peers.send(command).await.unwrap();
        info.await.unwrap().expect("the neighbor is configured")
    }

    async fn drain(peers: mpsc::Sender<PeerManagerCommand>) {
        let (reply, done) = oneshot::channel();
        let command = PeerManagerCommand::SetGracefulShutdown {
            peer: Some(key(SOURCE)),
            enabled: true,
            reply,
        };
        peers.send(command).await.unwrap();
        let _ = done.await.unwrap();
    }

    fn stop(self) {
        drop(self.observer);
        let _ = self.source_peer;
        self.rib_task.abort();
    }
}

pub(super) async fn persist(
    events: &mut mpsc::Receiver<ConfigEvent>,
    before_publish: impl Future<Output = bool>,
) {
    let Some(ConfigEvent::ConfigTransactionCommitted {
        ack: Some(ConfigPersistAck::Staged { staged, commit }),
        ..
    }) = events.recv().await
    else {
        panic!("a transaction stages its candidate file");
    };
    staged.send(Ok(())).unwrap();
    let reply = commit.await.expect("the transaction publishes its file");
    let _ = reply.send(if before_publish.await {
        ConfigPersistCommitOutcome::PublishedDurable
    } else {
        ConfigPersistCommitOutcome::NotPublished("refused by the test".into())
    });
}

/// Control: a policy transaction reaches a live range member.
#[tokio::test]
async fn policy_transaction_reaches_a_live_range_member() {
    let initial = range_config("permit-all");
    let (f, mut socket) = Box::pin(range_client(initial.clone())).await;
    let mut daemon = run(f);
    let mut denied = initial;
    denied
        .peer_groups
        .get_mut("edge")
        .unwrap()
        .export_policy_chain = vec!["deny-target".into()];
    daemon.commit(&denied).await;
    assert!(!target_reaches(&daemon.rib_tx, &mut socket).await);
    daemon.stop();
}

/// Take the ranges under a live member of `edge` through `prefix, group`
/// edits (`None` removes them), then have a transaction make `group` deny the
/// target. Whether the member is still sent it.
async fn sent_after_range_edits(edits: &[Option<(&str, &str)>], group: &str) -> bool {
    let mut config = range_config("permit-all");
    let other = config.peer_groups["edge"].clone();
    config.peer_groups.insert("other".into(), other);
    let (f, mut socket) = Box::pin(range_client(config.clone())).await;
    let mut daemon = run(f);
    let range = config.dynamic_neighbors[0].clone();
    for edit in edits {
        config.dynamic_neighbors = (edit.iter())
            .map(|(prefix, group)| crate::config::DynamicNeighborConfig {
                prefix: (*prefix).into(),
                peer_group: (*group).into(),
                ..range.clone()
            })
            .collect();
        daemon.commit(&config).await;
    }
    let edited = config.peer_groups.get_mut(group).unwrap();
    edited.export_policy_chain = vec!["deny-target".into()];
    daemon.commit(&config).await;
    let sent = target_reaches(&daemon.rib_tx, &mut socket).await;
    daemon.stop();
    sent
}

/// Narrowing a range keeps its live members. A later policy transaction for
/// their group must reach them, as `SetPolicy` and a reload do.
#[tokio::test]
async fn policy_transaction_reaches_a_live_member_of_a_narrowed_range() {
    let narrowed = [Some(("127.0.0.0/25", "edge"))];
    assert!(!Box::pin(sent_after_range_edits(&narrowed, "edge")).await);
}

/// The member's own range is gone; another range still uses its group.
#[tokio::test]
async fn policy_transaction_reaches_a_member_through_another_range_of_its_group() {
    let replaced = [Some(("10.99.0.0/24", "edge"))];
    assert!(!Box::pin(sent_after_range_edits(&replaced, "edge")).await);
}

fn static_config(hold_time: u16) -> Config {
    load_test_config(&format!(
        r#"{BASE}
[[neighbors]]
address = "{SOURCE}"
remote_asn = {SOURCE_ASN}
hold_time = {hold_time}
families = ["ipv4_unicast", "ipv6_unicast"]
"#
    ))
}

/// A neighbor edit is rolled back because its file could not be replaced. An
/// operator command answered in between is not part of the edit.
async fn operator_command_then_rollback<F: Future<Output = ()>>(
    command: impl FnOnce(mpsc::Sender<PeerManagerCommand>) -> F,
) -> PeerInfo {
    let (f, _socket) = Box::pin(client(&static_config(90))).await;
    let mut daemon = run(f);
    let operator = command(daemon.peers.clone());
    let failed = daemon
        .apply(&static_config(45), "", async {
            operator.await;
            false
        })
        .await;
    assert!(failed.is_err(), "{failed:?}");
    let info = daemon.info().await;
    daemon.stop();
    info
}

#[tokio::test]
async fn rolled_back_neighbor_edit_keeps_an_operator_drain() {
    let info = Box::pin(operator_command_then_rollback(Daemon::drain)).await;
    assert!(info.graceful_shutdown_advertise_intent);
}
