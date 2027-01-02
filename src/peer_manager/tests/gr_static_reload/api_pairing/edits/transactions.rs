//! Config transactions through the real controller, peer-manager run loop, RIB
//! and session, with only the config file replaced.
use super::*;
use crate::config_transaction_control::{ConfigTransactionController, with_save};
use crate::fib_table_control::FibTableControlDeps;
use rustbgpd_api::peer_types::{
    ConfigEvent, ConfigPersistAck, ConfigPersistCommitOutcome, PeerInfo,
    RuntimeConfigTransactionPlan, RuntimeConfigTransactionStatus,
};
use rustbgpd_api::proto;
use rustbgpd_api::server::{ConfigErrorReason, ConfigTransactionApplyError};

mod combined;
mod deleted_holds;
mod disable_timeout;
mod dynamic_limit;
mod log_level_reuse;
mod member_without_range;
mod range_members;
mod removal_reason;
mod static_limit;
mod static_over_member;

/// A daemon with one Established client.
pub(super) struct Daemon {
    pub(super) peers: mpsc::Sender<PeerManagerCommand>,
    pub(super) internal: mpsc::Sender<InternalCommand>,
    pub(super) controller: ConfigTransactionController,
    pub(super) persist: mpsc::Receiver<ConfigEvent>,
    pub(super) rib_tx: mpsc::Sender<RibUpdate>,
    pub(super) rib_task: tokio::task::JoinHandle<()>,
    observer: Observer,
    source_peer: PeerId,
}

pub(super) fn run(f: Retained) -> Daemon {
    run_with(f, false)
}

/// [`run`]. With `limits` the controller installs outbound maxima in the RIB.
fn run_with(f: Retained, limits: bool) -> Daemon {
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
        rib_tx: limits.then(|| rib_tx.clone()),
        config_tx: Some(config_tx),
        lock: crate::RuntimeConfigCoordinator::new(),
        config_mutation_gate: None,
        startup_tables: Vec::new(),
        confirm_journal_path: None,
        config_history_dir: None,
        accepted_rx: None,
    };
    let controller = ConfigTransactionController::new(deps, BgpMetrics::new())
        .with_preloaded_planner(internal.clone());
    Daemon {
        peers,
        internal,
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
        self.plan_toml(candidate_toml).await.runtime_snapshot_token
    }

    async fn plan(&self, next: &Config) -> RuntimeConfigTransactionPlan {
        self.plan_toml(&crate::config::persisted_config_document(next).unwrap())
            .await
    }

    pub(super) async fn plan_toml(&self, candidate_toml: &str) -> RuntimeConfigTransactionPlan {
        let (reply, plan) = oneshot::channel();
        let command = PeerManagerCommand::PlanConfigTransaction {
            candidate_toml: candidate_toml.to_owned(),
            expected_runtime_snapshot_token: None,
            verify_external_inputs: true,
            operator_sources: true,
            reply,
        };
        self.peers.send(command).await.unwrap();
        plan.await.unwrap().unwrap()
    }

    /// The number of routes the member is sent.
    async fn sent(&self) -> usize {
        let (reply, count) = oneshot::channel();
        let peer = self.source_peer;
        let query = RibUpdate::QueryAdvertisedCount { peer, reply };
        self.rib_tx.send(query).await.unwrap();
        count.await.unwrap()
    }

    /// Wait until the member is sent `routes` routes.
    async fn sends(&self, routes: usize, context: &(dyn std::fmt::Debug + Sync)) {
        let mut sent = usize::MAX;
        for _ in 0..200 {
            sent = self.sent().await;
            if sent == routes {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{context:?}: {sent} routes sent, not {routes}");
    }

    /// Abort a pending transaction. A refused abort stages no file.
    pub(super) async fn abort(
        &mut self,
        confirm_id: &str,
    ) -> Result<proto::AbortConfigTransactionResponse, ConfigTransactionApplyError> {
        let request = proto::AbortConfigTransactionRequest {
            confirm_id: confirm_id.into(),
        };
        let abort = self.controller.clone().abort(request);
        let save = persist(&mut self.persist, async { true });
        with_save(abort, save).await
    }

    /// Apply `next`. `before_publish` runs after every runtime change and
    /// before the file is replaced; it returns whether that succeeds.
    pub(super) async fn apply<F: Future<Output = bool>>(
        &mut self,
        next: &Config,
        confirm_id: &str,
        before_publish: F,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        let timeout = if confirm_id.is_empty() { 0 } else { 60 };
        self.apply_for(next, confirm_id, timeout, before_publish)
            .await
    }

    /// [`Self::apply`], with the confirmation timeout in seconds. A session
    /// that changes between the plan and the apply makes the plan stale: plan
    /// again, as a client does.
    async fn apply_for<F: Future<Output = bool>>(
        &mut self,
        next: &Config,
        confirm_id: &str,
        confirm_timeout_seconds: u32,
        before_publish: F,
    ) -> Result<proto::ConfigTransactionApplyResponse, ConfigTransactionApplyError> {
        let candidate_toml = crate::config::persisted_config_document(next).unwrap();
        tokio::pin!(before_publish);
        for _ in 0..10 {
            let request = proto::ApplyConfigTransactionRequest {
                expected_runtime_snapshot_token: self.token(&candidate_toml).await,
                candidate_toml: candidate_toml.clone(),
                confirm_id: confirm_id.to_owned(),
                confirm_timeout_seconds,
                ..Default::default()
            };
            let apply = self.controller.clone().apply(request);
            let save = persist(&mut self.persist, before_publish.as_mut());
            let result = with_save(apply, save).await;
            let stale = matches!(
                &result,
                Err(ConfigTransactionApplyError::Refused(
                    ConfigErrorReason::Replan,
                    _
                ))
            );
            if !stale {
                return result;
            }
        }
        panic!("every plan was stale when it was applied");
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

    async fn enable(peers: mpsc::Sender<PeerManagerCommand>) {
        let (reply, done) = oneshot::channel();
        let peer = key(SOURCE);
        let command = PeerManagerCommand::EnablePeer { peer, reply };
        peers.send(command).await.unwrap();
        done.await.unwrap().unwrap();
    }

    async fn disable(peers: mpsc::Sender<PeerManagerCommand>) {
        let (reply, done) = oneshot::channel();
        let command = PeerManagerCommand::DisablePeer {
            peer: key(SOURCE),
            reason: None,
            reply,
        };
        peers.send(command).await.unwrap();
        done.await.unwrap().unwrap();
    }

    async fn drain(peers: mpsc::Sender<PeerManagerCommand>) {
        Self::set_drain(peers, true).await;
    }

    async fn undrain(peers: mpsc::Sender<PeerManagerCommand>) {
        Self::set_drain(peers, false).await;
    }

    async fn set_drain(peers: mpsc::Sender<PeerManagerCommand>, enabled: bool) {
        let (reply, done) = oneshot::channel();
        let command = PeerManagerCommand::SetGracefulShutdown {
            peer: Some(key(SOURCE)),
            enabled,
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
        ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
        ..
    }) = events.recv().await
    else {
        panic!("a transaction stages its candidate file");
    };
    staged.send(Ok(())).unwrap();
    // A transaction that fails before it publishes its file says why itself.
    let Ok(reply) = commit.await else {
        return;
    };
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

/// What the member runs beside what its group says.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Member {
    Settled,
    /// The group's hold time waits for a reconnect.
    Deferred,
    /// The group's hold time went and came back, with a policy edit between
    /// that skipped the member.
    Stale,
}

/// A live member of `edge` outside the exact range that accepted it, beside a
/// static neighbor of `other`. It is sent both routes.
async fn member_beside_static(member: Member, range: Option<&str>) -> (Daemon, TcpStream, Config) {
    let mut config = range_config_with(
        "edge-out",
        &format!(
            r#"
[peer_groups.other]
export_policy_chain = ["other-out"]
[policy.definitions.edge-out]
default_action = "permit"
[policy.definitions.other-out]
default_action = "permit"
[policy.definitions.deny-all]
default_action = "deny"
[[neighbors]]
address = "127.0.1.22"
remote_asn = {OBSERVER_ASN}
peer_group = "other"
"#
        ),
    );
    let neighbors = std::mem::take(&mut config.neighbors);
    let (f, socket) = Box::pin(range_client(config.clone())).await;
    let mut daemon = run(f);
    config.neighbors = neighbors;
    daemon.commit(&config).await;
    // Outside every range while its group's settings move, or it is reset.
    config.dynamic_neighbors[0].prefix = "127.0.0.128/25".into();
    daemon.commit(&config).await;
    let steps: &[(Option<u16>, &str)] = match member {
        Member::Settled => &[],
        Member::Deferred => &[(Some(45), "edge-out")],
        Member::Stale => &[
            (Some(45), "edge-out"),
            (Some(45), "deny-target"),
            (None, "deny-target"),
        ],
    };
    for (hold, chain) in steps {
        let edge = config.peer_groups.get_mut("edge").unwrap();
        edge.hold_time = *hold;
        edge.export_policy_chain = vec![(*chain).into()];
        daemon.commit(&config).await;
    }
    match range {
        Some("127.0.0.128/25") => {}
        Some(prefix) => {
            config.dynamic_neighbors[0].prefix = prefix.into();
            daemon.commit(&config).await;
        }
        None => {
            config.dynamic_neighbors.clear();
            daemon.commit(&config).await;
        }
    }
    for prefix in [target(), barrier()] {
        daemon.rib_tx.send(from_observer(prefix)).await.unwrap();
    }
    (daemon, socket, config)
}

/// Every combination of six edits, committed with a confirm window and then
/// aborted. The abort is never refused, the member never keeps a policy that
/// was not confirmed, and an edit elsewhere does not move its policy.
async fn abort_every_edit(range: Option<&str>) {
    use RuntimeConfigTransactionStatus as Status;
    for member in [Member::Settled, Member::Deferred, Member::Stale] {
        let (mut daemon, mut socket, before) = Box::pin(member_beside_static(member, range)).await;
        daemon.sends(2, &"before any edit").await;
        for edits in 1_u8..64 {
            let has = |bit: u8| edits & (1 << bit) != 0;
            let context = format!("{member:?} {range:?} {edits:06b}");
            let mut next = before.clone();
            let edge = next.peer_groups.get_mut("edge").unwrap();
            if has(0) {
                edge.hold_time = edge.hold_time.xor(Some(45));
            }
            if has(1) {
                edge.remove_private_as = Some("all".into());
            }
            let chain = edge.export_policy_chain[0].clone();
            if has(2) {
                edge.export_policy_chain = vec!["deny-all".into()];
            }
            let deny_all = next.policy.definitions["deny-all"].clone();
            if has(3) {
                next.policy.definitions.insert(chain, deny_all.clone());
            }
            if has(4) {
                next.peer_groups.get_mut("other").unwrap().hold_time = Some(45);
            }
            if has(5) {
                next.policy.definitions.insert("other-out".into(), deny_all);
            }
            let session = has(0) || has(1);
            let policy = (has(2) || has(3)) && !session && range.is_some();
            // Policy moves and session changes of different members take one
            // generation, the other edits a single-family executor.
            let mixed = (policy && has(4)) || (session && range.is_some() && has(5) && !has(4));
            let plan = daemon.plan(&next).await;
            assert_eq!(plan.status, Status::Committable, "{context}");
            assert_eq!(plan.generation, mixed, "{context}");
            daemon.apply(&next, "undo", async { true }).await.unwrap();
            if session && range == Some("127.0.0.0/25") {
                // The range still covers the member, so it was reset.
                let aborted = daemon.abort("undo").await;
                assert!(aborted.is_ok(), "{context}: {aborted:?}");
                assert_eq!(daemon.plan(&before).await.status, Status::Noop, "{context}");
                daemon.stop();
                (daemon, socket, _) = Box::pin(member_beside_static(member, range)).await;
                daemon.sends(2, &"before any edit").await;
                continue;
            }
            let reached = policy && member != Member::Deferred;
            daemon.sends(if reached { 0 } else { 2 }, &context).await;
            let aborted = daemon.abort("undo").await;
            assert!(aborted.is_ok(), "{context}: {aborted:?}");
            assert_eq!(daemon.plan(&before).await.status, Status::Noop, "{context}");
            // After an abort the member runs what the restored config says,
            // not an older policy it ran before: an edit that reached a stale
            // member leaves it settled.
            let settled = reached && member == Member::Stale;
            daemon.sends(if settled { 1 } else { 2 }, &context).await;
            if settled {
                daemon.stop();
                (daemon, socket, _) = Box::pin(member_beside_static(member, range)).await;
                daemon.sends(2, &"before any edit").await;
            }
        }
        drop(socket);
        daemon.stop();
    }
}

#[tokio::test]
async fn every_edit_can_be_aborted_beside_a_member_of_a_narrowed_range() {
    Box::pin(abort_every_edit(Some("127.0.0.0/25"))).await;
}

#[tokio::test]
async fn every_edit_can_be_aborted_beside_a_member_outside_a_narrowed_range() {
    Box::pin(abort_every_edit(Some("127.0.0.128/25"))).await;
}

#[tokio::test]
async fn every_edit_can_be_aborted_beside_a_member_of_a_replaced_range() {
    Box::pin(abort_every_edit(Some("10.99.0.0/24"))).await;
}

/// No range uses the group: a transaction leaves the member's policy alone.
#[tokio::test]
async fn every_edit_can_be_aborted_beside_a_member_of_a_removed_range() {
    Box::pin(abort_every_edit(None)).await;
}

/// An abort restores the gate, not the routes it saw before the trial.
#[tokio::test]
async fn an_aborted_gate_edit_observes_a_route_injected_during_the_trial() {
    let mut config = gated_group_with(&format!(
        "[[neighbors]]\naddress = \"{SOURCE}\"\nremote_asn = {SOURCE_ASN}\npeer_group = \"edge\""
    ));
    let (f, _socket) = Box::pin(client(&config)).await;
    let mut daemon = run(f);
    daemon.rib_tx.send(from_observer(target())).await.unwrap();
    config
        .policy
        .conditional_advertisements
        .get_mut("backup")
        .unwrap()
        .advertise_if = crate::config::ConditionalAdvertiseIf::Absent;
    let result = daemon
        .apply(&config, "trial", async { true })
        .await
        .unwrap();
    assert_eq!(
        result.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    // The session is established. Let the RIB's resync tick run on
    // virtual time when the watched prefix appears or disappears.
    tokio::time::pause();
    daemon.sends(1, &"the condition is absent").await;

    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(172, 20, 0, 0), 16));
    let route = route_from_peer(
        prefix,
        "10.0.0.4".parse().unwrap(),
        rustbgpd_rib::RouteOrigin::Local,
        0,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    );
    let (reply, done) = oneshot::channel();
    daemon
        .rib_tx
        .send(RibUpdate::InjectRoute { route, reply })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    daemon.sends(0, &"the trial suppresses both routes").await;
    daemon.abort("trial").await.unwrap();
    daemon
        .sends(2, &"the restored gate sees the local route")
        .await;

    let (reply, done) = oneshot::channel();
    daemon
        .rib_tx
        .send(RibUpdate::WithdrawInjected {
            prefix,
            path_id: 0,
            allow_missing: false,
            owner: String::new(),
            override_owner: true,
            reply,
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    daemon.sends(0, &"the condition disappeared").await;
    daemon.stop();
}

/// A BGP replacement is not a fresh bootstrap for non-strict BFD. No
/// failure edge follows the replacement: the actor only repeats its level.
#[tokio::test]
async fn bfd_failure_holds_the_replacement_until_bfd_permits_bgp() {
    use super::walk::Client;
    use crate::bfd_runtime::{BfdRuntimeConfig, state_change_channel};
    use crate::peer_manager::tests::bfd::{bfd_params, down_ack};
    use crate::peer_manager::tests::{down, remote_admin_down, up};

    async fn wait_for_idle(daemon: &Daemon, idle: bool) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while (daemon.info().await.state == SessionState::Idle) != idle {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    for (end, strict) in [
        ("abort", false),
        ("expiry", false),
        ("commit", false),
        ("abort", true),
    ] {
        let original = load_test_config(&format!(
            r#"{BASE}
[[bfd_profiles]]
name = "fast"
[[neighbors]]
address = "{SOURCE}"
remote_asn = {SOURCE_ASN}
hold_time = 90
families = ["ipv4_unicast", "ipv6_unicast"]
bfd = {{profile = "fast", strict = {strict}}}
"#
        ));
        let mut trial = original.clone();
        trial.neighbors[0].hold_time = Some(45);
        let (mut f, _socket) = Box::pin(client(&original)).await;
        let (desired, view) = tokio::sync::watch::channel(BfdRuntimeConfig::default());
        let (events, states) = state_change_channel();
        f.mgr = f.mgr.with_bfd_coupling(
            desired,
            states,
            std::collections::HashMap::from([(SOURCE, bfd_params(SOURCE, strict))]),
        );
        let mut daemon = run(f);
        if end == "commit" {
            daemon.commit(&trial).await;
        } else {
            let timeout = if end == "expiry" { 3 } else { 60 };
            daemon
                .apply_for(&trial, "undo", timeout, async { true })
                .await
                .unwrap();
        }
        let notify = |mut event: crate::bfd_runtime::BfdStateChange| {
            let view = view.borrow();
            let session = view
                .sessions
                .iter()
                .find(|s| s.peer == SOURCE && s.enabled)
                .unwrap();
            event.revision = session.revision;
            events.send(event);
        };
        notify(up(SOURCE));
        wait_for_idle(&daemon, false).await;
        notify(down(SOURCE));
        wait_for_idle(&daemon, true).await;
        assert!(Client::connect(&daemon.peers).await.is_none());
        match end {
            "commit" => daemon.commit(&original).await,
            "expiry" => static_limit::expire(&mut daemon).await,
            _ => {
                Box::pin(daemon.abort("undo")).await.unwrap();
            }
        }
        notify(down_ack(SOURCE));
        assert!(
            Client::connect(&daemon.peers).await.is_none(),
            "{end}, strict={strict}"
        );
        let info = daemon.info().await;
        assert_eq!((info.hold_time, info.state), (Some(90), SessionState::Idle));
        notify(if end == "commit" {
            remote_admin_down(SOURCE)
        } else {
            up(SOURCE)
        });
        wait_for_idle(&daemon, false).await;
        assert!(Client::connect(&daemon.peers).await.is_some());
        daemon.stop();
    }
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

/// The neighbor as a member of a group with this hold time, whose edit
/// reshapes the live member.
fn group_config(hold_time: u16) -> Config {
    load_test_config(&format!(
        r#"{BASE}
[peer_groups.edge]
hold_time = {hold_time}
families = ["ipv4_unicast", "ipv6_unicast"]
[[neighbors]]
address = "{SOURCE}"
remote_asn = {SOURCE_ASN}
peer_group = "edge"
"#
    ))
}

/// An edit is rolled back because its file could not be replaced. An operator
/// command answered in between is not part of the edit. `before` runs ahead of
/// the edit.
async fn operator_command_then_rollback<B: Future<Output = ()>, F: Future<Output = ()>>(
    config: fn(u16) -> Config,
    before: impl FnOnce(mpsc::Sender<PeerManagerCommand>) -> B,
    command: impl FnOnce(mpsc::Sender<PeerManagerCommand>) -> F,
) -> PeerInfo {
    let (f, _socket) = Box::pin(client(&config(90))).await;
    let mut daemon = run(f);
    before(daemon.peers.clone()).await;
    let operator = command(daemon.peers.clone());
    let failed = daemon
        .apply(&config(45), "", async {
            operator.await;
            false
        })
        .await;
    assert!(failed.is_err(), "{failed:?}");
    let info = daemon.info().await;
    assert_eq!(info.hold_time, Some(90), "the edit was rolled back");
    daemon.stop();
    info
}

async fn nothing(_: mpsc::Sender<PeerManagerCommand>) {}

/// Drained, or no longer drained, while the edit was applying.
#[tokio::test]
async fn rolled_back_edit_keeps_an_operator_drain_or_its_end() {
    let mut drained = Vec::new();
    for config in [static_config, group_config] {
        let info = operator_command_then_rollback(config, nothing, Daemon::drain);
        drained.push(Box::pin(info).await.graceful_shutdown_advertise_intent);
        let info = operator_command_then_rollback(config, Daemon::drain, Daemon::undrain);
        drained.push(Box::pin(info).await.graceful_shutdown_advertise_intent);
        let info = operator_command_then_rollback(config, Daemon::drain, nothing);
        drained.push(Box::pin(info).await.graceful_shutdown_advertise_intent);
    }
    assert_eq!(drained, [true, false, true, true, false, true]);
}

#[tokio::test]
async fn rolled_back_edit_keeps_an_operator_disable() {
    let mut enabled = Vec::new();
    for config in [static_config, group_config] {
        let info = operator_command_then_rollback(config, nothing, Daemon::disable);
        enabled.push(Box::pin(info).await.enabled);
    }
    assert_eq!(enabled, [false, false], "neighbor edit, group edit");
}

#[tokio::test]
async fn rolled_back_edit_keeps_an_operator_enable() {
    let mut enabled = Vec::new();
    for config in [static_config, group_config] {
        let info = operator_command_then_rollback(config, Daemon::disable, Daemon::enable);
        enabled.push(Box::pin(info).await.enabled);
    }
    assert_eq!(enabled, [true, true], "neighbor edit, group edit");
}

/// Control: with no operator command in between, the rollback restores the
/// state from before the edit.
#[tokio::test]
async fn rolled_back_edit_restores_the_admin_state_before_it() {
    for config in [static_config, group_config] {
        let info = operator_command_then_rollback(config, nothing, nothing);
        assert!(Box::pin(info).await.enabled);
        let info = operator_command_then_rollback(config, Daemon::disable, nothing);
        assert!(!Box::pin(info).await.enabled);
    }
}

/// What an operator did during one stage says nothing about a later one,
/// however the stage ends.
#[tokio::test]
async fn an_operator_command_is_remembered_only_while_its_stage_is_open() {
    let config = static_config(90);
    let (mut f, _socket) = Box::pin(client(&config)).await;
    let full = crate::peer_manager::TransactionConfigScope::Full;
    for end in ["commit", "restore", "reload", "caller gone"] {
        let stage = Box::pin(f.mgr.stage_transaction_config(config.clone(), full));
        let rollback = stage.await.unwrap();
        let (reply, done) = oneshot::channel();
        let command = PeerManagerCommand::DisablePeer {
            peer: key(SOURCE),
            reason: None,
            reply,
        };
        let _ = Box::pin(f.mgr.dispatch_command(command)).await;
        done.await.unwrap().unwrap();
        assert_eq!(f.mgr.staged_operator_admin.len(), 1, "{end}");
        match end {
            "commit" => {
                let (reply, done) = oneshot::channel();
                let command = PeerManagerCommand::CommitConfigSnapshotStage { reply };
                let _ = Box::pin(f.mgr.dispatch_command(command)).await;
                done.await.unwrap().unwrap();
            }
            "restore" => {
                let restore = f.mgr.restore_transaction_config(rollback);
                Box::pin(restore).await.unwrap();
            }
            "reload" => f.mgr.finish_snapshot_stage(),
            // The owner is gone with its rollback; the next stage replaces this one.
            _ => {
                drop(rollback);
                let stage = Box::pin(f.mgr.stage_transaction_config(config.clone(), full));
                stage.await.unwrap();
            }
        }
        assert!(f.mgr.staged_operator_admin.is_empty(), "{end}");
    }

    // With no stage open there is nothing to remember.
    f.mgr.finish_snapshot_stage();
    let _ = Box::pin(f.mgr.dispatch_command(PeerManagerCommand::EnablePeer {
        peer: key(SOURCE),
        reply: oneshot::channel().0,
    }))
    .await;
    assert!(f.mgr.peers[&key(SOURCE)].enabled);
    assert!(f.mgr.staged_operator_admin.is_empty());
    f.rib_task.abort();
}

/// A command answered before the edit reaches its neighbor is already in the
/// state the edit captures; a later step that disables the neighbor is undone
/// to it.
#[tokio::test]
async fn a_rollback_restores_an_enable_that_preceded_the_edit_in_its_stage() {
    let up = static_config(90);
    let mut down = static_config(90);
    down.neighbors[0].admin_down = Some(true);
    let (mut f, _socket) = Box::pin(client(&up)).await;
    f.mgr.disable_peer(key(SOURCE), None).await.unwrap();
    let full = crate::peer_manager::TransactionConfigScope::Full;
    let stage = Box::pin(f.mgr.stage_transaction_config(down.clone(), full));
    let _rollback = stage.await.unwrap();
    let (reply, done) = oneshot::channel();
    let peer = key(SOURCE);
    let command = PeerManagerCommand::EnablePeer { peer, reply };
    let _ = Box::pin(f.mgr.dispatch_command(command)).await;
    done.await.unwrap().unwrap();

    let resolved = down.resolve_neighbor(&down.neighbors[0]).unwrap();
    let edit = PeerManager::peer_manager_config_from_resolved(resolved, false);
    let prior = Box::pin(f.mgr.reconfigure_peer_runtime(edit)).await;
    assert!(!f.mgr.peers[&key(SOURCE)].enabled);
    let undone = Box::pin(f.mgr.reconfigure_peer_runtime(prior.unwrap())).await;
    undone.unwrap();
    assert!(f.mgr.peers[&key(SOURCE)].enabled);
    f.rib_task.abort();
}

/// Aborting a confirmed delete keeps a configured `admin_down`, and an
/// operator's enable of the neighbor in spite of it.
#[tokio::test]
async fn aborted_delete_returns_an_admin_down_neighbor() {
    for enabled in [false, true] {
        let mut initial = static_config(90);
        let (f, _socket) = Box::pin(client(&initial)).await;
        let mut daemon = run(f);
        initial.neighbors[0].admin_down = Some(true);
        daemon.commit(&initial).await;
        if enabled {
            Daemon::enable(daemon.peers.clone()).await;
        }
        assert_eq!(daemon.info().await.enabled, enabled);
        let deleted = load_test_config(BASE);
        let applied = daemon.apply(&deleted, "deploy", async { true }).await;
        applied.unwrap();
        daemon.abort("deploy").await.unwrap();
        assert_eq!(daemon.info().await.enabled, enabled);
        daemon.stop();
    }
}
