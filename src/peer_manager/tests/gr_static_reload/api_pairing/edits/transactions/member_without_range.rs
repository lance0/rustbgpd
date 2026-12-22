//! A live dynamic member whose peer group no range uses any more. A change to
//! the group leaves it running and names it with what it kept.
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::peer_manager::tests::admin_down::CapturedLog;

/// Whether `text` names the member with exactly what it kept, or not at all.
fn names(text: &str, kept: Option<&str>) -> bool {
    match kept {
        Some(kept) => text.contains(&format!(
            "1 live dynamic session(s) left running: 127.0.0.7 ({kept}). "
        )),
        None => !text.contains("127.0.0.7"),
    }
}

type Edit = fn(&mut Config);

/// An edit beside a member, and what the member kept in the end: once it is
/// committed, and once it is rolled back.
struct Case {
    member: Member,
    edit: Edit,
    committed: Option<&'static str>,
    rolled_back: Option<&'static str>,
}

/// Commit the edit and roll it back. The rollback is never refused, and
/// neither step moves the member's policy. The reply and the recorded outcome
/// name the member if the step changed what its group gives it and it does
/// not run that.
async fn commit_then_roll_back(case: Case, expires: bool) {
    let (mut daemon, _socket, before) = Box::pin(member_beside_static(case.member, None)).await;
    daemon.sends(2, &"before the edit").await;
    let mut next = before.clone();
    (case.edit)(&mut next);
    let timeout = if expires { 3 } else { 60 };
    let applied = daemon.apply_for(&next, "undo", timeout, async { true });
    let reply = applied.await.unwrap().human_text;
    assert!(names(&reply, case.committed), "{reply}");
    assert_eq!(settled(&daemon).await, 2, "after the commit");
    if expires {
        let revert = persist(&mut daemon.persist, async { true });
        let revert = tokio::time::timeout(Duration::from_secs(10), revert).await;
        revert.expect("the timeout rolls the transaction back");
    } else {
        let reply = daemon
            .abort("undo")
            .await
            .expect("the abort is not refused");
        assert!(names(&reply.human_text, case.rolled_back), "{reply:?}");
    }
    let status = daemon.controller.status_fn();
    let mut text = String::new();
    for _ in 0..200 {
        let request = proto::GetConfigTransactionStatusRequest::default();
        let recorded = status(request).await.unwrap();
        text = recorded.human_text;
        let state = recorded.confirmation.unwrap().status();
        if state != proto::ConfigTransactionConfirmationStatus::Pending {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(names(&text, case.rolled_back), "{text}");
    let plan = daemon.plan(&before).await;
    assert_eq!(plan.status, RuntimeConfigTransactionStatus::Noop);
    assert_eq!(settled(&daemon).await, 2, "after the rollback");
    daemon.stop();
}

/// The routes sent once the member's policy had time to move.
async fn settled(daemon: &Daemon) -> usize {
    tokio::time::sleep(Duration::from_millis(200)).await;
    daemon.sent().await
}

fn deny_member(config: &mut Config) {
    let edge = config.peer_groups.get_mut("edge").unwrap();
    edge.export_policy_chain = vec!["deny-all".into()];
}

/// The group's hold time, which waited for a reconnect, goes back to what the
/// member runs, and the group's policy moves.
fn take_back_hold_time_and_deny_member(config: &mut Config) {
    config.peer_groups.get_mut("edge").unwrap().hold_time = None;
    deny_member(config);
}

/// The member's group and a static neighbor's take a hold time, so the commit
/// has only session changes. In reverse, the member's policy differs too.
fn change_both_hold_times_and_deny_member(config: &mut Config) {
    for group in ["edge", "other"] {
        config.peer_groups.get_mut(group).unwrap().hold_time = Some(45);
    }
    deny_member(config);
}

/// Only the static neighbor's policy moves.
fn deny_static_neighbor(config: &mut Config) {
    let deny_all = config.policy.definitions["deny-all"].clone();
    (config.policy.definitions).insert("other-out".into(), deny_all);
}

fn policy_edit() -> Case {
    Case {
        member: Member::Settled,
        edit: deny_member,
        committed: Some("policy"),
        // It runs what the restored config says.
        rolled_back: None,
    }
}

fn session_change_waits_again() -> Case {
    Case {
        member: Member::Deferred,
        edit: take_back_hold_time_and_deny_member,
        committed: Some("policy"),
        rolled_back: Some("session settings"),
    }
}

fn session_edit() -> Case {
    Case {
        member: Member::Stale,
        edit: change_both_hold_times_and_deny_member,
        committed: Some("policy and session settings"),
        rolled_back: Some("policy"),
    }
}

/// The member is behind its group already, which this edit does not touch.
fn unrelated_edit() -> Case {
    Case {
        member: Member::Stale,
        edit: deny_static_neighbor,
        committed: None,
        rolled_back: None,
    }
}

#[tokio::test]
async fn abort_leaves_a_member_after_a_policy_edit() {
    Box::pin(commit_then_roll_back(policy_edit(), false)).await;
}

#[tokio::test]
async fn timeout_leaves_a_member_after_a_policy_edit() {
    Box::pin(commit_then_roll_back(policy_edit(), true)).await;
}

#[tokio::test]
async fn abort_leaves_a_member_whose_session_change_waits_again() {
    Box::pin(commit_then_roll_back(session_change_waits_again(), false)).await;
}

#[tokio::test]
async fn timeout_leaves_a_member_whose_session_change_waits_again() {
    Box::pin(commit_then_roll_back(session_change_waits_again(), true)).await;
}

#[tokio::test]
async fn abort_leaves_a_member_beside_a_session_edit() {
    Box::pin(commit_then_roll_back(session_edit(), false)).await;
}

#[tokio::test]
async fn timeout_leaves_a_member_beside_a_session_edit() {
    Box::pin(commit_then_roll_back(session_edit(), true)).await;
}

#[tokio::test]
async fn abort_leaves_a_member_beside_an_unrelated_edit() {
    Box::pin(commit_then_roll_back(unrelated_edit(), false)).await;
}

#[tokio::test]
async fn timeout_leaves_a_member_beside_an_unrelated_edit() {
    Box::pin(commit_then_roll_back(unrelated_edit(), true)).await;
}

/// A reload gives the member a new policy, unless its session settings move
/// too. The receipt then names it, once.
#[tokio::test]
async fn a_reload_names_a_member_it_leaves_on_its_old_settings() {
    let deny_all = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
    let config = range_config_with("permit-all", deny_all);
    let (mut f, _socket) = Box::pin(range_client(config)).await;
    f.mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
    let ran = f.mgr.peers[&key(SOURCE)].export_policy.clone();
    let steps: [(Edit, &[&str]); 4] = [
        (deny_member, &[]),
        (
            |config| {
                let edge = config.peer_groups.get_mut("edge").unwrap();
                edge.hold_time = Some(45);
                edge.export_policy_chain = vec!["permit-all".into()];
            },
            &["127.0.0.7 (policy and session settings)"],
        ),
        (
            |config| {
                let edge = config.peer_groups["edge"].clone();
                config.peer_groups.insert("unrelated".into(), edge);
            },
            &[],
        ),
        (
            |config| {
                config.peer_groups.remove("edge");
            },
            &["127.0.0.7 (policy and session settings)"],
        ),
    ];
    let mut denied = None;
    for (step, (edit, left)) in steps.into_iter().enumerate() {
        let mut next = f.mgr.current_config.clone();
        edit(&mut next);
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
        let datasets = PreparedDatasetGeneration::default();
        let reload = f.mgr.apply_reload_generation(next, actions, datasets);
        let ReloadGenerationOutcome::Applied(receipt) = Box::pin(reload).await else {
            panic!("step {step}: the reload applies");
        };
        assert_eq!(receipt.left_running, left, "step {step}");
        let counted = receipt.to_string().contains(" left_running=1");
        assert_eq!(counted, !left.is_empty(), "step {step}: {receipt}");
        // Only the first step moves its policy.
        let runs = f.mgr.peers[&key(SOURCE)].export_policy.clone();
        assert_eq!(*denied.get_or_insert(runs.clone()), runs, "step {step}");
        assert_ne!(runs, ran, "step {step}");
    }
    f.rib_task.abort();
}

/// `SetPeerGroup` has an empty reply, so the log names the member and what it
/// kept. A policy alone reaches it.
#[tokio::test]
async fn set_peer_group_logs_a_member_it_leaves_on_its_old_settings() {
    let deny_all = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
    let cases = [
        (None, "deny-all", None),
        (Some(45), "permit-all", Some("session settings")),
        (Some(45), "deny-all", Some("policy and session settings")),
    ];
    for (hold_time, export, kept) in cases {
        let config = range_config_with("permit-all", deny_all);
        let (mut f, _socket) = Box::pin(range_client(config)).await;
        f.mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
        let mut group = f.mgr.current_config.peer_groups["edge"].clone();
        group.hold_time = hold_time;
        group.export_policy_chain = vec![export.into()];
        let mutation = OwnedCatalogMutation::SetPeerGroup {
            name: "edge".into(),
            definition: Box::new(crate::policy_admin::config_peer_group_to_api(&group)),
        };
        let log = CapturedLog::default();
        let guard = log.install();
        let (reply, outcome) = oneshot::channel();
        let command = PeerManagerCommand::OwnedCatalogMutation { mutation, reply };
        let _ = Box::pin(f.mgr.dispatch_command(command)).await;
        let outcome = outcome.await.unwrap();
        drop(guard);
        assert!(
            matches!(outcome, OwnedCatalogMutationOutcome::Success),
            "{outcome:?}"
        );
        let text = log.text();
        let warned = text.matches("left dynamic sessions up").count();
        assert_eq!(warned, usize::from(kept.is_some()), "{text}");
        if let Some(kept) = kept {
            assert!(text.contains(&format!("127.0.0.7 ({kept})")), "{text}");
        }
        f.rib_task.abort();
    }
}

/// Run one catalog mutation and return what it logged.
async fn logged(mgr: &mut PeerManager, mutation: OwnedCatalogMutation) -> String {
    let log = CapturedLog::default();
    let guard = log.install();
    let (reply, outcome) = oneshot::channel();
    let command = PeerManagerCommand::OwnedCatalogMutation { mutation, reply };
    let _ = Box::pin(mgr.dispatch_command(command)).await;
    let outcome = outcome.await.unwrap();
    drop(guard);
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    log.text()
}

/// A member that waits for an earlier session edit does not take a policy
/// either, whichever edit brings it. A repeated edit changes nothing, so it
/// logs nothing.
#[tokio::test]
async fn a_policy_edit_names_a_member_that_waits_for_an_earlier_session_edit() {
    let set_group = |group: &crate::config::PeerGroupConfig| OwnedCatalogMutation::SetPeerGroup {
        name: "edge".into(),
        definition: Box::new(crate::policy_admin::config_peer_group_to_api(group)),
    };
    for edit in [
        "group policy",
        "group policy and limit",
        "policy definition",
    ] {
        let deny_all = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
        let config = range_config_with("permit-all", deny_all);
        let (mut f, _socket) = Box::pin(range_client(config)).await;
        f.mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
        let mut group = f.mgr.current_config.peer_groups["edge"].clone();
        group.hold_time = Some(45);
        let text = logged(&mut f.mgr, set_group(&group)).await;
        assert!(text.contains("127.0.0.7 (session settings)"), "{text}");

        let denied = range_config_with("permit-all", deny_all);
        let denied = crate::policy_admin::named_policy_from_config(&denied, "deny-all").unwrap();
        let mutation = || {
            if edit == "policy definition" {
                return OwnedCatalogMutation::SetPolicy {
                    name: "permit-all".into(),
                    definition: Box::new(denied.clone()),
                };
            }
            let mut group = group.clone();
            group.export_policy_chain = vec!["deny-all".into()];
            if edit == "group policy and limit" {
                group.max_prefixes = Some(1000);
            }
            set_group(&group)
        };
        let text = logged(&mut f.mgr, mutation()).await;
        let named = "127.0.0.7 (policy and session settings)";
        assert_eq!(text.matches(named).count(), 1, "{edit}: {text}");
        let text = logged(&mut f.mgr, mutation()).await;
        assert!(!text.contains("127.0.0.7"), "{edit}, repeated: {text}");
        f.rib_task.abort();
    }
}

/// The member's session ends after the commit, with its idle notice handled by
/// then or still queued. It keeps nothing, so the reply does not name it.
#[tokio::test]
async fn a_member_that_ended_after_the_commit_is_not_named() {
    for ended in [None, Some(false), Some(true)] {
        let deny_all = "[policy.definitions.deny-all]\ndefault_action = \"deny\"\n";
        let config = range_config_with("permit-all", deny_all);
        let (mut f, socket) = Box::pin(range_client(config)).await;
        f.mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
        deny_member(&mut f.mgr.current_config);
        let mut socket = Some(socket);
        if let Some(retired) = ended {
            let member = &f.mgr.peers[&key(SOURCE)];
            let (session, end) = (
                member.session_id(),
                member.handle().session_end_retention_state(),
            );
            drop(socket.take());
            while !end.get().established {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            if retired {
                await_back_to_idle(&mut f.mgr, session).await;
            }
            assert_eq!(f.mgr.peers.contains_key(&key(SOURCE)), !retired);
        }
        // A withdrawal still owed to a session that this report does not reset.
        let owed = std::collections::HashSet::from([u64::MAX]);
        f.mgr.retention.claim_on_retirement.clone_from(&owed);
        let (reply, outcome) = oneshot::channel();
        let command = PeerManagerCommand::BounceDynamicRangePeers {
            ranges: Vec::new(),
            purge_ranges: Vec::new(),
            groups: vec!["edge".into()],
            reply,
        };
        let _ = Box::pin(f.mgr.dispatch_command(command)).await;
        let outcome = outcome.await.unwrap();
        let named: &[&str] = match ended {
            None => &["127.0.0.7 (policy)"],
            Some(_) => &[],
        };
        assert_eq!(outcome.kept, named, "ended: {ended:?}");
        assert_eq!(outcome.failures, [] as [String; 0]);
        assert_eq!(f.mgr.retention.claim_on_retirement, owed);
        f.rib_task.abort();
    }
}

/// The member waits for an earlier session edit. An edit that only adds a set
/// that no policy uses gives its group nothing new, so the reload does not
/// name it; an edit of the policy does.
#[tokio::test]
async fn an_unused_rpol_set_does_not_name_a_member() {
    let dir = tempfile::tempdir().unwrap();
    let rpol = dir.path().join("export.rpol");
    let path = dir.path().join("rustbgpd.toml");
    let load = |sets: &str, action: &str, hold_time: u16| {
        let policy = format!("{sets}\npolicy outbound {{ term any {{ {action} }} }}");
        std::fs::write(&rpol, policy).unwrap();
        let files = format!("[policy]\nrpol_files = [{rpol:?}]\n[global]");
        let base = BASE.replacen("[global]", &files, 1);
        let toml = format!(
            r#"{base}
[peer_groups.edge]
hold_time = {hold_time}
import_policy_chain = ["permit-all"]
export_policy_chain = ["outbound"]

[[dynamic_neighbors]]
prefix = "127.0.0.0/24"
remote_asn = {SOURCE_ASN}
peer_group = "edge"
"#
        );
        std::fs::write(&path, tier_authorized_uds_test_config(&toml)).unwrap();
        Config::load_with_diagnostics(path.to_str().unwrap()).unwrap()
    };
    let (mut f, _socket) = Box::pin(range_client(load("", "accept", 90))).await;
    f.mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
    let unused = "prefix-set UNUSED { 192.0.2.0/24 }";
    let steps: [(Config, &[&str]); 3] = [
        (load("", "accept", 45), &["127.0.0.7 (session settings)"]),
        (load(unused, "accept", 45), &[]),
        (
            load(unused, "reject", 45),
            &["127.0.0.7 (policy and session settings)"],
        ),
    ];
    for (step, (mut next, left)) in steps.into_iter().enumerate() {
        next.dynamic_neighbors.clear();
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
        let datasets = PreparedDatasetGeneration::default();
        let reload = f.mgr.apply_reload_generation(next, actions, datasets);
        let ReloadGenerationOutcome::Applied(receipt) = Box::pin(reload).await else {
            panic!("step {step}: the reload applies");
        };
        assert_eq!(receipt.left_running, left, "step {step}");
    }
    f.rib_task.abort();
}

/// Nothing keeps a group in the config for a live member: only its ranges and
/// neighbors do.
fn delete_group(config: &mut Config) {
    config.peer_groups.remove("edge").unwrap();
}

/// The member waited for a session edit before the group was deleted, and does
/// again once the rollback restores the group.
fn group_deletion() -> Case {
    Case {
        member: Member::Deferred,
        edit: delete_group,
        committed: Some("policy and session settings"),
        rolled_back: Some("session settings"),
    }
}

#[tokio::test]
async fn abort_restores_the_group_of_a_member() {
    Box::pin(commit_then_roll_back(group_deletion(), false)).await;
}

#[tokio::test]
async fn timeout_restores_the_group_of_a_member() {
    Box::pin(commit_then_roll_back(group_deletion(), true)).await;
}

/// A group of the same name comes back with other settings while a member of
/// the deleted one is still up.
#[tokio::test]
async fn a_group_added_again_names_a_member_of_the_deleted_one() {
    let member = member_beside_static(Member::Settled, None);
    let (mut daemon, _socket, before) = Box::pin(member).await;
    let mut deleted = before.clone();
    delete_group(&mut deleted);
    daemon.commit(&deleted).await;
    let mut next = before;
    next.peer_groups.get_mut("edge").unwrap().hold_time = Some(45);
    let reply = daemon.apply(&next, "", async { true }).await.unwrap();
    let reply = reply.human_text;
    assert!(names(&reply, Some("session settings")), "{reply}");
    daemon.stop();
}

/// Deleting the group over the API has an empty reply too, so the log names
/// the member.
#[tokio::test]
async fn delete_peer_group_logs_a_member_of_the_group() {
    let (mut f, _socket) = Box::pin(range_client(range_config("permit-all"))).await;
    f.mgr.delete_dynamic_range("127.0.0.0/24").unwrap();
    let mut config = f.mgr.current_config.clone();
    config.dynamic_neighbors.clear();
    f.mgr.replace_current_config(config);
    let mutation = OwnedCatalogMutation::DeletePeerGroup {
        name: "edge".into(),
    };
    let log = CapturedLog::default();
    let guard = log.install();
    let (reply, outcome) = oneshot::channel();
    let command = PeerManagerCommand::OwnedCatalogMutation { mutation, reply };
    let _ = Box::pin(f.mgr.dispatch_command(command)).await;
    let outcome = outcome.await.unwrap();
    drop(guard);
    assert!(
        matches!(outcome, OwnedCatalogMutationOutcome::Success),
        "{outcome:?}"
    );
    let text = log.text();
    let left = "127.0.0.7 (policy and session settings)";
    assert!(text.contains(left), "{text}");
    f.rib_task.abort();
}
