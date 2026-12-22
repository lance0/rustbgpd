//! A live dynamic member whose peer group no range uses any more, across a
//! confirmed transaction that is aborted or runs into its timeout.
use super::*;

/// The routes sent once the member's policy had time to move.
async fn settled(daemon: &Daemon) -> usize {
    tokio::time::sleep(Duration::from_millis(200)).await;
    daemon.sent().await
}

/// Commit `edit` beside the member and roll it back. A commit that changes
/// what the member's group gives it says so: the member runs it, the reply
/// names the member, or the transaction is refused and names it. The rollback
/// is never refused, and the member then runs what it ran before the commit.
async fn commit_then_roll_back(
    member: Member,
    edit: fn(&mut Config),
    concerns_member: bool,
    expires: bool,
) {
    let (mut daemon, _socket, before) = Box::pin(member_beside_static(member, None)).await;
    daemon.sends(2, &"before the edit").await;
    let mut next = before.clone();
    edit(&mut next);
    let plan = daemon.plan(&next).await;
    if concerns_member && plan.status == RuntimeConfigTransactionStatus::Rejected {
        assert!(format!("{plan:?}").contains("127.0.0.7"), "{plan:?}");
        daemon.stop();
        return;
    }
    let timeout = if expires { 3 } else { 60 };
    let applied = daemon.apply_for(&next, "undo", timeout, async { true });
    let reply = applied.await.unwrap().human_text;
    let committed = settled(&daemon).await;
    if expires {
        let revert = persist(&mut daemon.persist, async { true });
        let revert = tokio::time::timeout(Duration::from_secs(10), revert).await;
        revert.expect("the timeout rolls the transaction back");
    } else {
        daemon
            .abort("undo")
            .await
            .expect("the abort is not refused");
    }
    let mut status = RuntimeConfigTransactionStatus::Rejected;
    for _ in 0..200 {
        status = daemon.plan(&before).await.status;
        if status == RuntimeConfigTransactionStatus::Noop {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(status, RuntimeConfigTransactionStatus::Noop);
    let after = settled(&daemon).await;
    assert_eq!(
        after, 2,
        "routes sent: {committed} committed, {after} after"
    );
    let named = reply.contains("127.0.0.7");
    if concerns_member {
        assert!(named || committed == 0, "the commit is silent: {reply}");
    } else {
        assert!(!named && committed == 2, "{committed} routes: {reply}");
    }
    daemon.stop();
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

#[tokio::test]
async fn abort_restores_a_member_after_a_policy_edit() {
    Box::pin(commit_then_roll_back(
        Member::Settled,
        deny_member,
        true,
        false,
    ))
    .await;
}

#[tokio::test]
async fn timeout_restores_a_member_after_a_policy_edit() {
    Box::pin(commit_then_roll_back(
        Member::Settled,
        deny_member,
        true,
        true,
    ))
    .await;
}

#[tokio::test]
async fn abort_restores_a_member_whose_session_change_waits_again() {
    let edit = take_back_hold_time_and_deny_member;
    Box::pin(commit_then_roll_back(Member::Deferred, edit, true, false)).await;
}

#[tokio::test]
async fn timeout_restores_a_member_whose_session_change_waits_again() {
    let edit = take_back_hold_time_and_deny_member;
    Box::pin(commit_then_roll_back(Member::Deferred, edit, true, true)).await;
}

#[tokio::test]
async fn abort_of_an_accepted_session_edit_is_not_refused_as_mixed() {
    let edit = change_both_hold_times_and_deny_member;
    Box::pin(commit_then_roll_back(Member::Stale, edit, true, false)).await;
}

#[tokio::test]
async fn timeout_of_an_accepted_session_edit_is_not_refused_as_mixed() {
    let edit = change_both_hold_times_and_deny_member;
    Box::pin(commit_then_roll_back(Member::Stale, edit, true, true)).await;
}

#[tokio::test]
async fn an_unrelated_edit_and_its_abort_leave_the_members_policy_alone() {
    let edit = deny_static_neighbor;
    Box::pin(commit_then_roll_back(Member::Stale, edit, false, false)).await;
}

#[tokio::test]
async fn an_unrelated_edit_and_its_timeout_leave_the_members_policy_alone() {
    let edit = deny_static_neighbor;
    Box::pin(commit_then_roll_back(Member::Stale, edit, false, true)).await;
}
