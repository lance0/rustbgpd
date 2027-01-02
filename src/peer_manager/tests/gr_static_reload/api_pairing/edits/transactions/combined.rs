//! Transactions that change neighbors, peer groups and policy together.
use super::static_over_member::{Undo, undone};
use super::*;
use rustbgpd_api::runtime_config_settlement::RuntimeConfigFenceReason;

/// `SOURCE` takes its export policy from `edge`. Before the edit the target
/// reaches it, `.22` has its own hold time and `.23` uses a group of its own.
/// The edit denies the target, moves `.22` to another hold time, deletes `.23`
/// with its group and policy, and adds `.24` with new ones.
fn config(edited: bool) -> Config {
    config_with(edited, "")
}

/// [`config`] with `own` in the table of `SOURCE`.
fn config_with(edited: bool, own: &str) -> Config {
    let (policy, hold, last, name) = if edited {
        ("deny", 45, 24, "new")
    } else {
        ("permit", 90, 23, "old")
    };
    load_test_config(&format!(
        r#"{BASE}
[policy.definitions.edge-out]
default_action = "{policy}"
[policy.definitions.{name}-out]
default_action = "deny"
[peer_groups.edge]
families = ["ipv4_unicast", "ipv6_unicast"]
export_policy_chain = ["edge-out"]
[peer_groups.{name}]
export_policy_chain = ["{name}-out"]
[[neighbors]]
address = "{SOURCE}"
remote_asn = {SOURCE_ASN}
peer_group = "edge"
{own}
[[neighbors]]
address = "127.0.1.22"
remote_asn = {OBSERVER_ASN}
hold_time = {hold}
[[neighbors]]
address = "127.0.1.{last}"
remote_asn = {OBSERVER_ASN}
peer_group = "{name}"
"#
    ))
}

/// What the daemon runs, as an operator sees it.
async fn neighbors(daemon: &Daemon) -> Vec<(String, Option<u16>)> {
    let (reply, peers) = oneshot::channel();
    let command = PeerManagerCommand::ListPeers { reply };
    daemon.peers.send(command).await.unwrap();
    let peers = peers.await.unwrap();
    let mut peers: Vec<_> = (peers.iter())
        .map(|peer| (peer.address.to_string(), peer.hold_time))
        .collect();
    peers.sort();
    peers
}

fn wanted(edited: bool) -> Vec<(String, Option<u16>)> {
    let (hold, last) = if edited { (45, 24) } else { (90, 23) };
    vec![
        (SOURCE.to_string(), Some(90)),
        ("127.0.1.22".into(), Some(hold)),
        (format!("127.0.1.{last}"), Some(90)),
    ]
}

/// The edit applies as one, and an abort, a timeout or a refused save takes all
/// of it back. The session that only takes the policy never ends.
async fn mixed_and_undone(undo: Undo) {
    let (before, after) = (config(false), config(true));
    // The fixture connects `SOURCE`. A transaction adds the others.
    let mut alone = before.clone();
    alone.neighbors.truncate(1);
    let (f, socket) = Box::pin(client(&alone)).await;
    let mut daemon = run(f);
    daemon.commit(&before).await;
    daemon.rib_tx.send(from_observer(target())).await.unwrap();
    daemon.sends(1, &"before the edit").await;
    let up = daemon.info().await.flap_count;
    let plan = daemon.plan(&after).await;
    assert_eq!(plan.status, RuntimeConfigTransactionStatus::Committable);
    assert!(plan.generation && plan.unsupported_sections.is_empty());

    let peers = daemon.peers.clone();
    let during = async {
        if matches!(undo, Undo::RefusedSave) {
            return;
        }
        // An operator drains the neighbors. The undo must keep that.
        Daemon::drain(peers).await;
    };
    Box::pin(undone(&mut daemon, &after, undo, during)).await;
    assert_eq!(neighbors(&daemon).await, wanted(false));
    assert_eq!(
        daemon.plan(&before).await.status,
        RuntimeConfigTransactionStatus::Noop
    );
    daemon.sends(1, &"after the undo").await;
    let drained = !matches!(undo, Undo::RefusedSave);
    let info = daemon.info().await;
    assert_eq!(info.graceful_shutdown_advertise_intent, drained);

    daemon.commit(&after).await;
    assert_eq!(neighbors(&daemon).await, wanted(true));
    assert_eq!(
        daemon.plan(&after).await.status,
        RuntimeConfigTransactionStatus::Noop
    );
    daemon.sends(0, &"after the edit").await;
    let info = daemon.info().await;
    assert_eq!(info.flap_count, up, "the session stayed up");
    assert_eq!(info.state, SessionState::Established);
    drop(socket);
    daemon.stop();
}

#[tokio::test]
async fn an_abort_takes_back_a_mixed_edit() {
    Box::pin(mixed_and_undone(Undo::Abort)).await;
}

#[tokio::test]
async fn a_timeout_takes_back_a_mixed_edit() {
    Box::pin(mixed_and_undone(Undo::Expiry)).await;
}

#[tokio::test]
async fn a_refused_save_takes_back_a_mixed_edit() {
    Box::pin(mixed_and_undone(Undo::RefusedSave)).await;
}

/// A neighbor that does not start ends the edit part way, and everything is as
/// before. If it ends the abort or the timer's undo part way, the daemon does not
/// go back to the edit: it fences, and the restart reverts from the journal.
async fn a_neighbor_does_not_start(undo: Undo) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (before, after) = (config(false), config(true));
    let mut alone = before.clone();
    alone.neighbors.truncate(1);
    let (mut f, socket) = Box::pin(client(&alone)).await;
    let fail = Arc::new(AtomicBool::new(false));
    let armed = Arc::clone(&fail);
    f.mgr.test_command_hook = Some(Arc::new(move |mgr, command| {
        if matches!(command, PeerManagerCommand::ListPeers { .. })
            && armed.swap(false, Ordering::SeqCst)
        {
            mgr.fail_next_peer_start = true;
        }
    }));
    let mut daemon = run(f);
    daemon.commit(&before).await;
    daemon.rib_tx.send(from_observer(target())).await.unwrap();
    daemon.sends(1, &"before the edit").await;

    fail.store(true, Ordering::SeqCst);
    assert_eq!(neighbors(&daemon).await, wanted(false));
    let error = daemon.apply(&after, "", async { true }).await.unwrap_err();
    assert!(
        matches!(&error, ConfigTransactionApplyError::FullyCompensated(_)),
        "{error:?}"
    );
    assert_eq!(neighbors(&daemon).await, wanted(false));
    daemon.sends(1, &"after the failed edit").await;

    let timeout = if matches!(undo, Undo::Expiry) { 3 } else { 60 };
    let applied = daemon.apply_for(&after, "undo", timeout, async { true });
    applied.await.unwrap();
    fail.store(true, Ordering::SeqCst);
    assert_eq!(neighbors(&daemon).await, wanted(true));
    let wanted_status = if matches!(undo, Undo::Expiry) {
        let save = persist(&mut daemon.persist, async { true });
        let save = tokio::time::timeout(Duration::from_secs(10), save).await;
        save.expect("the timer starts the undo");
        proto::ConfigTransactionConfirmationStatus::AutoRevertFailed
    } else {
        let error = daemon.abort("undo").await.unwrap_err();
        assert!(
            matches!(
                &error,
                ConfigTransactionApplyError::RecoveryRequired {
                    reason: RuntimeConfigFenceReason::KnownDivergence,
                    ..
                }
            ),
            "{error:?}"
        );
        proto::ConfigTransactionConfirmationStatus::AbortFailed
    };
    let status = daemon.controller.status_fn();
    let mut state = None;
    for _ in 0..200 {
        let request = proto::GetConfigTransactionStatusRequest::default();
        let now = status(request).await.unwrap().confirmation.unwrap();
        let done = now.status() == wanted_status;
        state = Some(now);
        if done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let state = state.unwrap();
    assert_eq!(state.status(), wanted_status, "{state:?}");
    assert!(state.human_text.contains("recovery"), "{state:?}");
    daemon.sends(1, &"the earlier policy is back").await;
    assert_ne!(neighbors(&daemon).await, wanted(true));
    drop(socket);
    daemon.stop();
}

#[tokio::test]
async fn an_abort_never_goes_back_to_the_edit() {
    Box::pin(a_neighbor_does_not_start(Undo::Abort)).await;
}

#[tokio::test]
async fn a_timeout_never_goes_back_to_the_edit() {
    Box::pin(a_neighbor_does_not_start(Undo::Expiry)).await;
}

/// An undo that the peer manager refuses before its first step changes
/// nothing. After an abort the edit stays pending for another attempt. No
/// attempt follows the timer, so there the daemon fences and the restart reverts.
#[tokio::test]
async fn a_refused_undo_fences_only_after_the_timer() {
    use std::sync::atomic::{AtomicBool, Ordering};
    for expiry in [false, true] {
        let (before, after) = (config(false), config(true));
        let mut alone = before.clone();
        alone.neighbors.truncate(1);
        let (mut f, socket) = Box::pin(client(&alone)).await;
        let refuse = Arc::new(AtomicBool::new(false));
        let armed = Arc::clone(&refuse);
        // A transaction does not rebuild a neighbor whose MSS would change.
        f.mgr.test_command_hook = Some(Arc::new(move |mgr, command| {
            if matches!(command, PeerManagerCommand::ListPeers { .. })
                && armed.swap(false, Ordering::SeqCst)
            {
                let edited = PeerKey::new("127.0.1.22".parse().unwrap(), None, None);
                let edited = mgr.peers.get_mut(&edited).unwrap();
                edited.transport_config.tcp_mss = Some(1000);
            }
        }));
        let mut daemon = run(f);
        daemon.commit(&before).await;
        let timeout = if expiry { 3 } else { 60 };
        let applied = daemon.apply_for(&after, "undo", timeout, async { true });
        applied.await.unwrap();
        refuse.store(true, Ordering::SeqCst);
        assert_eq!(neighbors(&daemon).await, wanted(true));
        let wanted_status = if expiry {
            let save = persist(&mut daemon.persist, async { true });
            let save = tokio::time::timeout(Duration::from_secs(10), save).await;
            save.expect("the timer starts the undo");
            proto::ConfigTransactionConfirmationStatus::AutoRevertFailed
        } else {
            let error = daemon.abort("undo").await.unwrap_err();
            assert!(
                matches!(&error, ConfigTransactionApplyError::FailedPrecondition(_)),
                "{error:?}"
            );
            proto::ConfigTransactionConfirmationStatus::AbortFailed
        };
        let status = daemon.controller.status_fn();
        let mut state = None;
        for _ in 0..200 {
            let request = proto::GetConfigTransactionStatusRequest::default();
            let now = status(request).await.unwrap().confirmation.unwrap();
            let done = now.status() == wanted_status;
            state = Some(now);
            if done {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let state = state.unwrap();
        assert_eq!(state.status(), wanted_status, "{state:?}");
        assert_eq!(state.human_text.contains("recovery"), expiry, "{state:?}");
        assert_eq!(neighbors(&daemon).await, wanted(true));
        drop(socket);
        daemon.stop();
    }
}

/// Until the file is in place, the tighter of both outbound maxima holds.
#[tokio::test]
async fn the_tighter_outbound_maximum_holds_until_the_file_is_in_place() {
    for (old, new) in [(5, 3), (3, 5)] {
        let with = |edited, limit| {
            config_with(edited, &format!("max_prefixes_out_ipv4_unicast = {limit}"))
        };
        let (before, after) = (with(false, old), with(true, new));
        let mut alone = before.clone();
        alone.neighbors.truncate(1);
        let (f, socket) = Box::pin(client(&alone)).await;
        let mut daemon = run_with(f, true);
        let (rib_tx, peer) = (daemon.rib_tx.clone(), daemon.source_peer);
        let limit = || async {
            let (reply, state) = oneshot::channel();
            let query = RibUpdate::QueryPeerOutboundState { peer, reply };
            rib_tx.send(query).await.unwrap();
            let limits = state.await.unwrap().outbound_prefix_limits;
            let ipv4 = limits.iter().find(|limit| limit.family == "ipv4_unicast");
            ipv4.and_then(|limit| limit.limit)
        };
        daemon.commit(&before).await;
        assert_eq!(limit().await, Some(old));
        assert!(daemon.plan(&after).await.generation);
        for publish in [false, true] {
            let save = async {
                assert_eq!(limit().await, Some(3), "before the file, {old} to {new}");
                publish
            };
            let result = daemon.apply(&after, "", save).await;
            assert_eq!(result.is_ok(), publish, "{result:?}");
            let wanted = if publish { new } else { old };
            assert_eq!(limit().await, Some(wanted), "{old} to {new}: {publish}");
        }
        drop(socket);
        daemon.stop();
    }
}
