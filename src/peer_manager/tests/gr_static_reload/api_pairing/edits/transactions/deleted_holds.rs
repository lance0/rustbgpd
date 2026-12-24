//! A config change deletes a neighbor and is undone. The neighbor comes back
//! held the way it was, whichever way the change is undone.
use super::static_limit::latched;
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::peer_manager::tests::session_crash::SESSION_CRASH_LATCH;
use rustbgpd_api::peer_types::AdminDownReason;

#[derive(Clone, Copy, Debug)]
enum Undo {
    Abort,
    Expiry,
    RefusedSave,
    RejectedReload,
}

/// Neighbor `SOURCE`, which may accept one route and restarts ten minutes
/// after it sends more.
fn neighbor() -> Config {
    let mut config = static_config(90);
    config.neighbors[0].max_prefixes = Some(1);
    config.neighbors[0].max_prefix_restart_seconds = std::num::NonZeroU32::new(600);
    config
}

/// Hold the neighbor for `reason`, or leave it running.
pub(super) async fn hold(
    f: &mut Retained,
    socket: &mut TcpStream,
    reason: Option<AdminDownReason>,
) {
    let peer = key(SOURCE);
    match reason {
        None => {}
        Some(AdminDownReason::Operator) => f.mgr.disable_peer(peer, None).await.unwrap(),
        Some(AdminDownReason::MaxPrefixLatched) => {
            send_bgp_message(socket, &peer_update([203, 0, 113, 0], None)).await;
            while !f.mgr.max_prefix_latches.contains_key(&peer) {
                let notice = f.mgr.session_notify_rx.recv().await.unwrap();
                f.mgr.handle_session_notification(notice).await;
            }
        }
        Some(AdminDownReason::SessionCrashLatched) => {
            f.mgr
                .test_record_session_crashes(&peer, SESSION_CRASH_LATCH);
        }
        Some(AdminDownReason::ConfigAdminDown) => unreachable!("not a runtime hold"),
    }
}

/// Wait until the pending transaction has been rolled back.
async fn expire(daemon: &mut Daemon) {
    let revert = persist(&mut daemon.persist, async { true });
    let revert = tokio::time::timeout(Duration::from_secs(10), revert).await;
    revert.expect("the timeout rolls the transaction back");
    let status = daemon.controller.status_fn();
    for _ in 0..200 {
        let request = proto::GetConfigTransactionStatusRequest::default();
        let state = status(request).await.unwrap().confirmation.unwrap();
        if state.status() == proto::ConfigTransactionConfirmationStatus::AutoReverted {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the transaction was not rolled back");
}

async fn deleted_and_restored(undo: Undo, reason: Option<AdminDownReason>) -> PeerInfo {
    let before = neighbor();
    let deleted = load_test_config(BASE);
    let (mut f, mut socket) = Box::pin(client(&before)).await;
    Box::pin(hold(&mut f, &mut socket, reason)).await;
    let drained = f.mgr.set_graceful_shutdown(Some(key(SOURCE)), true).await;
    drained.unwrap();
    if matches!(undo, Undo::RejectedReload) {
        let next = load_test_config(&format!(
            "{BASE}\n[[neighbors]]\naddress = \"127.0.0.50\"\nremote_asn = 65050\n"
        ));
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
        f.mgr.fail_next_peer_start = true;
        let datasets = PreparedDatasetGeneration::default();
        let outcome = Box::pin(f.mgr.apply_reload_generation(next, actions, datasets)).await;
        let ReloadGenerationOutcome::FullyCompensated(error) = outcome else {
            panic!("{outcome:?}");
        };
        assert!(error.error.contains("add 127.0.0.50"), "{error:?}");
    }
    let mut daemon = run(f);
    match undo {
        Undo::Abort => {
            let applied = daemon.apply(&deleted, "delete", async { true }).await;
            applied.unwrap();
            Box::pin(daemon.abort("delete")).await.unwrap();
        }
        Undo::Expiry => {
            let applied = daemon.apply_for(&deleted, "delete", 1, async { true });
            applied.await.unwrap();
            Box::pin(expire(&mut daemon)).await;
        }
        Undo::RefusedSave => {
            let refused = daemon.apply(&deleted, "", async { false }).await;
            refused.unwrap_err();
        }
        Undo::RejectedReload => {}
    }
    let info = daemon.info().await;
    daemon.stop();
    info
}

#[tokio::test]
async fn a_restored_neighbor_keeps_its_hold() {
    for undo in [
        Undo::Abort,
        Undo::Expiry,
        Undo::RefusedSave,
        Undo::RejectedReload,
    ] {
        for reason in [
            None,
            Some(AdminDownReason::Operator),
            Some(AdminDownReason::MaxPrefixLatched),
            Some(AdminDownReason::SessionCrashLatched),
        ] {
            let info = Box::pin(deleted_and_restored(undo, reason)).await;
            assert_eq!(
                (info.enabled, info.admin_down_reason),
                (reason.is_none(), reason),
                "{undo:?}"
            );
            assert!(info.graceful_shutdown_advertise_intent, "{undo:?}");
            // The countdown runs on; it does not start again.
            let left = info.max_prefix_restart_remaining_millis;
            assert_eq!(
                left.is_some_and(|left| left < 600_000),
                reason == Some(AdminDownReason::MaxPrefixLatched),
                "{undo:?} {reason:?}: {left:?}"
            );
        }
    }
}

/// While the deleted neighbor does not exist there is nothing to enable, but
/// an all-peers toggle still reaches it. Once it is back, the operator's
/// command wins as usual.
#[tokio::test]
async fn an_operator_command_during_the_trial() {
    let (f, _socket) = Box::pin(client(&neighbor())).await;
    let mut daemon = run(f);
    Daemon::disable(daemon.peers.clone()).await;
    Daemon::drain(daemon.peers.clone()).await;
    let deleted = load_test_config(BASE);
    let applied = daemon.apply(&deleted, "delete", async { true }).await;
    applied.unwrap();
    let (reply, enabled) = oneshot::channel();
    let peer = key(SOURCE);
    let command = PeerManagerCommand::EnablePeer { peer, reply };
    daemon.peers.send(command).await.unwrap();
    enabled.await.unwrap().unwrap_err();
    let (reply, undrained) = oneshot::channel();
    let command = PeerManagerCommand::SetGracefulShutdown {
        peer: None,
        enabled: false,
        reply,
    };
    daemon.peers.send(command).await.unwrap();
    undrained.await.unwrap().unwrap();
    Box::pin(daemon.abort("delete")).await.unwrap();
    let info = daemon.info().await;
    assert!(!info.enabled);
    assert!(!info.graceful_shutdown_advertise_intent);
    Daemon::enable(daemon.peers.clone()).await;
    assert!(daemon.info().await.enabled);
    daemon.stop();
}

/// Control: a confirmed delete is final. A neighbor added at the address
/// later is a new one.
#[tokio::test]
async fn a_confirmed_delete_forgets_the_hold() {
    let (f, mut socket) = Box::pin(client(&neighbor())).await;
    let mut daemon = run(f);
    send_bgp_message(&mut socket, &peer_update([203, 0, 113, 0], None)).await;
    latched(&daemon.peers).await;
    let deleted = load_test_config(BASE);
    let applied = daemon.apply(&deleted, "delete", async { true }).await;
    applied.unwrap();
    let request = proto::ConfirmConfigTransactionRequest {
        confirm_id: "delete".into(),
    };
    daemon.controller.clone().confirm(request).await.unwrap();
    daemon.commit(&neighbor()).await;
    let info = daemon.info().await;
    assert!(info.enabled);
    assert_eq!(info.admin_down_reason, None);
    daemon.stop();
}

/// The countdown runs out while the neighbor is deleted: the neighbor starts
/// once it is back.
#[tokio::test]
async fn a_countdown_that_ends_during_the_trial_starts_the_restored_neighbor() {
    let mut before = neighbor();
    before.neighbors[0].max_prefix_restart_seconds = std::num::NonZeroU32::new(1);
    let (mut f, mut socket) = Box::pin(client(&before)).await;
    let reason = Some(AdminDownReason::MaxPrefixLatched);
    Box::pin(hold(&mut f, &mut socket, reason)).await;
    let mut daemon = run(f);
    let deleted = load_test_config(BASE);
    let applied = daemon.apply(&deleted, "delete", async { true }).await;
    applied.unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    Box::pin(daemon.abort("delete")).await.unwrap();
    let mut info = daemon.info().await;
    for _ in 0..200 {
        if info.enabled {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        info = daemon.info().await;
    }
    assert!(info.enabled);
    assert_eq!(info.admin_down_reason, None);
    daemon.stop();
}

/// One transaction deletes a stopped neighbor and raises another's limit.
/// The abort undoes both and keeps the hold.
#[tokio::test]
async fn a_delete_with_a_limit_edit_on_another_neighbor() {
    let other = |limit| {
        let mut config = load_test_config(&format!(
            "{BASE}\n[[neighbors]]\naddress = \"127.0.0.50\"\nremote_asn = 65050\n"
        ));
        config.neighbors[0].max_prefixes = Some(limit);
        config
    };
    let mut before = neighbor();
    let (mut f, mut socket) = Box::pin(client(&before)).await;
    let reason = Some(AdminDownReason::MaxPrefixLatched);
    Box::pin(hold(&mut f, &mut socket, reason)).await;
    let mut daemon = run(f);
    before.neighbors.push(other(10).neighbors[0].clone());
    daemon.commit(&before).await;
    let applied = daemon.apply(&other(20), "delete", async { true }).await;
    let limit = async |daemon: &Daemon| {
        let (reply, info) = oneshot::channel();
        let peer = key("127.0.0.50".parse().unwrap());
        let command = PeerManagerCommand::GetPeerState { peer, reply };
        daemon.peers.send(command).await.unwrap();
        info.await.unwrap().unwrap().max_prefixes
    };
    applied.unwrap();
    assert_eq!(limit(&daemon).await, Some(20));
    Box::pin(daemon.abort("delete")).await.unwrap();
    assert_eq!(limit(&daemon).await, Some(10));
    let info = daemon.info().await;
    assert_eq!((info.enabled, info.admin_down_reason), (false, reason));
    let left = info.max_prefix_restart_remaining_millis;
    assert!(left.is_some_and(|left| left < 600_000), "{left:?}");
    daemon.stop();
}

/// An all-peers drain, or its end, while the neighbor is deleted counts for it
/// whichever way it comes back.
#[tokio::test]
async fn an_all_peers_drain_reaches_a_deleted_neighbor() {
    for undo in [Undo::Abort, Undo::Expiry, Undo::RefusedSave] {
        for enabled in [true, false] {
            let (mut f, _socket) = Box::pin(client(&neighbor())).await;
            let before = f.mgr.set_graceful_shutdown(Some(key(SOURCE)), !enabled);
            before.await.unwrap();
            let mut daemon = run(f);
            let peers = daemon.peers.clone();
            let toggle = async {
                let (reply, toggled) = oneshot::channel();
                let command = PeerManagerCommand::SetGracefulShutdown {
                    peer: None,
                    enabled,
                    reply,
                };
                peers.send(command).await.unwrap();
                toggled.await.unwrap().unwrap();
            };
            let deleted = load_test_config(BASE);
            if matches!(undo, Undo::RefusedSave) {
                let refused = async {
                    toggle.await;
                    false
                };
                daemon.apply(&deleted, "", refused).await.unwrap_err();
            } else {
                let applied = daemon.apply_for(&deleted, "delete", 3, async { true });
                applied.await.unwrap();
                toggle.await;
                if matches!(undo, Undo::Expiry) {
                    Box::pin(expire(&mut daemon)).await;
                } else {
                    Box::pin(daemon.abort("delete")).await.unwrap();
                }
            }
            let drained = daemon.info().await.graceful_shutdown_advertise_intent;
            assert_eq!(drained, enabled, "{undo:?}");
            daemon.stop();
        }
    }
}

/// The caller of a rollback's stage goes away. Undoing the stage returns to the
/// trial, so the retried rollback still has the neighbor's hold.
#[tokio::test]
async fn an_abandoned_rollback_stage_keeps_the_hold() {
    let (mut f, mut socket) = Box::pin(client(&neighbor())).await;
    let reason = Some(AdminDownReason::Operator);
    Box::pin(hold(&mut f, &mut socket, reason)).await;
    let mut daemon = run(f);
    let deleted = load_test_config(BASE);
    let applied = daemon.apply(&deleted, "delete", async { true }).await;
    applied.unwrap();
    let (reply, _) = oneshot::channel();
    let stage = InternalCommand::StageTransactionConfig {
        candidate: Box::new(neighbor()),
        scope: TransactionConfigScope::FullRestore,
        reply,
    };
    daemon.internal.send(stage).await.unwrap();
    Box::pin(daemon.abort("delete")).await.unwrap();
    let info = daemon.info().await;
    assert_eq!((info.enabled, info.admin_down_reason), (false, reason));
    daemon.stop();
}
