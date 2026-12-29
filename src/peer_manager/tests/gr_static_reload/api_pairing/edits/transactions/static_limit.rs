use super::super::walk::Client;
use super::*;
use rustbgpd_api::peer_types::AdminDownReason;

pub(super) async fn latched(peers: &mpsc::Sender<PeerManagerCommand>) -> PeerInfo {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let (reply, done) = oneshot::channel();
            peers
                .send(PeerManagerCommand::GetPeerState {
                    peer: key(SOURCE),
                    reply,
                })
                .await
                .unwrap();
            let info = done.await.unwrap().unwrap();
            if info.admin_down_reason == Some(AdminDownReason::MaxPrefixLatched) {
                assert!(!info.enabled);
                return info;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the replacement's limit stopped the peer")
}

async fn breach(peers: &mpsc::Sender<PeerManagerCommand>) {
    let mut new = Client::connect(peers)
        .await
        .expect("the candidate accepts a new connection");
    for octet in [1, 2] {
        assert!(new.send(&peer_update([10, octet, 0, 0], None)).await);
    }
    assert_eq!(latched(peers).await.max_prefixes, Some(1));
}

fn limited(limit: u32, action: &str) -> Config {
    let mut config = static_config(90);
    config.neighbors[0].max_prefixes = Some(limit);
    config.neighbors[0].max_prefix_action = Some(action.into());
    config
}

async fn refused(before: Config, reconnect: bool, disable: bool) -> PeerInfo {
    let (f, mut socket) = Box::pin(client(&before)).await;
    send_bgp_message(&mut socket, &peer_update([203, 0, 113, 0], None)).await;
    await_loc_rib_count(&f.rib_tx, 2).await;
    let metrics = f.mgr.metrics.clone();
    let mut daemon = run(f);
    let peers = daemon.peers.clone();
    let result = daemon
        .apply(&limited(1, "shutdown"), "", async {
            if reconnect {
                breach(&peers).await;
            }
            if disable {
                Daemon::disable(peers).await;
            }
            false
        })
        .await;
    assert!(
        format!("{result:?}").contains("refused by the test"),
        "{result:?}"
    );
    assert_eq!(
        daemon.plan(&before).await.status,
        RuntimeConfigTransactionStatus::Noop
    );
    let info = daemon.info().await;
    assert_eq!(info.max_prefixes, before.neighbors[0].max_prefixes);
    if info.enabled {
        if reconnect {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("restart requested")
            );
        }
        assert!(Client::connect(&daemon.peers).await.is_some());
    }
    let count = if reconnect { 1.0 } else { 0.0 };
    assert_eq!(
        metrics::peer_counter_labeled_value(
            &metrics,
            "bgp_max_prefix_exceeded_total",
            &SOURCE.to_string(),
            "aggregate",
            "accepted",
        ),
        before.neighbors[0].max_prefixes.map(|_| count),
        "undo keeps the shutdown count only if the bound remains configured"
    );
    daemon.stop();
    info
}

#[tokio::test]
async fn old_session_above_new_limit_is_replaced() {
    assert!(
        Box::pin(refused(limited(2, "shutdown"), false, false))
            .await
            .enabled
    );
}

#[tokio::test]
async fn candidate_only_breach_before_refused_persist() {
    assert!(
        Box::pin(refused(limited(2, "shutdown"), true, false))
            .await
            .enabled
    );
}

#[tokio::test]
async fn undo_removes_a_trial_only_limit_after_a_breach() {
    assert!(
        Box::pin(refused(static_config(90), true, false))
            .await
            .enabled
    );
}

#[tokio::test]
async fn warning_to_shutdown_before_refused_persist() {
    let info = Box::pin(refused(limited(1, "warning"), true, false)).await;
    assert_eq!(info.max_prefix_action, "warning");
    assert!(info.enabled);
}

#[tokio::test]
async fn operator_disable_wins_after_candidate_breach() {
    assert!(
        !Box::pin(refused(limited(2, "shutdown"), true, true))
            .await
            .enabled
    );
}

#[tokio::test]
async fn earlier_countdown_survives_refused_persist() {
    let mut before = limited(1, "shutdown");
    before.neighbors[0].max_prefix_restart_seconds = std::num::NonZeroU32::new(60);
    let (f, mut socket) = Box::pin(client(&before)).await;
    let mut daemon = run(f);
    send_bgp_message(&mut socket, &peer_update([203, 0, 113, 0], None)).await;
    let armed = latched(&daemon.peers)
        .await
        .max_prefix_restart_remaining_millis
        .unwrap();
    let result = daemon
        .apply(&limited(2, "shutdown"), "", async { false })
        .await;
    assert!(
        format!("{result:?}").contains("refused by the test"),
        "{result:?}"
    );
    let info = daemon.info().await;
    assert_eq!(info.max_prefixes, Some(1));
    assert!(!info.enabled);
    assert!(
        info.max_prefix_restart_remaining_millis
            .is_some_and(|ms| ms > 0 && ms <= armed)
    );
    daemon.stop();
}

#[tokio::test]
async fn expired_lower_limit_after_reconnect() {
    let before = limited(2, "shutdown");
    let (f, _socket) = Box::pin(client(&before)).await;
    let mut daemon = run(f);
    let result = daemon
        .apply_for(&limited(1, "shutdown"), "limit", 3, async { true })
        .await
        .unwrap();
    assert_eq!(
        result.status,
        proto::ConfigTransactionPlanStatus::Committable as i32
    );
    Box::pin(breach(&daemon.peers)).await;
    expire(&mut daemon).await;
    let info = daemon.info().await;
    assert_eq!(info.max_prefixes, Some(2));
    assert!(info.enabled, "{:?}", info.admin_down_reason);
    daemon.stop();
}

async fn trial() -> Daemon {
    let (f, _socket) = Box::pin(client(&limited(2, "shutdown"))).await;
    let mut daemon = run(f);
    let applied = daemon
        .apply(&limited(1, "shutdown"), "limit", async { true })
        .await
        .unwrap();
    assert_eq!(
        applied.confirmation.unwrap().status(),
        proto::ConfigTransactionConfirmationStatus::Pending
    );
    daemon
}

#[tokio::test]
async fn a_failed_abort_keeps_the_stop_until_the_restore_succeeds() {
    let mut daemon = Box::pin(trial()).await;
    Box::pin(breach(&daemon.peers)).await;
    let abort = daemon
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "limit".into(),
        });
    let error = with_save(abort, persist(&mut daemon.persist, async { false }))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("refused by the test"), "{error}");
    let info = daemon.info().await;
    assert_eq!(info.max_prefixes, Some(1));
    assert!(!info.enabled);
    let response = Box::pin(daemon.abort("limit")).await.unwrap();
    assert!(
        response.human_text.contains("restart requested"),
        "{}",
        response.human_text
    );
    assert!(Client::connect(&daemon.peers).await.is_some());
    assert_eq!(daemon.info().await.max_prefixes, Some(2));
    daemon.stop();
}

/// Only the abort's replacement can report this stop: the save has not
/// finished yet, and the original configuration has no timed restart.
async fn stop_during_refused_abort(limit: u32, disable: bool, retry: bool) -> PeerInfo {
    let before = limited(1, "shutdown");
    let next = with_hold_time(with_timer(limited(limit, "shutdown"), 600), 45);
    let (f, _socket) = Box::pin(client(&before)).await;
    let mut daemon = run(f);
    daemon.apply(&next, "limit", async { true }).await.unwrap();
    let peers = daemon.peers.clone();
    let abort = daemon
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "limit".into(),
        });
    let save = persist(&mut daemon.persist, async {
        breach(&peers).await;
        let info = latched(&peers).await;
        assert_eq!(info.hold_time, Some(90));
        assert_eq!(info.max_prefix_restart_remaining_millis, None);
        if disable {
            Daemon::disable(peers).await;
        }
        false
    });
    let error = Box::pin(with_save(abort, save)).await.unwrap_err();
    assert!(error.to_string().contains("refused by the test"), "{error}");
    let info = daemon.info().await;
    assert_eq!((info.max_prefixes, info.hold_time), (Some(limit), Some(45)));
    if retry {
        Box::pin(daemon.abort("limit")).await.unwrap();
        let back = daemon.info().await;
        assert_eq!((back.max_prefixes, back.hold_time), (Some(1), Some(90)));
        assert_eq!(back.max_prefix_restart_remaining_millis, None);
        assert_eq!(back.enabled, info.enabled);
    } else {
        daemon
            .controller
            .clone()
            .confirm(proto::ConfirmConfigTransactionRequest {
                confirm_id: "limit".into(),
            })
            .await
            .unwrap();
        let confirmed = daemon.info().await;
        assert_eq!(confirmed.enabled, info.enabled);
        assert_eq!(
            confirmed.max_prefix_restart_remaining_millis.is_some(),
            info.max_prefix_restart_remaining_millis.is_some()
        );
        if info.enabled {
            assert!(Client::connect(&daemon.peers).await.is_some());
        }
    }
    daemon.stop();
    info
}

#[tokio::test]
async fn refused_abort_restarts_a_neighbor_within_the_trial_limit() {
    for retry in [false, true] {
        let info = Box::pin(stop_during_refused_abort(2, false, retry)).await;
        assert!(info.enabled);
        assert_eq!(info.admin_down_reason, None);
        assert_eq!(info.max_prefix_restart_remaining_millis, None);
    }
}

#[tokio::test]
async fn refused_abort_arms_the_trial_timer_for_a_new_stop() {
    for retry in [false, true] {
        let info = Box::pin(stop_during_refused_abort(1, false, retry)).await;
        assert!(!info.enabled);
        assert_eq!(
            info.admin_down_reason,
            Some(AdminDownReason::MaxPrefixLatched)
        );
        assert!(matches!(
            info.max_prefix_restart_remaining_millis,
            Some(1..=600_000)
        ));
    }
}

#[tokio::test]
async fn refused_abort_respects_a_disable_after_the_stop() {
    for limit in [1, 2] {
        let info = Box::pin(stop_during_refused_abort(limit, true, false)).await;
        assert!(!info.enabled);
        assert_eq!(info.max_prefix_restart_remaining_millis, None);
    }
}

#[tokio::test]
async fn confirming_the_tighter_limit_keeps_the_stop() {
    let daemon = Box::pin(trial()).await;
    Box::pin(breach(&daemon.peers)).await;
    daemon
        .controller
        .clone()
        .confirm(proto::ConfirmConfigTransactionRequest {
            confirm_id: "limit".into(),
        })
        .await
        .unwrap();
    let info = daemon.info().await;
    assert_eq!(info.max_prefixes, Some(1));
    assert_eq!(
        info.admin_down_reason,
        Some(AdminDownReason::MaxPrefixLatched)
    );
    assert!(!info.enabled);
    daemon.stop();
}

#[tokio::test]
async fn an_operator_enable_before_a_breach_owns_the_result() {
    let mut daemon = Box::pin(trial()).await;
    Daemon::disable(daemon.peers.clone()).await;
    Daemon::enable(daemon.peers.clone()).await;
    Box::pin(breach(&daemon.peers)).await;
    let response = Box::pin(daemon.abort("limit")).await.unwrap();
    assert!(!response.human_text.contains("restart requested"));
    let info = daemon.info().await;
    assert_eq!(info.max_prefixes, Some(2));
    assert_eq!(
        info.admin_down_reason,
        Some(AdminDownReason::MaxPrefixLatched)
    );
    assert!(!info.enabled);
    daemon.stop();
}

pub(super) async fn expire(daemon: &mut Daemon) {
    tokio::time::timeout(
        Duration::from_secs(10),
        persist(&mut daemon.persist, async { true }),
    )
    .await
    .unwrap();
    let status = daemon.controller.status_fn();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let record = status(proto::GetConfigTransactionStatusRequest::default())
                .await
                .unwrap();
            let state = record.confirmation.unwrap().status();
            if state != proto::ConfigTransactionConfirmationStatus::Pending {
                assert_eq!(
                    state,
                    proto::ConfigTransactionConfirmationStatus::AutoReverted
                );
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

/// The limit is unchanged and only the trial had a restart timer: nothing
/// would restart the restored neighbor, so none is reported or left armed.
#[tokio::test]
async fn a_timer_only_the_trial_had_is_not_left_armed() {
    let before = limited(1, "shutdown");
    let mut next = before.clone();
    next.neighbors[0].max_prefix_restart_seconds = std::num::NonZeroU32::new(600);
    next.neighbors[0].hold_time = Some(45);
    let (f, _socket) = Box::pin(client(&before)).await;
    let mut daemon = run(f);
    let peers = daemon.peers.clone();
    let result = daemon
        .apply(&next, "", async {
            breach(&peers).await;
            false
        })
        .await;
    let text = result.unwrap_err().to_string();
    assert!(text.contains("remains disabled"), "{text}");
    assert!(!text.contains("timed restart still scheduled"), "{text}");
    let info = daemon.info().await;
    assert!(!info.enabled);
    assert_eq!(info.max_prefix_restart_seconds, None);
    assert_eq!(info.max_prefix_restart_remaining_millis, None);
    daemon.stop();
}

/// The trial removed the restart timer. The restored neighbor gets it back.
#[tokio::test]
async fn a_timer_the_trial_removed_is_armed_again() {
    let mut before = limited(1, "shutdown");
    before.neighbors[0].max_prefix_restart_seconds = std::num::NonZeroU32::new(2);
    let mut next = limited(1, "shutdown");
    next.neighbors[0].hold_time = Some(45);
    let (f, _socket) = Box::pin(client(&before)).await;
    let mut daemon = run(f);
    daemon.apply(&next, "limit", async { true }).await.unwrap();
    Box::pin(breach(&daemon.peers)).await;
    let response = Box::pin(daemon.abort("limit")).await.unwrap();
    let text = response.human_text;
    assert!(
        text.contains("remains disabled; timed restart still scheduled"),
        "{text}"
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while !daemon.info().await.enabled {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the restored timer restarts the neighbor");
    daemon.stop();
}

fn with_timer(mut config: Config, seconds: u32) -> Config {
    config.neighbors[0].max_prefix_restart_seconds = std::num::NonZeroU32::new(seconds);
    config
}

fn with_hold_time(mut config: Config, seconds: u16) -> Config {
    config.neighbors[0].hold_time = Some(seconds);
    config
}

/// The count fits the restored limit, so a successful abort would request
/// its own restart if the stop were still there. A failed one must not put
/// back the disabled state it captured before the timer fired.
async fn restart_during_abort(publish: bool) {
    let before = with_timer(limited(2, "shutdown"), 40);
    let next = with_timer(limited(1, "shutdown"), 40);
    let (f, _socket) = Box::pin(client(&before)).await;
    let mut daemon = run(f);
    daemon.apply(&next, "limit", async { true }).await.unwrap();
    Box::pin(breach(&daemon.peers)).await;
    let mut events = subscribe_session_events(&daemon.peers).await;
    let abort = daemon
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "limit".into(),
        });
    let save = persist(&mut daemon.persist, async {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(41)).await;
        let event =
            wait_for_session_event(&mut events, SessionLifecycleEventType::PeerEnabled).await;
        assert_eq!(event.peer, SOURCE);
        tokio::time::resume();
        publish
    });
    let result = with_save(abort, save).await;
    if publish {
        assert!(!result.unwrap().human_text.contains("restart requested"));
        while let Ok(event) = events.try_recv() {
            if let SessionEvent::Lifecycle(event) = event.as_ref() {
                assert_ne!(event.event_type, SessionLifecycleEventType::PeerEnabled);
            }
        }
    } else {
        let error = result.unwrap_err();
        assert!(error.to_string().contains("refused by the test"), "{error}");
    }
    let info = daemon.info().await;
    assert_eq!(info.max_prefixes, Some(if publish { 2 } else { 1 }));
    assert!(info.enabled, "{:?}", info.admin_down_reason);
    assert_eq!(info.max_prefix_restart_remaining_millis, None);
    daemon.stop();
}

#[tokio::test]
async fn a_trial_stop_restarts_once_during_abort() {
    Box::pin(restart_during_abort(true)).await;
    Box::pin(restart_during_abort(false)).await;
}

/// Abort the trial. `before_publish` runs while the restore waits for its save.
async fn abort_while<F: Future<Output = bool>>(
    daemon: &mut Daemon,
    before_publish: F,
) -> Result<proto::AbortConfigTransactionResponse, ConfigTransactionApplyError> {
    let abort = daemon
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "limit".into(),
        });
    with_save(abort, persist(&mut daemon.persist, before_publish)).await
}

/// The timer fires while the restore is being saved. An operator disable or a
/// stop by the restored limit after that wins, whether the save succeeds or not.
#[tokio::test]
async fn a_stop_after_the_timer_fires_during_abort_wins() {
    let mut rows = Vec::new();
    for publish in [true, false] {
        for operator in [true, false] {
            let before = with_timer(limited(2, "shutdown"), 40);
            let next = with_timer(limited(1, "shutdown"), 40);
            let (f, _socket) = Box::pin(client(&before)).await;
            let mut daemon = run(f);
            daemon.apply(&next, "limit", async { true }).await.unwrap();
            Box::pin(breach(&daemon.peers)).await;
            let mut events = subscribe_session_events(&daemon.peers).await;
            let peers = daemon.peers.clone();
            let result = Box::pin(abort_while(&mut daemon, async {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(41)).await;
                wait_for_session_event(&mut events, SessionLifecycleEventType::PeerEnabled).await;
                tokio::time::resume();
                if operator {
                    Daemon::disable(peers.clone()).await;
                } else {
                    let mut new = Client::connect(&peers).await.expect("restarted");
                    for octet in [1, 2, 3] {
                        assert!(new.send(&peer_update([10, octet, 0, 0], None)).await);
                    }
                    assert_eq!(latched(&peers).await.max_prefixes, Some(2));
                }
                publish
            }))
            .await;
            assert_eq!(result.is_ok(), publish, "{result:?}");
            let info = daemon.info().await;
            assert_eq!(info.max_prefixes, Some(if publish { 2 } else { 1 }));
            let armed = info.max_prefix_restart_remaining_millis.is_some();
            rows.push((publish, operator, info.enabled, armed));
            daemon.stop();
        }
    }
    // Only the second stop has a countdown.
    assert!(
        rows.iter()
            .all(|&(_, operator, enabled, armed)| !enabled && armed != operator),
        "{rows:?}"
    );
}

/// The abort restores `admin_down`. The countdown of a stop during the trial
/// must not start the neighbor while the restore is being saved.
#[tokio::test]
async fn a_restored_admin_down_holds_while_the_abort_is_saved() {
    for publish in [true, false] {
        let up = with_timer(limited(1, "shutdown"), 40);
        let (f, _socket) = Box::pin(client(&up)).await;
        let mut daemon = run(f);
        let mut before = up.clone();
        before.neighbors[0].admin_down = Some(true);
        daemon.commit(&before).await;
        let next = with_hold_time(up, 45);
        daemon.apply(&next, "limit", async { true }).await.unwrap();
        Box::pin(breach(&daemon.peers)).await;
        let armed = daemon.info().await.max_prefix_restart_remaining_millis;
        assert!(armed.is_some());
        let peers = daemon.peers.clone();
        let mut started = false;
        let result = Box::pin(abort_while(&mut daemon, async {
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(41)).await;
            // Each answer gives the manager a turn to run a due timer.
            for _ in 0..50 {
                let (reply, info) = oneshot::channel();
                let peer = key(SOURCE);
                let command = PeerManagerCommand::GetPeerState { peer, reply };
                peers.send(command).await.unwrap();
                started |= info.await.unwrap().unwrap().enabled;
                tokio::task::yield_now().await;
            }
            tokio::time::resume();
            publish
        }))
        .await;
        assert_eq!(result.is_ok(), publish, "{result:?}");
        assert!(!started, "{publish}");
        if publish {
            assert!(!daemon.info().await.enabled);
        }
        daemon.stop();
    }
}

/// The restore requests no restart, but the stop follows the restored timer.
async fn abort_keeps_the_stop(daemon: &mut Daemon) -> Option<u64> {
    let response = Box::pin(daemon.abort("limit")).await.unwrap();
    let text = response.human_text;
    assert!(!text.contains("restart requested"), "{text}");
    let info = daemon.info().await;
    assert!(!info.enabled, "{text}");
    info.max_prefix_restart_remaining_millis
}

/// What came before a stop does not cost it its timed restart: an operator
/// enable, or an earlier stop of the same trial that restarted.
#[tokio::test]
async fn a_later_stop_gets_the_restored_timer() {
    let before = with_timer(limited(1, "shutdown"), 600);
    let enabled = with_hold_time(limited(1, "shutdown"), 45);
    let restarted = with_timer(enabled.clone(), 1);
    let mut remaining = Vec::new();
    for (next, restarted) in [(enabled, false), (restarted, true)] {
        let (f, _socket) = Box::pin(client(&before)).await;
        let mut daemon = run(f);
        daemon.apply(&next, "limit", async { true }).await.unwrap();
        if restarted {
            Box::pin(breach(&daemon.peers)).await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !daemon.info().await.enabled {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the trial's timer restarts the neighbor");
        } else {
            Daemon::disable(daemon.peers.clone()).await;
            Daemon::enable(daemon.peers.clone()).await;
        }
        Box::pin(breach(&daemon.peers)).await;
        remaining.push(Box::pin(abort_keeps_the_stop(&mut daemon)).await);
        daemon.stop();
    }
    // The trial's own interval was one second.
    assert!(
        remaining.iter().all(|left| *left > Some(60_000)),
        "{remaining:?}"
    );
}

/// The same after an operator enable during a change whose save is refused.
#[tokio::test]
async fn a_later_stop_gets_the_restored_timer_after_a_refused_save() {
    let before = with_timer(limited(1, "shutdown"), 600);
    let next = with_hold_time(limited(1, "shutdown"), 45);
    let (f, _socket) = Box::pin(client(&before)).await;
    let mut daemon = run(f);
    let peers = daemon.peers.clone();
    let refused = daemon
        .apply(&next, "", async {
            Daemon::enable(peers.clone()).await;
            breach(&peers).await;
            false
        })
        .await;
    let text = refused.unwrap_err().to_string();
    assert!(!text.contains("restart requested"), "{text}");
    let info = daemon.info().await;
    assert!(!info.enabled, "{text}");
    assert!(info.max_prefix_restart_remaining_millis.is_some(), "{text}");
    daemon.stop();
}

/// The abort of a trial returns the timer of a neighbor stopped before it, but
/// gives none to one that was already waiting for an explicit enable.
#[tokio::test]
async fn an_earlier_stop_keeps_only_the_timer_it_had() {
    let mut armed = Vec::new();
    for had_timer in [true, false] {
        let mut before = limited(1, "shutdown");
        if had_timer {
            before = with_timer(before, 600);
        }
        let (f, mut socket) = Box::pin(client(&before)).await;
        let mut daemon = run(f);
        send_bgp_message(&mut socket, &peer_update([203, 0, 113, 0], None)).await;
        let _stopped = latched(&daemon.peers).await;
        if !had_timer {
            // Too late for this stop.
            before = with_timer(before, 600);
            daemon.apply(&before, "", async { true }).await.unwrap();
        }
        let next = with_hold_time(limited(1, "shutdown"), 45);
        daemon.apply(&next, "limit", async { true }).await.unwrap();
        let remaining = Box::pin(abort_keeps_the_stop(&mut daemon)).await;
        armed.push(remaining.is_some());
        daemon.stop();
    }
    assert_eq!(armed, [true, false]);
}

/// The operator disables the stopped neighbor between the breach and the
/// abort, and separately while the restore is already being saved.
#[tokio::test]
async fn an_operator_disable_during_the_abort_wins() {
    for during_restore in [false, true] {
        let mut daemon = Box::pin(trial()).await;
        Box::pin(breach(&daemon.peers)).await;
        let peers = daemon.peers.clone();
        if !during_restore {
            Daemon::disable(peers.clone()).await;
        }
        let abort = daemon
            .controller
            .clone()
            .abort(proto::AbortConfigTransactionRequest {
                confirm_id: "limit".into(),
            });
        let response = with_save(
            abort,
            persist(&mut daemon.persist, async {
                if during_restore {
                    Daemon::disable(peers).await;
                }
                true
            }),
        )
        .await
        .unwrap();
        assert!(
            !daemon.info().await.enabled,
            "{during_restore}: {}",
            response.human_text
        );
        daemon.stop();
    }
}

/// Restoring `admin_down` leaves a stop of the trial without a timer, even when
/// an operator had enabled the neighbor before that stop.
#[tokio::test]
async fn a_neighbor_restored_to_admin_down_keeps_no_trial_countdown() {
    let mut results = Vec::new();
    for (save, enable, trial_seconds) in [
        (true, true, 60),
        (false, false, 60),
        (false, true, 0),
        (false, true, 600),
        (false, true, 60),
    ] {
        let up = with_timer(limited(1, "shutdown"), 600);
        let (f, _socket) = Box::pin(client(&up)).await;
        let mut daemon = run(f);
        let mut before = up.clone();
        before.neighbors[0].admin_down = Some(true);
        daemon.commit(&before).await;
        assert!(!daemon.info().await.enabled);
        let next = with_hold_time(with_timer(up, trial_seconds), 45);
        let peers = daemon.peers.clone();
        let result = daemon
            .apply(&next, if save { "trial" } else { "" }, async {
                if enable {
                    Daemon::enable(peers.clone()).await;
                }
                breach(&peers).await;
                save
            })
            .await;
        if save {
            result.unwrap();
            Box::pin(daemon.abort("trial")).await.unwrap();
        } else {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("refused by the test")
            );
        }
        assert_eq!(
            daemon.plan(&before).await.status,
            RuntimeConfigTransactionStatus::Noop
        );
        let info = daemon.info().await;
        assert!(!info.enabled);
        assert_eq!(info.max_prefix_restart_seconds, Some(600));
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(601)).await;
        let expired = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let current = daemon.info().await;
                if current.max_prefix_restart_remaining_millis.is_none() {
                    break current;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        tokio::time::resume();
        results.push((
            save,
            enable,
            trial_seconds,
            info.max_prefix_restart_remaining_millis,
            expired.enabled,
        ));
        daemon.stop();
    }
    assert!(
        results.iter().all(|row| row.3.is_none() && !row.4),
        "{results:?}"
    );
}

/// An operator had enabled the neighbor over `admin_down`, and it was already
/// stopped with a countdown. A refused change that replaces it returns that
/// countdown.
#[tokio::test]
async fn a_countdown_from_before_survives_restored_admin_down() {
    let mut before = with_timer(limited(1, "shutdown"), 600);
    let (f, _socket) = Box::pin(client(&before)).await;
    let mut daemon = run(f);
    before.neighbors[0].admin_down = Some(true);
    daemon.commit(&before).await;
    Daemon::enable(daemon.peers.clone()).await;
    breach(&daemon.peers).await;
    let armed = daemon.info().await.max_prefix_restart_remaining_millis;
    let next = with_hold_time(with_timer(before.clone(), 60), 45);
    let refused = daemon.apply(&next, "", async { false }).await;
    assert!(refused.is_err());
    let info = daemon.info().await;
    assert!(!info.enabled);
    let left = info.max_prefix_restart_remaining_millis;
    assert!(left.is_some() && left <= armed, "{left:?} {armed:?}");
    daemon.stop();
}

/// A refused save restores the interval, so a stop of the trial follows the
/// restored interval, as it does after an abort. The trial's must not stand.
#[tokio::test]
async fn a_refused_change_leaves_no_countdown_of_its_own_interval() {
    for (restored, trial) in [(60, 86_400), (600, 60)] {
        for confirm in ["limit", ""] {
            let before = with_timer(limited(1, "shutdown"), restored);
            let next = with_hold_time(with_timer(before.clone(), trial), 45);
            let (f, _socket) = Box::pin(client(&before)).await;
            let mut daemon = run(f);
            let peers = daemon.peers.clone();
            if confirm.is_empty() {
                let refused = daemon
                    .apply(&next, "", async {
                        breach(&peers).await;
                        false
                    })
                    .await;
                assert!(refused.is_err());
            } else {
                daemon.apply(&next, confirm, async { true }).await.unwrap();
                Box::pin(breach(&peers)).await;
                Box::pin(daemon.abort(confirm)).await.unwrap();
            }
            let info = daemon.info().await;
            assert_eq!(info.max_prefix_restart_seconds, Some(restored));
            let left = info.max_prefix_restart_remaining_millis.unwrap();
            let full = u64::from(restored) * 1000;
            assert!(
                left <= full && left + 10_000 > full,
                "confirm {confirm:?}, trial {trial} s, restored {restored} s: {left} ms left"
            );
            daemon.stop();
        }
    }
}

/// A change of `admin_down` is undone. An operator's disable stays, whether it
/// came before the change or during it. The abort and the timeout restore the
/// configuration, so a restored `admin_down` also ends an operator's enable; a
/// refused save restores the state the neighbor had. The change itself enables
/// a disabled neighbor when it clears the key. The neighbor can inherit it from
/// its peer group.
#[tokio::test]
async fn an_undone_admin_down_change_keeps_an_operator_disable() {
    let mut wrong = Vec::new();
    for (key_before, before, during) in [
        (false, None, None),
        (false, None, Some(false)),
        (false, None, Some(true)),
        (false, Some(false), None),
        (false, Some(false), Some(false)),
        (false, Some(false), Some(true)),
        (true, None, None),
        (true, None, Some(false)),
        (true, None, Some(true)),
        (true, Some(true), None),
    ] {
        for end in [
            "abort",
            "group abort",
            "second abort",
            "timeout",
            "refused save",
        ] {
            // Each timeout takes a second.
            if end == "timeout" && during != Some(false) {
                continue;
            }
            let group = end == "group abort";
            let up = if group { group_config } else { static_config }(90);
            let mut down = up.clone();
            if group {
                down.peer_groups.get_mut("edge").unwrap().admin_down = Some(true);
            } else {
                down.neighbors[0].admin_down = Some(true);
            }
            let (f, _socket) = Box::pin(client(&up)).await;
            let mut daemon = run(f);
            let next = if key_before {
                daemon.commit(&down).await;
                &up
            } else {
                &down
            };
            let peers = daemon.peers.clone();
            let operator = |enabled: Option<bool>| {
                let peers = peers.clone();
                async move {
                    match enabled {
                        Some(true) => Daemon::enable(peers).await,
                        Some(false) => Daemon::disable(peers).await,
                        None => {}
                    }
                }
            };
            operator(before).await;
            if end == "refused save" {
                let refused = daemon
                    .apply(next, "", async {
                        operator(during).await;
                        false
                    })
                    .await;
                assert!(refused.is_err());
            } else {
                let seconds = if end == "timeout" { 1 } else { 60 };
                let applied = daemon.apply_for(next, "trial", seconds, async { true });
                applied.await.unwrap();
                assert_eq!(daemon.info().await.enabled, key_before);
                operator(during).await;
                if end == "second abort" {
                    // The first one fails, and the trial goes on.
                    let info = daemon.info().await;
                    let request = proto::AbortConfigTransactionRequest {
                        confirm_id: "trial".into(),
                    };
                    let abort = daemon.controller.clone().abort(request);
                    let save = persist(&mut daemon.persist, async { false });
                    Box::pin(with_save(abort, save)).await.unwrap_err();
                    assert_eq!(daemon.info().await.enabled, info.enabled);
                }
                if end == "timeout" {
                    Box::pin(expire(&mut daemon)).await;
                } else {
                    Box::pin(daemon.abort("trial")).await.unwrap();
                }
            }
            let expected = if key_before && end != "refused save" {
                false
            } else {
                during.or(before).unwrap_or(!key_before)
            };
            let info = daemon.info().await;
            if info.enabled != expected {
                wrong.push((key_before, before, during, end, info.admin_down_reason));
            }
            daemon.stop();
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An operator enabled a neighbor over its `admin_down`, and its own limit
/// stops it while a trial of another neighbor's settings runs. Undoing that
/// trial leaves its countdown alone, which then starts it.
#[tokio::test]
async fn an_undone_edit_of_another_neighbor_leaves_the_countdown_alone() {
    let up = with_timer(limited(1, "shutdown"), 40);
    let mut before = up.clone();
    before.neighbors[0].admin_down = Some(true);
    let mut other = before.neighbors[0].clone();
    other.address = "127.0.0.250".into();
    let mut next = before.clone();
    before.neighbors.push(other.clone());
    other.hold_time = Some(45);
    next.neighbors.push(other);
    for end in ["abort", "timeout"] {
        let (f, _socket) = Box::pin(client(&up)).await;
        let mut daemon = run(f);
        daemon.commit(&before).await;
        Daemon::enable(daemon.peers.clone()).await;
        let seconds = if end == "timeout" { 2 } else { 60 };
        let applied = daemon.apply_for(&next, "trial", seconds, async { true });
        applied.await.unwrap();
        breach(&daemon.peers).await;
        let armed = daemon.info().await.max_prefix_restart_remaining_millis;
        if end == "timeout" {
            Box::pin(expire(&mut daemon)).await;
        } else {
            Box::pin(daemon.abort("trial")).await.unwrap();
        }
        let info = daemon.info().await;
        assert!(!info.enabled, "{end}");
        let left = info.max_prefix_restart_remaining_millis;
        assert!(left.is_some() && left <= armed, "{end}: {left:?} {armed:?}");
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(41)).await;
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !daemon.info().await.enabled {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the countdown starts the neighbor");
        daemon.stop();
    }
}

/// An operator enabled a neighbor over its `admin_down`. Its limit stops it
/// during a trial of other settings, and its session does not take the stop, so
/// another task replaces that session. The undo still leaves the countdown
/// alone: it does not touch this neighbor.
#[tokio::test]
async fn an_untouched_countdown_survives_a_replaced_session() {
    use crate::peer_manager::TransactionConfigScope::{Full, FullRestore};
    use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;
    let config = with_timer(limited(1, "shutdown"), 40);
    for replaced in [false, true] {
        let (mut f, _socket) = Box::pin(client(&config)).await;
        let mgr = &mut f.mgr;
        let peer = key(SOURCE);
        let trial = mgr
            .configured_owner_publication(Publication::Begin)
            .await
            .unwrap();
        mgr.stage_transaction_config(config.clone(), Full)
            .await
            .unwrap();
        mgr.finish_snapshot_stage();
        // A session that began during the trial.
        mgr.replace_unstoppable_primary(&peer, true).await;
        let managed = mgr.peers.get_mut(&peer).unwrap();
        managed.admin_down = Some(String::default());
        managed.enabled = false;
        let session = mgr.peers[&peer].session_id();
        let error = "stopped".to_owned();
        assert!(mgr.install_max_prefix_latch(peer.clone(), session, error, Some(40)));
        if replaced {
            mgr.replace_unstoppable_primary(&peer, true).await;
        }
        assert!(mgr.max_prefix_latches[&peer].deadline.is_some());
        mgr.stage_transaction_config(config.clone(), FullRestore)
            .await
            .unwrap();
        mgr.finish_snapshot_stage();
        let _ = Box::pin(mgr.finish_limit_trial(trial, true)).await;
        assert!(
            mgr.max_prefix_latches[&peer].deadline.is_some(),
            "{replaced}"
        );
    }
}

/// Whether the neighbor was `admin_down` before the first, confirmed
/// transaction makes no difference to a stop that came after it.
#[tokio::test]
async fn a_stop_after_cleared_admin_down_keeps_its_timer() {
    let mut armed = Vec::new();
    for was_down in [false, true] {
        let up = with_timer(limited(1, "shutdown"), 600);
        let (f, _socket) = Box::pin(client(&up)).await;
        let mut daemon = run(f);
        if was_down {
            let mut before = up.clone();
            before.neighbors[0].admin_down = Some(true);
            daemon.commit(&before).await;
        }
        let first = with_hold_time(up.clone(), 45);
        daemon.apply(&first, "trial", async { true }).await.unwrap();
        Box::pin(breach(&daemon.peers)).await;
        daemon
            .controller
            .clone()
            .confirm(proto::ConfirmConfigTransactionRequest {
                confirm_id: "trial".into(),
            })
            .await
            .unwrap();
        let running = daemon.info().await.max_prefix_restart_remaining_millis;
        let second = with_hold_time(up.clone(), 30);
        daemon
            .apply(&second, "limit", async { true })
            .await
            .unwrap();
        let after = Box::pin(abort_keeps_the_stop(&mut daemon)).await;
        armed.push((was_down, running.is_some(), after.is_some()));
        daemon.stop();
    }
    assert_eq!(armed, [(false, true, true), (true, true, true)]);
}

/// Queue the stop just as compensation begins, before the old session
/// retires. The already-handled ordering has a real wire breach above.
#[tokio::test]
async fn refused_abort_settles_a_stop_queued_at_replacement() {
    let before = limited(1, "shutdown");
    let (mut f, _socket) = Box::pin(client(&before)).await;
    let armed = Arc::new(AtomicBool::new(false));
    let inject = armed.clone();
    f.mgr.test_command_hook = Some(Arc::new(move |mgr, command| {
        if matches!(command, PeerManagerCommand::ReconfigurePeer { .. })
            && inject.swap(false, Ordering::SeqCst)
        {
            let session_id = mgr.peers[&key(SOURCE)].session_id();
            mgr.session_notify_tx
                .send(SessionNotification::MaxPrefixExceeded {
                    session_id,
                    role: rustbgpd_transport::SessionRole::Primary,
                    peer_addr: SOURCE,
                    count: 2,
                    bound: 1,
                    family: None,
                    received: false,
                    path_limit: false,
                })
                .unwrap();
        }
    }));
    let mut daemon = run(f);
    let next = with_hold_time(limited(5, "shutdown"), 45);
    daemon.apply(&next, "limit", async { true }).await.unwrap();
    let abort = daemon
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "limit".into(),
        });
    let save = persist(&mut daemon.persist, async {
        armed.store(true, Ordering::SeqCst);
        false
    });
    let error = Box::pin(with_save(abort, save)).await.unwrap_err();
    assert!(error.to_string().contains("refused by the test"), "{error}");
    assert!(!armed.load(Ordering::SeqCst));
    let info = daemon.info().await;
    assert_eq!((info.max_prefixes, info.enabled), (Some(5), true));
    assert!(Client::connect(&daemon.peers).await.is_some());
    daemon.stop();
}

/// The failed abort settled a stop. The next breach of the trial limit
/// must still get the restart that a successful abort owes it.
#[tokio::test]
async fn a_trial_stop_after_a_settled_one_restarts_on_abort() {
    let mut ends = Vec::new();
    for settled in [false, true] {
        let mut before = static_config(90);
        before.neighbors[0].max_prefixes_ipv4_unicast = Some(1);
        before.neighbors[0].max_prefix_action = Some("shutdown".into());
        let next = with_hold_time(limited(2, "shutdown"), 45);
        let (f, _socket) = Box::pin(client(&before)).await;
        let mut daemon = run(f);
        daemon.apply(&next, "limit", async { true }).await.unwrap();
        let peers = daemon.peers.clone();
        let request = proto::AbortConfigTransactionRequest {
            confirm_id: "limit".into(),
        };
        let abort = daemon.controller.clone().abort(request);
        let send = async |octets: &[u8]| {
            let mut new = Client::connect(&peers).await.expect("a new connection");
            for octet in octets {
                assert!(new.send(&peer_update([10, *octet, 0, 0], None)).await);
            }
            latched(&peers).await;
        };
        let save = persist(&mut daemon.persist, async {
            if settled {
                send(&[1, 2]).await;
            }
            false
        });
        Box::pin(with_save(abort, save)).await.unwrap_err();
        assert!(daemon.info().await.enabled);
        send(&[1, 2, 3]).await;
        Box::pin(daemon.abort("limit")).await.unwrap();
        ends.push((settled, daemon.info().await.enabled));
        daemon.stop();
    }
    assert_eq!(
        ends,
        [(false, true), (true, true)],
        "(settled before, enabled after)"
    );
}

fn down(mut config: Config) -> Config {
    config.neighbors[0].admin_down = Some(true);
    config
}

/// The save of the abort is refused. A stop before the abort keeps the trial's
/// countdown, also when the abort had canceled it to restore another interval,
/// or when an operator had enabled the neighbor over the trial's `admin_down`.
#[tokio::test]
async fn a_failed_abort_returns_the_countdown_of_an_earlier_stop() {
    let before = with_timer(limited(2, "shutdown"), 600);
    let trial = with_timer(limited(1, "shutdown"), 60);
    for next in [trial.clone(), down(trial)] {
        let (f, _socket) = Box::pin(client(&before)).await;
        let mut daemon = run(f);
        daemon.apply(&next, "limit", async { true }).await.unwrap();
        if next.neighbors[0].admin_down.is_some() {
            Daemon::enable(daemon.peers.clone()).await;
        }
        Box::pin(breach(&daemon.peers)).await;
        let armed = daemon.info().await.max_prefix_restart_remaining_millis;
        for _ in 0..2 {
            let refused = Box::pin(abort_while(&mut daemon, async { false })).await;
            assert!(refused.is_err());
            let info = daemon.info().await;
            assert!(!info.enabled);
            let left = info.max_prefix_restart_remaining_millis;
            assert!(left.is_some() && left <= armed, "{left:?} {armed:?}");
        }
        daemon.stop();
    }
}

/// The trial set `admin_down`, so the neighbor runs only while an abort is
/// being saved. That save is refused. An operator's enable during it stays. A
/// stop during it has no countdown until another abort restores the interval.
#[tokio::test]
async fn a_failed_abort_returns_admin_down() {
    for event in ["none", "enable", "stop"] {
        let before = with_timer(limited(1, "shutdown"), 600);
        let (f, _socket) = Box::pin(client(&before)).await;
        let mut daemon = run(f);
        let next = down(before.clone());
        daemon.apply(&next, "limit", async { true }).await.unwrap();
        assert!(!daemon.info().await.enabled);
        let peers = daemon.peers.clone();
        let refused = Box::pin(abort_while(&mut daemon, async {
            match event {
                "enable" => Daemon::enable(peers).await,
                "stop" => breach(&peers).await,
                _ => {}
            }
            false
        }))
        .await;
        assert!(refused.is_err());
        let info = daemon.info().await;
        assert_eq!(info.enabled, event == "enable", "{event}");
        assert_eq!(info.max_prefix_restart_remaining_millis, None, "{event}");
        Box::pin(daemon.abort("limit")).await.unwrap();
        let info = daemon.info().await;
        assert_eq!(info.enabled, event != "stop", "{event}");
        let armed = info.max_prefix_restart_remaining_millis.is_some();
        assert_eq!(armed, event == "stop", "{event}");
        daemon.stop();
    }
}

/// The abort has restored `admin_down` and waits for its save. An operator
/// enables the neighbor over it, and its limit stops it again: that stop is
/// not the trial's, so it keeps its countdown.
#[tokio::test]
async fn an_enable_over_the_restored_admin_down_stays() {
    for stop in [false, true] {
        let up = with_timer(limited(1, "shutdown"), 600);
        let (f, _socket) = Box::pin(client(&up)).await;
        let mut daemon = run(f);
        daemon.commit(&down(up.clone())).await;
        let next = with_hold_time(up, 45);
        daemon.apply(&next, "limit", async { true }).await.unwrap();
        let peers = daemon.peers.clone();
        let saved = Box::pin(abort_while(&mut daemon, async {
            Daemon::enable(peers.clone()).await;
            if stop {
                breach(&peers).await;
            }
            true
        }))
        .await;
        saved.unwrap();
        let info = daemon.info().await;
        assert_eq!(info.enabled, !stop);
        assert_eq!(info.max_prefix_restart_remaining_millis.is_some(), stop);
        daemon.stop();
    }
}

/// The failed abort alone stopped the neighbor, and the trial's limit allows
/// its routes. It stays stopped if an operator enabled it during the trial, as
/// after an abort that succeeds.
#[tokio::test]
async fn a_failed_abort_leaves_a_stop_after_an_operator_enable() {
    for enable in [false, true] {
        let (f, _socket) = Box::pin(client(&limited(1, "shutdown"))).await;
        let mut daemon = run(f);
        let next = with_hold_time(limited(2, "shutdown"), 45);
        daemon.apply(&next, "limit", async { true }).await.unwrap();
        if enable {
            Daemon::enable(daemon.peers.clone()).await;
        }
        let peers = daemon.peers.clone();
        let refused = Box::pin(abort_while(&mut daemon, async {
            breach(&peers).await;
            false
        }))
        .await;
        assert!(refused.is_err());
        assert_eq!(daemon.info().await.enabled, !enable);
        daemon.stop();
    }
}
