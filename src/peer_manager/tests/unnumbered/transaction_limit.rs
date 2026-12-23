use super::*;
use crate::peer_manager::TransactionConfigScope::{Full, FullRestore};
use rustbgpd_api::peer_types::{
    ConfiguredOwnerPublicationOperation as Publication, ConfiguredOwnerPublicationReceipt,
};

fn limit(bound: u32, action: &str) -> Config {
    config_with(&port_stanza(
        "swp1",
        &format!("max_prefixes = {bound}\nmax_prefix_action = \"{action}\"\n"),
    ))
}

async fn commit(h: &mut Harness) {
    let (reply, committed) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }),
    )
    .await;
    committed.await.unwrap().unwrap();
}

async fn commit_stage(h: &mut Harness) {
    commit(h).await;
    h.reconcile().await;
}

/// Publish the trial's owners, which the RIB acknowledges.
async fn publish(h: &mut Harness, trial: ConfiguredOwnerPublicationReceipt) {
    let (published, ()) = tokio::join!(
        h.mgr
            .configured_owner_publication(Publication::Publish(trial)),
        async {
            while let Some(update) = h.rib_rx.recv().await {
                if let RibUpdate::PublishDampeningOwners { reply, .. } = update {
                    reply.send(Ok(())).unwrap();
                    return;
                }
            }
            panic!("the replacement needs its admission acknowledged");
        }
    );
    published.unwrap();
}

#[tokio::test]
async fn refused_limit_edit_never_rebinds_the_port() {
    for disable in [false, true] {
        let mut h = harness_with(
            &["swp1"],
            &[("swp1", 7, true)],
            "max_prefixes = 100\n",
            "",
            None,
        );
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let key = swp1_key(2);
        let session = h.session(&key);
        let prior = h
            .mgr
            .stage_transaction_config(limit(1, "shutdown"), Full)
            .await
            .unwrap();
        h.reconcile().await;
        assert_eq!(h.session(&key), session);
        assert_eq!(h.mgr.peers[&key].max_prefixes, Some(100));
        if disable {
            let (reply, result) = oneshot::channel();
            let _ = Box::pin(h.mgr.dispatch_command(PeerManagerCommand::DisablePeer {
                peer: key.clone(),
                reason: None,
                reply,
            }))
            .await;
            result.await.unwrap().unwrap();
        }
        h.mgr.restore_transaction_config(prior).await.unwrap();
        h.reconcile().await;
        assert_eq!(h.session(&key), session);
        assert_eq!(h.mgr.peers[&key].enabled, !disable);
        assert_eq!(h.mgr.peers[&key].max_prefixes, Some(100));
    }
}

async fn disable(h: &mut Harness, peer: &PeerKey) {
    let (reply, result) = oneshot::channel();
    let command = PeerManagerCommand::DisablePeer {
        peer: peer.clone(),
        reason: None,
        reply,
    };
    let _ = Box::pin(h.mgr.dispatch_command(command)).await;
    result.await.unwrap().unwrap();
}

async fn begin(h: &mut Harness, next: Config) -> ConfiguredOwnerPublicationReceipt {
    let begun = h.mgr.configured_owner_publication(Publication::Begin).await;
    let trial = begun.unwrap();
    h.mgr.stage_transaction_config(next, Full).await.unwrap();
    commit_stage(h).await;
    trial
}

async fn undo(h: &mut Harness, old: Config, trial: ConfiguredOwnerPublicationReceipt) {
    let staged = h.mgr.stage_transaction_config(old, FullRestore).await;
    staged.unwrap();
    commit_stage(h).await;
    let _ = Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
}

/// An operator disables a bound neighbor, its link goes down, and only then
/// does the ending session report the breach. No timer enables the neighbor
/// at its next binding, in a transaction or outside one.
#[tokio::test(start_paused = true)]
async fn a_late_notice_starts_no_timer_for_a_disabled_port() {
    for (transaction, disabled) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut h = harness(&[], &[("swp1", 7, true)]);
        let timed = |limit| {
            config_with(&port_stanza(
                "swp1",
                &format!("max_prefixes = {limit}\nmax_prefix_restart_seconds = 60\n"),
            ))
        };
        h.reload(timed(400)).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let mut trial = None;
        if transaction {
            let begun = begin(&mut h, timed(500)).await;
            publish(&mut h, begun).await;
            trial = Some(begun);
        }
        let peer = swp1_key(2);
        let id = h.session(&peer);
        let handle = max_prefix_on_command_peer_handle(
            peer.address,
            id,
            rustbgpd_transport::SessionRole::Primary,
            MaxPrefixTrigger::Shutdown,
            h.mgr.session_notify_tx.clone(),
            Arc::default(),
        );
        let _old = h.mgr.peers.replace_handle(&peer, handle, id).unwrap();
        if disabled {
            disable(&mut h, &peer).await;
        }
        assert!(!h.mgr.max_prefix_latches.contains_key(&peer));
        h.links_changed(snapshot(true, &[("swp1", 7, false)]));
        h.reconcile().await;
        assert!(h.mgr.unnumbered_bound_peer("swp1").is_none());
        if let Some(trial) = trial {
            undo(&mut h, timed(400), trial).await;
        }
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        let rebound = swp1_key(3);
        // A rollback starts an undisabled one at once: the restored limit fits.
        if let Some(latch) = h.mgr.max_prefix_latches.get(&rebound) {
            assert_eq!(latch.source_session_id, id);
            assert!(!h.mgr.peers[&rebound].enabled);
        } else {
            assert!(transaction && !disabled, "the notice was handled");
        }
        tokio::time::advance(Duration::from_secs(61)).await;
        h.mgr.handle_due_max_prefix_restarts().await;
        assert_eq!(
            h.mgr.peers[&rebound].enabled, !disabled,
            "transaction {transaction}"
        );
    }
}

/// A confirmed transaction deletes an interface-only neighbor and is undone.
/// The neighbor keeps its hold and drain at the next binding, whether it was
/// bound when it was deleted or not. A confirmed delete forgets them.
#[tokio::test]
async fn a_deleted_port_keeps_its_hold_until_the_transaction_is_confirmed() {
    use crate::peer_manager::tests::session_crash::SESSION_CRASH_LATCH;
    for (hold, bound, confirmed) in [
        ("none", true, false),
        ("operator", true, false),
        ("operator", false, false),
        ("operator", true, true),
        ("limit", true, false),
        ("limit", false, false),
        ("limit", false, true),
        ("crash", true, false),
        ("crash", false, false),
    ] {
        let context = format!("{hold}, bound {bound}, confirmed {confirmed}");
        let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
        let old = limit(100, "shutdown");
        h.reload(old.clone()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let peer = swp1_key(2);
        let drained = h.mgr.set_graceful_shutdown(Some(peer.clone()), true).await;
        drained.unwrap();
        match hold {
            "operator" => disable(&mut h, &peer).await,
            "limit" => {
                let session = h.session(&peer);
                h.mgr.peers.get_mut(&peer).unwrap().enabled = false;
                let error = "earlier".to_owned();
                assert!((h.mgr).install_max_prefix_latch(peer.clone(), session, error, None));
            }
            "crash" => (h.mgr).test_record_session_crashes(&peer, SESSION_CRASH_LATCH),
            _ => {}
        }
        if !bound {
            h.links_changed(snapshot(true, &[("swp1", 7, false)]));
            h.reconcile().await;
        }
        let trial = begin(&mut h, config_with("")).await;
        assert!(!h.mgr.peers.contains_key(&peer), "{context}");
        if confirmed {
            let _ = Box::pin(h.mgr.finish_limit_trial(trial, false)).await;
            h.reload(old).await;
        } else {
            undo(&mut h, old, trial).await;
        }
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        let peer = swp1_key(3);
        let held = hold != "none" && !confirmed;
        let managed = &h.mgr.peers[&peer];
        assert_eq!(managed.enabled, !held, "{context}");
        assert_eq!(managed.advertise_graceful_shutdown, !confirmed, "{context}");
        assert_eq!(
            h.mgr.max_prefix_latches.contains_key(&peer),
            held && hold == "limit",
            "{context}"
        );
        assert_eq!(
            h.mgr.session_crash_latched(&peer),
            held && hold == "crash",
            "{context}"
        );
    }
}

/// What happens to the binding between the trial's breach and the restore.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Binding {
    Kept,
    Lost,
    /// The restore has not rebound the port yet when the trial settles.
    Late,
}

async fn revert(old: Config, earlier: bool, binding: Binding) -> (Harness, PeerKey, String) {
    let lose_binding = binding == Binding::Lost;
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(old.clone()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let key = swp1_key(2);
    let session = h.session(&key);
    let mut next = limit(1, "shutdown");
    if earlier {
        h.mgr.peers.get_mut(&key).unwrap().enabled = false;
        assert!(
            h.mgr
                .install_max_prefix_latch(key.clone(), session, "earlier".into(), Some(60))
        );
        next = config_with(&port_stanza(
            "swp1",
            "max_prefixes = 1\nmax_prefix_restart_seconds = 60\n",
        ));
    }
    let deadline = h.mgr.max_prefix_restart_wake();
    let trial = h
        .mgr
        .configured_owner_publication(Publication::Begin)
        .await
        .unwrap();
    h.mgr.stage_transaction_config(next, Full).await.unwrap();
    commit_stage(&mut h).await;
    publish(&mut h, trial).await;
    assert_ne!(h.session(&key), session);
    assert_eq!(h.mgr.peers[&key].max_prefixes, Some(1));
    if !earlier {
        assert!(h.mgr.peers[&key].enabled);
        let session_id = h.session(&key);
        h.mgr
            .handle_session_notification(SessionNotification::MaxPrefixExceeded {
                session_id,
                role: rustbgpd_transport::SessionRole::Primary,
                peer_addr: key.address,
                count: 2,
                bound: 1,
                family: None,
                received: false,
                path_limit: false,
            })
            .await;
    }
    assert!(!h.mgr.peers[&key].enabled && h.mgr.max_prefix_latches.contains_key(&key));
    if lose_binding {
        h.links_changed(snapshot(true, &[("swp1", 7, false)]));
        h.reconcile().await;
        assert!(h.mgr.unnumbered_bound_peer("swp1").is_none());
    }
    h.mgr
        .stage_transaction_config(old.clone(), FullRestore)
        .await
        .unwrap();
    if binding == Binding::Late {
        commit(&mut h).await;
        h.mgr.unnumbered_runtime.config_due = false;
    } else {
        commit_stage(&mut h).await;
    }
    let message = Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
    if binding == Binding::Late {
        assert!(message.contains("binding not restored"), "{message}");
        h.mgr.unnumbered_runtime.config_due = true;
        h.reconcile().await;
    }
    let key = if lose_binding {
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        swp1_key(3)
    } else {
        key
    };
    assert_eq!(
        h.mgr.peers[&key].max_prefixes,
        old.neighbors
            .interface_only_on("swp1")
            .unwrap()
            .max_prefixes
    );
    if earlier {
        assert!(deadline.is_some());
        assert_eq!(h.mgr.max_prefix_restart_wake(), deadline);
        assert_eq!(h.mgr.max_prefix_latches[&key].error, "earlier");
    }
    (h, key, message)
}

#[tokio::test]
async fn expired_limit_releases_only_the_candidate_incident() {
    for binding in [Binding::Kept, Binding::Lost] {
        for old in [limit(100, "shutdown"), limit(1, "warning")] {
            let (h, key, _) = Box::pin(revert(old, false, binding)).await;
            assert!(h.mgr.peers[&key].enabled);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn earlier_incident_keeps_its_countdown() {
    let old = config_with(&port_stanza(
        "swp1",
        "max_prefixes = 100\nmax_prefix_restart_seconds = 60\n",
    ));
    for binding in [Binding::Kept, Binding::Lost] {
        let (h, key, _) = Box::pin(revert(old.clone(), true, binding)).await;
        assert!(!h.mgr.peers[&key].enabled);
    }
}

/// The trial removed only the timer (and rebound the port). The restored timer
/// restarts the neighbor, wherever its binding is by then.
#[tokio::test(start_paused = true)]
async fn a_timer_the_trial_removed_is_armed_again() {
    let old = config_with(&port_stanza(
        "swp1",
        "hold_time = 45\nmax_prefixes = 1\nmax_prefix_restart_seconds = 60\n",
    ));
    for binding in [Binding::Kept, Binding::Lost, Binding::Late] {
        let (mut h, key, _) = Box::pin(revert(old.clone(), false, binding)).await;
        assert!(!h.mgr.peers[&key].enabled, "{binding:?}");
        assert!(h.mgr.max_prefix_restart_wake().is_some(), "{binding:?}");
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        h.mgr.handle_due_max_prefix_restarts().await;
        assert!(h.mgr.peers[&key].enabled, "{binding:?}");
    }
}

/// The breach also exceeds the restored limit, so the neighbor stays stopped.
/// The result names it with or without a binding, and says whether its restored
/// timer runs.
#[tokio::test(start_paused = true)]
async fn a_neighbor_that_stays_stopped_is_reported_without_its_binding() {
    for binding in [Binding::Kept, Binding::Lost] {
        for timer in ["", "max_prefix_restart_seconds = 60\n"] {
            let old = config_with(&port_stanza(
                "swp1",
                &format!("hold_time = 45\nmax_prefixes = 1\n{timer}"),
            ));
            let (h, key, message) = Box::pin(revert(old, false, binding)).await;
            assert!(!h.mgr.peers[&key].enabled, "{binding:?}");
            assert!(
                message.contains("swp1 stopped by its prefix limit during this change"),
                "{binding:?}: {message}"
            );
            assert_eq!(
                message.contains("timed restart still scheduled"),
                !timer.is_empty(),
                "{binding:?}: {message}"
            );
        }
    }
}
