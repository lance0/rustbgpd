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
    for (held, bound, confirmed) in [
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
        let context = format!("{held}, bound {bound}, confirmed {confirmed}");
        let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
        let old = limit(100, "shutdown");
        h.reload(old.clone()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let peer = swp1_key(2);
        hold(&mut h, &peer, "drain").await;
        hold(&mut h, &peer, held).await;
        let counters = &h.mgr.peers[&peer].transport_config.neighbor_counters;
        counters.record_flap();
        if !bound {
            h.links_changed(snapshot(true, &[("swp1", 7, false)]));
            h.reconcile().await;
        }
        let trial = begin(&mut h, config_with("")).await;
        assert!(!h.mgr.peers.contains_key(&peer), "{context}");
        let label = rustbgpd_telemetry::interface_peer_label("swp1");
        assert_eq!(series_for(&h, &label), Vec::<String>::new(), "{context}");
        if confirmed {
            let _ = Box::pin(h.mgr.finish_limit_trial(trial, false)).await;
            h.reload(old).await;
        } else {
            undo(&mut h, old, trial).await;
            let series = series_for(&h, &label);
            assert_eq!(
                series.iter().any(|name| name == "bgp_max_prefix_latched"),
                held == "limit",
                "{context}: {series:?}"
            );
        }
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        let peer = swp1_key(3);
        let kept = held != "none" && !confirmed;
        let managed = &h.mgr.peers[&peer];
        assert_eq!(managed.enabled, !kept, "{context}");
        assert_eq!(managed.advertise_graceful_shutdown, !confirmed, "{context}");
        let flaps = managed.transport_config.neighbor_counters.flaps();
        assert_eq!(flaps, 0, "a deletion ends the counters: {context}");
        assert_eq!(
            h.mgr.max_prefix_latches.contains_key(&peer),
            kept && held == "limit",
            "{context}"
        );
        assert_eq!(
            h.mgr.session_crash_latched(&peer),
            kept && held == "crash",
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
        assert_eq!(admin_gauge(&h), Some(unbound_state(&h).is_none()));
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

/// Hold or drain the neighbor bound as `peer`.
async fn hold(h: &mut Harness, peer: &PeerKey, hold: &str) {
    use crate::peer_manager::tests::session_crash::SESSION_CRASH_LATCH;
    match hold {
        "none" => {}
        "operator" => disable(h, peer).await,
        "limit" => {
            let session = h.session(peer);
            h.mgr.peers.get_mut(peer).unwrap().enabled = false;
            let error = "earlier".to_owned();
            assert!((h.mgr).install_max_prefix_latch(peer.clone(), session, error, Some(60)));
        }
        "crash" => (h.mgr).test_record_session_crashes(peer, SESSION_CRASH_LATCH),
        "drain" => {
            let drained = h.mgr.set_graceful_shutdown(Some(peer.clone()), true).await;
            drained.unwrap();
        }
        _ => unreachable!(),
    }
}

/// An aborted transaction added the neighbor, which was then held. One that a
/// reload adds there later is new.
#[tokio::test]
async fn an_aborted_add_leaves_nothing_for_a_later_port() {
    for (held, bound) in [
        ("operator", true),
        ("operator", false),
        ("limit", true),
        ("crash", true),
        ("drain", true),
    ] {
        let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
        let added = timed();
        let trial = begin(&mut h, added.clone()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        hold(&mut h, &swp1_key(2), held).await;
        if !bound {
            h.links_changed(snapshot(true, &[("swp1", 7, false)]));
            h.reconcile().await;
        }
        undo(&mut h, config_with(""), trial).await;
        assert!(h.mgr.peers.is_empty());
        h.reload(added).await;
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        let peer = swp1_key(3);
        let managed = &h.mgr.peers[&peer];
        let context = format!("{held}, bound {bound}");
        assert!(managed.enabled, "{context}");
        assert!(!managed.advertise_graceful_shutdown, "{context}");
        assert!(!h.mgr.max_prefix_latches.contains_key(&peer), "{context}");
        assert!(!h.mgr.session_crash_latched(&peer), "{context}");
    }
}

fn timed() -> Config {
    config_with(&port_stanza(
        "swp1",
        "max_prefixes = 100\nmax_prefix_restart_seconds = 60\n",
    ))
}

/// Discovery does not start when an abort restores the last interface-only
/// neighbor. Its hold waits for the retry, whatever happens in between, and
/// ends with the neighbor.
#[tokio::test]
async fn a_hold_waits_for_discovery_to_start() {
    for held in ["operator", "limit", "drain"] {
        for next in ["retry", "confirmed", "aborted", "deleted"] {
            let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
            let old = timed();
            h.reload(old.clone()).await;
            h.bind("swp1", Some(endpoint(2, 7))).await;
            hold(&mut h, &swp1_key(2), held).await;
            let trial = begin(&mut h, config_with("")).await;
            h.mgr.unnumbered_runtime.spawn = Box::new(|_, _| Err("injected".into()));
            undo(&mut h, old.clone(), trial).await;
            let ended = h
                .mgr
                .configured_owner_publication(Publication::Discard(trial));
            ended.await.unwrap();
            assert!(h.mgr.unnumbered.is_none(), "discovery waits for its retry");
            let mut running = old.clone();
            match next {
                "confirmed" => {
                    running = limit(200, "shutdown");
                    let trial = begin(&mut h, running.clone()).await;
                    let _ = Box::pin(h.mgr.finish_limit_trial(trial, false)).await;
                }
                "aborted" => {
                    let trial = begin(&mut h, limit(200, "shutdown")).await;
                    undo(&mut h, old, trial).await;
                }
                "deleted" => h.reload(config_with("")).await,
                _ => {}
            }
            let _launched = recording_launcher(&mut h.mgr);
            h.reload(running).await;
            h.bind("swp1", Some(endpoint(3, 7))).await;
            let managed = &h.mgr.peers[&swp1_key(3)];
            let kept = if held == "drain" {
                managed.advertise_graceful_shutdown
            } else {
                !managed.enabled
            };
            assert_eq!(kept, next != "deleted", "{held}, {next}");
        }
    }
}

/// An all-peers drain during the trial reaches a deleted neighbor that has
/// never been bound.
#[tokio::test]
async fn a_drain_during_the_trial_reaches_a_port_never_bound() {
    let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
    h.reload(timed()).await;
    let trial = begin(&mut h, config_with("")).await;
    h.mgr.set_graceful_shutdown(None, true).await.unwrap();
    undo(&mut h, timed(), trial).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    assert!(h.mgr.peers[&swp1_key(2)].advertise_graceful_shutdown);
}

/// An all-peers drain, or its end, reaches an unbound neighbor while its
/// deletion is staged, and stays when the save is refused.
#[tokio::test]
async fn a_drain_during_a_refused_save_reaches_an_unbound_port() {
    for enabled in [true, false] {
        let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
        h.reload(timed()).await;
        h.mgr.set_graceful_shutdown(None, !enabled).await.unwrap();
        let prior = h.mgr.stage_transaction_config(config_with(""), Full).await;
        h.mgr.set_graceful_shutdown(None, enabled).await.unwrap();
        (h.mgr.restore_transaction_config(prior.unwrap()).await).unwrap();
        h.reconcile().await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let drained = h.mgr.peers[&swp1_key(2)].advertise_graceful_shutdown;
        assert_eq!(drained, enabled);
    }
}

/// The countdown runs out while the port is deleted: the neighbor starts once
/// it is back.
#[tokio::test(start_paused = true)]
async fn a_countdown_that_ends_while_the_port_is_deleted() {
    for bound in [false, true] {
        let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
        h.reload(timed()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        hold(&mut h, &swp1_key(2), "limit").await;
        if !bound {
            h.links_changed(snapshot(true, &[("swp1", 7, false)]));
            h.reconcile().await;
        }
        let trial = begin(&mut h, config_with("")).await;
        tokio::time::advance(Duration::from_secs(61)).await;
        h.mgr.handle_due_max_prefix_restarts().await;
        undo(&mut h, timed(), trial).await;
        h.links_changed(snapshot(true, &[("swp1", 7, true)]));
        h.bind("swp1", Some(endpoint(3, 7))).await;
        h.mgr.handle_due_max_prefix_restarts().await;
        let peer = swp1_key(3);
        assert!(h.mgr.peers[&peer].enabled, "bound {bound}");
        assert!(!h.mgr.max_prefix_latches.contains_key(&peer));
    }
}

/// The first rollback is itself undone and then retried.
#[tokio::test]
async fn a_retried_rollback_still_has_the_hold() {
    let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
    h.reload(timed()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    hold(&mut h, &swp1_key(2), "operator").await;
    hold(&mut h, &swp1_key(2), "drain").await;
    let trial = begin(&mut h, config_with("")).await;
    for next in [timed(), config_with("")] {
        let staged = h.mgr.stage_transaction_config(next, FullRestore).await;
        staged.unwrap();
        commit_stage(&mut h).await;
    }
    undo(&mut h, timed(), trial).await;
    h.bind("swp1", Some(endpoint(3, 7))).await;
    let managed = &h.mgr.peers[&swp1_key(3)];
    assert!(!managed.enabled && managed.advertise_graceful_shutdown);
}

/// A neighbor stopped at its limit waits for an endpoint while a reload edits
/// it. The old countdown must not start it, whether discovery runs or still
/// waits for its retry after the abort.
#[tokio::test(start_paused = true)]
async fn a_waiting_hold_follows_a_later_edit() {
    let stopped =
        |more: &str| config_with(&port_stanza("swp1", &format!("max_prefixes = 100\n{more}")));
    let down = stopped("max_prefix_restart_seconds = 60\nadmin_down = true\n");
    let slower = stopped("max_prefix_restart_seconds = 3600\n");
    let mut wrong = Vec::new();
    for waiting in [false, true] {
        for (name, edits) in [
            ("admin_down", vec![down.clone()]),
            ("admin_down set and cleared", vec![down.clone(), timed()]),
            ("longer countdown", vec![slower.clone()]),
            // Control: the edit is undone, and the countdown goes on.
            ("aborted admin_down", vec![]),
        ] {
            let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
            h.reload(timed()).await;
            h.bind("swp1", Some(endpoint(2, 7))).await;
            hold(&mut h, &swp1_key(2), "limit").await;
            let trial = begin(&mut h, config_with("")).await;
            if waiting {
                h.mgr.unnumbered_runtime.spawn = Box::new(|_, _| Err("injected".into()));
            }
            undo(&mut h, timed(), trial).await;
            assert_eq!(h.mgr.unnumbered.is_none(), waiting);
            let aborted = edits.is_empty();
            for edit in edits {
                h.reload(edit).await;
            }
            if aborted {
                (h.mgr
                    .configured_owner_publication(Publication::Discard(trial))
                    .await)
                    .unwrap();
                let trial = begin(&mut h, down.clone()).await;
                undo(&mut h, timed(), trial).await;
            }
            if waiting {
                let _launched = recording_launcher(&mut h.mgr);
                h.mgr.unnumbered_retry_due();
                h.reconcile().await;
            }
            h.bind("swp1", Some(endpoint(3, 7))).await;
            let peer = swp1_key(3);
            assert!(!h.mgr.peers[&peer].enabled, "{name}, waiting {waiting}");
            tokio::time::advance(Duration::from_secs(61)).await;
            h.mgr.handle_due_max_prefix_restarts().await;
            if h.mgr.peers[&peer].enabled != aborted {
                wrong.push(format!("{name}, waiting {waiting}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// A trial that set `admin_down` is undone. An operator's disable stays,
/// whether it came before the trial or during it, and wherever the binding is.
#[tokio::test]
async fn an_undone_admin_down_change_keeps_a_ports_disable() {
    let up = limit(100, "shutdown");
    let down = config_with(&port_stanza(
        "swp1",
        "max_prefixes = 100\nadmin_down = true\n",
    ));
    let lose = snapshot(true, &[("swp1", 7, false)]);
    let mut wrong = Vec::new();
    for (before, during) in [
        (None, None),
        (None, Some(false)),
        (Some(false), None),
        (Some(false), Some(true)),
    ] {
        for unbound in ["never", "at the start", "at the undo", "throughout"] {
            // An operator command needs a binding.
            if unbound == "throughout" && during.is_some() {
                continue;
            }
            let mut h = harness(&[], &[("swp1", 7, true)]);
            h.reload(up.clone()).await;
            h.bind("swp1", Some(endpoint(2, 7))).await;
            let peer = swp1_key(2);
            if before.is_some() {
                disable(&mut h, &peer).await;
            }
            if matches!(unbound, "at the start" | "throughout") {
                h.links_changed(lose.clone());
                h.reconcile().await;
            }
            let trial = begin(&mut h, down.clone()).await;
            if unbound == "at the start" {
                h.links_changed(snapshot(true, &[("swp1", 7, true)]));
                h.bind("swp1", Some(endpoint(2, 7))).await;
            }
            if unbound != "throughout" {
                assert!(!h.mgr.peers[&peer].enabled);
            }
            match during {
                Some(false) => disable(&mut h, &peer).await,
                Some(true) => {
                    let (reply, result) = oneshot::channel();
                    let peer = peer.clone();
                    let command = PeerManagerCommand::EnablePeer { peer, reply };
                    let _ = Box::pin(h.mgr.dispatch_command(command)).await;
                    result.await.unwrap().unwrap();
                }
                None => {}
            }
            if unbound == "at the undo" {
                h.links_changed(lose.clone());
                h.reconcile().await;
            }
            undo(&mut h, up.clone(), trial).await;
            if h.mgr.unnumbered_bound_peer("swp1").is_none() {
                h.links_changed(snapshot(true, &[("swp1", 7, true)]));
                h.bind("swp1", Some(endpoint(2, 7))).await;
            }
            let expected = during.or(before).unwrap_or(true);
            if h.mgr.peers[&peer].enabled != expected {
                wrong.push((before, during, unbound));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An operator enabled the port over its `admin_down`, and its limit stops a
/// session that began during the trial. The undo ends the countdown only if
/// the trial edited this port, wherever the binding is.
#[tokio::test(start_paused = true)]
async fn an_undone_edit_ends_only_its_own_ports_countdown() {
    let config = |port_hold: u16, other_hold: u16| {
        let port = format!(
            "hold_time = {port_hold}\nadmin_down = true\nmax_prefixes = 1\n\
             max_prefix_restart_seconds = 60\n"
        );
        let other = format!(
            "[[neighbors]]\naddress = \"192.0.2.9\"\nremote_asn = 65009\n\
             hold_time = {other_hold}\n"
        );
        config_with(&(port_stanza("swp1", &port) + "\n" + &other))
    };
    let mut wrong = Vec::new();
    for edited in [false, true] {
        for binding in ["kept", "moved", "lost", "late"] {
            let old = config(90, 90);
            let mut h = harness(&[], &[("swp1", 7, true)]);
            h.reload(old.clone()).await;
            let next = if edited {
                config(45, 90)
            } else {
                config(90, 45)
            };
            let trial = begin(&mut h, next).await;
            h.bind("swp1", Some(endpoint(2, 7))).await;
            let peer = swp1_key(2);
            h.mgr.enable_peer(peer.clone()).await.unwrap();
            let session = h.session(&peer);
            h.mgr.peers.get_mut(&peer).unwrap().enabled = false;
            let error = "stopped".to_owned();
            assert!((h.mgr).install_max_prefix_latch(peer.clone(), session, error, Some(60)));
            if matches!(binding, "moved" | "lost") {
                h.links_changed(snapshot(true, &[("swp1", 7, false)]));
                h.reconcile().await;
            }
            if binding == "moved" {
                h.links_changed(snapshot(true, &[("swp1", 7, true)]));
                h.bind("swp1", Some(endpoint(3, 7))).await;
            }
            if binding == "late" {
                // The restore has not rebound the port when the trial settles.
                let staged = h.mgr.stage_transaction_config(old, FullRestore).await;
                staged.unwrap();
                commit(&mut h).await;
                h.mgr.unnumbered_runtime.config_due = false;
                let _ = Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
            } else {
                undo(&mut h, old, trial).await;
            }
            let bound = h.mgr.unnumbered_bound_peer("swp1");
            assert_eq!(bound.is_none(), binding == "lost");
            let latch = match &bound {
                Some(peer) => &h.mgr.max_prefix_latches[peer],
                None => h.mgr.held_latch("swp1").unwrap(),
            };
            if latch.deadline.is_some() == edited {
                wrong.push((edited, binding, latch.deadline));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An operator's disable waits with its neighbor for discovery to start, after
/// an abort. A second trial that sets `admin_down` is undone: the disable
/// stays, whether the neighbor gets an address during that trial or after it.
#[tokio::test]
async fn a_waiting_disable_survives_a_second_undone_admin_down() {
    let down = config_with(&port_stanza(
        "swp1",
        "max_prefixes = 100\nmax_prefix_restart_seconds = 60\nadmin_down = true\n",
    ));
    for bound_during in [false, true] {
        let (mut h, _launched) = Harness::without_discovery(&[("swp1", 7, true)]);
        h.reload(timed()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        hold(&mut h, &swp1_key(2), "operator").await;
        let trial = begin(&mut h, config_with("")).await;
        h.mgr.unnumbered_runtime.spawn = Box::new(|_, _| Err("injected".into()));
        undo(&mut h, timed(), trial).await;
        assert!(h.mgr.unnumbered.is_none());
        let discard = Publication::Discard(trial);
        (h.mgr.configured_owner_publication(discard).await).unwrap();

        let trial = begin(&mut h, down.clone()).await;
        if !bound_during {
            undo(&mut h, timed(), trial).await;
        }
        let _launched = recording_launcher(&mut h.mgr);
        h.mgr.unnumbered_retry_due();
        h.reconcile().await;
        h.bind("swp1", Some(endpoint(3, 7))).await;
        if bound_during {
            undo(&mut h, timed(), trial).await;
        }
        let peer = &h.mgr.peers[&swp1_key(3)];
        assert!(!peer.enabled && peer.admin_down.is_none(), "{bound_during}");
    }
}

/// The undo has restored the port's `admin_down` and is not settled yet. An
/// operator enables the port over it, and its limit stops it. That stop is not
/// the trial's, so its countdown runs, with or without a binding. A session
/// that still has the trial's settings leaves none.
#[tokio::test(start_paused = true)]
async fn an_enable_over_a_ports_restored_admin_down_keeps_its_countdown() {
    let config = |more: &str| {
        config_with(&port_stanza(
            "swp1",
            &format!("max_prefixes = 1\nmax_prefix_restart_seconds = 60\n{more}"),
        ))
    };
    for binding in ["kept", "lost", "late"] {
        let old = config("admin_down = true\n");
        let mut h = harness(&[], &[("swp1", 7, true)]);
        h.reload(old.clone()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let peer = swp1_key(2);
        let trial = begin(&mut h, config("")).await;
        let staged = h.mgr.stage_transaction_config(old, FullRestore).await;
        staged.unwrap();
        if binding == "late" {
            // Replaced after a crash, before the port takes the settings.
            h.mgr.replace_unstoppable_primary(&peer, true).await;
            commit(&mut h).await;
            h.mgr.unnumbered_runtime.config_due = false;
        } else {
            commit_stage(&mut h).await;
            assert!(!h.mgr.peers[&peer].enabled);
            h.mgr.enable_peer(peer.clone()).await.unwrap();
        }
        let notice = SessionNotification::MaxPrefixExceeded {
            session_id: h.session(&peer),
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: peer.address,
            count: 2,
            bound: 1,
            family: None,
            received: false,
            path_limit: false,
        };
        h.mgr.handle_session_notification(notice).await;
        assert!(h.mgr.max_prefix_latches[&peer].deadline.is_some());
        if binding == "lost" {
            h.links_changed(snapshot(true, &[("swp1", 7, false)]));
            h.reconcile().await;
        }
        let _ = Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
        let latch = match h.mgr.unnumbered_bound_peer("swp1") {
            Some(peer) => &h.mgr.max_prefix_latches[&peer],
            None => h.mgr.held_latch("swp1").unwrap(),
        };
        assert_eq!(latch.deadline.is_some(), binding != "late", "{binding}");
    }
}

/// An operator enabled two ports in the trial. A session with the trial's
/// settings replaces each primary, before the undo is committed or after it but
/// before the port takes the restored settings, and its limit stops it. The
/// restored `admin_down` ends that countdown on swp1, even if the trial had kept
/// the key. No transaction edits swp2, so its countdown stays.
#[tokio::test(start_paused = true)]
async fn a_restored_admin_down_ends_the_countdown_of_a_late_trial_session() {
    let config = |trial: bool, down: bool| {
        let limits = "max_prefixes = 1\nmax_prefix_restart_seconds = 60\n";
        let down = if down { "admin_down = true\n" } else { "" };
        let hold = if trial { 45 } else { 90 };
        config_with(
            &(port_stanza("swp1", &format!("hold_time = {hold}\n{limits}{down}"))
                + "\n"
                + &port_stanza("swp2", &format!("{limits}admin_down = true\n"))),
        )
    };
    let link_lost = |h: &mut Harness| {
        h.links_changed(snapshot(true, &[("swp1", 7, false), ("swp2", 8, false)]));
    };
    for trial_down in [false, true] {
        for (started, lost) in [
            ("staged", "never"),
            ("staged", "staged"),
            ("staged", "committed"),
            ("committed", "never"),
            ("committed", "committed"),
        ] {
            let case = format!("trial down: {trial_down}, started: {started}, link lost: {lost}");
            let old = config(false, true);
            let mut h = harness(&[], &[("swp1", 7, true), ("swp2", 8, true)]);
            h.reload(old.clone()).await;
            h.bind("swp1", Some(endpoint(2, 7))).await;
            h.bind("swp2", Some(endpoint(2, 8))).await;
            let trial = begin(&mut h, config(true, trial_down)).await;
            for port in ["swp1", "swp2"] {
                let peer = h.mgr.unnumbered_bound_peer(port).unwrap();
                h.mgr.enable_peer(peer).await.unwrap();
            }
            let staged = h.mgr.stage_transaction_config(old, FullRestore).await;
            staged.unwrap();
            if started == "committed" {
                commit(&mut h).await;
            }
            for port in ["swp1", "swp2"] {
                let peer = h.mgr.unnumbered_bound_peer(port).unwrap();
                h.mgr.replace_unstoppable_primary(&peer, true).await;
                let notice = SessionNotification::MaxPrefixExceeded {
                    session_id: h.session(&peer),
                    role: rustbgpd_transport::SessionRole::Primary,
                    peer_addr: peer.address,
                    count: 2,
                    bound: 1,
                    family: None,
                    received: false,
                    path_limit: false,
                };
                h.mgr.handle_session_notification(notice).await;
                assert!(h.mgr.max_prefix_latches[&peer].deadline.is_some(), "{case}");
            }
            if lost == "staged" {
                link_lost(&mut h);
                h.reconcile().await;
                assert!(h.mgr.unnumbered_bound_peer("swp1").is_none(), "{case}");
            }
            if started == "staged" {
                commit_stage(&mut h).await;
            }
            if lost == "committed" {
                link_lost(&mut h);
                h.reconcile().await;
                assert!(h.mgr.unnumbered_bound_peer("swp1").is_none(), "{case}");
            }
            let _ = Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
            let counts_down = |port: &str| match h.mgr.unnumbered_bound_peer(port) {
                Some(peer) => h.mgr.max_prefix_latches[&peer].deadline.is_some(),
                None => h.mgr.held_latch(port).unwrap().deadline.is_some(),
            };
            assert_eq!(
                (counts_down("swp1"), counts_down("swp2")),
                (false, true),
                "{case}"
            );
            if lost == "never" {
                tokio::time::advance(std::time::Duration::from_secs(61)).await;
                h.mgr.handle_due_max_prefix_restarts().await;
                for (port, restarted) in [("swp1", false), ("swp2", true)] {
                    let peer = h.mgr.unnumbered_bound_peer(port).unwrap();
                    assert_eq!(h.mgr.peers[&peer].enabled, restarted, "{case}: {port}");
                }
            }
        }
    }
}

/// One undo restores a port's `admin_down`, which an operator then overrides,
/// and brings back a deleted link-local neighbor whose interface is missing
/// (`gone`) or present (`lo`). Both countdowns stay.
#[tokio::test(start_paused = true)]
async fn one_undo_keeps_both_countdowns() {
    for interface in ["lo", "rbgp-missing"] {
        let config = |more: &str, neighbor: bool| {
            let limits = "max_prefixes = 1\nmax_prefix_restart_seconds = 60\n";
            let port = port_stanza("swp1", &format!("{limits}{more}"));
            let scoped = format!(
                "\n[[neighbors]]\naddress = \"fe80::5\"\ninterface = \"{interface}\"\n\
                 remote_asn = 65005\n{limits}"
            );
            config_with(&(port + if neighbor { &scoped } else { "" }))
        };
        let old = config("admin_down = true\n", true);
        let mut h = harness(&[], &[("swp1", 7, true)]);
        h.reload(old.clone()).await;
        h.bind("swp1", Some(endpoint(2, 7))).await;
        let port = swp1_key(2);
        let scoped = PeerKey::new("fe80::5".parse().unwrap(), Some(interface.to_owned()));
        let mut neighbor = make_config(scoped.address, 65005);
        neighbor.interface = Some(interface.to_owned());
        neighbor.scope_id = (interface == "lo").then_some(1);
        neighbor.max_prefixes = Some(1);
        neighbor.max_prefix_restart_seconds = Some(60);
        let mut started = neighbor.clone();
        started.restore_admin_enabled = Some(true);
        h.mgr.add_peer(started, false).await.unwrap();
        let stop = |h: &Harness, peer: &PeerKey| SessionNotification::MaxPrefixExceeded {
            session_id: h.session(peer),
            role: rustbgpd_transport::SessionRole::Primary,
            peer_addr: peer.address,
            count: 2,
            bound: 1,
            family: None,
            received: false,
            path_limit: false,
        };
        let notice = stop(&h, &scoped);
        h.mgr.handle_session_notification(notice).await;
        assert!(h.mgr.max_prefix_latches[&scoped].deadline.is_some());

        let trial = begin(&mut h, config("hold_time = 45\n", false)).await;
        let prior = h.mgr.delete_peer(scoped.clone(), false).await.unwrap();
        h.mgr.note_trial_deletion(&prior);
        assert!(!h.mgr.peers.contains_key(&scoped));

        let staged = h.mgr.stage_transaction_config(old, FullRestore).await;
        staged.unwrap();
        let restored = h.mgr.with_trial_deletion(neighbor);
        h.mgr.add_peer(restored, false).await.unwrap();
        commit_stage(&mut h).await;
        assert!(!h.mgr.peers[&port].enabled, "{interface}");
        h.mgr.enable_peer(port.clone()).await.unwrap();
        let notice = stop(&h, &port);
        h.mgr.handle_session_notification(notice).await;
        let _ = Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
        for peer in [&port, &scoped] {
            let latch = &h.mgr.max_prefix_latches[peer];
            assert!(latch.deadline.is_some(), "{interface}: {peer:?}");
        }
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        h.mgr.handle_due_max_prefix_restarts().await;
        for peer in [&port, &scoped] {
            assert!(h.mgr.peers[peer].enabled, "{interface}: {peer:?}");
        }
    }
}

fn stopped_port_notice(h: &Harness, peer: &PeerKey) -> SessionNotification {
    SessionNotification::MaxPrefixExceeded {
        session_id: h.session(peer),
        role: rustbgpd_transport::SessionRole::Primary,
        peer_addr: peer.address,
        count: 2,
        bound: 1,
        family: None,
        received: false,
        path_limit: false,
    }
}

/// A trial breach on a port whose restored binding is still pending is reported
/// as not restored when the trial settles.
#[tokio::test]
async fn binding_not_restored_reports_stopped_port() {
    let old = config_with(&port_stanza(
        "swp1",
        "hold_time = 45\nmax_prefixes = 1\nmax_prefix_restart_seconds = 60\n",
    ));
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(old.clone()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let next = config_with(&port_stanza(
        "swp1",
        "max_prefixes = 1\nmax_prefix_action = \"shutdown\"\nmax_prefix_restart_seconds = 60\n",
    ));
    let trial = begin(&mut h, next).await;
    let peer = h.mgr.unnumbered_bound_peer("swp1").unwrap();
    let notice = stopped_port_notice(&h, &peer);
    h.mgr.handle_session_notification(notice).await;
    assert!(h.mgr.max_prefix_latches[&peer].deadline.is_some());
    h.mgr
        .stage_transaction_config(old.clone(), FullRestore)
        .await
        .unwrap();
    commit(&mut h).await;
    h.mgr.unnumbered_runtime.config_due = false;
    let message = Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
    assert!(message.contains("binding not restored"), "{message}");
    assert_eq!(h.mgr.unnumbered_bound_peer("swp1").as_ref(), Some(&peer));
    h.mgr.unnumbered_runtime.config_due = true;
    h.reconcile().await;
}

/// An unbound port whose held latch still needs an explicit enable is reported
/// by the trial settlement.
#[tokio::test]
async fn settled_trial_reports_held_latch_needing_binding() {
    let old = config_with(&port_stanza(
        "swp1",
        "max_prefixes = 1\nmax_prefix_restart_seconds = 60\nadmin_down = true\n",
    ));
    let next = config_with(&port_stanza(
        "swp1",
        "max_prefixes = 1\nmax_prefix_restart_seconds = 60\n",
    ));
    let mut h = harness(&[], &[("swp1", 7, true)]);
    h.reload(old.clone()).await;
    h.bind("swp1", Some(endpoint(2, 7))).await;
    let peer = h.mgr.unnumbered_bound_peer("swp1").unwrap();
    h.mgr.enable_peer(peer.clone()).await.unwrap();
    let trial = begin(&mut h, next).await;
    let peer = h.mgr.unnumbered_bound_peer("swp1").unwrap();
    let notice = stopped_port_notice(&h, &peer);
    h.mgr.handle_session_notification(notice).await;
    h.links_changed(snapshot(true, &[("swp1", 7, false)]));
    h.reconcile().await;
    assert!(h.mgr.unnumbered_bound_peer("swp1").is_none());
    assert!(h.mgr.held_latch("swp1").is_some());
    h.mgr
        .stage_transaction_config(old, FullRestore)
        .await
        .unwrap();
    commit(&mut h).await;
    h.mgr.unnumbered_runtime.config_due = false;
    let message = Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
    assert!(message.contains("an enable needs a binding"), "{message}");
    h.mgr.unnumbered_runtime.config_due = true;
}
