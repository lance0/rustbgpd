//! A static neighbor and a live dynamic member at one address. The static
//! neighbor owns the address, so adding it, or adding it back, ends the
//! member's session: a connected router never refuses the change.
use super::super::walk::Client;
use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::peer_manager::tests::collision::expect_cease;

#[derive(Clone, Copy, Debug)]
pub(super) enum Undo {
    Abort,
    Expiry,
    RefusedSave,
}

/// A range that covers `SOURCE`.
const RANGE: &str = r#"
[peer_groups.edge]
families = ["ipv4_unicast", "ipv6_unicast"]
[[dynamic_neighbors]]
prefix = "127.0.0.0/24"
remote_asn = 65002
peer_group = "edge"
"#;

fn range() -> Config {
    load_test_config(&format!("{BASE}{RANGE}"))
}

/// The range with static neighbor `SOURCE`, and `more` in its table.
fn range_and_static(more: &str) -> Config {
    load_test_config(&format!(
        "{BASE}{RANGE}[[neighbors]]\naddress = \"{SOURCE}\"\nremote_asn = {SOURCE_ASN}\n\
         families = [\"ipv4_unicast\", \"ipv6_unicast\"]\n{more}"
    ))
}

/// `config` with an unrelated neighbor.
fn with_other(mut config: Config) -> Config {
    let other = load_test_config(&format!(
        "{BASE}\n[[neighbors]]\naddress = \"127.0.0.50\"\nremote_asn = 65050\n"
    ));
    config.neighbors.push(other.neighbors[0].clone());
    config
}

/// The members that count against `dynamic_neighbor_limit`.
fn slots_used(metrics: &BgpMetrics) -> String {
    let families = metrics.registry().gather();
    let slots = families
        .iter()
        .find(|family| family.name() == "bgp_dynamic_neighbor_slots_used")
        .unwrap();
    slots.get_metric()[0].get_gauge().get_value().to_string()
}

/// The router connects, as a member or not, and announces a route.
async fn router(
    peers: &mpsc::Sender<PeerManagerCommand>,
    rib_tx: &mpsc::Sender<RibUpdate>,
) -> Client {
    let mut router = Client::connect(peers).await.expect("the router connects");
    assert!(router.send(&peer_update([203, 0, 113, 0], None)).await);
    await_loc_rib_count(rib_tx, 1).await;
    router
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

/// Apply `next`, run `during` while it can still be undone, then undo it.
pub(super) async fn undone<T>(
    daemon: &mut Daemon,
    next: &Config,
    undo: Undo,
    during: impl Future<Output = T>,
) -> T {
    match undo {
        Undo::Abort | Undo::Expiry => {
            let timeout = if matches!(undo, Undo::Expiry) { 3 } else { 60 };
            let applied = daemon.apply_for(next, "undo", timeout, async { true });
            applied.await.unwrap();
            let seen = during.await;
            if matches!(undo, Undo::Expiry) {
                Box::pin(expire(daemon)).await;
            } else {
                Box::pin(daemon.abort("undo")).await.unwrap();
            }
            seen
        }
        Undo::RefusedSave => {
            let mut seen = None;
            let refused = async {
                seen = Some(during.await);
                false
            };
            let error = daemon.apply(next, "", refused).await.unwrap_err();
            assert!(
                matches!(&error, ConfigTransactionApplyError::FullyCompensated(_)),
                "{error:?}"
            );
            seen.unwrap()
        }
    }
}

/// A transaction deletes the static neighbor. Its router comes back as a
/// member of the range, and the operator can disable or drain it there. The
/// rollback puts the static neighbor back, with what the operator set.
async fn restored_over_a_member(undo: Undo) {
    let deleted = range();
    for (disabled, drained) in [(false, false), (true, false), (false, true)] {
        let context = format!("disabled={disabled} drained={drained}");
        let (f, mut socket) = Box::pin(client(&range_and_static(""))).await;
        let metrics = f.mgr.metrics.clone();
        let mut daemon = run(f);
        let (peers, rib_tx) = (daemon.peers.clone(), daemon.rib_tx.clone());
        let member = async {
            expect_cease(&mut socket, &mut BytesMut::new(), 9, &[6, 3]).await;
            let member = router(&peers, &rib_tx).await;
            assert_eq!(slots_used(&metrics), "1", "{context}");
            if disabled {
                Daemon::disable(peers.clone()).await;
            }
            if drained {
                Daemon::drain(peers.clone()).await;
            }
            member
        };
        let mut member = Box::pin(undone(&mut daemon, &deleted, undo, member)).await;

        let info = daemon.info().await;
        assert!(!info.is_dynamic, "{context}");
        assert_eq!(info.enabled, !disabled, "{context}");
        assert_eq!(info.graceful_shutdown_advertise_intent, drained);
        assert_eq!(slots_used(&metrics), "0", "{context}");
        assert!(
            member.table().await.is_none(),
            "{context}: its session ends"
        );
        await_loc_rib_count(&rib_tx, 0).await;
        if !disabled {
            let _router = router(&peers, &rib_tx).await;
            assert!(!daemon.info().await.is_dynamic, "{context}");
        }
        daemon.stop();
    }
}

#[tokio::test]
async fn an_abort_restores_a_neighbor_over_a_live_member() {
    Box::pin(restored_over_a_member(Undo::Abort)).await;
}

#[tokio::test]
async fn a_timeout_restores_a_neighbor_over_a_live_member() {
    Box::pin(restored_over_a_member(Undo::Expiry)).await;
}

/// Control: a refused save never finds a member there. While a transaction
/// applies, a range accepts nobody.
#[tokio::test]
async fn a_refused_save_restores_a_neighbor_whose_router_was_turned_away() {
    let (f, socket) = Box::pin(client(&range_and_static(""))).await;
    let mut daemon = run(f);
    let peers = daemon.peers.clone();
    let turned_away = async {
        drop(socket);
        Client::connect(&peers).await.is_none()
    };
    let undone = Box::pin(undone(
        &mut daemon,
        &range(),
        Undo::RefusedSave,
        turned_away,
    ))
    .await;
    assert!(undone);
    let _router = Client::connect(&peers).await.expect("the neighbor is back");
    assert!(!daemon.info().await.is_dynamic);
    daemon.stop();
}

/// A transaction adds a static neighbor at the address of a live member. The
/// neighbor replaces the member, and undoing it lets the router back in as a
/// member.
async fn added_over_a_member_and_undone(undo: Undo) {
    let (f, mut socket) = Box::pin(range_client(range())).await;
    let metrics = f.mgr.metrics.clone();
    let mut daemon = run(f);
    let (peers, rib_tx) = (daemon.peers.clone(), daemon.rib_tx.clone());
    let connected = async {
        expect_cease(&mut socket, &mut BytesMut::new(), 9, &[6, 3]).await;
        assert_eq!(slots_used(&metrics), "0");
        router(&peers, &rib_tx).await
    };
    let next = range_and_static("");
    let mut client = Box::pin(undone(&mut daemon, &next, undo, connected)).await;
    client.expect_deconfigured().await;
    await_loc_rib_count(&rib_tx, 0).await;
    let _member = router(&peers, &rib_tx).await;
    assert!(daemon.info().await.is_dynamic);
    assert_eq!(slots_used(&metrics), "1");
    daemon.stop();
}

#[tokio::test]
async fn an_abort_takes_back_a_neighbor_added_over_a_live_member() {
    Box::pin(added_over_a_member_and_undone(Undo::Abort)).await;
}

#[tokio::test]
async fn a_timeout_takes_back_a_neighbor_added_over_a_live_member() {
    Box::pin(added_over_a_member_and_undone(Undo::Expiry)).await;
}

#[tokio::test]
async fn a_refused_save_takes_back_a_neighbor_added_over_a_live_member() {
    Box::pin(added_over_a_member_and_undone(Undo::RefusedSave)).await;
}

/// A reload adds the neighbor, as one generation or peer by peer.
async fn reload_adds_over_a_member(batched: bool) {
    let (mut f, mut socket) = Box::pin(range_client(range())).await;
    send_bgp_message(&mut socket, &peer_update([203, 0, 113, 0], None)).await;
    await_loc_rib_count(&f.rib_tx, 1).await;
    let next = range_and_static("");
    if batched {
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
        let datasets = PreparedDatasetGeneration::default();
        let outcome = Box::pin(f.mgr.apply_reload_generation(next, actions, datasets)).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
    } else {
        let resolved = next.resolve_neighbor(&next.neighbors[0]).unwrap();
        let added = PeerManager::peer_manager_config_from_resolved(resolved, false);
        f.mgr.replace_current_config(next);
        let outcome = Box::pin(f.mgr.reconcile_peers(vec![added], vec![], vec![])).await;
        assert!(outcome.failures.is_empty(), "{outcome:?}");
    }
    assert!(!f.mgr.peers[&key(SOURCE)].is_dynamic);
    assert_eq!(f.mgr.dynamic_peer_count, 0);
    expect_cease(&mut socket, &mut BytesMut::new(), 9, &[6, 3]).await;
    await_loc_rib_count(&f.rib_tx, 0).await;
    f.rib_task.abort();
}

#[tokio::test]
async fn a_batched_reload_adds_a_neighbor_over_a_live_member() {
    Box::pin(reload_adds_over_a_member(true)).await;
}

#[tokio::test]
async fn a_sequential_reload_adds_a_neighbor_over_a_live_member() {
    Box::pin(reload_adds_over_a_member(false)).await;
}

/// The reload is undone because the neighbor itself, or one after it, fails to
/// start. The address goes back to the range.
#[tokio::test]
async fn a_rejected_reload_over_a_live_member_leaves_the_address_to_the_range() {
    for own_start in [true, false] {
        let (mut f, _socket) = Box::pin(range_client(range())).await;
        let next = if own_start {
            range_and_static("")
        } else {
            range_and_static(
                "admin_down = true\n[[neighbors]]\naddress = \"127.0.0.50\"\nremote_asn = 65050\n",
            )
        };
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
        f.mgr.fail_next_peer_start = true;
        let datasets = PreparedDatasetGeneration::default();
        let outcome = Box::pin(f.mgr.apply_reload_generation(next, actions, datasets)).await;
        let ReloadGenerationOutcome::FullyCompensated(error) = outcome else {
            panic!("{outcome:?}");
        };
        let failed = if own_start {
            "add 127.0.0.7:"
        } else {
            "add 127.0.0.50:"
        };
        assert!(error.error.contains(failed), "{error:?}");
        assert!(f.mgr.peers.is_empty(), "own_start={own_start}");
        assert_eq!(f.mgr.dynamic_peer_count, 0, "own_start={own_start}");
        let _member = Box::pin(establish_source_with(&mut f.mgr, dual_stack_open())).await;
        assert!(f.mgr.peers[&key(SOURCE)].is_dynamic);
        assert_eq!(f.mgr.dynamic_peer_count, 1, "own_start={own_start}");
        f.rib_task.abort();
    }
}

/// The neighbor was held when it was deleted. A member that ran at its address
/// in between does not lift that.
#[tokio::test]
async fn an_abort_over_a_live_member_restores_the_deleted_hold() {
    use rustbgpd_api::peer_types::AdminDownReason;
    for (reason, undo) in [
        (AdminDownReason::Operator, Undo::Abort),
        (AdminDownReason::Operator, Undo::Expiry),
        (AdminDownReason::MaxPrefixLatched, Undo::Abort),
        (AdminDownReason::MaxPrefixLatched, Undo::Expiry),
        (AdminDownReason::SessionCrashLatched, Undo::Abort),
        (AdminDownReason::SessionCrashLatched, Undo::Expiry),
    ] {
        let before = range_and_static("max_prefixes = 1\nmax_prefix_restart_seconds = 600\n");
        let (mut f, mut socket) = Box::pin(client(&before)).await;
        Box::pin(super::deleted_holds::hold(
            &mut f,
            &mut socket,
            Some(reason),
        ))
        .await;
        f.mgr
            .set_graceful_shutdown(Some(key(SOURCE)), true)
            .await
            .unwrap();
        let mut daemon = run(f);
        let (peers, rib_tx) = (daemon.peers.clone(), daemon.rib_tx.clone());
        let member = async {
            drop(socket);
            router(&peers, &rib_tx).await
        };
        let _member = Box::pin(undone(&mut daemon, &range(), undo, member)).await;
        let info = daemon.info().await;
        assert!(!info.is_dynamic, "{undo:?} {reason:?}");
        assert_eq!(
            (info.enabled, info.admin_down_reason),
            (false, Some(reason)),
            "{undo:?}"
        );
        assert!(
            info.graceful_shutdown_advertise_intent,
            "{undo:?} {reason:?}"
        );
        assert_eq!(
            info.max_prefix_restart_remaining_millis.is_some(),
            reason == AdminDownReason::MaxPrefixLatched,
            "{undo:?}"
        );
        await_loc_rib_count(&rib_tx, 0).await;
        daemon.stop();
    }
}

/// `SOURCE` as a member of a range whose group allows one route and restarts
/// ten minutes after more.
fn limited(mut config: Config) -> Config {
    let group = config.peer_groups.get_mut("edge").unwrap();
    group.max_prefixes = Some(1);
    group.max_prefix_restart_seconds = std::num::NonZeroU32::new(600);
    config
}

/// The member goes over its prefix limit.
async fn exceed(peers: &mpsc::Sender<PeerManagerCommand>, router: &mut Client) {
    for octet in [1, 2] {
        router.send(&peer_update([10, octet, 0, 0], None)).await;
    }
    super::static_limit::latched(peers).await;
}

/// Undoing a new neighbor could not bring back the member it replaced. A
/// member that an operator disabled, stopped by a limit as well or not, stays,
/// and the change is refused.
#[tokio::test]
async fn a_new_neighbor_does_not_replace_a_disabled_member() {
    for latched in [false, true] {
        let refused = |error: &str| {
            assert!(
                error.contains("127.0.0.7") && error.contains("enable it first"),
                "latched={latched}: {error}"
            );
        };
        let (mut f, mut socket) = Box::pin(range_client(limited(range()))).await;
        let peer = key(SOURCE);
        if latched {
            for octet in [1, 2] {
                send_bgp_message(&mut socket, &peer_update([10, octet, 0, 0], None)).await;
            }
            while !f.mgr.max_prefix_latches.contains_key(&peer) {
                let notice = f.mgr.session_notify_rx.recv().await.unwrap();
                f.mgr.handle_session_notification(notice).await;
            }
        }
        f.mgr.disable_peer(peer.clone(), None).await.unwrap();

        let next = limited(range_and_static(""));
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
        let datasets = PreparedDatasetGeneration::default();
        let reload = f
            .mgr
            .apply_reload_generation(next.clone(), actions, datasets);
        let ReloadGenerationOutcome::RejectedNoEffect(error) = Box::pin(reload).await else {
            panic!("the reload replaces the member");
        };
        refused(&error);
        let resolved = next.resolve_neighbor(&next.neighbors[0]).unwrap();
        let added = PeerManager::peer_manager_config_from_resolved(resolved, false);
        let outcome = Box::pin(f.mgr.reconcile_peers(vec![added], vec![], vec![])).await;
        refused(&outcome.failures[0].error);

        let mut daemon = run(f);
        // The plan says so, with another new neighbor or without one.
        for next in [&next, &with_other(next.clone())] {
            let plan = daemon.plan(next).await;
            assert_eq!(plan.status, RuntimeConfigTransactionStatus::Rejected);
            refused(&plan.unsupported_sections.join("\n"));
            let applied = daemon.apply(next, "add", async { true }).await;
            let rejected = proto::ConfigTransactionPlanStatus::Rejected;
            assert_eq!(applied.unwrap().status(), rejected);
        }
        let info = daemon.info().await;
        assert!(info.is_dynamic && !info.enabled, "latched={latched}");
        assert!(Client::connect(&daemon.peers).await.is_none());

        Daemon::enable(daemon.peers.clone()).await;
        daemon.commit(&next).await;
        let info = daemon.info().await;
        assert!(!info.is_dynamic && info.enabled, "latched={latched}");
        daemon.stop();
    }
}

/// A limit that stopped only the member does not hold a new neighbor.
#[tokio::test]
async fn a_new_neighbor_replaces_a_member_stopped_by_its_limit() {
    let (f, socket) = Box::pin(range_client(limited(range()))).await;
    let mut daemon = run(f);
    let peers = daemon.peers.clone();
    drop(socket);
    let mut router = Client::connect(&peers).await.unwrap();
    exceed(&peers, &mut router).await;
    daemon.commit(&limited(range_and_static(""))).await;
    let info = daemon.info().await;
    assert!(!info.is_dynamic && info.enabled);
    assert!(Client::connect(&peers).await.is_some());
    daemon.stop();
}

/// The operator disables the member that runs at the deleted neighbor's
/// address, which a limit may have stopped first. The disable holds for the
/// restored neighbor. A countdown saved with it does not end it.
#[tokio::test]
async fn a_disable_of_the_member_holds_for_the_restored_neighbor() {
    for undo in [Undo::Abort, Undo::Expiry] {
        // Which of the two its limit stopped, if any.
        for (stopped, disabled) in [
            ("none", true),
            ("neighbor", false),
            ("neighbor", true),
            ("member", false),
            ("member", true),
        ] {
            let context = format!("{undo:?}, stopped {stopped}, disabled {disabled}");
            let before = limited(range_and_static("peer_group = \"edge\"\n"));
            let (f, mut socket) = Box::pin(client(&before)).await;
            let mut daemon = run(f);
            let peers = daemon.peers.clone();
            if stopped == "neighbor" {
                for octet in [1, 2] {
                    send_bgp_message(&mut socket, &peer_update([10, octet, 0, 0], None)).await;
                }
                super::static_limit::latched(&peers).await;
            }
            let member = async {
                drop(socket);
                let mut member = Client::connect(&peers).await.expect("the router connects");
                if stopped == "member" {
                    exceed(&peers, &mut member).await;
                }
                if disabled {
                    Daemon::disable(peers.clone()).await;
                }
                member
            };
            let next = limited(range());
            let _member = Box::pin(undone(&mut daemon, &next, undo, member)).await;
            let info = daemon.info().await;
            assert!(!info.is_dynamic, "{context}");
            let held = disabled || stopped == "neighbor";
            assert_eq!(info.enabled, !held, "{context}");
            assert_eq!(
                info.max_prefix_restart_remaining_millis.is_some(),
                stopped == "neighbor" && !disabled,
                "{context}"
            );
            if held {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(601)).await;
                for _ in 0..200 {
                    tokio::task::yield_now().await;
                }
                let info = daemon.info().await;
                assert_eq!(info.enabled, !disabled, "{context}");
                tokio::time::resume();
            }
            daemon.stop();
        }
    }
}

/// The first restore ends the member, but the static neighbor cannot
/// start. An all-peers clear can still reach the saved neighbor.
#[tokio::test]
async fn retried_abort_keeps_the_displaced_members_drain_until_cleared() {
    for clear in [false, true] {
        let (mut f, socket) = Box::pin(client(&range_and_static(""))).await;
        f.mgr.test_command_hook = Some(Arc::new(|mgr, command| {
            if matches!(command, PeerManagerCommand::AddPeer { .. })
                && mgr.peers.get(&key(SOURCE)).is_some_and(|m| m.is_dynamic)
            {
                mgr.fail_next_peer_start = true;
            }
        }));
        let mut daemon = run(f);
        daemon
            .apply(&range(), "undo", async { true })
            .await
            .unwrap();
        drop(socket);
        let mut member = router(&daemon.peers, &daemon.rib_tx).await;
        Daemon::drain(daemon.peers.clone()).await;
        let info = daemon.info().await;
        assert!(info.is_dynamic && info.graceful_shutdown_advertise_intent);
        let error = Box::pin(daemon.abort("undo")).await.unwrap_err();
        assert!(error.to_string().contains("failed to start"), "{error}");
        assert!(member.table().await.is_none());
        if clear {
            let (reply, done) = oneshot::channel();
            daemon
                .peers
                .send(PeerManagerCommand::SetGracefulShutdown {
                    peer: None,
                    enabled: false,
                    reply,
                })
                .await
                .unwrap();
            done.await.unwrap().unwrap();
        }
        Box::pin(daemon.abort("undo")).await.unwrap();
        let info = daemon.info().await;
        assert!(!info.is_dynamic && info.enabled);
        assert_eq!(info.graceful_shutdown_advertise_intent, !clear);
        daemon.stop();
    }
}

/// A disabled member needs no Start. Refuse the save after its replacement
/// instead, then check the retried abort still honors both operator commands.
#[tokio::test]
async fn retried_abort_keeps_the_displaced_members_disable() {
    let (f, socket) = Box::pin(client(&range_and_static(""))).await;
    let mut daemon = run(f);
    daemon
        .apply(&range(), "undo", async { true })
        .await
        .unwrap();
    drop(socket);
    let _member = router(&daemon.peers, &daemon.rib_tx).await;
    Daemon::drain(daemon.peers.clone()).await;
    Daemon::disable(daemon.peers.clone()).await;
    let abort = daemon
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "undo".into(),
        });
    let error = with_save(abort, persist(&mut daemon.persist, async { false }))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("refused by the test"), "{error}");
    let mut second = router(&daemon.peers, &daemon.rib_tx).await;
    let live = daemon.info().await;
    assert!(live.is_dynamic && live.enabled);
    Box::pin(daemon.abort("undo")).await.unwrap();
    assert!(second.table().await.is_none());
    let info = daemon.info().await;
    assert!(!info.is_dynamic && !info.enabled);
    assert!(info.graceful_shutdown_advertise_intent);
    assert!(Client::connect(&daemon.peers).await.is_none());
    daemon.stop();
}

/// The first change of a transaction is a neighbor that does not start. If it
/// had replaced a connected member, that session is gone, and the failure says
/// that something visible happened.
#[tokio::test]
async fn a_failed_first_add_reports_the_member_it_replaced() {
    for replaces in [true, false] {
        let (mut f, _socket) = Box::pin(range_client(range())).await;
        f.mgr.fail_next_peer_start = true;
        let mut daemon = run(f);
        let next = if replaces {
            range_and_static("")
        } else {
            with_other(range())
        };
        let error = daemon.apply(&next, "", async { true }).await.unwrap_err();
        let marked = matches!(&error, ConfigTransactionApplyError::FullyCompensated(_));
        assert_eq!(marked, replaces, "{error:?}");
        assert!(error.to_string().contains("failed to start"), "{error}");
        if replaces {
            let member = Client::connect(&daemon.peers).await;
            assert!(member.is_some(), "the address is the range's again");
        }
        assert!(daemon.info().await.is_dynamic);
        daemon.stop();
    }
}

/// The clear at the member's address also clears the deleted neighbor's
/// original drain, without a failed save or a second abort.
#[tokio::test]
async fn a_clean_abort_observes_a_drain_cleared_by_address() {
    let (mut f, socket) = Box::pin(client(&range_and_static(""))).await;
    f.mgr
        .set_graceful_shutdown(Some(key(SOURCE)), true)
        .await
        .unwrap();
    let mut daemon = run(f);
    daemon
        .apply(&range(), "undo", async { true })
        .await
        .unwrap();
    drop(socket);
    let _member = router(&daemon.peers, &daemon.rib_tx).await;
    Daemon::drain(daemon.peers.clone()).await;
    assert!(daemon.info().await.graceful_shutdown_advertise_intent);
    Daemon::undrain(daemon.peers.clone()).await;
    let member = daemon.info().await;
    assert!(member.is_dynamic && !member.graceful_shutdown_advertise_intent);
    Box::pin(daemon.abort("undo")).await.unwrap();
    let restored = daemon.info().await;
    assert!(!restored.is_dynamic && restored.enabled);
    assert!(!restored.graceful_shutdown_advertise_intent);
    daemon.stop();
}

/// The first abort ends a drained member and fails. The router comes
/// back as a new member, and the operator clears that one's drain by address.
#[tokio::test]
async fn retried_abort_observes_a_later_clear_by_address() {
    let mut seen = Vec::new();
    for set_again in [false, true] {
        let (mut f, socket) = Box::pin(client(&range_and_static(""))).await;
        let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        f.mgr.test_command_hook = Some(Arc::new(move |mgr, command| {
            if matches!(command, PeerManagerCommand::AddPeer { .. })
                && mgr.peers.get(&key(SOURCE)).is_some_and(|m| m.is_dynamic)
                && !failed.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                mgr.fail_next_peer_start = true;
            }
        }));
        let mut daemon = run(f);
        daemon
            .apply(&range(), "undo", async { true })
            .await
            .unwrap();
        drop(socket);
        let first = router(&daemon.peers, &daemon.rib_tx).await;
        Daemon::drain(daemon.peers.clone()).await;
        Box::pin(daemon.abort("undo")).await.unwrap_err();
        drop(first);
        let _second = Client::connect(&daemon.peers).await.expect("a new member");
        let shown = daemon.info().await.graceful_shutdown_advertise_intent;
        if set_again {
            Daemon::drain(daemon.peers.clone()).await;
        }
        Daemon::undrain(daemon.peers.clone()).await;
        let cleared = daemon.info().await;
        assert!(cleared.is_dynamic && !cleared.graceful_shutdown_advertise_intent);
        Box::pin(daemon.abort("undo")).await.unwrap();
        let info = daemon.info().await;
        assert!(!info.is_dynamic);
        seen.push((set_again, shown, info.graceful_shutdown_advertise_intent));
        daemon.stop();
    }
    assert!(
        seen.iter().all(|s| !s.2),
        "(set again, new member drained, restored drained) {seen:?}"
    );
}

/// A member's disable, then its replacement's, is lifted by the
/// operator before the abort is retried.
#[tokio::test]
async fn retried_abort_observes_a_later_enable_by_address() {
    let (f, socket) = Box::pin(client(&range_and_static(""))).await;
    let mut daemon = run(f);
    daemon
        .apply(&range(), "undo", async { true })
        .await
        .unwrap();
    drop(socket);
    let _first = router(&daemon.peers, &daemon.rib_tx).await;
    Daemon::disable(daemon.peers.clone()).await;
    let abort = daemon
        .controller
        .clone()
        .abort(proto::AbortConfigTransactionRequest {
            confirm_id: "undo".into(),
        });
    with_save(abort, persist(&mut daemon.persist, async { false }))
        .await
        .unwrap_err();
    let second = router(&daemon.peers, &daemon.rib_tx).await;
    assert!(daemon.info().await.is_dynamic);
    Daemon::disable(daemon.peers.clone()).await;
    Daemon::enable(daemon.peers.clone()).await;
    drop(second);
    Box::pin(daemon.abort("undo")).await.unwrap();
    let info = daemon.info().await;
    assert!(
        !info.is_dynamic && info.enabled,
        "restored disabled after a later enable"
    );
    daemon.stop();
}

#[tokio::test]
async fn enabling_the_member_clears_the_deleted_neighbors_incidents() {
    use rustbgpd_api::peer_types::AdminDownReason;
    for reason in [
        AdminDownReason::MaxPrefixLatched,
        AdminDownReason::SessionCrashLatched,
    ] {
        let before = range_and_static("max_prefixes = 1\nmax_prefix_restart_seconds = 600\n");
        let (mut f, mut socket) = Box::pin(client(&before)).await;
        Box::pin(super::deleted_holds::hold(
            &mut f,
            &mut socket,
            Some(reason),
        ))
        .await;
        let mut daemon = run(f);
        daemon
            .apply(&range(), "undo", async { true })
            .await
            .unwrap();
        drop(socket);
        let _member = router(&daemon.peers, &daemon.rib_tx).await;
        Daemon::enable(daemon.peers.clone()).await;
        Box::pin(daemon.abort("undo")).await.unwrap();
        let info = daemon.info().await;
        assert!(!info.is_dynamic && info.enabled, "{reason:?}");
        assert_eq!(info.admin_down_reason, None);
        assert_eq!(info.max_prefix_restart_remaining_millis, None);
        daemon.stop();
    }
}

/// Commands at one address can reach the static neighbor, a range member
/// or a neighbor restored during a refused abort. The last accepted command
/// for each setting wins when the static neighbor returns.
#[tokio::test]
async fn undone_review_the_last_command_wins() {
    use super::super::walk::Random;

    // Enable/disable, drain/clear by address, then drain/clear all.
    async fn act(
        peers: &mpsc::Sender<PeerManagerCommand>,
        what: usize,
        expected: &mut (bool, bool),
    ) {
        let peer = key(SOURCE);
        let enabled = what.is_multiple_of(2);
        if what >= 2 {
            let (reply, done) = oneshot::channel();
            peers
                .send(PeerManagerCommand::SetGracefulShutdown {
                    peer: (what < 4).then_some(peer),
                    enabled,
                    reply,
                })
                .await
                .unwrap();
            if done.await.unwrap().is_ok() {
                expected.1 = enabled;
            }
        } else {
            let (reply, done) = oneshot::channel();
            let command = if enabled {
                PeerManagerCommand::EnablePeer { peer, reply }
            } else {
                PeerManagerCommand::DisablePeer {
                    peer,
                    reason: None,
                    reply,
                }
            };
            peers.send(command).await.unwrap();
            if done.await.unwrap().is_ok() {
                expected.0 = enabled;
            }
        }
    }

    for seed in 1..=150 {
        let mut random = Random(seed);
        let (mut f, socket) = Box::pin(client(&range_and_static(""))).await;
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let armed = fail.clone();
        f.mgr.test_command_hook = Some(Arc::new(move |mgr, command| {
            if matches!(command, PeerManagerCommand::AddPeer { .. }) {
                mgr.fail_next_peer_start = armed.swap(false, std::sync::atomic::Ordering::SeqCst);
            }
        }));
        let mut daemon = run(f);
        let peers = daemon.peers.clone();
        let mut expected = (true, false);
        if random.below(2) == 0 {
            act(&peers, random.below(4), &mut expected).await;
        }
        daemon
            .apply(&range(), "undo", async { true })
            .await
            .unwrap();
        drop(socket);
        let mut clients = Vec::new();
        for _ in 0..random.below(4) {
            let connected = Client::connect(&peers).await;
            clients.extend(connected);
            for _ in 0..random.below(3) {
                let what = random.below(6);
                act(&peers, what, &mut expected).await;
            }
            if random.below(3) == 0 {
                clients.clear();
            }
            fail.store(random.below(3) == 0, std::sync::atomic::Ordering::SeqCst);
            let abort = daemon
                .controller
                .clone()
                .abort(proto::AbortConfigTransactionRequest {
                    confirm_id: "undo".into(),
                });
            let what = random.below(8);
            let save = persist(&mut daemon.persist, async {
                if what < 6 {
                    act(&peers, what, &mut expected).await;
                }
                false
            });
            Box::pin(with_save(abort, save)).await.unwrap_err();
            fail.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        Box::pin(daemon.abort("undo")).await.unwrap();
        let info = daemon.info().await;
        assert!(!info.is_dynamic, "seed {seed}");
        assert_eq!(
            (info.enabled, info.graceful_shutdown_advertise_intent),
            expected,
            "seed {seed}: enabled, drained"
        );
        daemon.stop();
    }
}

/// Removing a disabled static neighbor (operator-disabled or `admin_down`)
/// inside a confirmed transaction and accepting it as a dynamic member clears
/// the trial's disabled note so a max-prefix stop on the live dynamic member
/// keeps its restart timer across a later undone timer edit.
#[tokio::test]
async fn a_dynamic_member_after_deleted_disabled_static_keeps_its_timer() {
    #[derive(Clone, Copy, Debug)]
    enum Prior {
        Enabled,
        OperatorDisabled,
        AdminDown,
    }
    let mut armed = Vec::new();
    for prior in [Prior::Enabled, Prior::OperatorDisabled, Prior::AdminDown] {
        let before = limited(range_and_static(""));
        let (mut f, socket) = Box::pin(client(&before)).await;
        if matches!(prior, Prior::OperatorDisabled) {
            f.mgr.disable_peer(key(SOURCE), None).await.unwrap();
        }
        let mut daemon = run(f);
        if matches!(prior, Prior::AdminDown) {
            let mut down = before.clone();
            down.neighbors[0].admin_down = Some(true);
            daemon.commit(&down).await;
        }

        // Transaction 1: remove static neighbor, keeping the covering dynamic range.
        let after_delete = limited(range());
        daemon
            .apply(&after_delete, "tx1", async { true })
            .await
            .unwrap();
        drop(socket);
        let mut member = Client::connect(&daemon.peers)
            .await
            .expect("dynamic member connects");
        exceed(&daemon.peers, &mut member).await;
        daemon
            .controller
            .clone()
            .confirm(proto::ConfirmConfigTransactionRequest {
                confirm_id: "tx1".into(),
            })
            .await
            .unwrap();

        let running = daemon.info().await.max_prefix_restart_remaining_millis;

        // Transaction 2: temporarily drop max_prefix_restart_seconds on the group, then undo.
        let mut no_timer = after_delete.clone();
        let group = no_timer.peer_groups.get_mut("edge").unwrap();
        group.max_prefix_restart_seconds = None;
        group.hold_time = Some(45);
        daemon
            .apply(&no_timer, "tx2", async { true })
            .await
            .unwrap();
        let pending = daemon.info().await.max_prefix_restart_remaining_millis;
        assert_eq!(pending, None, "{prior:?}: tx2 stops the countdown");
        Box::pin(daemon.abort("tx2")).await.unwrap();

        let after = daemon.info().await.max_prefix_restart_remaining_millis;
        armed.push((running.is_some(), after.is_some()));
        daemon.stop();
    }
    assert_eq!(armed, [(true, true), (true, true), (true, true)]);
}

/// Disabling a dynamic member after it replaces a deleted disabled static
/// neighbor keeps it disabled whether the transaction is confirmed or aborted.
#[tokio::test]
async fn a_member_disabled_after_dynamic_accept_stays_disabled() {
    for confirm in [false, true] {
        let before = limited(range_and_static(""));
        let (mut f, socket) = Box::pin(client(&before)).await;
        f.mgr.disable_peer(key(SOURCE), None).await.unwrap();
        let mut daemon = run(f);

        let after_delete = limited(range());
        daemon
            .apply(&after_delete, "tx1", async { true })
            .await
            .unwrap();
        drop(socket);
        let _member = Client::connect(&daemon.peers)
            .await
            .expect("dynamic member connects");
        let (reply, rx) = oneshot::channel();
        daemon
            .peers
            .send(PeerManagerCommand::DisablePeer {
                peer: key(SOURCE),
                reason: None,
                reply,
            })
            .await
            .unwrap();
        rx.await.unwrap().unwrap();

        if confirm {
            daemon
                .controller
                .clone()
                .confirm(proto::ConfirmConfigTransactionRequest {
                    confirm_id: "tx1".into(),
                })
                .await
                .unwrap();
        } else {
            Box::pin(daemon.abort("tx1")).await.unwrap();
        }

        let info = daemon.info().await;
        assert_eq!(info.is_dynamic, confirm, "confirm={confirm}");
        assert!(!info.enabled, "confirm={confirm}");
        daemon.stop();
    }
}

/// An add with a private catalog does not displace even a member whose
/// accepting range has since gone away. Every other mix takes one generation,
/// which displaces a member as a plain static add does.
#[tokio::test]
async fn new_neighbor_catalog_leaves_the_accepted_member_alone() {
    use RuntimeConfigTransactionStatus as Status;
    let mut before = range_config("permit-all");
    let (f, mut socket) = Box::pin(range_client(before.clone())).await;
    let mut daemon = run(f);
    let customer = |address: &str| {
        range_config_with(
            "permit-all",
            &format!(
                r#"
[policy.definitions.customer-in]
default_action = "permit"
[peer_groups.customer]
import_policy_chain = ["customer-in"]
[[neighbors]]
address = "{address}"
remote_asn = 65003
peer_group = "customer"
admin_down = true
"#
            ),
        )
    };
    let mut outside = customer("127.0.1.50");
    let mut occupied = customer(&SOURCE.to_string());
    // An empty slot in the range could be filled between plan and stage.
    let mut changed = outside.clone();
    changed.peer_groups.get_mut("edge").unwrap().hold_time = Some(120);
    let mut unused = outside.clone();
    unused
        .peer_groups
        .insert("unused".into(), crate::config::PeerGroupConfig::default());
    let mut shadowed = outside.clone();
    shadowed.neighbors[0].import_policy_chain = vec!["permit-all".into()];
    for next in [
        &customer("127.0.0.50"),
        &occupied,
        &changed,
        &unused,
        &shadowed,
    ] {
        let plan = daemon.plan(next).await;
        assert_eq!(plan.status, Status::Committable, "{plan:?}");
        assert!(plan.generation, "{plan:?}");
        assert!(plan.unsupported_sections.is_empty(), "{plan:?}");
    }
    for next in [&unused, &shadowed] {
        daemon.apply(next, "mix", async { true }).await.unwrap();
        assert_eq!(daemon.plan(next).await.status, Status::Noop);
        daemon.abort("mix").await.unwrap();
        assert_eq!(daemon.plan(&before).await.status, Status::Noop);
    }
    before.dynamic_neighbors.clear();
    daemon.commit(&before).await;
    occupied.dynamic_neighbors.clear();
    assert!(daemon.plan(&occupied).await.generation);
    let dynamic = outside.clone();
    outside.dynamic_neighbors.clear();
    let mut fib = outside.clone();
    fib.fib_tables
        .push(crate::test_support::basic_fib_table("edge", 1000));
    let mut restart = outside.clone();
    restart.global.listen_port = 1179;
    for next in [&dynamic, &fib, &restart] {
        let plan = daemon.plan(next).await;
        assert_eq!(plan.status, Status::Rejected, "{plan:?}");
        assert!(!plan.generation, "{plan:?}");
        let mixed = (plan.unsupported_sections.iter()).any(|s| s == "mixed transaction families");
        // One generation would take the others, but for the restart.
        assert_eq!(mixed, next == &dynamic, "{plan:?}");
    }
    assert!(
        daemon
            .plan(&restart)
            .await
            .restart_required_sections
            .iter()
            .any(|s| s == "[global]")
    );

    let mut explain = outside.clone();
    explain.policy.explain.enabled = !before.policy.explain.enabled;
    let mut retention = outside.clone();
    retention.policy.reject_retention.enabled = !before.policy.reject_retention.enabled;
    for next in [&outside, &explain, &retention] {
        let plan = daemon.plan(next).await;
        assert_eq!(plan.status, Status::Committable, "{plan:?}");
        assert!(!plan.generation, "{plan:?}");
        let trial = daemon
            .apply(next, "customer", async { true })
            .await
            .unwrap();
        assert_eq!(
            trial.status,
            proto::ConfigTransactionPlanStatus::Committable as i32
        );
        assert_eq!(trial.committed_sections, plan.supported_sections);
        assert_eq!(daemon.plan(next).await.status, Status::Noop);
        // The way back is the generation's, for a history rollback.
        assert!(daemon.plan(&before).await.generation);
        daemon.abort("customer").await.unwrap();
        assert_eq!(daemon.plan(&before).await.status, Status::Noop);
    }
    assert!(target_reaches(&daemon.rib_tx, &mut socket).await);
    daemon.stop();
}
