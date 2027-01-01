//! An owed Route Refresh belongs to the connection that accepted routes under
//! the old policy. A later one starts under the new policy and owes nothing.
use super::down_import_settle::reload;
use super::*;
use crate::peer_manager::generation::ReloadGenerationOutcome;
use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;

const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 77));

/// `address` as it runs now, and with `import` instead if that is given.
fn target(mgr: &PeerManager, address: IpAddr, import: Option<PolicyChain>) -> ResolvedPeerPolicy {
    let peer = &mgr.peers[&key(address)];
    ResolvedPeerPolicy {
        address,
        interface: None,
        vrf: None,
        import_policy: import.or_else(|| peer.import_policy.clone()),
        export_policy: peer.export_policy.clone(),
    }
}

/// `SOURCE` with `chain`, and with `more` after it. The chain `listed` reads
/// `members.list`.
fn write_config(dir: &std::path::Path, chain: &str, honor: bool, more: &str) -> std::path::PathBuf {
    let path = dir.join("rustbgpd.toml");
    let (rpol, data) = (dir.join("edge.rpol"), dir.join("members.list"));
    std::fs::write(
        &rpol,
        "dataset asn-set members\npolicy all { term any { accept } }\n\
         policy pref { term any { set local-pref 200 accept } }\n\
         policy listed { term yes { if route.origin-as in members { accept } } \
         term no { reject } }\n",
    )
    .unwrap();
    let toml = format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
honor_blackhole = {honor}
[global.telemetry]
log_format = "json"
[policy]
rpol_files = [{rpol:?}]
[policy.datasets.members]
path = {data:?}
[[neighbors]]
address = "{SOURCE}"
remote_asn = {SOURCE_ASN}
import_policy_chain = ["{chain}"]
{more}
"#
    );
    std::fs::write(&path, tier_authorized_uds_test_config(&toml)).unwrap();
    path
}

/// A manager that runs the configuration in `path`.
async fn running(path: &std::path::Path) -> (PeerManager, tokio::task::JoinHandle<()>) {
    let config = Config::load_with_diagnostics(path.to_str().unwrap()).unwrap();
    let source = PeerManager::peer_manager_config_from_resolved(
        config.resolved_neighbors().unwrap().pop().unwrap(),
        false,
    );
    let (mut mgr, _rib, task) = manager_with_rib_for(config);
    mgr.add_peer(source).await.unwrap();
    (mgr, task)
}

/// SIGHUP after SIGHUP, as long as the neighbor stayed connected, was undone
/// because of a neighbor that it didn't even change.
#[tokio::test]
async fn import_changed_while_down_does_not_block_reloads_after_reconnect() {
    for change in ["nothing", "chain", "honor_blackhole", "dataset"] {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("members.list");
        std::fs::write(&data, "64500\n").unwrap();
        let before = if change == "dataset" { "listed" } else { "all" };
        let path = write_config(dir.path(), before, false, "");
        let (mut mgr, task) = running(&path).await;
        // What the refusal for a connected neighbor tells the operator to do.
        mgr.disable_peer(key(SOURCE), None).await.unwrap();
        let (chain, honor) = match change {
            "chain" => ("pref", false),
            "honor_blackhole" => (before, true),
            _ => (before, false),
        };
        if change == "dataset" {
            std::fs::write(&data, "64500\n64999\n").unwrap();
        }
        write_config(dir.path(), chain, honor, "");
        let outcome = reload(&mut mgr, &path).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{change}: {outcome:?}"
        );
        // A dataset change settles its own work before it ends.
        assert_eq!(
            mgr.peers[&key(SOURCE)].pending_refresh,
            matches!(change, "chain" | "honor_blackhole"),
            "{change}"
        );
        mgr.enable_peer(key(SOURCE)).await.unwrap();
        // `graceful_open` has no Route Refresh capability.
        let (_remote, _) = establish_source_with(&mut mgr, graceful_open(SOURCE_ASN)).await;
        write_config(
            dir.path(),
            chain,
            honor,
            &format!("[[neighbors]]\naddress = \"{OTHER}\"\nremote_asn = 65077"),
        );
        let outcome = reload(&mut mgr, &path).await;
        assert!(
            matches!(&outcome, ReloadGenerationOutcome::Applied(r) if r.added == 1),
            "{change}: {outcome:?}"
        );
        assert!(!mgr.peers[&key(SOURCE)].pending_refresh, "{change}");
        task.abort();
    }
}

/// The session keeps track of changed chains only. New data in a set that the
/// chain reads has to be asked for as well.
#[tokio::test]
async fn new_data_under_the_same_policy_asks_a_connected_neighbor() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("members.list");
    std::fs::write(&data, "64500\n").unwrap();
    let path = write_config(dir.path(), "listed", false, "");
    let (mut mgr, task) = running(&path).await;
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    let (mut remote, _) = establish_source_with(&mut mgr, open).await;
    std::fs::write(&data, "64500\n64999\n").unwrap();
    let outcome = reload(&mut mgr, &path).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let mut buf = BytesMut::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !matches!(
            read_bgp_message(&mut remote, &mut buf).await,
            Message::RouteRefresh(_)
        ) {}
    })
    .await
    .expect("the neighbor is asked for its routes");
    task.abort();
}

/// Routes kept over a graceful restart were accepted under the old policy.
/// The reload itself withdraws them, and what the neighbor sends when it
/// returns goes through the new policy, so no refresh is needed for either.
#[tokio::test]
async fn routes_kept_over_a_restart_are_checked_without_a_refresh() {
    let mut fixture = retained_source().await;
    let mgr = &mut fixture.mgr;
    let _ = install_import_recording_peer_at(mgr, &key(OTHER), true, 0, None);
    let deny = target(mgr, SOURCE, Some(deny_policy_chain()));
    mgr.apply_resolved_policy_snapshot_classified(vec![deny], true)
        .await
        .unwrap();
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    assert!(mgr.peers[&key(SOURCE)].pending_refresh);

    let (mut remote, _) = establish_source_with(mgr, graceful_open(SOURCE_ASN)).await;
    send_bgp_message(&mut remote, &peer_update([198, 51, 100, 0], None)).await;
    let commands = mgr.peers[&key(SOURCE)].handle().commands_sender();
    tokio::time::timeout(Duration::from_secs(5), async {
        while PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
            .await
            .is_none_or(|state| state.import_policy_routes_denied == 0)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the new policy rejects the route");

    let targets = vec![
        target(mgr, SOURCE, None),
        target(mgr, OTHER, Some(deny_policy_chain())),
    ];
    mgr.apply_resolved_policy_snapshot_classified(targets, true)
        .await
        .unwrap();
    assert!(!mgr.peers[&key(SOURCE)].pending_refresh);
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 0);
    fixture.rib_task.abort();
}

/// The opposite: what is known about one change must not settle a later one
/// that reaches a live connection.
#[tokio::test]
async fn a_connection_from_before_the_change_still_owes_its_refresh() {
    let (mut mgr, _rib, task) = manager_with_rib();
    // Down for the first change, connected from then on.
    let (_, refreshes) = install_import_recording_peer_at(&mut mgr, &key(OTHER), true, 2, None);
    let changed = target(&mgr, OTHER, Some(deny_policy_chain()));
    mgr.apply_resolved_policy_snapshot_classified(vec![changed], true)
        .await
        .unwrap();
    assert!(mgr.peers[&key(OTHER)].pending_refresh);

    let changed = target(&mgr, OTHER, Some(PolicyChain::new(Vec::new())));
    mgr.apply_resolved_policy_snapshot_classified(vec![changed], true)
        .await
        .unwrap();
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    // As after a refresh that did not get through.
    mgr.peers.get_mut(&key(OTHER)).unwrap().pending_refresh = true;
    let same = target(&mgr, OTHER, None);
    mgr.apply_resolved_policy_snapshot_classified(vec![same], true)
        .await
        .unwrap();
    assert_eq!(refreshes.load(Ordering::SeqCst), 2);
    assert!(!mgr.peers[&key(OTHER)].pending_refresh);
    task.abort();
}

/// A connection that owes a refresh and can't be asked for it goes on owing it.
/// That stops neither a change to another neighbor nor the undoing of one.
#[tokio::test]
async fn an_owed_refresh_nobody_can_send_does_not_block_other_neighbors() {
    let (mut mgr, _rib, task) = manager_with_rib();
    let _ = install_import_recording_peer_at(&mut mgr, &key(SOURCE), false, 0, None);
    let _ = install_import_recording_peer_at(&mut mgr, &key(OTHER), true, 0, None);
    mgr.peers.get_mut(&key(SOURCE)).unwrap().pending_refresh = true;

    let targets = vec![
        target(&mgr, SOURCE, None),
        target(&mgr, OTHER, Some(deny_policy_chain())),
    ];
    mgr.apply_resolved_policy_snapshot_classified(targets, true)
        .await
        .unwrap();
    assert_eq!(
        mgr.peers[&key(OTHER)].import_policy,
        Some(deny_policy_chain())
    );
    assert!(mgr.peers[&key(SOURCE)].pending_refresh);

    let _ = install_import_recording_peer_at(&mut mgr, &key(REFUSING), false, 1, None);
    let targets = vec![
        target(&mgr, SOURCE, None),
        target(&mgr, REFUSING, Some(deny_policy_chain())),
    ];
    let failure = mgr
        .apply_resolved_policy_snapshot_classified(targets, true)
        .await
        .expect_err("the last neighbor refuses the change");
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "{}",
        failure.message
    );
    assert!(mgr.peers[&key(SOURCE)].pending_refresh);

    // Its own import policy can't change, as before.
    let changed = target(&mgr, SOURCE, Some(deny_policy_chain()));
    let failure = mgr
        .apply_resolved_policy_snapshot_classified(vec![changed], true)
        .await
        .expect_err("a live neighbor without Route Refresh");
    assert_eq!(
        failure.code,
        RuntimeConfigPolicyFailureCode::PreflightRejected
    );
    task.abort();
}

/// The session takes the new policy while it is down and is connected when
/// the reload asks next. Its routes all came after the policy.
#[tokio::test]
async fn a_connection_that_comes_up_during_the_change_owes_nothing() {
    use rustbgpd_transport::PeerCommand;
    let (mut mgr, _rib, task) = manager_with_rib();
    let (commands, mut received) = mpsc::channel(8);
    let session = tokio::spawn(async move {
        let mut up = false;
        while let Some(command) = received.recv().await {
            match command {
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    assert!(!std::mem::replace(&mut up, true), "one change");
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(SOURCE, SessionState::Idle);
                    if up {
                        state.fsm_state = SessionState::Established;
                        state.negotiated_session = Some(test_negotiated_session(false));
                    }
                    let _ = reply.send(state);
                }
                // As the session answers for a connection that started under
                // the chain; `a_new_established_epoch_clears_an_unbound_claim`.
                PeerCommand::SendRouteRefresh {
                    only_if_owed,
                    reply,
                    ..
                } => {
                    let _ = reply.send(if only_if_owed {
                        Ok(rustbgpd_transport::RefreshAnswer::NothingToSend)
                    } else {
                        Err(rustbgpd_transport::PeerCommandError::RouteRefreshUnsupported)
                    });
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut mgr,
        SOURCE,
        PeerHandle::from_parts(commands, session),
        false,
    );
    let changed = target(&mgr, SOURCE, Some(deny_policy_chain()));
    let (log, _guard) = crate::test_support::capture_json_log();
    mgr.apply_resolved_policy_snapshot_classified(vec![changed], true)
        .await
        .unwrap();
    let source = &mgr.peers[&key(SOURCE)];
    assert_eq!(source.import_policy, Some(deny_policy_chain()));
    assert!(!source.pending_refresh);
    let rows = crate::test_support::json_log_rows(&log);
    let logged = |message: &str| rows.iter().any(|row| row["fields"]["message"] == message);
    assert!(logged("checked for an owed import policy refresh"));
    assert!(!logged("soft reset in requested"));
    task.abort();
}

/// A connection that started under the trial policy owes nothing for it, but
/// does for the policy that an abort restores: its session is reset, once, after
/// it took that one.
#[tokio::test]
async fn fresh_connection_under_trial_still_needs_reset_on_restore() {
    let (mut mgr, _rib, task) = manager_with_rib();
    let prior = PolicyChain::new(Vec::new());
    let (installed, _, resets) =
        install_reset_recording_peer_at(&mut mgr, &key(SOURCE), false, 2, Some(prior.clone()));
    let trial = target(&mgr, SOURCE, Some(deny_policy_chain()));
    let priors = mgr
        .apply_policy_impact_snapshot(vec![trial], vec![])
        .await
        .unwrap();
    assert!(mgr.peers[&key(SOURCE)].pending_refresh);
    session_drained(&mgr, SOURCE).await;
    let restored = mgr
        .restore_policy_impact_snapshot(priors, vec![])
        .await
        .unwrap();
    session_drained(&mgr, SOURCE).await;
    assert_eq!(restored.reset_sessions, vec![key(SOURCE)]);
    assert_eq!(
        *installed.lock().unwrap(),
        vec![Some(deny_policy_chain()), Some(prior)]
    );
    assert_eq!(*resets.lock().unwrap(), vec![2]);
    let same = target(&mgr, SOURCE, None);
    mgr.apply_resolved_policy_snapshot_classified(vec![same], true)
        .await
        .unwrap();
    session_drained(&mgr, SOURCE).await;
    assert_eq!(*resets.lock().unwrap(), vec![2]);
    task.abort();
}
