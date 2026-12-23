//! The installed and candidate chains share a dataset handle. Only the
//! prepared generation knows whether its contents will actually change.
use super::*;
use crate::peer_manager::generation::CompensatedGeneration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Import,
    Unchanged,
    ExportOnly,
    Reconnect,
    Rollback,
    LostReply,
    QueuedIdle,
}

#[tokio::test]
async fn dataset_only_generation_withdraws_retained_imports() {
    generation(Case::Import).await;
}

#[tokio::test]
async fn unchanged_data_and_export_only_references_leave_deadlines_intact() {
    generation(Case::Unchanged).await;
    generation(Case::ExportOnly).await;
}

#[tokio::test]
async fn dataset_generation_keeps_a_reconnecting_suppliers_new_route() {
    generation(Case::Reconnect).await;
}

#[tokio::test]
async fn rolled_back_dataset_generation_preserves_routes_and_deadlines() {
    generation(Case::Rollback).await;
}

#[tokio::test]
async fn committed_dataset_without_withdrawal_confirmation_is_ambiguous() {
    generation(Case::LostReply).await;
}

#[tokio::test]
async fn queued_idle_dataset_refusal_changes_nothing_and_retries_after_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let (mut mgr, real, rib) = manager_with_rib();
    let (peer, candidate, datasets) = prepare(Case::QueuedIdle, dir.path(), &mut mgr).await;
    let before = retention(&real, peer).await;
    let live = Arc::clone(
        mgr.current_config
            .policy
            .dataset_bindings
            .get("members")
            .unwrap(),
    );
    let old = live.pin();
    let outcome = Box::pin(mgr.apply_reload_generation(candidate, vec![], datasets)).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::RejectedNoEffect(reason)
        if reason.contains("retains 1 stale routes")),
        "{outcome:?}"
    );
    assert_eq!(live.pin().generation, old.generation);
    let after = retention(&real, peer).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, before.next_deadline);
    wait_until_member_leaves(&mut mgr).await;
    let path = dir.path().join("rustbgpd.toml");
    let (candidate, datasets) = staged(&mgr.current_config, path.to_str().unwrap());
    let outcome = Box::pin(mgr.apply_reload_generation(candidate, vec![], datasets)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_ne!(live.pin().data, old.data);
    assert_eq!(loc_rib_count(&real).await, 0);
    rib.abort();
}

async fn prepare(
    case: Case,
    dir: &std::path::Path,
    mgr: &mut PeerManager,
) -> (PeerId, Config, PreparedDatasetGeneration) {
    let path = dir.join("rustbgpd.toml");
    let data = dir.join("members.list");
    std::fs::write(&data, format!("{MEMBER_ASN}\n")).unwrap();
    std::fs::write(
        dir.join("members.rpol"),
        "dataset asn-set members\npolicy permitted { term origin { if route.origin-as in members { accept } } term other { reject } }",
    ).unwrap();
    let attachment = if case == Case::ExportOnly {
        "export_policy_chain = [\"permitted\"]"
    } else {
        "import_policy_chain = [\"permitted\"]"
    };
    let mut text = CONFIG.replace("import_policy_chain = [\"filter\"]", attachment);
    text.push_str("\n[policy]\nrpol_files = [\"members.rpol\"]\n[policy.datasets.members]\npath = \"members.list\"\n");
    if case == Case::Rollback {
        text.push_str(
            "\n[[neighbors]]\naddress = \"192.0.2.8\"\nremote_asn = 65008\nmax_prefixes = 100\n",
        );
    }
    let text = tier_authorized_uds_test_config(&text);
    std::fs::write(&path, &text).unwrap();
    let path = path.to_str().unwrap();
    mgr.replace_current_config(Config::load_with_diagnostics(path).unwrap());
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let peer = if case == Case::QueuedIdle {
        let mut client = accept(mgr).await;
        establish_restarting(mgr, &mut client).await;
        let peer = mgr.rib_peer_of(&key(MEMBER));
        announce_burst(&mut client, 1, 1).await;
        until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;
        drop(client);
        until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
        peer
    } else {
        keep(mgr, MEMBER, 1).await
    };
    if case == Case::Rollback {
        let addr = "192.0.2.8".parse().unwrap();
        mgr.add_peer(make_config(addr, 65008), false).await.unwrap();
        mgr.inject_hot_update_refusals.insert(key(addr));
        std::fs::write(
            path,
            text.replace("max_prefixes = 100", "max_prefixes = 200"),
        )
        .unwrap();
    }
    if case != Case::Unchanged {
        std::fs::write(data, "64500\n").unwrap();
    }
    let (candidate, datasets) = staged(&mgr.current_config, path);
    assert_eq!(datasets.changed_names().is_empty(), case == Case::Unchanged);
    (peer, candidate, datasets)
}

fn staged(prior: &Config, path: &str) -> (Config, PreparedDatasetGeneration) {
    let bindings = &prior.policy.dataset_bindings;
    let mut candidate = Config::load_with_diagnostics_and_staged_datasets(path, bindings).unwrap();
    let staged = candidate.prepare_staged_datasets(bindings);
    let datasets = staged.prepare_generation(prior, &candidate).unwrap();
    (candidate, datasets)
}

async fn generation(case: Case) {
    let dir = tempfile::tempdir().unwrap();
    let (mut mgr, real, rib) = manager_with_rib();
    let (peer, candidate, datasets) = prepare(case, dir.path(), &mut mgr).await;
    let before = retention(&real, peer).await;
    assert!(before.next_deadline.is_some());
    let live = Arc::clone(
        mgr.current_config
            .policy
            .dataset_bindings
            .get("members")
            .unwrap(),
    );
    let old = live.pin();
    let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
    assert_eq!(actions.len(), usize::from(case == Case::Rollback));
    let mut held = hold_rib(&mut mgr);
    let (_tx, rx) = mpsc::channel(1);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let (reply, mut answer) = oneshot::channel();
    internal
        .send(InternalCommand::ApplyReloadGeneration {
            operation_id: None,
            candidate: Box::new(candidate),
            actions,
            datasets,
            reply,
        })
        .await
        .unwrap();
    let (outcome, ends) = forward_until_reply(case, peer, &real, &mut held, &mut answer).await;
    if case == Case::Rollback {
        assert!(
            matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) if error.contains("injected hot update refusal")),
            "{outcome:?}"
        );
        assert_eq!(live.pin().data, old.data);
    } else if case == Case::LostReply {
        assert!(
            matches!(&outcome, ReloadGenerationOutcome::CompensationAmbiguous(error) if error.contains("dropped retained-route end reply")),
            "{outcome:?}"
        );
        assert_ne!(live.pin().data, old.data);
    } else {
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        assert_eq!(live.pin().data == old.data, case == Case::Unchanged);
    }
    let after = retention(&real, peer).await;
    if matches!(case, Case::Import | Case::Reconnect) {
        assert_eq!(after.stale_routes, 0);
        assert_eq!(
            loc_rib_count(&real).await,
            usize::from(case == Case::Reconnect)
        );
        assert_eq!(ends, 1);
    } else {
        assert_eq!(ends, usize::from(case == Case::LostReply));
        assert_eq!(after.stale_routes, 1);
        assert_eq!(after.next_deadline, before.next_deadline);
        assert_eq!(loc_rib_count(&real).await, 1);
    }
    actor.abort();
    rib.abort();
}

async fn forward_until_reply(
    case: Case,
    peer: PeerId,
    real: &mpsc::Sender<RibUpdate>,
    held: &mut mpsc::Receiver<RibUpdate>,
    answer: &mut oneshot::Receiver<ReloadGenerationOutcome>,
) -> (ReloadGenerationOutcome, usize) {
    let mut ends = 0;
    let (outbound, _receiver) = mpsc::channel(16);
    loop {
        let update = tokio::select! {
            result = &mut *answer => return (result.unwrap(), ends),
            update = held.recv() => update.unwrap(),
        };
        if let RibUpdate::EndRetainedThrough { through, .. } = &update {
            ends += 1;
            if case == Case::LostReply {
                continue;
            }
            assert!(matches!(case, Case::Import | Case::Reconnect), "{case:?}");
            if case == Case::Reconnect {
                // Register and send a distinct row before the RIB handles
                // the manager's ordered end. No End-of-RIB.
                let successor = through + 1;
                send_all(
                    real,
                    session(
                        peer,
                        successor,
                        MEMBER_ASN,
                        false,
                        true,
                        false,
                        outbound.clone(),
                    ),
                )
                .await;
                real.send(announce(peer, successor, [7])).await.unwrap();
                assert_eq!(loc_rib_count(real).await, 2);
                assert_eq!(retention(real, peer).await.stale_routes, 1);
            }
        }
        real.send(update).await.unwrap();
    }
}
