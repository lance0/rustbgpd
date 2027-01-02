use std::collections::BTreeSet;

use super::*;
use crate::peer_manager::generation::GenerationTransaction;

/// The own prefixes that the RIB has after the messages it got, sorted, or
/// `None` if there was no message about them.
fn originated(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
    held: &mut BTreeSet<String>,
) -> Option<Vec<String>> {
    let mut told = false;
    while let Ok(update) = rib_rx.try_recv() {
        if let RibUpdate::UpdateConfiguredRoutes { routes, withdrawn } = update {
            told = true;
            assert!(routes.len() + withdrawn.len() <= rustbgpd_rib::CONFIGURED_ROUTES_PAGE);
            held.extend(routes.iter().map(|route| route.prefix.to_string()));
            for prefix in withdrawn {
                assert!(held.remove(&prefix.to_string()));
            }
        }
    }
    told.then(|| held.iter().cloned().collect())
}

fn listing(base: &Config, prefixes: &[&str]) -> Config {
    let mut config = base.clone();
    config.networks = vec![crate::config::NetworkConfig {
        prefixes: prefixes.iter().map(ToString::to_string).collect(),
        communities: Vec::new(),
        local_pref: None,
        med: None,
        next_hop: None,
    }];
    config
}

/// A stage tells the RIB nothing. The commit, the commit that undoes it and a
/// reload each send the list that then holds, once.
#[tokio::test]
async fn networks_follow_commit_undo_and_reload_but_not_a_stage() {
    let (tx, rx) = mpsc::channel(8);
    let (internal_tx, internal_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let base = listing(&make_dynamic_manager_config(), &["192.0.2.0/24"]);
    let candidate = listing(&base, &["192.0.2.0/24", "2001:db8::/32"]);
    let mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        base.clone(),
    );
    let task = tokio::spawn(mgr.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;

    let mut held = BTreeSet::from(["192.0.2.0/24".to_string()]);
    let stage = async |config: &Config| {
        let (reply, done) = oneshot::channel();
        internal_tx
            .send(InternalCommand::StageTransactionConfig {
                candidate: Box::new(config.clone()),
                scope: TransactionConfigScope::Full,
                reply,
            })
            .await
            .unwrap();
        done.await.unwrap().unwrap()
    };
    let commit = async || {
        let (reply, done) = oneshot::channel();
        tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
            .await
            .unwrap();
        done.await.unwrap().unwrap();
    };

    // A transaction that fails after staging restores the running list.
    let rollback = stage(&candidate).await;
    let (reply, done) = oneshot::channel();
    internal_tx
        .send(InternalCommand::RestoreTransactionConfig { rollback, reply })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
    assert_eq!(originated(&mut rib_rx, &mut held), None);

    for (config, expected) in [
        (&candidate, vec!["192.0.2.0/24", "2001:db8::/32"]),
        (&base, vec!["192.0.2.0/24"]),
    ] {
        stage(config).await;
        assert_eq!(originated(&mut rib_rx, &mut held), None, "staged only");
        commit().await;
        assert_eq!(
            originated(&mut rib_rx, &mut held),
            Some(expected.into_iter().map(String::from).collect())
        );
        // A commit that leaves the list alone is silent.
        stage(config).await;
        commit().await;
        assert_eq!(originated(&mut rib_rx, &mut held), None);
    }

    let mut reload = base.clone();
    reload.networks.clear();
    for expected in [Some(Vec::new()), None] {
        let (ack, done) = oneshot::channel();
        internal_tx
            .send(InternalCommand::ReplaceConfigSnapshot {
                config: Box::new(reload.clone()),
                deletions: Vec::new(),
                ack: Some(ack),
            })
            .await
            .unwrap();
        done.await.unwrap().unwrap();
        assert_eq!(originated(&mut rib_rx, &mut held), expected);
    }
    task.abort();
    let _ = task.await;
}

/// A transaction that adds a neighbor and the prefix for it is one generation.
/// The RIB gets the list once, after the config file is published, and the
/// earlier one once when the transaction is undone. A generation whose file
/// fails sends nothing. Neither does the one of a reload, whose snapshot step
/// follows.
#[tokio::test]
async fn networks_follow_a_generation_once_its_file_is_published() {
    let (_tx, rx) = mpsc::channel(8);
    let (internal_tx, internal_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let base = listing(&make_dynamic_manager_config(), &["192.0.2.0/24"]);
    let mut candidate = listing(&base, &["192.0.2.0/24", "2001:db8::/32"]);
    let neighbor = "address = '127.0.0.77'\nremote_asn = 65077";
    (candidate.neighbors).push(toml::from_str(neighbor).unwrap());
    let mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        base.clone(),
    );
    let task = tokio::spawn(mgr.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;
    let mut held = BTreeSet::from(["192.0.2.0/24".to_string()]);
    let before = vec!["192.0.2.0/24".to_string()];
    let after = vec!["192.0.2.0/24".to_string(), "2001:db8::/32".to_string()];

    for (config, undo, answer, expected) in [
        (&candidate, false, Err("no space left"), None),
        (&candidate, false, Ok(()), Some(after.clone())),
        (&base, true, Ok(()), Some(before)),
    ] {
        let (transaction, publication) = GenerationTransaction::new(undo);
        let (reply, outcome) = oneshot::channel();
        internal_tx
            .send(InternalCommand::ApplyTransactionGeneration {
                candidate: Box::new(config.clone()),
                transaction,
                reply,
            })
            .await
            .unwrap();
        publication.ready.await.unwrap();
        assert_eq!(originated(&mut rib_rx, &mut held), None, "before the file");
        let refused = answer.is_err();
        let answer = answer.map_err(String::from);
        publication.published.send(answer).unwrap();
        let outcome = outcome.await.unwrap();
        let wanted = if refused {
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_))
        } else {
            matches!(outcome, ReloadGenerationOutcome::Applied(_))
        };
        assert!(wanted, "{outcome:?}");
        assert_eq!(originated(&mut rib_rx, &mut held), expected);
    }

    let (reply, outcome) = oneshot::channel();
    internal_tx
        .send(InternalCommand::ApplyReloadGeneration {
            operation_id: None,
            actions: crate::config::plan_transaction_peer_actions(&base, &candidate, false)
                .unwrap(),
            candidate: Box::new(candidate.clone()),
            datasets: crate::config::PreparedDatasetGeneration::default(),
            reply,
        })
        .await
        .unwrap();
    let outcome = outcome.await.unwrap();
    assert!(matches!(outcome, ReloadGenerationOutcome::Applied(_)));
    assert_eq!(originated(&mut rib_rx, &mut held), None);
    reload(&internal_tx, candidate).await;
    assert_eq!(originated(&mut rib_rx, &mut held), Some(after));
    task.abort();
    let _ = task.await;
}

async fn reload(internal_tx: &mpsc::Sender<InternalCommand>, config: Config) {
    let (ack, done) = oneshot::channel();
    internal_tx
        .send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(config),
            deletions: Vec::new(),
            ack: Some(ack),
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap();
}

async fn stage(
    internal_tx: &mpsc::Sender<InternalCommand>,
    config: Config,
    scope: TransactionConfigScope,
) -> TransactionConfigRollbackToken {
    let (reply, done) = oneshot::channel();
    internal_tx
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(config),
            scope,
            reply,
        })
        .await
        .unwrap();
    done.await.unwrap().unwrap()
}

/// Random stages, undos, commits and reloads: the RIB always has the list of
/// the last commit, also while a stage is open, and is told only of changes.
#[tokio::test]
async fn network_histories_leave_the_rib_with_the_committed_list() {
    const LISTS: [&[&str]; 5] = [
        &[],
        &["192.0.2.0/24"],
        &["198.51.100.0/24"],
        &["192.0.2.0/24", "2001:db8::/32"],
        &["2001:db8::/32", "192.0.2.0/24"],
    ];
    for seed in 1..=40_u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % n).unwrap()
        };
        let (tx, rx) = mpsc::channel(8);
        let (internal_tx, internal_rx) = mpsc::channel(8);
        let (rib_tx, mut rib_rx) = mpsc::channel(64);
        let base = make_dynamic_manager_config();
        let sorted = |list: usize| -> Vec<String> {
            let list: BTreeSet<_> = LISTS[list].iter().map(ToString::to_string).collect();
            list.into_iter().collect()
        };
        let config = |list: usize| match LISTS[list] {
            [] => base.clone(),
            prefixes => listing(&base, prefixes),
        };
        let mut committed = below(5);
        let mut held: BTreeSet<_> = sorted(committed).into_iter().collect();
        let mgr = PeerManager::new_with_config(
            rx,
            internal_rx,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            None,
            None,
            BgpMetrics::new(),
            rib_tx,
            None,
            None,
            config(committed),
        );
        let task = tokio::spawn(mgr.run());
        acknowledge_initial_dampening_owners(&mut rib_rx).await;
        for step in 0..30 {
            let next = below(5);
            let before = committed;
            let kind = below(5);
            if kind == 0 {
                reload(&internal_tx, config(next)).await;
                committed = next;
            } else {
                let scope = match kind {
                    1 => TransactionConfigScope::FibTablesOnly,
                    2 => TransactionConfigScope::FullRestore,
                    _ => TransactionConfigScope::Full,
                };
                let rollback = stage(&internal_tx, config(next), scope).await;
                assert_eq!(
                    originated(&mut rib_rx, &mut held),
                    None,
                    "seed {seed} step {step}"
                );
                if below(3) == 0 {
                    let (reply, done) = oneshot::channel();
                    internal_tx
                        .send(InternalCommand::RestoreTransactionConfig { rollback, reply })
                        .await
                        .unwrap();
                    done.await.unwrap().unwrap();
                } else {
                    let (reply, done) = oneshot::channel();
                    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
                        .await
                        .unwrap();
                    done.await.unwrap().unwrap();
                    if kind != 1 {
                        committed = next;
                    }
                }
            }
            let expected = (sorted(before) != sorted(committed)).then(|| sorted(committed));
            assert_eq!(
                originated(&mut rib_rx, &mut held),
                expected,
                "seed {seed} step {step} kind {kind}"
            );
            assert_eq!(originated(&mut rib_rx, &mut held), None, "told once");
        }
        task.abort();
        let _ = task.await;
    }
}
