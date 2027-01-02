use super::*;

/// The prefixes of the next own-prefix list the RIB is told to originate.
fn originated(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> Option<Vec<String>> {
    while let Ok(update) = rib_rx.try_recv() {
        if let RibUpdate::ReplaceConfiguredRoutes { routes } = update {
            return Some(
                routes
                    .iter()
                    .map(|route| route.prefix.to_string())
                    .collect(),
            );
        }
    }
    None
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
    assert_eq!(originated(&mut rib_rx), None);

    for (config, expected) in [
        (&candidate, vec!["192.0.2.0/24", "2001:db8::/32"]),
        (&base, vec!["192.0.2.0/24"]),
    ] {
        stage(config).await;
        assert_eq!(originated(&mut rib_rx), None, "staged only");
        commit().await;
        assert_eq!(
            originated(&mut rib_rx),
            Some(expected.into_iter().map(String::from).collect())
        );
        // A commit that leaves the list alone is silent.
        stage(config).await;
        commit().await;
        assert_eq!(originated(&mut rib_rx), None);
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
        assert_eq!(originated(&mut rib_rx), expected);
    }
    task.abort();
    let _ = task.await;
}
