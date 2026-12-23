use super::*;
use crate::peer_manager::TransactionConfigScope::{Full, FullRestore};
use rustbgpd_api::peer_types::ConfiguredOwnerPublicationOperation as Publication;

fn limit(bound: u32, action: &str) -> Config {
    config_with(&port_stanza(
        "swp1",
        &format!("max_prefixes = {bound}\nmax_prefix_action = \"{action}\"\n"),
    ))
}

async fn commit_stage(h: &mut Harness) {
    let (reply, committed) = oneshot::channel();
    let _ = Box::pin(
        h.mgr
            .dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }),
    )
    .await;
    committed.await.unwrap().unwrap();
    h.reconcile().await;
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

async fn revert(old: Config, earlier: bool, lose_binding: bool) -> bool {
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
    commit_stage(&mut h).await;
    Box::pin(h.mgr.finish_limit_trial(trial, true)).await;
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
    h.mgr.peers[&key].enabled
}

#[tokio::test]
async fn expired_limit_releases_only_the_candidate_incident() {
    for lose_binding in [false, true] {
        for old in [limit(100, "shutdown"), limit(1, "warning")] {
            assert!(Box::pin(revert(old, false, lose_binding)).await);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn earlier_incident_keeps_its_countdown() {
    let old = config_with(&port_stanza(
        "swp1",
        "max_prefixes = 100\nmax_prefix_restart_seconds = 60\n",
    ));
    for lose_binding in [false, true] {
        assert!(!Box::pin(revert(old.clone(), true, lose_binding)).await);
    }
}
