//! A session publishes its end before the manager handles `BackToIdle`.
use super::*;
use crate::peer_manager::tests::collision::{read_bgp_message, send_bgp_message};
use bytes::BytesMut;

async fn source(mgr: &mut PeerManager, range_only: bool) -> (TcpStream, PeerId) {
    let mut initial = load_test_config(CONFIG);
    let asn = if range_only {
        initial.dynamic_neighbors[0].remote_asn = initial.global.asn;
        initial
            .peer_groups
            .get_mut("ix-members")
            .unwrap()
            .import_policy_chain
            .clear();
        initial.global.ebgp_requires_policy = Some(true);
        initial.global.asn
    } else {
        MEMBER_ASN
    };
    mgr.replace_current_config(initial);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let mut client = accept(mgr).await;
    let mut open = restarting_open(asn);
    // Keep the route past the two-minute settlement deadline.
    for capability in &mut open.capabilities {
        if let Capability::GracefulRestart { restart_time, .. } = capability {
            *restart_time = 300;
        }
    }
    open.capabilities.push(Capability::RouteRefresh);
    establish_with_open(mgr, &mut client, MEMBER, open).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    announce_burst(&mut client, 1, 1).await;
    until_retention(&mgr.rib_tx, peer, |n, _| n == 1).await;
    (client, peer)
}

fn apply_target() -> DynamicRangeTarget {
    DynamicRangeTarget {
        addr: MEMBER,
        prefix_len: 32,
        peer_group: "ix-members".into(),
    }
}

#[tokio::test]
async fn pre_stage_restart_candidate_cannot_take_over_after_apply() {
    for idle in [false, true] {
        let (mut mgr, _, rib) = manager_with_rib();
        let (old, peer) = source(&mut mgr, false).await;
        let primary = mgr.peers[&key(MEMBER)].session_id();
        let mut new = accept_at(&mut mgr, MEMBER).await;
        let candidate = mgr.peers[&key(MEMBER)]
            .pending_inbound
            .as_ref()
            .unwrap()
            .session_id;
        assert!(matches!(
            read_bgp_message(&mut new, &mut BytesMut::new()).await,
            Message::Open(_)
        ));
        let previous = mgr.replace_current_config(load_test_config(&tightened()));
        mgr.claim_retained_dynamic_imports(&previous, true, &[]);
        mgr.config_snapshot_staged = true;
        let (reply, applied) = oneshot::channel();
        let _ = Box::pin(
            mgr.dispatch_command(PeerManagerCommand::ApplyPolicyImpactSnapshot {
                static_targets: vec![],
                dynamic_ranges: vec![apply_target()],
                reply,
            }),
        )
        .await;
        applied.await.unwrap().unwrap();
        assert!(
            mgr.peers[&key(MEMBER)]
                .handle()
                .capture_import_retention_claim()
        );
        send_bgp_message(&mut new, &Message::Open(restarting_open(MEMBER_ASN))).await;
        let notice = mgr.session_notify_rx.recv().await.unwrap();
        assert!(
            matches!(&notice, SessionNotification::OpenReceived { session_id, .. } if *session_id == candidate)
        );
        if idle {
            drop(old);
            until_retention(&mgr.rib_tx, peer, |_, r| r.stale_routes == 1).await;
            assert!(
                mgr.peers[&key(MEMBER)]
                    .handle()
                    .capture_import_retention_purge()
            );
        }
        mgr.handle_session_notification_round(notice, 0).await;
        assert!(
            !super::super::established_takeover::read_to_close(&mut new)
                .await
                .iter()
                .any(|msg| matches!(msg, Message::Keepalive))
        );
        if idle {
            wait_until_member_leaves(&mut mgr).await;
            let (reply, committed) = oneshot::channel();
            let _ = Box::pin(
                mgr.dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }),
            )
            .await;
            committed.await.unwrap().unwrap();
            assert_eq!(loc_rib_count(&mgr.rib_tx).await, 0);
        } else {
            assert_eq!(mgr.peers[&key(MEMBER)].session_id(), primary);
            assert!(mgr.peers[&key(MEMBER)].handle().is_established());
        }
        rib.abort();
    }
}

#[tokio::test]
async fn transaction_commit_orders_a_bound_purge_before_back_to_idle() {
    queued_commit(false, false).await;
    queued_commit(false, true).await;
}

#[tokio::test]
async fn range_only_commit_orders_the_ended_registration_before_back_to_idle() {
    queued_commit(true, false).await;
}

async fn queued_commit(range_only: bool, lose_reply: bool) {
    let (mut mgr, real, rib) = manager_with_rib();
    // Install before accept: the session keeps its own sender.
    let mut held = hold_rib(&mut mgr);
    let (seen, mut ends) = mpsc::unbounded_channel();
    let dest = real.clone();
    let relay = tokio::spawn(async move {
        while let Some(update) = held.recv().await {
            if let RibUpdate::EndRetainedThrough { peer, through, .. } = &update {
                seen.send((*peer, *through)).unwrap();
                if lose_reply {
                    continue;
                }
            }
            dest.send(update).await.unwrap();
        }
    });
    let (client, peer) = source(&mut mgr, range_only).await;
    let primary = mgr.peers[&key(MEMBER)].session_id();
    let candidate = if range_only {
        let mut next = mgr.current_config.clone();
        next.dynamic_neighbors[0].remote_asn = 0;
        next
    } else {
        load_test_config(&tightened())
    };
    // Hold only the notification lane. The session and the real RIB keep
    // running, so the commit has to resolve the actual ended registration.
    let (_guard, replacement) =
        rustbgpd_transport::session_notification_channel(mgr.metrics.clone());
    let mut notices = std::mem::replace(&mut mgr.session_notify_rx, replacement);
    let (tx, rx) = mpsc::channel(2);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let (reply, staged) = oneshot::channel();
    internal
        .send(InternalCommand::StageTransactionConfig {
            candidate: Box::new(candidate),
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    staged.await.unwrap().unwrap();
    if !range_only {
        let (reply, applied) = oneshot::channel();
        tx.send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: vec![],
            dynamic_ranges: vec![apply_target()],
            reply,
        })
        .await
        .unwrap();
        applied.await.unwrap().unwrap();
    }
    drop(client);
    assert!(
        matches!(notices.recv().await, Some(SessionNotification::BackToIdle { session_id, .. }) if session_id == primary)
    );
    until_retention(&real, peer, |_, r| r.stale_routes == 1).await;
    let (reply, committed) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
        .await
        .unwrap();
    let result = committed.await.unwrap();
    assert_eq!(
        ends.try_recv(),
        Ok((peer, primary)),
        "commit returned {result:?} without an ordered end"
    );
    assert_eq!(
        result,
        if lose_reply {
            Err(rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode::SessionApplyRejected)
        } else {
            Ok(())
        }
    );
    assert_eq!(loc_rib_count(&real).await, usize::from(lose_reply));
    actor.abort();
    relay.abort();
    rib.abort();
}

#[tokio::test]
async fn an_undrained_session_uses_the_shared_retention_deadline() {
    let (mut mgr, real, rib) = manager_with_rib();
    let (client, peer) = source(&mut mgr, false).await;
    mgr.config_snapshot_staged = true;
    reload(&mut mgr, load_test_config(&tightened())).await;
    let owner = &mgr.peers[&key(MEMBER)];
    let id = owner.session_id();
    let commands = owner.handle().commands_sender();
    drop(client);
    let idle = mgr.session_notify_rx.recv().await.unwrap();
    assert!(
        matches!(&idle, SessionNotification::BackToIdle { session_id, .. } if *session_id == id)
    );
    until_retention(&real, peer, |_, r| r.stale_routes == 1).await;
    // A reserved mailbox cannot accept the command. There is no RIB
    // request to time out; the owner wait itself must be bounded.
    let held = commands
        .reserve_many(commands.max_capacity())
        .await
        .unwrap();
    tokio::time::pause();
    let (reply, committed) = oneshot::channel();
    let mut commit =
        Box::pin(mgr.dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }));
    assert!(futures::poll!(&mut commit).is_pending());
    let deadline = crate::peer_manager::RIB_BATCH_REPLY_TIMEOUT;
    let started = tokio::time::Instant::now();
    let _ = tokio::time::timeout(deadline + Duration::from_secs(1), commit)
        .await
        .expect("session admission must not outlive the shared deadline");
    assert!(started.elapsed() >= deadline);
    assert_eq!(committed.await.unwrap(), Err(rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode::SessionApplyRejected));
    assert_eq!(mgr.retention.outstanding_imports[&key(MEMBER)], (peer, id));
    drop(held);
    mgr.handle_session_notification(idle).await;
    mgr.discard_pending_import_retention();
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(retention(&real, peer).await.stale_routes, 1);
    mgr.commit_import_retention().await.unwrap();
    assert_eq!(loc_rib_count(&real).await, 0);
    rib.abort();
}
