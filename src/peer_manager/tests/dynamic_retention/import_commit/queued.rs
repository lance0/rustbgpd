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

#[tokio::test]
async fn range_only_sighup_settles_a_queued_end_but_leaves_a_live_session_alone() {
    for ended in [true, false] {
        let (mut mgr, real, rib) = manager_with_rib();
        let (client, peer) = source(&mut mgr, true).await;
        let primary = mgr.peers[&key(MEMBER)].session_id();
        let mut desired = mgr.current_config.clone();
        desired.dynamic_neighbors[0].remote_asn = 0;
        let roster = mgr.import_roster();
        let (forward, replacement) =
            rustbgpd_transport::session_notification_channel(mgr.metrics.clone());
        let mut notices = std::mem::replace(&mut mgr.session_notify_rx, replacement);
        let mut client = Some(client);
        if ended {
            drop(client.take());
            until_retention(&real, peer, |_, r| {
                r.stale_routes == 1 && notices.ready_count() > 0
            })
            .await;
        }
        let (_tx, rx) = mpsc::channel(1);
        let (internal, internal_rx) = mpsc::channel(1);
        mgr.rx = rx;
        mgr.internal_rx = Some(internal_rx);
        let actor = tokio::spawn(mgr.run());
        let (ack, applied) = oneshot::channel();
        internal
            .send(InternalCommand::ReplaceConfigSnapshot {
                config: Box::new(desired),
                deletions: vec![],
                ack: Some(ack),
            })
            .await
            .unwrap();
        applied.await.unwrap().unwrap();
        assert_eq!(loc_rib_count(&real).await, usize::from(!ended));
        assert_eq!(retention(&real, peer).await.stale_routes, 0);
        assert_eq!(roster.load().peers().len(), 1);
        if !ended {
            drop(client);
            until_retention(&real, peer, |_, r| r.stale_routes == 1).await;
        }
        let idle = notices.recv().await.unwrap();
        assert!(matches!(
            &idle, SessionNotification::BackToIdle { session_id, .. } if *session_id == primary
        ));
        forward.send(idle).unwrap();
        until_retention(&real, peer, |_, _| roster.load().peers().is_empty()).await;
        assert_eq!(
            retention(&real, peer).await.stale_routes,
            usize::from(!ended)
        );
        assert_eq!(loc_rib_count(&real).await, usize::from(!ended));
        actor.abort();
        rib.abort();
    }
}

#[tokio::test]
async fn honor_waits_for_the_queued_supplier_even_when_open_learned_the_local_asn() {
    for local in [true, false] {
        for graceful in [true, false] {
            Box::pin(queued_honor(local, graceful)).await;
        }
    }
}

async fn honor_step(
    mgr: &mut PeerManager,
    graceful: bool,
) -> Result<(), rustbgpd_api::peer_types::HonorKnobPartial> {
    let (reply, result) = oneshot::channel();
    let command = if graceful {
        PeerManagerCommand::SetHonorGracefulShutdown {
            enabled: true,
            reply,
        }
    } else {
        PeerManagerCommand::SetHonorBlackhole {
            enabled: true,
            reply,
        }
    };
    let _ = Box::pin(mgr.dispatch_command(command)).await;
    result.await.unwrap()
}

async fn queued_honor(local: bool, graceful: bool) {
    let (mut mgr, real, rib) = manager_with_rib();
    let mut config = load_test_config(CONFIG);
    config.global.honor_blackhole = false;
    config.global.honor_graceful_shutdown = false;
    let asn = if local { config.global.asn } else { MEMBER_ASN };
    mgr.replace_current_config(config);
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&mgr.current_config);
    let (relay, mut ends) = relay_ends(&mut mgr, true);
    let mut client = accept(&mut mgr).await;
    establish_with_open(&mut mgr, &mut client, MEMBER, restarting_open(asn)).await;
    let peer = mgr.rib_peer_of(&key(MEMBER));
    let id = mgr.peers[&key(MEMBER)].session_id();
    announce_burst(&mut client, 1, 1).await;
    until_retention(&real, peer, |n, _| n == 1).await;
    drop(client);
    let idle = mgr.session_notify_rx.recv().await.unwrap();
    assert!(
        matches!(&idle, SessionNotification::BackToIdle { session_id, .. } if *session_id == id)
    );
    until_retention(&real, peer, |_, r| r.stale_routes == 1).await;
    for retry in [false, true] {
        let mut started = tokio::time::Instant::now();
        let mut result = honor_step(&mut mgr, graceful).await;
        assert_eq!(ends.try_recv(), Ok((peer, id)), "{result:?}");
        if retry {
            // The withdrawal is confirmed. A session that answered its state
            // query too late still owes a refresh, which the next step clears.
            while started.elapsed() >= super::super::super::super::PEER_QUERY_TIMEOUT
                && let Err(partial) = &result
            {
                assert_eq!(
                    partial.failed,
                    [(key(MEMBER), "route refresh owed".to_string())]
                );
                started = tokio::time::Instant::now();
                result = honor_step(&mut mgr, graceful).await;
            }
            result.unwrap();
        } else {
            let partial = result.unwrap_err();
            assert_eq!(partial.targeted, 1);
            assert_eq!(partial.failed.len(), 1);
            assert_eq!(partial.failed[0].0, key(MEMBER));
            assert_eq!(
                mgr.retention.outstanding_imports
                    [&(key(MEMBER), retained_dynamic::ImportRetry::Unconfirmed)],
                (peer, id)
            );
            assert_eq!(retention(&real, peer).await.stale_routes, 1);
        }
    }
    assert_eq!(loc_rib_count(&real).await, 0);
    mgr.handle_session_notification(idle).await;
    relay.abort();
    rib.abort();
}

#[tokio::test]
async fn takeover_commit_uses_the_retired_supplier_not_the_promoted_actor() {
    let (mut mgr, real, rib) = manager_with_rib();
    let (_old, peer) = source(&mut mgr, false).await;
    let supplier = mgr.peers[&key(MEMBER)].session_id();
    let (mut new, successor) =
        established_takeover::start_takeover(&mut mgr, restarting_open(MEMBER_ASN)).await;
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), successor);
    until_retention(&real, peer, |_, r| r.stale_routes == 1).await;
    mgr.config_snapshot_staged = true;
    let candidate = CONFIG.replace("chain = [\"filter\"]", "chain = [\"unrelated\"]");
    reload(&mut mgr, load_test_config(&candidate)).await;
    assert!(
        mgr.peers[&key(MEMBER)]
            .handle()
            .capture_import_retention_purge()
    );
    mgr.config_snapshot_staged = false;
    let mut held = hold_rib(&mut mgr);
    let mut commit = Box::pin(mgr.commit_import_retention());
    let update = tokio::select! {
        result = &mut commit => panic!("no ordered supplier withdrawal: {result:?}"),
        update = held.recv() => update.unwrap(),
    };
    assert!(
        matches!(&update, RibUpdate::EndRetainedThrough { through, .. } if *through == supplier)
    );
    assert!(matches!(
        read_bgp_message(&mut new, &mut BytesMut::new()).await,
        Message::Keepalive
    ));
    send_bgp_message(&mut new, &Message::Keepalive).await;
    announce_burst(&mut new, 2, 1).await;
    until_retention(&real, peer, |n, r| n == 2 && r.stale_routes == 1).await;
    drop(new);
    until_retention(&real, peer, |_, r| r.stale_routes == 2).await;
    real.send(update).await.unwrap();
    commit.await.unwrap();
    assert_eq!(retention(&real, peer).await.stale_routes, 1);
    assert_eq!(loc_rib_count(&real).await, 1);
    rib.abort();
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
        mgr.claim_retained_dynamic_imports(&previous, retained_dynamic::ImportEdit::Snapshot);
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
    let (relay, mut ends) = relay_ends(&mut mgr, lose_reply);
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
async fn committed_queued_retirement_does_not_leave_rollback_debt() {
    let (mut mgr, real, rib) = manager_with_rib();
    let dest = mgr.rib_tx.clone();
    let mut held_rib = hold_rib(&mut mgr);
    let (seen, mut ends) = mpsc::unbounded_channel();
    let relay = tokio::spawn(async move {
        let mut parked = Vec::new();
        while let Some(update) = held_rib.recv().await {
            if matches!(update, RibUpdate::QueryPeerRetentions { .. }) {
                parked.push(update);
                continue;
            }
            if let RibUpdate::EndRetainedThrough { peer, through, .. } = &update {
                seen.send((*peer, *through)).unwrap();
            }
            if dest.send(update).await.is_err() {
                break;
            }
        }
        drop(parked);
    });
    let (client, peer) = source(&mut mgr, false).await;
    let primary = mgr.peers[&key(MEMBER)].session_id();
    let previous = mgr.replace_current_config(load_test_config(&tightened()));
    mgr.claim_retained_dynamic_imports(&previous, retained_dynamic::ImportEdit::Snapshot);
    mgr.config_snapshot_staged = true;
    Box::pin(mgr.apply_policy_impact_snapshot(
        vec![],
        vec![DynamicRangeTarget {
            addr: MEMBER,
            prefix_len: 32,
            peer_group: "ix-members".into(),
        }],
    ))
    .await
    .unwrap();
    drop(client);
    let notice = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(notice) = mgr
                .session_notify_rx
                .try_recv()
                .ok()
                .filter(|notice| {
                    matches!(notice, SessionNotification::BackToIdle { session_id, .. } if *session_id == primary)
                })
            {
                break notice;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the ended session publishes its idle notice");
    until_retention(&real, peer, |_, r| r.stale_routes == 1).await;
    mgr.config_snapshot_staged = false;
    mgr.commit_import_retention().await.unwrap();
    let first = ends.try_recv().expect("commit ends the bound supplier");
    assert_eq!(first, (peer, primary));
    assert_eq!(loc_rib_count(&real).await, 0);
    mgr.handle_session_notification(notice).await;

    let other = Ipv4Addr::new(127, 0, 0, 10);
    let other_addr = IpAddr::V4(other);
    let mut other_client = accept_at(&mut mgr, other_addr).await;
    let other_open = with_route_refresh(restarting_open(MEMBER_ASN), false);
    establish_with_open(&mut mgr, &mut other_client, other_addr, other_open).await;
    let candidate = tightened().replace(
        "[policy.definitions.unrelated]\ndefault_action = \"permit\"",
        "[policy.definitions.unrelated]\ndefault_action = \"deny\"",
    );
    let (tx, rx) = mpsc::channel(16);
    let (internal, internal_rx) = mpsc::channel(2);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let failure =
        crate::config_transaction_control::apply_live_policy_test_transaction_failing_publish(
            tx,
            internal,
            tier_authorized_uds_test_config(&candidate),
            async {},
        )
        .await;
    assert!(
        matches!(
            failure,
            rustbgpd_api::server::ConfigTransactionApplyError::FullyCompensated(_)
                | rustbgpd_api::server::ConfigTransactionApplyError::Internal(_)
                | rustbgpd_api::server::ConfigTransactionApplyError::FailedPrecondition(_)
        ),
        "{failure:?}"
    );
    assert!(
        ends.try_recv().is_err(),
        "a committed retirement must not leave a rollback withdrawal owed"
    );
    actor.abort();
    relay.abort();
    rib.abort();
}

#[tokio::test]
async fn an_undrained_session_uses_the_shared_retention_deadline() {
    for late_capacity in [false, true] {
        Box::pin(blocked_session(late_capacity)).await;
        tokio::time::resume();
    }
}

async fn blocked_session(late_capacity: bool) {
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
    let mut held = Some(
        commands
            .reserve_many(commands.max_capacity())
            .await
            .unwrap(),
    );
    tokio::time::pause();
    let (reply, committed) = oneshot::channel();
    let mut commit =
        Box::pin(mgr.dispatch_command(PeerManagerCommand::CommitConfigSnapshotStage { reply }));
    assert!(futures::poll!(&mut commit).is_pending());
    let deadline = crate::peer_manager::RIB_BATCH_REPLY_TIMEOUT;
    let started = tokio::time::Instant::now();
    if late_capacity {
        // Both the permit and the timer are ready at the next poll.
        // The owner must not enqueue a withdrawal after expiry.
        tokio::time::advance(deadline + Duration::from_millis(1)).await;
        drop(held.take());
    }
    let _ = tokio::time::timeout(deadline + Duration::from_secs(1), commit)
        .await
        .expect("session admission must not outlive the shared deadline");
    assert!(started.elapsed() >= deadline);
    assert_eq!(committed.await.unwrap(), Err(rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode::SessionApplyRejected));
    assert_eq!(
        mgr.retention.outstanding_imports
            [&(key(MEMBER), retained_dynamic::ImportRetry::Unconfirmed)],
        (peer, id)
    );
    drop(held);
    mgr.handle_session_notification(idle).await;
    mgr.discard_pending_import_retention();
    assert!(mgr.retained_dynamic.contains_key(&key(MEMBER)));
    assert_eq!(retention(&real, peer).await.stale_routes, 1);
    mgr.commit_import_retention().await.unwrap();
    assert_eq!(loc_rib_count(&real).await, 0);
    rib.abort();
}
