//! The old session still owes replay when the replacement establishes.
//! Hold End-of-RIB throughout: only the transaction can remove its stale row.
use super::staged_commit::{commit, stage};
use super::*;
use crate::peer_manager::tests::collision::deny_one_prefix_chain;
use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;

const NEW: [u8; 4] = [203, 0, 113, 0];

async fn staged_takeover(idle_first: bool) -> (Retained, TcpStream, u64, Vec<ResolvedPeerPolicy>) {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    let (mut fixture, old) =
        Box::pin(established_source(make_config(SOURCE, SOURCE_ASN), open)).await;
    let mgr = &mut fixture.mgr;
    let supplier = mgr.peers[&key(SOURCE)].session_id();
    let priors = stage(mgr, deny_one_prefix_chain()).await;
    let mut open = restarting_open();
    open.capabilities.push(Capability::RouteRefresh);
    let (new, candidate) = if idle_first {
        drop_source_into_retention(mgr, &fixture.rib_tx, fixture.source_peer, old).await;
        establish_source_with(mgr, open).await
    } else {
        let (mut new, candidate) = reconnect_with(mgr, open).await;
        assert_eq!(mgr.peers[&key(SOURCE)].session_id(), candidate);
        assert!(matches!(
            read_bgp_message(&mut new, &mut BytesMut::new()).await,
            Message::Keepalive
        ));
        send_bgp_message(&mut new, &Message::Keepalive).await;
        await_source_established(mgr).await;
        (new, candidate)
    };
    assert_ne!(candidate, supplier);
    let retained = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
    assert_eq!(retained.stale_routes, 1);
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    (fixture, new, supplier, priors)
}

#[tokio::test]
async fn static_reconnect_before_commit_withdraws_the_denied_route() {
    for idle_first in [false, true] {
        let (mut fixture, _new, _, _) = Box::pin(staged_takeover(idle_first)).await;
        commit(&mut fixture.mgr).await.unwrap();
        assert_eq!(loc_rib_count(&fixture.rib_tx).await, 0);
        fixture.observer.await_withdrawn(prefix()).await;
        fixture.rib_task.abort();
    }
}

#[tokio::test]
async fn import_bound_after_takeover_in_open_confirm_ends_the_inherited_supplier() {
    Box::pin(install_after_takeover(false)).await;
}

#[tokio::test]
async fn import_bound_after_takeover_in_open_sent_ends_the_inherited_supplier() {
    Box::pin(install_after_takeover(true)).await;
}

async fn install_after_takeover(idle_first: bool) {
    let (mut fixture, old) = Box::pin(established_source(
        make_config(SOURCE, SOURCE_ASN),
        graceful_open(SOURCE_ASN),
    ))
    .await;
    let mgr = &mut fixture.mgr;
    let supplier = mgr.peers[&key(SOURCE)].session_id();
    let mut open = restarting_open();
    open.capabilities.push(Capability::RouteRefresh);
    let (mut new, expected) = if idle_first {
        drop_source_into_retention(mgr, &fixture.rib_tx, fixture.source_peer, old).await;
        let mut new = accept_reconnect(mgr).await;
        assert!(matches!(
            read_bgp_message(&mut new, &mut BytesMut::new()).await,
            Message::Open(_)
        ));
        (new, SessionState::OpenSent)
    } else {
        let (mut new, _) = reconnect_with(mgr, open.clone()).await;
        assert!(matches!(
            read_bgp_message(&mut new, &mut BytesMut::new()).await,
            Message::Keepalive
        ));
        (new, SessionState::OpenConfirm)
    };
    let replacement = &mgr.peers[&key(SOURCE)];
    assert_ne!(replacement.session_id(), supplier);
    let commands = replacement.handle().commands_sender();
    assert_eq!(
        PeerHandle::query_state_with(commands, Duration::from_secs(1))
            .await
            .unwrap()
            .fsm_state,
        expected
    );
    stage(mgr, deny_one_prefix_chain()).await;
    assert!(
        mgr.peers[&key(SOURCE)]
            .handle()
            .capture_import_retention_purge()
    );
    if idle_first {
        send_bgp_message(&mut new, &Message::Open(open)).await;
    }
    send_bgp_message(&mut new, &Message::Keepalive).await;
    await_source_established(mgr).await;
    send_bgp_message(&mut new, &peer_update(NEW, None)).await;
    await_loc_rib_count(&fixture.rib_tx, 2).await;
    let fresh = Prefix::V4(Ipv4Prefix::new(NEW.into(), 24));
    fixture.observer.await_advertised(fresh).await;
    let before = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
    assert_eq!(before.stale_routes, 1);
    commit(mgr).await.unwrap();
    assert_eq!(
        loc_rib_count(&fixture.rib_tx).await,
        1,
        "inherited denied route survived commit"
    );
    fixture.observer.await_withdrawn(prefix()).await;
    fixture.observer.drain();
    assert_eq!(fixture.observer.routes, BTreeSet::from([fresh]));
    assert_eq!(
        peer_retention(&fixture.rib_tx, fixture.source_peer)
            .await
            .next_deadline,
        before.next_deadline
    );
    fixture.rib_task.abort();
}

#[tokio::test]
async fn takeover_keeps_the_new_route_and_its_deadline_even_after_a_second_drop() {
    for disconnect in [false, true] {
        let (mut fixture, mut new, _, _) = Box::pin(staged_takeover(false)).await;
        send_bgp_message(&mut new, &peer_update(NEW, None)).await;
        await_loc_rib_count(&fixture.rib_tx, 2).await;
        let fresh = Prefix::V4(Ipv4Prefix::new(NEW.into(), 24));
        fixture.observer.await_advertised(fresh).await;
        if disconnect {
            let candidate = fixture.mgr.peers[&key(SOURCE)].session_id();
            drop(new);
            await_back_to_idle(&mut fixture.mgr, candidate).await;
        }
        let before = await_retention(
            &fixture.rib_tx,
            fixture.source_peer,
            1 + usize::from(disconnect),
        )
        .await;
        assert!(before.next_deadline.is_some());
        commit(&mut fixture.mgr).await.unwrap();
        let after = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
        assert_eq!(after.stale_routes, usize::from(disconnect));
        assert_eq!(after.next_deadline, before.next_deadline);
        assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
        fixture.observer.await_withdrawn(prefix()).await;
        fixture.observer.drain();
        assert_eq!(fixture.observer.routes, BTreeSet::from([fresh]));
        fixture.rib_task.abort();
    }
}

#[tokio::test]
async fn takeover_commit_needs_confirmation_for_the_original_supplier() {
    let (mut fixture, _new, supplier, _) = Box::pin(staged_takeover(false)).await;
    let (tx, mut rx) = mpsc::channel(1);
    fixture.mgr.rib_tx = tx;
    for lose_reply in [true, false] {
        let mut commit = Box::pin(commit(&mut fixture.mgr));
        let update = tokio::select! {
            result = &mut commit => panic!("commit finished without the RIB: {result:?}"),
            update = rx.recv() => update.unwrap(),
        };
        let RibUpdate::EndRetainedThrough {
            peer,
            through,
            before_redial: None,
            reply,
        } = update
        else {
            panic!("expected a selective withdrawal")
        };
        assert_eq!((peer, through), (fixture.source_peer, supplier));
        assert!(futures::poll!(&mut commit).is_pending());
        if lose_reply {
            drop(reply);
            assert_eq!(
                commit.await,
                Err(RuntimeConfigPolicyFailureCode::SessionApplyRejected)
            );
            assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
        } else {
            fixture
                .rib_tx
                .send(RibUpdate::EndRetainedThrough {
                    peer,
                    through,
                    before_redial: None,
                    reply,
                })
                .await
                .unwrap();
            commit.await.unwrap();
            assert_eq!(loc_rib_count(&fixture.rib_tx).await, 0);
        }
    }
    fixture.rib_task.abort();
}

#[tokio::test]
async fn failed_publication_restores_the_policy_without_withdrawing_at_a_later_commit() {
    let (mut fixture, _new, _, priors) = Box::pin(staged_takeover(false)).await;
    let before = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
    let (tx, rx) = mpsc::channel(2);
    let (internal, internal_rx) = mpsc::channel(1);
    let mut mgr = fixture.mgr;
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let rollback = TransactionConfigRollbackToken::capture(Box::new(mgr.current_config.clone()));
    let actor = tokio::spawn(mgr.run());
    // The pre-rename failure path restores the live priors first, then the
    // staged snapshot. Neither the restore nor a later commit owns this end.
    let (reply, restored) = oneshot::channel();
    tx.send(PeerManagerCommand::RestoreResolvedPolicySnapshot {
        priors,
        dynamic_ranges: vec![],
        reply,
    })
    .await
    .unwrap();
    assert_eq!(
        restored.await.unwrap().unwrap().reset_sessions,
        Vec::<PeerKey>::new()
    );
    let (reply, reverted) = oneshot::channel();
    internal
        .send(InternalCommand::RestoreTransactionConfig { rollback, reply })
        .await
        .unwrap();
    reverted.await.unwrap().unwrap();
    let (reply, committed) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
        .await
        .unwrap();
    committed.await.unwrap().unwrap();
    let after = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, before.next_deadline);
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    fixture.observer.drain();
    assert!(!fixture.observer.withdrawn.contains(&prefix()));
    actor.abort();
    fixture.rib_task.abort();
}
