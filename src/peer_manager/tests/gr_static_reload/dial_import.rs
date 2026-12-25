//! The dialing actor keeps its session id. Hold the second End-of-RIB so
//! only the transaction can withdraw the denied route.
use super::staged_commit::{commit, stage};
use super::*;
use crate::peer_manager::tests::collision::deny_one_prefix_chain;
use rustbgpd_api::runtime_config_settlement::RuntimeConfigPolicyFailureCode;

fn open() -> OpenMessage {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    open
}

async fn dialing(hold: Option<mpsc::Sender<RibUpdate>>) -> (Retained, TcpListener, TcpStream) {
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    let mut observer = Observer {
        updates: register_observer(&rib_tx).await,
        routes: BTreeSet::new(),
        withdrawn: BTreeSet::new(),
    };
    if let Some(hold) = hold {
        let (tx, mut rx) = mpsc::channel(64);
        mgr.rib_tx = tx;
        let real = rib_tx.clone();
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                if matches!(&update, RibUpdate::EndRetainedThrough { .. }) {
                    hold.send(update).await.unwrap();
                } else if real.send(update).await.is_err() {
                    break;
                }
            }
        });
    }
    let listener = TcpListener::bind((SOURCE, 0)).await.unwrap();
    let (commands, source_peer) = insert_dialing_source_with_retry(&mut mgr, &listener, 1);
    commands.send(PeerCommand::Start).await.unwrap();
    let mut old = dialed_handshake_with(&listener, open()).await;
    await_dialed_established(&commands).await;
    send_bgp_message(&mut old, &peer_update([198, 51, 100, 0], None)).await;
    send_bgp_message(
        &mut old,
        &Message::Update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            false,
            Ipv4UnicastMode::Body,
        )),
    )
    .await;
    observer.await_advertised(prefix()).await;
    (
        Retained {
            mgr,
            rib_tx,
            rib_task,
            observer,
            source_peer,
        },
        listener,
        old,
    )
}

async fn redial(
    hold: Option<mpsc::Sender<RibUpdate>>,
    install_in_open_sent: bool,
) -> (Retained, TcpStream, Vec<ResolvedPeerPolicy>) {
    let (mut fixture, listener, old) = dialing(hold).await;
    let mgr = &mut fixture.mgr;
    let supplier = mgr.peers[&key(SOURCE)].session_id();
    let commands = mgr.peers[&key(SOURCE)].handle().commands_sender();
    let prior = if install_in_open_sent {
        None
    } else {
        Some(stage(mgr, deny_one_prefix_chain()).await)
    };
    drop(old);
    await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    // No second Start or inbound replacement. Stop before answering OPEN.
    let mut new = accept_dialed_open(&listener).await;
    let prior = if let Some(prior) = prior {
        prior
    } else {
        assert_eq!(
            PeerHandle::query_state_with(commands.clone(), Duration::from_secs(1))
                .await
                .unwrap()
                .fsm_state,
            SessionState::OpenSent
        );
        stage(mgr, deny_one_prefix_chain()).await
    };
    assert!(
        mgr.peers[&key(SOURCE)]
            .handle()
            .capture_import_retention_purge()
    );
    send_bgp_message(&mut new, &Message::Open(open())).await;
    send_bgp_message(&mut new, &Message::Keepalive).await;
    await_dialed_established(&commands).await;
    assert_eq!(mgr.peers[&key(SOURCE)].session_id(), supplier);
    assert_eq!(
        peer_retention(&fixture.rib_tx, fixture.source_peer)
            .await
            .stale_routes,
        1
    );
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    (fixture, new, prior)
}

#[tokio::test]
async fn same_actor_redial_before_commit_withdraws_the_denied_route() {
    for install_in_open_sent in [false, true] {
        let (mut fixture, _new, _) = Box::pin(redial(None, install_in_open_sent)).await;
        commit(&mut fixture.mgr).await.unwrap();
        assert_eq!(
            loc_rib_count(&fixture.rib_tx).await,
            0,
            "denied route survived automatic redial and commit"
        );
        fixture.observer.await_withdrawn(prefix()).await;
        fixture.rib_task.abort();
    }
}

async fn unconfirmed_then_dropped() -> (Retained, mpsc::Receiver<RibUpdate>, Prefix, PeerRetention)
{
    let (hold, mut rx) = mpsc::channel(1);
    let (mut fixture, mut new, _) = Box::pin(redial(Some(hold), false)).await;
    let mut first = Box::pin(commit(&mut fixture.mgr));
    let update = tokio::select! {
        result = &mut first => panic!("commit finished without confirmation: {result:?}"),
        update = rx.recv() => update.unwrap(),
    };
    assert!(futures::poll!(&mut first).is_pending());
    drop(update);
    assert_eq!(
        first.await,
        Err(RuntimeConfigPolicyFailureCode::SessionApplyRejected)
    );
    let fresh = [203, 0, 113, 0];
    send_bgp_message(&mut new, &peer_update(fresh, None)).await;
    let fresh = Prefix::V4(Ipv4Prefix::new(fresh.into(), 24));
    fixture.observer.await_advertised(fresh).await;
    drop(new);
    let before = await_retention(&fixture.rib_tx, fixture.source_peer, 2).await;
    assert!(before.next_deadline.is_some());
    (fixture, rx, fresh, before)
}

#[tokio::test]
async fn retry_after_a_second_drop_preserves_the_new_route_and_deadline() {
    let (mut fixture, mut rx, fresh, before) = Box::pin(unconfirmed_then_dropped()).await;
    let mut retry = Box::pin(commit(&mut fixture.mgr));
    let update = tokio::select! {
        result = &mut retry => panic!("retry forgot the withdrawal: {result:?}"),
        update = rx.recv() => update.unwrap(),
    };
    fixture.rib_tx.send(update).await.unwrap();
    retry.await.unwrap();
    let after = peer_retention(&fixture.rib_tx, fixture.source_peer).await;
    assert_eq!(after.stale_routes, 1);
    assert_eq!(after.next_deadline, before.next_deadline);
    fixture.observer.await_withdrawn(prefix()).await;
    fixture.observer.drain();
    assert_eq!(fixture.observer.routes, BTreeSet::from([fresh]));
    fixture.rib_task.abort();
}

#[tokio::test]
async fn a_new_bound_change_after_an_unconfirmed_redial_ends_both_suppliers() {
    let (mut fixture, mut rx, fresh, _) = Box::pin(unconfirmed_then_dropped()).await;
    // The first policy denied only A. This one also denies B, the only
    // route announced by the second connection before it went down.
    stage(&mut fixture.mgr, deny_policy_chain()).await;
    let mut second = Box::pin(commit(&mut fixture.mgr));
    tokio::select! {
        result = &mut second => result.unwrap(),
        update = rx.recv() => {
            fixture.rib_tx.send(update.unwrap()).await.unwrap();
            second.as_mut().await.unwrap();
        }
    }
    drop(second);
    // Query through the same relay as the session's ordered end.
    let after = peer_retention(&fixture.mgr.rib_tx, fixture.source_peer).await;
    assert_eq!(
        after.stale_routes, 0,
        "newly denied route survived the second commit"
    );
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 0);
    fixture.observer.drain();
    assert_eq!(
        fixture.observer.withdrawn,
        BTreeSet::from([prefix(), fresh])
    );
    fixture.rib_task.abort();
}

pub(super) async fn restore(mgr: &mut PeerManager, priors: Vec<ResolvedPeerPolicy>) {
    let (reply, restored) = oneshot::channel();
    let _ = Box::pin(
        mgr.dispatch_command(PeerManagerCommand::RestoreResolvedPolicySnapshot {
            priors,
            dynamic_ranges: vec![],
            reply,
        }),
    )
    .await;
    restored.await.unwrap().unwrap();
    mgr.discard_pending_import_retention();
}

#[tokio::test]
async fn restore_after_redial_keeps_the_route_but_requires_its_own_replay() {
    let (mut fixture, new, priors) = Box::pin(redial(None, false)).await;
    restore(&mut fixture.mgr, priors).await;
    commit(&mut fixture.mgr).await.unwrap();
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    drop(new);
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}

#[tokio::test]
async fn restore_while_down_ends_input_exposed_to_the_candidate() {
    let (mut fixture, _listener, old) = Box::pin(dialing(None)).await;
    let priors = stage(&mut fixture.mgr, deny_one_prefix_chain()).await;
    drop(old);
    await_retention(&fixture.rib_tx, fixture.source_peer, 1).await;
    restore(&mut fixture.mgr, priors).await;
    fixture.observer.await_withdrawn(prefix()).await;
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 0);
    fixture.rib_task.abort();
}

#[tokio::test]
async fn a_superseding_stage_does_not_commit_the_abandoned_redial() {
    let (fixture, _new, _) = Box::pin(redial(None, false)).await;
    let mut mgr = fixture.mgr;
    let candidate = Box::new(mgr.current_config.clone());
    let (tx, rx) = mpsc::channel(2);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let (reply, staged) = oneshot::channel();
    internal
        .send(InternalCommand::StageTransactionConfig {
            candidate,
            scope: TransactionConfigScope::Full,
            reply,
        })
        .await
        .unwrap();
    staged.await.unwrap().unwrap();
    let (reply, committed) = oneshot::channel();
    tx.send(PeerManagerCommand::CommitConfigSnapshotStage { reply })
        .await
        .unwrap();
    committed.await.unwrap().unwrap();
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    actor.abort();
    fixture.rib_task.abort();
}
