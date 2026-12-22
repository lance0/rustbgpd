//! A second Established session refuses its first hot edit while holding an
//! UPDATE. Only a breach of the surviving bounds may keep the first peer down.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Breach {
    DuringPolicyWalk,
    AfterWalk,
    AlreadyStopped,
    BothBounds,
}

fn resolved(config: &Config, index: usize) -> PeerManagerNeighborConfig {
    PeerManager::peer_manager_config_from_resolved(
        config.resolve_neighbor(&config.neighbors[index]).unwrap(),
        false,
    )
}

// Give the second TCP session a separate admission queue so we can stop
// its next UPDATE without also blocking the first session's PeerDown.
async fn refusing_session(f: &mut Retained) -> (TcpStream, mpsc::Sender<RibUpdate>) {
    let (mailbox, mut queue) = mpsc::channel(16);
    let rib = f.rib_tx.clone();
    tokio::spawn(async move {
        while let Some(update) = queue.recv().await {
            if rib.send(update).await.is_err() {
                break;
            }
        }
    });
    f.mgr.rib_tx = mailbox.clone();
    let config = resolved(&f.mgr.current_config, 1);
    f.mgr.add_peer(config, false).await.unwrap();
    let (session, _) = establish_peer_with(&mut f.mgr, SIBLING, graceful_open(SOURCE_ASN)).await;
    f.mgr.rib_tx = f.rib_tx.clone();
    (session, mailbox)
}

async fn expect_cease(source: &mut TcpStream, bound: u8) {
    let mut buf = BytesMut::new();
    loop {
        if let Message::Notification(close) = read_bgp_message(source, &mut buf).await {
            assert_eq!(close.code, rustbgpd_wire::NotificationCode::Cease);
            // With notification GR, Hard Reset wraps the Cease/1.
            let data = if close.subcode == 9 {
                assert_eq!(&close.data[..2], &[6, 1]);
                &close.data[2..]
            } else {
                assert_eq!(close.subcode, 1);
                &close.data[..]
            };
            assert_eq!(data, &[0, 1, 1, 0, 0, 0, bound]);
            break;
        }
    }
}

async fn check_rollback(case: Breach) {
    let mut initial = load_test_config(GROUP_RELOAD_TOML);
    initial.neighbors[0].max_prefixes_received_ipv4_unicast = Some(2);
    let (mgr, rib, task) = manager_with_rib_for(initial.clone());
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    let (mut f, mut source) = Box::pin(established_source_on(
        mgr,
        rib,
        task,
        resolved(&initial, 0),
        open,
    ))
    .await;
    let (mut sibling, mailbox) = Box::pin(refusing_session(&mut f)).await;
    let peer = key(SOURCE);
    if case != Breach::BothBounds {
        send_bgp_message(&mut source, &peer_update(MARKER, None)).await;
        await_loc_rib_count(&f.rib_tx, 2).await;
    }
    if case == Breach::AlreadyStopped {
        send_bgp_message(&mut source, &peer_update(HELD, None)).await;
        expect_cease(&mut source, 2).await;
        f.mgr.drain_ready_session_notifications(None).await;
        assert!(!f.mgr.peers[&peer].enabled);
    }
    let prior_incident = f.mgr.max_prefix_latches.get(&peer).map(|l| l.generation);
    let mut candidate = initial.clone();
    candidate.neighbors[0].max_prefixes_received_ipv4_unicast = Some(1);
    if case == Breach::DuringPolicyWalk {
        // The joint install runs inside a policy walk that serves notices
        // between members. A knob-only update leaves them to the outer loop.
        candidate.neighbors[0].import_policy_chain = vec!["deny-all".into()];
    }
    candidate.neighbors[1].max_prefixes = Some(100);
    let actions = plan_reload_peer_actions(&initial, &candidate).unwrap();
    let slots = mailbox.reserve_many(mailbox.max_capacity()).await.unwrap();
    send_bgp_message(&mut sibling, &peer_update(LATER, None)).await;
    until_held(&f.mgr, "channel_full").await;
    let gate = stop_peer_at(&mut f.mgr, SIBLING, |command| {
        matches!(command, PeerCommand::UpdateRuntimeConfig { .. })
    });
    let reload =
        f.mgr
            .apply_reload_generation(candidate, actions, PreparedDatasetGeneration::default());
    let (outcome, ()) = tokio::join!(Box::pin(reload), async {
        gate.reached
            .await
            .expect("second session reached its limit step");
        if case == Breach::BothBounds {
            // One UPDATE takes usage from one to three while the candidate runs.
            send_bgp_message(&mut source, &announce(HELD, 2)).await;
        }
        if case != Breach::AlreadyStopped {
            expect_cease(&mut source, 1).await;
        }
        gate.release.send(()).unwrap();
    });
    drop(slots);
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(reason)
        if reason.contains("127.0.0.9") && reason.contains("pending RIB admission")),
        "{outcome:?}"
    );
    assert_eq!(f.mgr.current_config, initial);
    let latched_at_return = f.mgr.max_prefix_latches.contains_key(&peer);
    f.mgr.drain_ready_session_notifications(None).await;
    let managed = &f.mgr.peers[&peer];
    assert_eq!(managed.import_policy, resolved(&initial, 0).import_policy);
    assert_eq!(managed.transport_config.max_prefixes_received_ipv4, Some(2));
    let state = managed.handle().query_state().await.unwrap();
    assert!(
        state
            .max_prefix
            .scopes
            .iter()
            .any(|s| s.family == "ipv4_unicast" && s.stage == "received" && s.limit == 2)
    );
    let latch = f.mgr.max_prefix_latches.get(&peer);
    eprintln!(
        "{case:?}: {outcome:?}; latched at return={latched_at_return}, after drain={:?}, enabled={}, state={:?}",
        latch.map(|l| &l.error),
        managed.enabled,
        state.fsm_state
    );
    f.rib_task.abort();
    match case {
        Breach::AlreadyStopped => {
            assert_eq!(latch.unwrap().generation, prior_incident.unwrap());
            assert!(!managed.enabled);
        }
        Breach::BothBounds => {
            assert!(latch.unwrap().error.contains("3 received"));
            assert!(!managed.enabled);
        }
        Breach::DuringPolicyWalk | Breach::AfterWalk => {
            assert!(
                managed.enabled && latch.is_none(),
                "{case:?}: the restored limit permits both prefixes; reconnect must not require an operator enable"
            );
        }
    }
}

#[tokio::test]
async fn policy_walk_handles_the_notice_before_rollback() {
    Box::pin(check_rollback(Breach::DuringPolicyWalk)).await;
}

#[tokio::test]
async fn outer_loop_handles_the_notice_after_rollback() {
    Box::pin(check_rollback(Breach::AfterWalk)).await;
}

#[tokio::test]
async fn rollback_keeps_an_earlier_shutdown() {
    Box::pin(check_rollback(Breach::AlreadyStopped)).await;
}

#[tokio::test]
async fn rollback_keeps_a_shutdown_over_both_bounds() {
    Box::pin(check_rollback(Breach::BothBounds)).await;
}
