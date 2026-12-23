//! No managed peer reads this dataset, but the RIB can still have a
//! memberless table from a departed dynamic peer. Wait for invalidation
//! both when publishing and when restoring after a later failure.
use super::*;

async fn empty_invalidation(restore: bool) {
    let fixture = dataset_generation_fixture();
    std::fs::write(
        fixture.dir.path().join("members.rpol"),
        "dataset asn-set members\npolicy members-out { term all { accept } }",
    )
    .unwrap();
    let prior = fixture.load();
    let live = Arc::clone(prior.policy.dataset_bindings.get("members").unwrap());
    let (mut candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    assert_eq!(prepared.changed_names(), ["members"]);
    let mut harness = GenerationHarness::new(&prior);
    if restore {
        candidate.neighbors[1].hold_time = Some(60);
        harness
            .mgr
            .inject_reconfigure_failures
            .insert(key(addr("2001:db8::3")), 0);
    }
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let downstream = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let mut generation = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    );
    for expected in 2..=if restore { 3 } else { 2 } {
        loop {
            let command = tokio::select! {
                command = rx.recv() => command.unwrap(),
                outcome = &mut generation => panic!("generation {expected} missed invalidation: {outcome:?}"),
            };
            let RibUpdate::ReevaluatePeerExportPolicies {
                peers,
                swaps,
                reply,
            } = command
            else {
                downstream.send(command).await.unwrap();
                continue;
            };
            assert_eq!(peers, [] as [PeerId; 0]);
            assert_eq!(live.pin().generation, expected);
            if expected == 2 {
                let swaps = swaps.unwrap();
                assert_eq!(swaps.len(), 1);
                assert!(Arc::ptr_eq(&swaps[0].handle, &live));
            } else {
                assert_eq!(live.pin().data.records(), 1);
            }
            assert!(
                tokio::time::timeout(Duration::from_secs(1), &mut generation)
                    .await
                    .is_err()
            );
            reply.send(Ok(())).unwrap();
            break;
        }
    }
    let outcome = loop {
        tokio::select! {
            command = rx.recv() => downstream.send(command.unwrap()).await.unwrap(),
            outcome = &mut generation => break outcome,
        }
    };
    drop(generation);
    if restore {
        assert!(
            matches!(&outcome, ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. })
            if error.contains("injected reconfigure failure")),
            "{outcome:?}"
        );
    } else {
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
    }
    harness.mgr.rib_tx = downstream;
    harness.shutdown().await;
}

// An exact-id discard is queued, not acknowledged. The refresh can take
// the next mailbox slot before the deferred sender has a reservation.
#[tokio::test]
async fn dataset_refresh_can_reach_the_rib_before_a_deferred_discard() {
    let mut mgr = test_peer_manager();
    let (tx, mut rx) = mpsc::channel(1);
    mgr.rib_tx = tx;
    let (reply, _) = oneshot::channel();
    mgr.rib_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    mgr.defer_rib_update(
        None,
        RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: PeerId::from_addr(addr("10.0.0.2")),
            export_policy: None,
            prepared_batch: std::num::NonZeroU64::new(711),
        },
    )
    .unwrap();
    assert!(matches!(
        rx.try_recv(),
        Ok(RibUpdate::QueryLocRibCount { .. })
    ));
    let refresh = mgr.reevaluate_dataset_exports(vec![], OperatorReadAdmission::Served, None);
    tokio::pin!(refresh);
    let command = tokio::select! {
        command = rx.recv() => command,
        _ = &mut refresh => panic!("refresh returned without invalidating before the deferred discard"),
    };
    let Some(RibUpdate::ReevaluatePeerExportPolicies { reply, .. }) = command else {
        panic!("expected an invalidation before the deferred discard");
    };
    reply.send(Ok(())).unwrap();
    refresh.await.unwrap_or_else(|error| panic!("{error}"));
}

#[tokio::test(start_paused = true)]
async fn dataset_change_without_dependents_waits_for_invalidation() {
    Box::pin(empty_invalidation(false)).await;
}

#[tokio::test(start_paused = true)]
async fn dataset_restore_without_dependents_waits_for_invalidation() {
    Box::pin(empty_invalidation(true)).await;
}
