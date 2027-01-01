use super::*;
use rustbgpd_rib::PeerId;

/// Established session that acknowledges an export hot-apply only after
/// `ack_delay`: healthy, but busy with concurrent reload work. State queries
/// answer immediately so cohort preflight sees Established.
fn busy_established_export_session(
    addr: IpAddr,
    ack_delay: Duration,
    installs: Arc<AtomicUsize>,
) -> PeerHandle {
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    tokio::time::sleep(ack_delay).await;
                    installs.fetch_add(1, Ordering::SeqCst);
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::QueryState { reply } => {
                    let _ = reply.send(policy_test_peer_state(addr, SessionState::Established));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(session_tx, task)
}

/// Cohort-setup starvation, RIB shape: the destination-prestage answer sits
/// behind queued reload work in the RIB for ten (virtual) minutes. The wait
/// must be bounded by `RIB_REPLY_TIMEOUT` and degrade to an unprestaged
/// cohort, not park the whole reload behind the RIB's dequeue latency.
#[tokio::test(start_paused = true)]
async fn cohort_prestage_wait_is_bounded_when_rib_dequeue_lags() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = IpAddr::V4(Ipv4Addr::new(10, 37, 0, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 37, 0, 2));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
    let rib = tokio::spawn(async move {
        let mut pending = None;
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination {
                    preparation, reply, ..
                } => {
                    pending = Some(preparation.unwrap());
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_mins(10)).await;
                        let _ = reply.send(Err("test: prestage dequeued late".to_string()));
                    });
                }
                RibUpdate::DiscardPreparedExportPolicyDestination { prepared_batch, .. } => {
                    assert_eq!(prepared_batch.unwrap(), pending.take().unwrap());
                }
                RibUpdate::ReplacePeerExportPolicies {
                    preparation, reply, ..
                } => {
                    assert!(pending.is_none(), "unsettled preparation ahead of cohort");
                    assert!(preparation.is_none());
                    let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                }
                _ => {}
            }
        }
    });

    let (_command_tx, command_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in [first, second] {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&installs), None),
            false,
        );
    }
    let next = deny_policy_chain();
    let targets = [first, second]
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: Some(next.clone()),
        })
        .collect::<Vec<_>>();

    let started = tokio::time::Instant::now();
    manager
        .apply_resolved_policy_snapshot(targets)
        .await
        .expect("healthy sessions must commit despite a lagging prestage answer");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= RIB_REPLY_TIMEOUT,
        "the live prestage round trip still waits its bounded budget: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_mins(1),
        "the prestage wait must be bounded, not tied to RIB dequeue latency: {elapsed:?}"
    );
    assert_eq!(installs.load(Ordering::SeqCst), 2);
    assert_eq!(
        manager.peers.get(&key(first)).unwrap().export_policy,
        Some(next)
    );

    drop(manager);
    rib.await.unwrap();
}

enum ApiPolicyEntry {
    LiveImpact,
    Catalog,
    PublicationCompensation,
}

/// The actual API commands admit reads while their cohort waits,
/// keeping a later ordinary mutation behind the same transaction owner.
#[expect(
    clippy::too_many_lines,
    reason = "the API entries share a held cohort, complete reads, and queued mutation assertions"
)]
async fn assert_api_policy_reads(entry: ApiPolicyEntry) {
    use rustbgpd_api::peer_types::{
        NamedPolicyDefinition, OwnedCatalogMutation, OwnedCatalogMutationOutcome,
        PeerManagerOperatorQuery, ResolvedPeerPolicy,
    };

    let peers = [
        IpAddr::V4(Ipv4Addr::new(10, 40, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 40, 0, 2)),
    ];
    let (rib_tx, rib_rx) = mpsc::channel(8);
    let (held, held_rx) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    let rib = rib_holding_cohort_reply(rib_rx, held, release_rx);
    let (command_tx, command_rx) = mpsc::channel(8);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_operator_queries(operator_rx);
    let import_roster = manager.import_roster();
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in peers {
        insert_test_managed_peer(
            &mut manager,
            peer,
            cohort_session_with_import_stats(peer, Arc::clone(&installs), false),
            false,
        );
        let mut neighbor = config_neighbor(peer, 65002);
        neighbor.export_policy_chain = vec!["edge-export".to_string()];
        manager.current_config.neighbors.push(neighbor);
    }
    let owner = tokio::spawn(manager.run());
    let applied = if matches!(entry, ApiPolicyEntry::Catalog) {
        let (reply, response) = oneshot::channel();
        command_tx
            .send(PeerManagerCommand::OwnedCatalogMutation {
                mutation: OwnedCatalogMutation::SetPolicy {
                    name: "edge-export".to_string(),
                    definition: Box::new(NamedPolicyDefinition {
                        default_action: "deny".to_string(),
                        statements: Vec::new(),
                    }),
                },
                reply,
            })
            .await
            .unwrap();
        tokio::spawn(async move {
            assert!(matches!(
                response.await.unwrap(),
                OwnedCatalogMutationOutcome::Success
            ));
        })
    } else {
        let targets = peers
            .into_iter()
            .map(|address| ResolvedPeerPolicy {
                address,
                interface: None,
                vrf: None,
                import_policy: None,
                export_policy: Some(deny_policy_chain()),
            })
            .collect();
        if matches!(entry, ApiPolicyEntry::PublicationCompensation) {
            let (reply, response) = oneshot::channel();
            command_tx
                .send(PeerManagerCommand::RestoreResolvedPolicySnapshot {
                    priors: targets,
                    dynamic_ranges: Vec::new(),
                    reply,
                })
                .await
                .unwrap();
            tokio::spawn(async move {
                response.await.unwrap().unwrap();
            })
        } else {
            let (reply, response) = oneshot::channel();
            command_tx
                .send(PeerManagerCommand::ApplyPolicyImpactSnapshot {
                    static_targets: targets,
                    dynamic_ranges: Vec::new(),
                    reply,
                })
                .await
                .unwrap();
            tokio::spawn(async move {
                assert_eq!(response.await.unwrap().unwrap().len(), 2);
            })
        }
    };
    tokio::time::timeout(Duration::from_secs(5), held_rx)
        .await
        .expect("the API entry reaches its cohort wait")
        .unwrap();
    assert_eq!(installs.load(Ordering::SeqCst), 2);
    let (reply, mut mutation) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::SyncExplainConfig {
            enabled: false,
            cache_size: 17,
            reject_retention_enabled: true,
            reject_retention_capacity: 1024,
            reply,
        })
        .await
        .unwrap();

    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    let infos = tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .expect("the API entry admits the peer snapshot")
        .unwrap();
    assert_eq!(infos.len(), 2);
    // Import statistics read the published roster; the held owner is
    // never asked.
    let stats = tokio::time::timeout(Duration::from_secs(1), roster_import_rows(&import_roster))
        .await
        .expect("the API entry admits complete import statistics");
    assert!(matches!(stats, Ok(rows) if rows.len() == 2));
    assert!(!applied.is_finished(), "the cohort is still held");
    assert!(matches!(
        mutation.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), applied)
        .await
        .expect("the API transaction finishes after its cohort reply")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), mutation)
        .await
        .expect("the queued mutation runs after the transaction")
        .unwrap();
    command_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    owner.await.unwrap();
    rib.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn policy_impact_entry_admits_reads_without_admitting_mutations() {
    assert_api_policy_reads(ApiPolicyEntry::LiveImpact).await;
}

#[tokio::test(start_paused = true)]
async fn catalog_entry_admits_reads_without_admitting_mutations() {
    assert_api_policy_reads(ApiPolicyEntry::Catalog).await;
}

#[tokio::test(start_paused = true)]
async fn api_publication_compensation_admits_reads_without_admitting_mutations() {
    assert_api_policy_reads(ApiPolicyEntry::PublicationCompensation).await;
}

/// Cohort-setup readiness shape: a probe arrives every 10 ms while each
/// session command is in flight. Every probe is answered during the wait,
/// and a session that acknowledges inside `PEER_POLICY_UPDATE_TIMEOUT` still
/// commits. Readiness queries never wait on a session, so their servicing
/// takes no measurable time; the budget pause for admitted reads that do is
/// pinned by `bfd_reload_ack_budget_excludes_admitted_operator_read_time`.
#[tokio::test(start_paused = true)]
async fn readiness_probes_are_served_during_cohort_session_hot_apply() {
    use rustbgpd_api::peer_types::{PeerManagerReadinessQuery, ResolvedPeerPolicy};

    let first = IpAddr::V4(Ipv4Addr::new(10, 37, 1, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 37, 1, 2));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
    let rib = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Err("test: prestage skipped".to_string()));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                }
                _ => {}
            }
        }
    });

    let (_command_tx, command_rx) = mpsc::channel(16);
    let (readiness_tx, readiness_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_readiness_queries(readiness_rx);
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in [first, second] {
        insert_test_managed_peer(
            &mut manager,
            peer,
            busy_established_export_session(
                peer,
                Duration::from_millis(450),
                Arc::clone(&installs),
            ),
            false,
        );
    }

    // Each probe must answer inside its deadline; a miss ends the flooder.
    let answered = Arc::new(AtomicUsize::new(0));
    let probes = Arc::clone(&answered);
    let flooder = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let (reply, response) = oneshot::channel();
            readiness_tx
                .send(PeerManagerReadinessQuery::Ping { reply })
                .await
                .unwrap();
            let deadline = rustbgpd_api::health_probe::CORE_READINESS_DEADLINE;
            tokio::time::timeout(deadline, response)
                .await
                .unwrap()
                .unwrap();
            probes.fetch_add(1, Ordering::SeqCst);
        }
    });

    let next = deny_policy_chain();
    let targets = [first, second]
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: Some(next.clone()),
        })
        .collect::<Vec<_>>();
    manager
        .apply_resolved_policy_snapshot(targets)
        .await
        .expect("readiness servicing must not consume the session hot-apply deadlines");
    // Two sequential 450 ms session waits at one probe per 10 ms.
    let answered = answered.load(Ordering::SeqCst);
    assert!(
        !flooder.is_finished() && answered >= 88,
        "{answered} probes"
    );
    assert_eq!(installs.load(Ordering::SeqCst), 2);
    assert_eq!(
        manager.peers.get(&key(first)).unwrap().export_policy,
        Some(next.clone())
    );
    assert_eq!(
        manager.peers.get(&key(second)).unwrap().export_policy,
        Some(next)
    );

    drop(manager);
    flooder.abort();
    rib.await.unwrap();
}

/// A per-client-best source group is statically excluded from the clean
/// transition (its RIB preflight answers `None` unconditionally), so the
/// cohort must not queue the destination-prestage round trip at all: the
/// only RIB command in the dialogue is the batched replacement.
#[tokio::test]
async fn per_client_best_cohort_skips_statically_dead_prestage() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = IpAddr::V4(Ipv4Addr::new(10, 37, 2, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 37, 2, 2));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
    let rib = tokio::spawn(async move {
        let mut sequence = Vec::new();
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    sequence.push("prestage");
                    let _ = reply.send(Err("test: statically dead".to_string()));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    sequence.push("batch");
                    let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                }
                _ => {}
            }
        }
        sequence
    });

    let (_command_tx, command_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in [first, second] {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&installs), None),
            false,
        );
        manager
            .peers
            .get_mut(&key(peer))
            .unwrap()
            .transport_config
            .per_client_best = true;
    }
    let next = deny_policy_chain();
    let targets = [first, second]
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: Some(next.clone()),
        })
        .collect::<Vec<_>>();
    manager
        .apply_resolved_policy_snapshot(targets)
        .await
        .expect("per-client-best cohort must commit through the batched seam");
    assert_eq!(installs.load(Ordering::SeqCst), 2);

    drop(manager);
    assert_eq!(
        rib.await.unwrap(),
        vec!["batch"],
        "no statically-dead prestage command may reach the RIB"
    );
}

/// The attention-time budget still bounds a genuinely stalled session: a
/// peer that never acknowledges within the budget fails the apply with the
/// same timed-out error as before, rather than hanging the actor.
#[tokio::test(start_paused = true)]
async fn cohort_hot_apply_budget_still_bounds_a_stalled_session() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let first = IpAddr::V4(Ipv4Addr::new(10, 37, 3, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 37, 3, 2));
    let (rib_tx, mut rib_rx) = mpsc::channel::<RibUpdate>(8);
    let rib = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            if let RibUpdate::PrepareExportPolicyDestination { reply, .. } = update {
                let _ = reply.send(Err("test: prestage skipped".to_string()));
            }
        }
    });

    let (_command_tx, command_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in [first, second] {
        insert_test_managed_peer(
            &mut manager,
            peer,
            busy_established_export_session(peer, Duration::from_secs(30), Arc::clone(&installs)),
            false,
        );
    }
    let next = deny_policy_chain();
    let targets = [first, second]
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: Some(next.clone()),
        })
        .collect::<Vec<_>>();
    let error = manager
        .apply_resolved_policy_snapshot(targets)
        .await
        .expect_err("a stalled session must still fail the apply within its budget");
    assert!(
        error.contains("update_export_policy timed out"),
        "budget exhaustion must surface as the timed-out command error: {error}"
    );

    drop(manager);
    rib.await.unwrap();
}

/// The authoritative forward walk's RIB commands ride the RIB manager's
/// primary lane, which is not polled while route chunks pend, and each one
/// performs a full Loc-RIB distribution pass. A single peer's reply therefore
/// legitimately outlives `RIB_REPLY_TIMEOUT` under load, and that must not
/// reject the generation.
///
/// LOAD-BEARING: restoring a fresh per-peer `RIB_REPLY_TIMEOUT` on the walk
/// makes this apply fail with `policy_rib_apply_rejected` instead of `Ok`.
/// Coverage that the batched paths cannot provide: a target that carries
/// export retry intent is not eligible for a batched RIB step, so the walk
/// sends it the per-peer command.
#[tokio::test(start_paused = true)]
async fn forward_walk_rib_reply_may_outlive_the_single_command_deadline() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 41, 0, 1)));
    let attempts = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let (_command_tx, command_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    insert_test_managed_peer(
        &mut manager,
        peer.addr(),
        established_export_policy_test_session(peer.addr(), attempts, None),
        false,
    );

    // One target can never reach the two-member cohort, so this snapshot takes
    // the wholly authoritative walk; its carried retry intent keeps it on the
    // per-peer command.
    manager
        .peers
        .get_mut(&key(peer.addr()))
        .unwrap()
        .pending_export_apply = true;
    let apply = manager.apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
        address: peer.addr(),
        interface: None,
        vrf: None,
        import_policy: None,
        export_policy: Some(deny_policy_chain()),
    }]);
    let rib = async {
        let RibUpdate::ReplacePeerExportPolicy {
            peer: target,
            reply,
            ..
        } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected the per-peer forward command");
        };
        assert_eq!(target, peer);
        tokio::time::sleep(RIB_REPLY_TIMEOUT + Duration::from_secs(6)).await;
        reply.send(Ok(())).unwrap();
    };
    let (result, ()) = tokio::join!(apply, rib);
    assert!(
        result.is_ok(),
        "an eleven-second forward walk reply must still apply: {result:?}"
    );
    let peer_state = manager.peers.get(&key(peer.addr())).unwrap();
    assert!(!peer_state.pending_export_apply);
    assert!(!peer_state.pending_refresh);
}

/// The RIB step a walk takes for a peer alone in its export pair.
#[derive(Clone, Copy, Debug)]
enum WalkStep {
    /// An eligible peer: an authoritative batch of one.
    BatchOfOne,
    /// A peer carrying export retry intent: the per-peer command.
    PerPeer,
}

/// Drive a three-peer authoritative walk (pairwise distinct export chains, so
/// no cohort and no shared pair) against a RIB stub that takes two thirds of
/// `RIB_BATCH_REPLY_TIMEOUT` per command. Every peer takes `step`; the stub
/// refuses the other command. With `stall_at`, that command (counted from 1)
/// is never answered. Returns the snapshot result, the forward commands the
/// stub received and the elapsed time.
#[expect(
    clippy::too_many_lines,
    reason = "one fixture holds the timed RIB stub for both walk steps and the fleet"
)]
async fn timed_forward_walk(
    step: WalkStep,
    stall_at: Option<usize>,
) -> (Result<(), String>, usize, Duration) {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let per_peer_delay = RIB_BATCH_REPLY_TIMEOUT * 2 / 3;
    let peers = (1..=3)
        .map(|last| IpAddr::V4(Ipv4Addr::new(10, 41, 1, last)))
        .collect::<Vec<_>>();
    let attempts = Arc::new(AtomicUsize::new(0));
    let (rib_tx, mut rib_rx) = mpsc::channel(16);
    let served = Arc::new(AtomicUsize::new(0));
    let stub_served = Arc::clone(&served);
    let rib_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::ReplacePeerExportPolicy { reply, .. } => {
                    assert!(matches!(step, WalkStep::PerPeer), "{step:?}");
                    if stall_at == Some(stub_served.fetch_add(1, Ordering::SeqCst) + 1) {
                        held.push(Box::new(reply) as Box<dyn std::any::Any + Send>);
                        continue;
                    }
                    tokio::time::sleep(per_peer_delay).await;
                    let _ = reply.send(Ok(()));
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    assert!(matches!(step, WalkStep::BatchOfOne), "{step:?}");
                    sole_replacement(replacements);
                    if stall_at == Some(stub_served.fetch_add(1, Ordering::SeqCst) + 1) {
                        held.push(Box::new(reply));
                        continue;
                    }
                    tokio::time::sleep(per_peer_delay).await;
                    let _ = reply.send(Ok(Vec::new()));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    let _ = reply.send(Ok(replacements
                        .iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect()));
                }
                // Peer teardown after the walk.
                _ => {}
            }
        }
    });
    let (_command_tx, command_rx) = mpsc::channel(16);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    for peer in peers.iter().copied() {
        insert_test_managed_peer(
            &mut manager,
            peer,
            established_export_policy_test_session(peer, Arc::clone(&attempts), None),
            false,
        );
        manager
            .peers
            .get_mut(&key(peer))
            .unwrap()
            .pending_export_apply = matches!(step, WalkStep::PerPeer);
    }
    let started = tokio::time::Instant::now();
    let result = manager
        .apply_resolved_policy_snapshot(
            peers
                .iter()
                .copied()
                .enumerate()
                .map(|(index, address)| ResolvedPeerPolicy {
                    address,
                    interface: None,
                    vrf: None,
                    import_policy: None,
                    export_policy: Some(distinct_deny_policy_chain(index)),
                })
                .collect(),
        )
        .await
        .map(|_| ());
    let elapsed = started.elapsed();
    for peer in peers {
        manager.delete_peer(key(peer), false).await.unwrap();
    }
    drop(manager);
    rib_task.abort();
    (result, served.load(Ordering::SeqCst), elapsed)
}

/// Elapsed time alone does not roll a forward walk back. Every command here
/// completes inside the stall timeout, and the walk as a whole takes twice
/// `RIB_BATCH_REPLY_TIMEOUT`; it commits, whether its peers take batches of
/// one or the per-peer command.
///
/// LOAD-BEARING: one absolute deadline for the whole walk refuses the third
/// command and rolls the reload back.
#[tokio::test(start_paused = true)]
async fn forward_walk_commits_past_the_stall_timeout_while_every_unit_completes() {
    for step in [WalkStep::BatchOfOne, WalkStep::PerPeer] {
        let (result, served, elapsed) = timed_forward_walk(step, None).await;
        assert!(
            result.is_ok(),
            "{step:?}: a walk whose every command completes must commit: {result:?}"
        );
        assert_eq!(served, 3, "{step:?}");
        assert_eq!(elapsed, RIB_BATCH_REPLY_TIMEOUT * 2, "{step:?}");
    }
}

/// A unit that never completes is a stall: the walk rolls back
/// `RIB_BATCH_REPLY_TIMEOUT` after its last completed unit, issues no further
/// command, and the rollback is exact.
#[tokio::test(start_paused = true)]
async fn forward_walk_rolls_back_when_a_unit_stalls() {
    for step in [WalkStep::BatchOfOne, WalkStep::PerPeer] {
        let (result, served, elapsed) = timed_forward_walk(step, Some(2)).await;
        assert!(
            result.as_ref().is_err_and(|error| {
                error.contains("already-applied peers restored") && !error.contains("also failed")
            }),
            "{step:?}: a stalled walk must roll back to an exact compensation: {result:?}"
        );
        assert_eq!(
            served, 2,
            "{step:?}: no command follows the one that stalled"
        );
        // The first command completed at two thirds of the timeout; the stall
        // is measured from there.
        assert_eq!(
            elapsed,
            RIB_BATCH_REPLY_TIMEOUT * 2 / 3 + RIB_BATCH_REPLY_TIMEOUT,
            "{step:?}"
        );
    }
}

/// Session work before the first RIB command cannot spend its lazy budget.
#[tokio::test(start_paused = true)]
async fn forward_walk_rib_budget_starts_after_session_apply() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peer = IpAddr::V4(Ipv4Addr::new(10, 41, 2, 1));
    let (mut manager, mut rib_rx) = rfc8212_status_manager();
    let (session_tx, mut session_rx) = mpsc::channel(16);
    let session = tokio::spawn(async move {
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(peer, SessionState::Established);
                    state.negotiated_session = Some(test_negotiated_session(true));
                    let _ = reply.send(state);
                }
                PeerCommand::UpdateExportPolicy { reply, .. } => {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::UpdateImportPolicy { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                PeerCommand::SendRouteRefresh { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_transport::RefreshAnswer::Requested));
                }
                _ => {}
            }
        }
        Ok(())
    });
    insert_test_managed_peer(
        &mut manager,
        peer,
        PeerHandle::from_parts(session_tx, session),
        false,
    );
    manager.peers.get_mut(&key(peer)).unwrap().import_policy = Some(
        crate::config::reserved_rfc8212_deny_chain(crate::config::RFC8212_MISSING_IMPORT_POLICY),
    );
    let apply = manager.apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
        address: peer,
        interface: None,
        vrf: None,
        import_policy: Some(deny_policy_chain()),
        export_policy: Some(deny_policy_chain()),
    }]);
    let rib = async {
        let RibUpdate::ReplacePeerExportPolicy { reply, .. } =
            recv_after_clean_restore(&mut rib_rx).await.unwrap()
        else {
            panic!("expected forward export replacement");
        };
        tokio::time::sleep(
            RIB_BATCH_REPLY_TIMEOUT
                .checked_sub(Duration::from_millis(200))
                .unwrap(),
        )
        .await;
        reply
            .send(Ok(()))
            .expect("session work must not spend the RIB budget");
    };
    let (result, ()) = tokio::join!(apply, rib);
    assert!(
        result.is_ok(),
        "first RIB use must get the whole budget: {result:?}"
    );
}

/// Saturating the primary lane must bound both the read-only preflight and
/// export admission. A canceled send must not become a late forward mutation.
/// The walk runs without a scope of its own, as it does when the lane fills
/// after the edit's one check for room.
#[tokio::test(start_paused = true)]
async fn forward_walk_rib_budget_bounds_full_channel_admission() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    for retained_proof in [false, true] {
        let peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 41, 3, 1)));
        let (mut manager, _) = rfc8212_status_manager();
        let (rib_tx, mut rib_rx) = mpsc::channel(1);
        let (marker_reply, _marker_rx) = oneshot::channel();
        rib_tx
            .send(RibUpdate::QueryPeerRetainedStale {
                peer,
                reply: marker_reply,
            })
            .await
            .unwrap();
        manager.rib_tx = rib_tx;
        insert_test_managed_peer(
            &mut manager,
            peer.addr(),
            acking_policy_handle(
                peer.addr(),
                if retained_proof {
                    SessionState::Idle
                } else {
                    SessionState::Established
                },
            ),
            false,
        );
        if retained_proof {
            manager
                .peers
                .get_mut(&key(peer.addr()))
                .unwrap()
                .import_policy = Some(crate::config::reserved_rfc8212_deny_chain(
                crate::config::RFC8212_MISSING_IMPORT_POLICY,
            ));
        }
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            RIB_BATCH_REPLY_TIMEOUT * 3,
            manager.apply_resolved_policy_snapshot_nested(
                vec![ResolvedPeerPolicy {
                    address: peer.addr(),
                    interface: None,
                    vrf: None,
                    import_policy: retained_proof.then(deny_policy_chain),
                    export_policy: Some(deny_policy_chain()),
                }],
                false,
                OperatorReadAdmission::Served,
            ),
        )
        .await
        .expect("full-channel admission must not park the snapshot forever");
        assert!(result.is_err(), "an unserved RIB cannot commit");
        assert_eq!(
            started.elapsed(),
            RIB_BATCH_REPLY_TIMEOUT * if retained_proof { 1 } else { 2 }
        );
        assert!(matches!(
            recv_after_clean_restore(&mut rib_rx).await.unwrap(),
            RibUpdate::QueryPeerRetainedStale { .. }
        ));
        if retained_proof {
            assert!(matches!(
                rib_rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        } else {
            let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                reply,
                replacements,
            } = recv_after_clean_restore(&mut rib_rx).await.unwrap()
            else {
                panic!("only the detached exact rollback may follow the canceled admission");
            };
            reply
                .send(Ok(replacements
                    .iter()
                    .rev()
                    .map(
                        |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                            original_matched: false,
                            peer: replacement.peer,
                        },
                    )
                    .collect()))
                .unwrap();
            assert!(
                manager
                    .peers
                    .get(&key(peer.addr()))
                    .unwrap()
                    .pending_export_apply
            );
        }
    }
}

/// Preflight reports every rejection, so later peers still reach the proof
/// helper after the first timeout. They must not enqueue already-expired work.
#[tokio::test(start_paused = true)]
async fn forward_walk_rib_budget_stops_expired_retained_proofs() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let (mut manager, mut rib_rx) = rfc8212_status_manager();
    let mut targets = Vec::new();
    for last in 1..=3 {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 41, 4, last));
        insert_test_managed_peer(
            &mut manager,
            peer,
            acking_policy_handle(peer, SessionState::Idle),
            false,
        );
        manager.peers.get_mut(&key(peer)).unwrap().import_policy =
            Some(crate::config::reserved_rfc8212_deny_chain(
                crate::config::RFC8212_MISSING_IMPORT_POLICY,
            ));
        targets.push(ResolvedPeerPolicy {
            address: peer,
            interface: None,
            vrf: None,
            import_policy: Some(deny_policy_chain()),
            export_policy: None,
        });
    }
    let rib = tokio::spawn(async move {
        let mut served = 0;
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            let RibUpdate::QueryPeerRetainedStale { reply, .. } = update else {
                panic!("preflight must reject without applying policies");
            };
            served += 1;
            tokio::time::sleep(RIB_BATCH_REPLY_TIMEOUT * 2 / 3).await;
            let _ = reply.send(0);
        }
        served
    });
    let started = tokio::time::Instant::now();
    let result = manager.apply_resolved_policy_snapshot(targets).await;
    assert!(result.is_err());
    assert_eq!(started.elapsed(), RIB_BATCH_REPLY_TIMEOUT);
    drop(manager);
    assert_eq!(
        rib.await.unwrap(),
        2,
        "the expired third proof must not be admitted"
    );
}

/// Session for cohort read tests. A rejected restore leaves its live state
/// Idle with an error; other commands acknowledge immediately.
pub(super) fn cohort_session_with_import_stats(
    addr: IpAddr,
    installs: Arc<AtomicUsize>,
    reject_restore: bool,
) -> PeerHandle {
    let (session_tx, mut session_rx) = mpsc::channel::<PeerCommand>(16);
    let (publication, receiver) =
        tokio::sync::watch::channel(Some(installed_policy(1, Some(&PolicyChain::new(vec![])))));
    let task = tokio::spawn(async move {
        let mut restore_failed = false;
        while let Some(command) = session_rx.recv().await {
            match command {
                PeerCommand::UpdateExportPolicy { policy, reply, .. } => {
                    installs.fetch_add(1, Ordering::SeqCst);
                    restore_failed = reject_restore && policy.is_none();
                    let result = if restore_failed {
                        Err(rustbgpd_transport::PeerCommandError::CommandFailed(
                            "test: session restore rejected".to_string(),
                        ))
                    } else {
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
                PeerCommand::QueryState { reply } => {
                    let mut state = policy_test_peer_state(addr, SessionState::Established);
                    if restore_failed {
                        state.fsm_state = SessionState::Idle;
                        state.last_error = "test: session restore rejected".to_string();
                    }
                    let _ = reply.send(state);
                }
                PeerCommand::QueryImportPolicyTermHits { reply } => {
                    let _ = reply.send(Some(rustbgpd_transport::ImportPolicyTermHits {
                        generation: 1,
                        evals: 0,
                        eval_errors: 0,
                        last_error: None,
                        terms: Vec::new(),
                    }));
                }
                PeerCommand::Shutdown => break,
                _ => {}
            }
        }
        drop(publication);
        Ok(())
    });
    PeerHandle::from_parts_with_import_policy_counters(session_tx, task, receiver)
}

/// Stub RIB that holds the cohort reply: signals `held` once the batched
/// replacement arrives and answers `Committed` only after `release` fires.
fn rib_holding_cohort_reply(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    held: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut held = Some(held);
        let mut release = Some(release);
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    if let Some(held) = held.take() {
                        let _ = held.send(());
                    }
                    let release = release.take();
                    tokio::spawn(async move {
                        if let Some(release) = release {
                            let _ = release.await;
                        }
                        let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                    });
                }
                _ => {}
            }
        }
    })
}

/// Operator reads admitted while the forward reload awaits the cohort RIB
/// reply: with the RIB still owning the transition (its reply held here),
/// a neighbor snapshot and the fleet import-stats collection both complete
/// on the operator lane instead of waiting behind the transition. Awaiting
/// the reply with the readiness-only helper parks both reads until the
/// held reply is released and fails the bounded expectations below.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one held policy owner proves native and gNMI read admission plus ordinary mutation ordering"
)]
async fn operator_reads_are_served_while_the_cohort_rib_reply_is_held() {
    use rustbgpd_api::gnmi::{self, g_nmi_server::GNmi as _};
    use rustbgpd_api::gnmi_dialout::GnmiService;
    use rustbgpd_api::peer_types::{PeerManagerOperatorQuery, ResolvedPeerPolicy};

    let first = IpAddr::V4(Ipv4Addr::new(10, 38, 0, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 38, 0, 2));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (held_tx, held_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let rib = rib_holding_cohort_reply(rib_rx, held_tx, release_rx);

    let (command_tx, command_rx) = mpsc::channel(16);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_operator_queries(operator_rx);
    let import_roster = manager.import_roster();
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in [first, second] {
        insert_test_managed_peer(
            &mut manager,
            peer,
            cohort_session_with_import_stats(peer, Arc::clone(&installs), false),
            false,
        );
    }
    let next = deny_policy_chain();
    let targets = [first, second]
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: Some(next.clone()),
        })
        .collect::<Vec<_>>();
    let reload = tokio::spawn(async move {
        let result = manager
            .apply_resolved_policy_snapshot_with_prestage_reads(
                targets,
                false,
                OperatorReadAdmission::Served,
            )
            .await;
        (manager, result)
    });

    // The RIB owns the transition: every cohort session already runs the
    // new chain and the reply is held until released below.
    held_rx.await.unwrap();
    assert_eq!(installs.load(Ordering::SeqCst), 2);
    let (mutation_reply, mut mutation_response) = oneshot::channel();
    command_tx
        .send(PeerManagerCommand::SyncExplainConfig {
            enabled: false,
            cache_size: 17,
            reject_retention_enabled: true,
            reject_retention_capacity: 1024,
            reply: mutation_reply,
        })
        .await
        .unwrap();
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    let infos = tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .expect("a neighbor snapshot is answered while the cohort RIB reply is awaited")
        .unwrap();
    assert_eq!(infos.len(), 2);
    let service = GnmiService::new_with_operator_queries(
        65001,
        "10.0.0.1".into(),
        rustbgpd_api::authz::AuthTier::SensitiveRead,
        command_tx.clone(),
        Some(operator_tx.clone()),
    );
    let elem = |name: &str, keys: &[(&str, &str)]| gnmi::PathElem {
        name: name.into(),
        key: keys
            .iter()
            .map(|(key, value)| ((*key).into(), (*value).into()))
            .collect(),
    };
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        service.get(tonic::Request::new(gnmi::GetRequest {
            path: vec![gnmi::Path {
                elem: vec![
                    elem("network-instances", &[]),
                    elem("network-instance", &[("name", "DEFAULT")]),
                    elem("protocols", &[]),
                    elem("protocol", &[("identifier", "BGP"), ("name", "BGP")]),
                    elem("bgp", &[]),
                    elem("neighbors", &[]),
                    elem("neighbor", &[("neighbor-address", "*")]),
                    elem("state", &[]),
                    elem("peer-as", &[]),
                ],
                ..Default::default()
            }],
            r#type: gnmi::get_request::DataType::State as i32,
            encoding: gnmi::Encoding::JsonIetf as i32,
            ..Default::default()
        })),
    )
    .await
    .expect("gNMI must use the admitted lane while the policy owner is held")
    .unwrap()
    .into_inner();
    let values = response
        .notification
        .iter()
        .flat_map(|notification| &notification.update)
        .map(|update| update.val.as_ref().unwrap().value.clone())
        .collect::<Vec<_>>();
    assert_eq!(
        values,
        infos
            .iter()
            .map(|info| Some(gnmi::typed_value::Value::JsonIetfVal(
                info.remote_asn.to_string().into_bytes()
            )))
            .collect::<Vec<_>>()
    );
    // Import statistics read the published roster; the held owner is
    // never asked.
    let rows = tokio::time::timeout(Duration::from_secs(1), roster_import_rows(&import_roster))
        .await
        .expect("the import-stats collection is answered while the cohort RIB reply is awaited");
    assert!(matches!(rows, Ok(ref rows) if rows.len() == 2), "{rows:?}");
    assert!(
        !reload.is_finished(),
        "the transaction stays parked on the held reply"
    );
    assert!(matches!(
        mutation_response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    release_tx.send(()).unwrap();
    let (manager, result) = reload.await.unwrap();
    result.expect("the cohort commits once the held reply is released");
    assert_eq!(
        manager.peers.get(&key(first)).unwrap().export_policy,
        Some(next)
    );
    let manager_task = tokio::spawn(Box::pin(manager.run()));
    mutation_response
        .await
        .expect("ordinary mutation executes once the policy owner releases");
    command_tx.send(PeerManagerCommand::Shutdown).await.unwrap();
    manager_task.await.unwrap();
    rib.await.unwrap();
}

/// Stub RIB that rejects the cohort transition and then holds the rollback
/// aggregate: signals `held` once `RestorePeerExportPoliciesAuthoritatively`
/// arrives and answers ordered `Restored` receipts only after `release`.
fn rib_rejecting_cohort_and_holding_rollback_reply(
    mut rib_rx: mpsc::Receiver<RibUpdate>,
    held: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut held = Some(held);
        let mut release = Some(release);
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::PrepareExportPolicyDestination { reply, .. } => {
                    let _ = reply.send(Ok(rustbgpd_rib::update::DestinationPreparation::Staged));
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    let _ = reply.send(Err("test: cohort transition rejected".to_string()));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    if let Some(held) = held.take() {
                        let _ = held.send(());
                    }
                    let release = release.take();
                    tokio::spawn(async move {
                        if let Some(release) = release {
                            let _ = release.await;
                        }
                        // Receipts are in rollback execution order, the
                        // reverse of the forward-ordered replacements.
                        let receipts = replacements
                            .iter()
                            .rev()
                            .map(|replacement| {
                                rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                    original_matched: false,
                                    peer: replacement.peer,
                                }
                            })
                            .collect();
                        let _ = reply.send(Ok(receipts));
                    });
                }
                _ => {}
            }
        }
    })
}

/// Operator reads admitted while a rejected reload's rollback awaits its RIB
/// aggregate: with the restore reply held here, a peer-manager snapshot and the
/// fleet import-stats collection both complete on the operator lane instead
/// of waiting up to the two-minute batch budget. A failed session restore is
/// visible in its live snapshot; admission does not imply successful rollback
/// or a common generation. Awaiting the aggregate with a fenced helper parks both
/// reads until the held reply is released and fails the bounded expectations.
#[expect(
    clippy::too_many_lines,
    reason = "the rejected transition, the held rollback aggregate, and the served reads share one fixture"
)]
async fn assert_operator_reads_during_rollback(reject_first_restore: bool) {
    use super::super::policy::PolicySnapshotFailureKind;
    use rustbgpd_api::peer_types::{PeerManagerOperatorQuery, ResolvedPeerPolicy};

    let first = IpAddr::V4(Ipv4Addr::new(10, 39, 0, 1));
    let second = IpAddr::V4(Ipv4Addr::new(10, 39, 0, 2));
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(8);
    let (held_tx, held_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let rib = rib_rejecting_cohort_and_holding_rollback_reply(rib_rx, held_tx, release_rx);

    let (_command_tx, command_rx) = mpsc::channel(16);
    let (operator_tx, operator_rx) = mpsc::channel(4);
    let mut manager = PeerManager::new(
        command_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    )
    .with_operator_queries(operator_rx);
    let import_roster = manager.import_roster();
    let installs = Arc::new(AtomicUsize::new(0));
    for peer in [first, second] {
        insert_test_managed_peer(
            &mut manager,
            peer,
            cohort_session_with_import_stats(
                peer,
                Arc::clone(&installs),
                reject_first_restore && peer == first,
            ),
            false,
        );
    }
    let next = deny_policy_chain();
    let targets = [first, second]
        .into_iter()
        .map(|address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: Some(next.clone()),
        })
        .collect::<Vec<_>>();
    let reload = tokio::spawn(async move {
        let result = manager
            .apply_resolved_policy_snapshot_with_prestage_reads(
                targets,
                false,
                OperatorReadAdmission::Served,
            )
            .await;
        (manager, result)
    });

    // The cohort was rejected and both session restores were attempted. The
    // successful restores' aggregate is held even if one session rejected.
    tokio::time::timeout(Duration::from_secs(5), held_rx)
        .await
        .expect("the rollback reaches its RIB aggregate")
        .unwrap();
    assert_eq!(installs.load(Ordering::SeqCst), 4);
    let (reply, response) = oneshot::channel();
    operator_tx
        .send(PeerManagerOperatorQuery::ListPeers { reply }.into())
        .await
        .unwrap();
    let infos = tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .expect("a neighbor snapshot is answered while the rollback RIB reply is awaited")
        .unwrap();
    assert_eq!(infos.len(), 2);
    let first_info = infos.iter().find(|info| info.address == first).unwrap();
    assert_eq!(
        first_info.state,
        if reject_first_restore {
            SessionState::Idle
        } else {
            SessionState::Established
        },
        "the admitted snapshot reports the session's live state"
    );
    assert_eq!(
        first_info.last_error,
        if reject_first_restore {
            "test: session restore rejected"
        } else {
            ""
        }
    );
    // Import statistics read the published roster; the held owner is
    // never asked.
    let rows = tokio::time::timeout(Duration::from_secs(1), roster_import_rows(&import_roster))
        .await
        .expect("the import-stats collection is answered while the rollback RIB reply is awaited");
    assert!(matches!(rows, Ok(ref rows) if rows.len() == 2), "{rows:?}");
    assert!(
        !reload.is_finished(),
        "the transaction stays parked on the held rollback reply"
    );

    release_tx.send(()).unwrap();
    let (mut manager, result) = reload.await.unwrap();
    let failure = result.expect_err("the rejected cohort transition compensates");
    assert_eq!(
        failure.kind,
        if reject_first_restore {
            PolicySnapshotFailureKind::CompensationAmbiguous
        } else {
            PolicySnapshotFailureKind::FullyCompensated
        },
        "{}",
        failure.message
    );
    // The transaction reply keeps the classification across the actor
    // boundary (mutation-red: flattening it reports every failure clean).
    assert_eq!(
        matches!(
            failure.into_apply_error(),
            rustbgpd_api::peer_types::PolicySnapshotApplyError::CompensationAmbiguous(_)
        ),
        reject_first_restore
    );
    for peer in [first, second] {
        let restored = manager.peers.get(&key(peer)).unwrap();
        assert_eq!(
            (
                restored.export_policy.as_ref(),
                restored.pending_export_apply
            ),
            if reject_first_restore && peer == first {
                (Some(&next), true)
            } else {
                (None, false)
            },
            "{peer} keeps the acknowledged policy and any outstanding restore intent"
        );
    }
    for (_, managed) in manager.peers.drain() {
        managed.into_parts().0.shutdown().await.unwrap().unwrap();
    }
    drop(manager);
    rib.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn operator_reads_are_served_while_the_rollback_rib_reply_is_held() {
    assert_operator_reads_during_rollback(false).await;
}

#[tokio::test(start_paused = true)]
async fn operator_reads_report_a_failed_session_restore_while_rollback_is_held() {
    assert_operator_reads_during_rollback(true).await;
}

/// The RFC 8212 preflight's presence proof must not anchor the remainder
/// walk's stall budget. A down eBGP neighbor with an import-presence change
/// makes the preflight query the RIB at the start; the cohort's transition
/// then takes 130 s. The remainder's first RIB command comes after that and
/// completes at once, so the reload commits.
///
/// LOAD-BEARING: handing the preflight the transaction's forward budget
/// leaves it expired when the remainder starts, and the reload rolls back
/// although every unit completed.
#[tokio::test(start_paused = true)]
async fn rfc8212_preflight_does_not_anchor_the_remainder_walk_budget() {
    use rustbgpd_api::peer_types::ResolvedPeerPolicy;

    let peer = |last| IpAddr::V4(Ipv4Addr::new(10, 41, 5, last));
    let cohort = [peer(1), peer(2)];
    let single = peer(3);
    let down = peer(4);
    let (mut manager, mut rib_rx) = rfc8212_status_manager();
    let rib_task = tokio::spawn(async move {
        while let Some(update) = recv_after_clean_restore(&mut rib_rx).await {
            match update {
                RibUpdate::QueryPeerRetainedStale { reply, .. } => {
                    let _ = reply.send(0);
                }
                RibUpdate::ReplacePeerExportPolicies { reply, .. } => {
                    tokio::time::sleep(RIB_BATCH_REPLY_TIMEOUT + Duration::from_secs(10)).await;
                    let _ = reply.send(Ok(rustbgpd_rib::ExportPolicyCohortOutcome::Committed));
                }
                RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    sole_replacement(replacements);
                    let _ = reply.send(Ok(Vec::new()));
                }
                RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                } => {
                    let _ = reply.send(Ok(replacements
                        .iter()
                        .rev()
                        .map(
                            |replacement| rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                                original_matched: false,
                                peer: replacement.peer,
                            },
                        )
                        .collect()));
                }
                _ => {}
            }
        }
    });
    for address in cohort.into_iter().chain([single]) {
        insert_test_managed_peer(
            &mut manager,
            address,
            acking_policy_handle(address, SessionState::Established),
            false,
        );
    }
    insert_test_managed_peer(
        &mut manager,
        down,
        acking_policy_handle(down, SessionState::Idle),
        false,
    );
    manager.peers.get_mut(&key(down)).unwrap().import_policy = Some(
        crate::config::reserved_rfc8212_deny_chain(crate::config::RFC8212_MISSING_IMPORT_POLICY),
    );
    let export = |address, chain| ResolvedPeerPolicy {
        address,
        interface: None,
        vrf: None,
        import_policy: None,
        export_policy: Some(distinct_deny_policy_chain(chain)),
    };
    let result = manager
        .apply_resolved_policy_snapshot(vec![
            export(cohort[0], 0),
            export(cohort[1], 0),
            export(single, 1),
            ResolvedPeerPolicy {
                address: down,
                interface: None,
                vrf: None,
                import_policy: Some(deny_policy_chain()),
                export_policy: None,
            },
        ])
        .await;
    assert!(
        result.is_ok(),
        "every unit completed, so the reload must commit: {result:?}"
    );
    rib_task.abort();
}
