//! An import change may outlive either its state query or refresh admission.
//! The outer commit and the end of the connection must agree which one
//! withdraws the old rows. Assertions read the real RIB, not wire output.

use super::*;

use rustbgpd_rib::route::{AspaContextId, ReceivedAt};
use rustbgpd_rib::update::ExportPolicyCohortOutcome;
use rustbgpd_rib::{AttrSet, Route, RouteOrigin};
use rustbgpd_transport::ImportPolicyInstall;
use rustbgpd_wire::{AspaValidation, Origin, PathAttribute, RpkiValidation};

/// Content-different from the prior `None` but still permits the seeded row:
/// the test is about which connection owns the retention, not a verdict.
fn permit_chain() -> PolicyChain {
    use rustbgpd_policy::{Policy, PolicyAction};

    PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action: PolicyAction::Permit,
    }])
}

/// The source session and RIB, with no outbound observer.
struct RetainedRows {
    mgr: PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
    source_peer: PeerId,
}

fn synthetic_route(peer: PeerId) -> Route {
    Route {
        prefix: prefix(),
        next_hop: SOURCE,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer,
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: ReceivedAt::now(),
        origin_type: RouteOrigin::Ebgp,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: AspaContextId::DEFAULT,
    }
}

/// Seed the row directly under the established session's identity, so the
/// fixture scripts no UPDATE exchange; the real session still owns the
/// Established/GR transition that creates the retention.
async fn seed_accepted_row(rib_tx: &mpsc::Sender<RibUpdate>, peer: PeerId, session_id: u64) {
    rib_tx
        .send(RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced: vec![synthetic_route(peer)],
            withdrawn: Vec::new(),
            flowspec_announced: Vec::new(),
            flowspec_withdrawn: Vec::new(),
            evpn_announced: Vec::new(),
            evpn_withdrawn: Vec::new(),
            validated_with: None,
        })
        .await
        .unwrap();
    rib_tx
        .send(RibUpdate::EndOfRib {
            peer,
            session_id,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .await
        .unwrap();
    await_loc_rib_count(rib_tx, 1).await;
}

fn established_rows() -> impl Future<Output = (RetainedRows, TcpStream)> {
    let (mgr, rib_tx, rib_task) = manager_with_rib();
    Box::pin(established_rows_on(mgr, rib_tx, rib_task))
}

/// [`established_rows`] on a manager whose RIB channel the caller owns, so a
/// test can gate or observe the manager's RIB traffic.
async fn established_rows_on(
    mut mgr: PeerManager,
    rib_tx: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
) -> (RetainedRows, TcpStream) {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    mgr.add_peer(make_config(SOURCE, SOURCE_ASN)).await.unwrap();
    let (source, session_id) = establish_source_with(&mut mgr, open).await;
    let source_peer = mgr.rib_peer_of(&key(SOURCE));
    seed_accepted_row(&rib_tx, source_peer, session_id).await;
    (
        RetainedRows {
            mgr,
            rib_tx,
            rib_task,
            source_peer,
        },
        source,
    )
}

/// One cohort transition's reply, recorded for the test instead of delivered:
/// the test releases the walk by sending it after its mid-walk observation.
struct HeldTransition {
    reply: oneshot::Sender<Result<ExportPolicyCohortOutcome, String>>,
    outcome: Result<ExportPolicyCohortOutcome, String>,
}

/// Forward every manager RIB update to the real RIB immediately, except the
/// one cohort export-policy transition, whose reply is recorded instead of
/// delivered. Holding only that reply leaves the sessions' own RIB traffic —
/// including a dropped connection's retention — flowing while the walk waits.
fn gated_rib(
    real: mpsc::Sender<RibUpdate>,
) -> (
    mpsc::Sender<RibUpdate>,
    mpsc::UnboundedReceiver<HeldTransition>,
    tokio::task::JoinHandle<()>,
) {
    let (manager_tx, mut manager_rx) = mpsc::channel(64);
    let (held_tx, held_rx) = mpsc::unbounded_channel();
    let forward = tokio::spawn(async move {
        while let Some(update) = manager_rx.recv().await {
            match update {
                RibUpdate::ReplacePeerExportPolicies {
                    preparation,
                    replacements,
                    reply,
                } => {
                    let (ack_tx, ack_rx) = oneshot::channel();
                    let forwarded = real
                        .send(RibUpdate::ReplacePeerExportPolicies {
                            preparation,
                            replacements,
                            reply: ack_tx,
                        })
                        .await;
                    if forwarded.is_err() {
                        return;
                    }
                    let held = held_tx.clone();
                    tokio::spawn(async move {
                        let outcome = ack_rx.await.unwrap_or_else(|_| {
                            Err("RIB dropped the transition reply".to_string())
                        });
                        let _ = held.send(HeldTransition { reply, outcome });
                    });
                }
                other => {
                    if real.send(other).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    (manager_tx, held_rx, forward)
}

/// The transaction's one forward install: a changed chain acknowledged while
/// Established. Its required Route Refresh cannot run once TCP drops.
async fn install_permit_while_established(fixture: &RetainedRows) {
    let commands = fixture.mgr.peers[&key(SOURCE)].handle().commands_sender();
    PeerHandle::update_import_policy_via(
        commands,
        Some(permit_chain()),
        ImportPolicyInstall::Change,
        None,
        rustbgpd_transport::CommandTicket::default(),
    )
    .await
    .expect("the Established source accepts a changed import chain");
}

/// The disconnect happens before the manager classifies the session. The
/// state query proves the manager observes it down before any refresh.
async fn disconnect_into_retention(fixture: &mut RetainedRows, source: TcpStream) {
    drop_source_into_retention(
        &mut fixture.mgr,
        &fixture.rib_tx,
        fixture.source_peer,
        source,
    )
    .await;
    let state = PeerHandle::query_state_with(
        fixture.mgr.peers[&key(SOURCE)].handle().commands_sender(),
        Duration::from_secs(1),
    )
    .await
    .expect("the retained session answers its state query");
    assert_ne!(
        state.fsm_state,
        SessionState::Established,
        "the manager observes the disconnect before any Route Refresh"
    );
}

async fn assert_rows_retained(fixture: &RetainedRows) {
    assert_eq!(
        peer_retention(&fixture.rib_tx, fixture.source_peer)
            .await
            .stale_routes,
        1,
        "the RIB still retains the row the prior chain accepted"
    );
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
}

async fn commit_scope(mgr: &mut PeerManager) {
    mgr.end_import_retention_scope(true)
        .await
        .expect("the committed scope settles its import retention");
}

/// The changed chain was recorded while still provisional, then the disconnect
/// bound it to this connection's retention. The one scope's commit must end
/// that retention. Pre-fix the install at Established binds nothing, the
/// record has no claim, and the commit has nothing to purge, so the retained
/// row stays selected.
#[tokio::test]
async fn a_change_racing_the_disconnect_is_ended_at_scope_commit() {
    let (mut fixture, source) = established_rows().await;

    fixture.mgr.begin_import_retention_scope();
    install_permit_while_established(&fixture).await;
    // The cohort records right after the install, before classifying the
    // peer; the disconnect then binds the claim to this connection's rows.
    fixture.mgr.record_import_retention(true, &key(SOURCE));
    disconnect_into_retention(&mut fixture, source).await;
    assert_rows_retained(&fixture).await;

    commit_scope(&mut fixture.mgr).await;
    assert_eq!(
        await_retention(&fixture.rib_tx, fixture.source_peer, 0)
            .await
            .stale_routes,
        0,
        "the commit ends the retention the changed chain predates"
    );
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    fixture.rib_task.abort();
}

/// Basic Route Refresh has no completion marker. Admission alone cannot
/// qualify an old row for retention on this connection.
#[tokio::test]
async fn committed_admitted_refresh_without_replay_completion_withdraws_on_drop() {
    let (mut fixture, source) = established_rows().await;

    fixture.mgr.begin_import_retention_scope();
    install_permit_while_established(&fixture).await;
    assert!(
        fixture
            .mgr
            .soft_reset_in_reporting_delivery(key(SOURCE), Vec::new(), true)
            .await
            .is_ok(),
        "the Established source admits the Route Refresh"
    );
    assert!(
        fixture.mgr.peers[&key(SOURCE)]
            .handle()
            .capture_import_retention_claim(),
        "writer admission is not proof of a replay under the installed policy"
    );
    fixture.mgr.record_import_retention(true, &key(SOURCE));

    commit_scope(&mut fixture.mgr).await;
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    assert_drop_withdraws(&mut fixture, source).await;
    fixture.rib_task.abort();
}

/// An honor change commits one neighbor at a time. Once a neighbor took the
/// new chain, a drop must withdraw the rows its old chain accepted, even while
/// the change still waits for another neighbor's RIB step.
#[tokio::test]
async fn honor_change_withdraws_on_a_drop_while_it_waits_for_another_neighbor() {
    for blackhole in [false, true] {
        let (mut fixture, source) = established_rows().await;
        let mgr = &mut fixture.mgr;
        let _ = install_import_recording_peer_at(mgr, &key(MEMBER), true, 0, None);
        // The walk follows the table's order, which is random per table: move
        // both neighbors to a new one until the source comes first.
        while mgr.peers.keys().next() != Some(&key(SOURCE)) {
            let neighbors = mgr.peers.drain();
            mgr.peers = PeerTable::new(&mgr.current_config);
            for (neighbor, managed) in neighbors {
                mgr.peers.insert(neighbor, managed);
            }
        }
        assert_eq!(mgr.peers.len(), 2);
        let held = key(MEMBER);
        mgr.peers.get_mut(&held).unwrap().pending_export_apply = true;
        let held = mgr.rib_peer_of(&held);

        let (manager_tx, mut manager_rx) = mpsc::channel(64);
        mgr.rib_tx = manager_tx;
        let real = fixture.rib_tx.clone();
        let (reached_tx, reached) = oneshot::channel();
        let relay = tokio::spawn(async move {
            let mut reached_tx = Some(reached_tx);
            while let Some(update) = manager_rx.recv().await {
                match update {
                    RibUpdate::ReplacePeerExportPolicy { peer, reply, .. } if peer == held => {
                        let _ = reached_tx.take().unwrap().send(reply);
                    }
                    other => real.send(other).await.unwrap(),
                }
            }
        });

        let walk = async {
            if blackhole {
                let enabled = !mgr.current_config.global.honor_blackhole;
                mgr.set_honor_blackhole(enabled, None).await
            } else {
                let enabled = !mgr.current_config.global.honor_graceful_shutdown;
                mgr.set_honor_graceful_shutdown(enabled, None).await
            }
        };
        let observe = async {
            let reply = reached.await.expect("the walk reaches the held neighbor");
            assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
            drop(source);
            await_loc_rib_count(&fixture.rib_tx, 0).await;
            reply.send(Ok(())).unwrap();
        };
        let (walked, ()) = tokio::join!(walk, observe);
        walked.expect("every neighbor took the change");
        relay.abort();
        fixture.rib_task.abort();
    }
}

async fn assert_drop_withdraws(fixture: &mut RetainedRows, source: TcpStream) {
    let id = fixture.mgr.peers[&key(SOURCE)].session_id();
    drop(source);
    await_back_to_idle(&mut fixture.mgr, id).await;
    await_loc_rib_count(&fixture.rib_tx, 0).await;
    assert_eq!(
        peer_retention(&fixture.rib_tx, fixture.source_peer)
            .await
            .stale_routes,
        0
    );
}

/// Reasserting the candidate on the now-down session cannot turn the earlier
/// Established install into proof that all retained rows predate it.
#[tokio::test]
async fn a_restore_ends_the_exposed_retention_before_a_later_commit() {
    let (mut fixture, source) = established_rows().await;

    install_permit_while_established(&fixture).await;
    disconnect_into_retention(&mut fixture, source).await;

    let _ = install_import_recording_peer_at(&mut fixture.mgr, &key(REFUSING), false, 1, None);
    let failure = fixture
        .mgr
        .apply_resolved_policy_snapshot_classified(
            vec![
                ResolvedPeerPolicy {
                    address: SOURCE,
                    interface: None,
                    vrf: None,
                    import_policy: Some(permit_chain()),
                    export_policy: None,
                },
                ResolvedPeerPolicy {
                    address: REFUSING,
                    interface: None,
                    vrf: None,
                    import_policy: Some(permit_chain()),
                    export_policy: None,
                },
            ],
            false,
        )
        .await
        .expect_err("the second member refuses the cohort edit");
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "the source's prior chain was restored: {}",
        failure.message
    );

    await_loc_rib_count(&fixture.rib_tx, 0).await;
    assert!(
        !fixture.mgr.peers[&key(SOURCE)]
            .handle()
            .capture_import_retention_claim()
    );
    fixture.rib_task.abort();
}

/// A second cohort member, driven by the recording session stub, so the
/// cohort partitions on two agreeing export-policy moves without a second
/// real TCP fixture.
const MEMBER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10));

/// Both cohort orderings use the same real import owner and RIB. The RIB
/// reply is the barrier after installation but before the manager probes the
/// source to dispatch its deferred refresh.
async fn cohort_rows() -> (
    RetainedRows,
    TcpStream,
    mpsc::UnboundedReceiver<HeldTransition>,
    tokio::task::JoinHandle<()>,
) {
    let (mut mgr, real_tx, rib_task) = manager_with_rib();
    let (manager_tx, held, forward) = gated_rib(real_tx);
    mgr.rib_tx = manager_tx.clone();
    // Reserve the recording member's ID before the real inbound session
    // allocates its own. Its exit notice must still resolve to SOURCE.
    let member_id = mgr.allocate_session_id();
    let _ = install_import_recording_peer_at(&mut mgr, &key(MEMBER), true, 0, None);
    assert_eq!(mgr.peers[&key(MEMBER)].session_id(), member_id);
    let (fixture, source) = Box::pin(established_rows_on(mgr, manager_tx, rib_task)).await;
    (fixture, source, held, forward)
}

fn cohort_targets() -> Vec<ResolvedPeerPolicy> {
    vec![
        ResolvedPeerPolicy {
            address: SOURCE,
            interface: None,
            vrf: None,
            import_policy: Some(permit_chain()),
            export_policy: Some(permit_chain()),
        },
        ResolvedPeerPolicy {
            address: MEMBER,
            interface: None,
            vrf: None,
            import_policy: None,
            export_policy: Some(permit_chain()),
        },
    ]
}

/// The cohort serves task exits between the RIB commit and the deferred
/// probe. A new static actor has the installed chain but no live rows yet.
#[tokio::test]
async fn replacement_between_install_and_refresh_does_not_inherit_an_ack() {
    use rustbgpd_transport::{TransportError, handle::SessionTaskExitNotice};

    let (mut fixture, _source, mut held, forward) = cohort_rows().await;
    let original = &fixture.mgr.peers[&key(SOURCE)];
    let id = original.session_id();
    let commands = original.handle().commands_sender();
    let notice = SessionTaskExitNotice::new(
        Some(fixture.mgr.session_notify_tx.clone()),
        SessionIdentity::primary(id),
        SOURCE,
    );
    let mut walk = Box::pin(
        fixture
            .mgr
            .apply_resolved_policy_snapshot_classified(cohort_targets(), false),
    );
    let transition = tokio::select! {
        r = &mut walk => panic!("walk finished before the deferred refresh: {r:?}"),
        t = held.recv() => t.expect("the install reached the RIB"),
    };
    // Stop the real actor, then report the failed writer through supervision.
    commands.send(PeerCommand::Shutdown).await.unwrap();
    commands.closed().await;
    let _ = notice.finish(Err(TransportError::WriterClosed));
    transition.reply.send(transition.outcome).unwrap();
    walk.await
        .expect("a replacement with no accepted rows may carry intent");
    let next = &fixture.mgr.peers[&key(SOURCE)];
    assert_ne!(next.session_id(), id);
    assert_eq!(next.import_policy, Some(permit_chain()));
    assert!(next.pending_refresh);
    forward.abort();
    fixture.rib_task.abort();
}

#[tokio::test]
async fn committed_timed_out_state_probe_withdraws_on_drop() {
    let (mut fixture, source, mut held, forward) = cohort_rows().await;
    let commands = fixture.mgr.peers[&key(SOURCE)].handle().commands_sender();
    let mut walk = Box::pin(
        fixture
            .mgr
            .apply_resolved_policy_snapshot_classified(cohort_targets(), false),
    );
    let transition = tokio::select! {
        r = &mut walk => panic!("walk finished before the deferred refresh: {r:?}"),
        t = held.recv() => t.expect("cohort reaches its RIB barrier"),
    };
    // Reserve every command slot *after* the actor acknowledged installation.
    // The deferred query reaches its admission deadline, not SessionGone;
    // the Established actor stays live and can accept the refresh itself.
    let permits = commands
        .reserve_many(commands.max_capacity())
        .await
        .unwrap();
    transition.reply.send(transition.outcome).unwrap();
    tokio::time::pause();
    tokio::time::timeout(PEER_QUERY_TIMEOUT + Duration::from_millis(1), &mut walk)
        .await
        .expect_err("deferred refresh must still wait for admission");
    drop(permits);
    tokio::time::resume();
    walk.await.expect("the deferred refresh was accepted");
    assert!(!fixture.mgr.peers[&key(SOURCE)].pending_refresh);
    assert!(
        fixture.mgr.peers[&key(SOURCE)]
            .handle()
            .capture_import_retention_claim(),
        "a non-clean commit must preserve the deferred import replay obligation"
    );
    assert_eq!(loc_rib_count(&fixture.rib_tx).await, 1);
    assert_drop_withdraws(&mut fixture, source).await;
    forward.abort();
    fixture.rib_task.abort();
}

/// The same change and disconnect, but through the real cohort apply instead
/// of a hand-recorded claim. The source's transport ends while the walk is
/// held at its cohort RIB transition: every member's import install has been
/// acknowledged and recorded by the walk itself, and the deferred Route
/// Refreshes are still ahead. The real staging/commit boundary the caller
/// owns (`apply_resolved_policy_snapshot_classified`) must then end the
/// retention the install's own connection created.
///
/// Pre-fix the Established install binds no claim, the walk records nothing,
/// and the commit has nothing to purge, so the retained row stays stale.
#[tokio::test]
async fn a_cohort_change_racing_the_disconnect_is_ended_at_the_real_commit() {
    let (mut fixture, source, mut held_transition, forward_task) = cohort_rows().await;
    let rib_tx = fixture.rib_tx.clone();
    let source_peer = fixture.source_peer;
    let source_commands = fixture.mgr.peers[&key(SOURCE)].handle().commands_sender();

    let walk = Box::pin(
        fixture
            .mgr
            .apply_resolved_policy_snapshot_classified(cohort_targets(), false),
    );
    let release_after_positive_down = async {
        let HeldTransition { reply, outcome } =
            tokio::time::timeout(Duration::from_secs(10), held_transition.recv())
                .await
                .expect("the cohort reaches its RIB transition")
                .expect("the RIB gate stays live");
        drop(source);
        // A returned non-Established state is the actor's own report that this
        // connection published its retention; a timed-out query is not.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let state =
                    PeerHandle::query_state_with(source_commands.clone(), Duration::from_secs(1))
                        .await;
                if state.is_some_and(|state| state.fsm_state != SessionState::Established) {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the source reports its retention after its transport drops");
        assert_eq!(
            await_retention(&rib_tx, source_peer, 1).await.stale_routes,
            1,
            "the RIB retains the row under the connection that dropped"
        );
        await_loc_rib_count(&rib_tx, 1).await;
        reply
            .send(outcome)
            .expect("the walk still awaits its cohort reply");
    };
    let (applied, ()) = tokio::join!(walk, release_after_positive_down);
    applied.expect("the cohort commits");

    // The deferred refresh skipped the now-Idle source, so only the commit
    // ends the retention the interrupted install already bound.
    assert_eq!(
        await_retention(&rib_tx, source_peer, 0).await.stale_routes,
        0,
        "the committing cohort purges the retention its changed import created"
    );
    await_loc_rib_count(&rib_tx, 0).await;

    // The walk held the source's BackToIdle notice; handling it now must not
    // restore the purged retention.
    while let Ok(notice) = fixture.mgr.session_notify_rx.try_recv() {
        fixture.mgr.handle_session_notification(notice).await;
    }
    assert_eq!(
        peer_retention(&rib_tx, source_peer).await.stale_routes,
        0,
        "the held BackToIdle notice does not restore the purged retention"
    );
    await_loc_rib_count(&rib_tx, 0).await;

    fixture.rib_task.abort();
    forward_task.abort();
}
