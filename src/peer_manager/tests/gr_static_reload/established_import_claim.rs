//! An import chain change accepted on a live Established connection, then the
//! connection ends before the manager can classify it and issue its Route
//! Refresh. The retention that follows belongs to that change's transaction:
//! the scope commit must end it. A refresh that was delivered, or a rollback
//! that restored the prior chain, disarms the claim instead, so the retained
//! row survives. Assertions read the RIB's retained and selected rows; no
//! outbound encoder or wire withdrawal is consulted.

use super::*;

use rustbgpd_rib::route::{AspaContextId, ReceivedAt};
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
        is_llgr_stale: false,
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

async fn established_rows() -> (RetainedRows, TcpStream) {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    let (mut mgr, rib_tx, rib_task) = manager_with_rib();
    mgr.add_peer(make_config(SOURCE, SOURCE_ASN), false)
        .await
        .unwrap();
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

/// The transaction's one forward install: a changed chain acknowledged while
/// Established. Its required Route Refresh cannot run once TCP drops.
async fn install_permit_while_established(fixture: &RetainedRows) {
    let commands = fixture.mgr.peers[&key(SOURCE)].handle().commands_sender();
    PeerHandle::update_import_policy_via(
        commands,
        Some(permit_chain()),
        ImportPolicyInstall::Change,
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

/// A delivered Route Refresh discharges the install. The later disconnect
/// creates retention the old scope must not end, so the row stays selected.
#[tokio::test]
async fn a_delivered_refresh_disarms_the_change_before_the_later_retention() {
    let (mut fixture, source) = established_rows().await;

    fixture.mgr.begin_import_retention_scope();
    install_permit_while_established(&fixture).await;
    assert!(
        fixture
            .mgr
            .soft_reset_in_reporting_delivery(key(SOURCE), Vec::new())
            .await
            .is_ok(),
        "the Established source admits the Route Refresh"
    );
    fixture.mgr.record_import_retention(true, &key(SOURCE));

    disconnect_into_retention(&mut fixture, source).await;
    commit_scope(&mut fixture.mgr).await;
    assert_rows_retained(&fixture).await;
    fixture.rib_task.abort();
}

/// A later member's refusal restores the source's prior chain. That restore
/// must disarm the claim this connection bound; otherwise a later committed
/// scope that re-records a claim would purge rows the restored chain accepts.
#[tokio::test]
async fn a_restore_disarms_the_change_before_a_later_commit() {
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
                    import_policy: Some(permit_chain()),
                    export_policy: None,
                },
                ResolvedPeerPolicy {
                    address: REFUSING,
                    interface: None,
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

    fixture.mgr.begin_import_retention_scope();
    fixture.mgr.record_import_retention(true, &key(SOURCE));
    commit_scope(&mut fixture.mgr).await;
    assert_rows_retained(&fixture).await;
    fixture.rib_task.abort();
}
