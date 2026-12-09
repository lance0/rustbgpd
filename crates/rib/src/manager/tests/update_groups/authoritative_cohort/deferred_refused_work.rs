//! A held mover with no admission proof leaves the authoritative batch turn
//! instead of running its whole-table resync inside it.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::super::*;
use super::refusal_count;
use crate::manager::update_groups::RecoveryFallbackCause;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const ROWS: usize = 64;
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 240);

/// Install the selection hold and a waiter, returning both halves the caller
/// must keep alive.
fn arm(mut manager: RibManager) -> (RibManager, mpsc::Receiver<OutboundRouteUpdate>) {
    manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![FAMILY],
        }],
    });
    let waiter = super::super::super::selection_deferral_dirty_rtbh::connect(
        &mut manager,
        WAITER,
        64,
        true,
        false,
    );
    assert!(
        manager.selection_deferred(FAMILY),
        "the hold must be active"
    );
    (manager, waiter)
}

fn count_batch_rows(manager: &mut RibManager) -> Arc<AtomicUsize> {
    let rows = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&rows);
    manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
        if stage == "resync_loc_rib_key" {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }));
    rows
}

fn cause_counts(manager: &RibManager) -> [f64; 4] {
    [
        "peer_limit",
        "daemon_limit",
        "allocation_failure",
        "ineligible_shape",
    ]
    .map(|cause| refusal_count(manager, cause))
}

/// Refuse the mover's proof without leaving it dirty: a fallback cause and no
/// retained list is the production refusal state.
fn refuse_proof(manager: &mut RibManager, peer: PeerId, cause: RecoveryFallbackCause) {
    manager.release_group_admitted_keys(peer);
    manager.set_group_recovery_fallback(peer, cause);
    assert!(manager.admission_proof_refused(peer));
    assert!(manager.initial_group_admitted(peer).is_none());
}

/// The real forward batch: rows visited by its trailing pass, members handed
/// to their paced commands, and the existing cohort causes.
fn run(
    manager: &mut RibManager,
    peers: &[PeerId],
    next_policy: &PolicyChain,
) -> (usize, Vec<PeerId>, [f64; 4]) {
    let rows = count_batch_rows(manager);
    let deferred = manager
        .apply_export_policy_replacements_deferring_residual(batch_replacements(peers, next_policy))
        .expect("the batch accepts one ready cohort");
    let causes = cause_counts(manager);
    (rows.load(Ordering::Relaxed), deferred, causes)
}

fn all_diverted(members: usize) -> (usize, Vec<PeerId>, [f64; 4]) {
    let old_policy = community_chain(0xFDE8_0101);
    let (manager, peers, _writers) =
        direct_clean_transition_fixture(&old_policy, members, ROWS, None, None);
    let (mut manager, _hold) = arm(manager);
    let causes = [
        RecoveryFallbackCause::PeerLimit,
        RecoveryFallbackCause::DaemonLimit,
        RecoveryFallbackCause::AllocationFailure,
    ];
    for (&peer, cause) in peers.iter().zip(causes.into_iter().cycle()) {
        refuse_proof(&mut manager, peer, cause);
    }
    run(&mut manager, &peers, &community_chain(0xFDE8_0102))
}

/// The batch still classifies K members, but none does a table walk in that turn.
#[test]
fn held_refused_cohort_batch_row_work_is_flat_in_members() {
    let (small_rows, small_deferred, small_causes) = all_diverted(8);
    let (large_rows, large_deferred, large_causes) = all_diverted(32);
    assert_eq!(
        (small_rows, large_rows),
        (0, 0),
        "batch-turn resync row visits at K=8/32"
    );
    assert_eq!((small_deferred.len(), large_deferred.len()), (8, 32));
    assert_eq!(small_causes, [3.0, 3.0, 2.0, 0.0]);
    assert_eq!(large_causes, [11.0, 11.0, 10.0, 0.0]);
}

/// Absence without a refusal is not an admission failure.
#[test]
fn cohort_diverts_only_held_members_with_a_refused_proof() {
    let old_policy = community_chain(0xFDE8_0103);
    let next_policy = community_chain(0xFDE8_0104);
    let (manager, peers, _writers) =
        direct_clean_transition_fixture(&old_policy, 4, 16, None, None);
    let (mut manager, _hold) = arm(manager);
    let (proved, absent, refused) = (peers[0], peers[1], peers[2]);
    assert!(manager.initial_group_admitted(proved).is_some());
    manager.release_group_admitted_keys(absent);
    assert!(manager.initial_group_admitted(absent).is_none());
    assert!(!manager.admission_proof_refused(absent));
    refuse_proof(&mut manager, refused, RecoveryFallbackCause::PeerLimit);
    let (rows, deferred, causes) = run(&mut manager, &[proved, absent, refused], &next_policy);

    assert_eq!(rows, 0, "the proved and absent movers stay shared");
    assert_eq!(deferred, vec![refused]);
    assert_eq!(causes, [1.0, 0.0, 0.0, 0.0]);
}

/// The other half of the predicate: a refused, proofless mover outside an
/// active hold has no held family and stays on the shared path.
#[test]
fn refused_proofs_outside_a_hold_stay_on_the_shared_path() {
    let old_policy = community_chain(0xFDE8_0105);
    let next_policy = community_chain(0xFDE8_0106);
    let (mut manager, peers, _writers) =
        direct_clean_transition_fixture(&old_policy, 3, 16, None, None);
    for &peer in &peers[..2] {
        refuse_proof(&mut manager, peer, RecoveryFallbackCause::PeerLimit);
    }
    assert!(!manager.selection_deferred(FAMILY));
    let (rows, deferred, causes) = run(&mut manager, &peers, &next_policy);

    assert!(deferred.is_empty(), "unheld refused movers stay shared");
    assert_eq!(rows, 0);
    assert_eq!(causes, [0.0; 4]);
}
