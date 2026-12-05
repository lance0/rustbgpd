//! One tagged route-server cohort restored through the real RIB actor,
//! counting the logical restore commands and the physical actor polls.
//!
//! Seventy percent of the changed rows carry an RFC 7947 control community
//! naming no member, so those rows are production-reachable tagged traffic.
//! A shared transition cannot carry per-target control forms, so the rollback
//! batch hands the cohort back and the peer manager's paced walk restores it.
//! The fixture sends the same two request variants and derives each next
//! command from the actor's reply (applied, pending, cost); it does not call
//! one fixed command per member.
//!
//! The paced boundary is forced with the command's own turn budget injected
//! as elapsed time, so no wall clock decides how many members a command
//! applies. The restore always ends on the exact OLD chain and wire.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::time::Duration;

use super::*;
use crate::manager::distribution::PACED_TURN_BUDGET;
use crate::manager::slice_timing;
use crate::update::{PeerExportPolicyReplacement, PeerExportPolicyRestoreReceipt};

const OLD: u32 = 0xFC00_0001;
const NEW: u32 = 0xFC00_0011;
/// Rows each member holds, fixed across cohort sizes.
const ROWS: usize = 512;
/// `0:64999` is an RFC 7947 control community (administrator 0) naming no
/// member: it tags the changed rows without suppressing a receiver. Seventy
/// percent of them carry it, matching the measured tagged route-server fleet.
const CONTROL: u32 = 64_999;

type Wire = BTreeMap<Prefix, (PeerId, u32, Vec<u32>)>;

const JOB: &str = "authoritative_cohort";

/// What the whole restore cost, split into the two units the contract names.
#[derive(Debug, Default)]
struct Observation {
    /// Logical restore commands completed: the batch plus every paced command.
    commands: usize,
    paced_commands: usize,
    deferred: usize,
    restored: usize,
    not_found: usize,
    /// Every physical poll of `run_actor`.
    total_polls: usize,
    /// The subset of polls that passed a readiness checkpoint, i.e. executed
    /// actor work.
    working_polls: usize,
}

/// The receiver-visible view under `tag`: every seeded row, with the control
/// community scrubbed at the egress seam.
fn expected_wire(tag: u32) -> Wire {
    (0..ROWS)
        .map(|index| (Prefix::V4(prefix(1, index)), (external(), 100, vec![tag])))
        .collect()
}

/// Replay one receiver's updates into the prefixes and attributes it holds
/// now. Shared announcements are row payloads delivered to several receivers;
/// `announces` applies this receiver's source and rule exclusions, which is
/// the view the transport actually forwards.
fn read_wire(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Wire {
    let mut wire = Wire::new();
    while let Ok(update) = receiver.try_recv() {
        for &(prefix, _) in update.unicast_withdrawals() {
            wire.remove(&prefix);
        }
        for (index, row) in update.announce.iter().enumerate() {
            if update.announces(index) {
                wire.insert(
                    row.prefix,
                    (row.peer, row.local_pref(), row.communities().to_vec()),
                );
            }
        }
    }
    wire
}

fn replacements(
    peers: &[PeerId],
    old: &rustbgpd_policy::PolicyChain,
) -> Vec<PeerExportPolicyReplacement> {
    peers
        .iter()
        .map(|&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(old.clone()),
        })
        .collect()
}

/// The rollback batch, then the peer manager's paced walk driven by each
/// reply's applied/pending/cost. One prior chain means one batch, whose
/// command order is the member order the production shape walk would send.
async fn restore_walk(
    tx: mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
    members: &[PeerId],
    old: &rustbgpd_policy::PolicyChain,
) -> Observation {
    let mut run = Observation::default();
    let (reply, response) = oneshot::channel();
    assert_paced_fallbacks_where(metrics, |job| job == JOB, &[]);
    tx.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
        replacements: replacements(members, old),
        reply,
    })
    .await
    .expect("actor accepts the rollback batch");
    run.commands += 1;
    let receipts = response
        .await
        .expect("rollback batch reply")
        .expect("rollback batch result");
    assert_eq!(receipts.len(), members.len(), "one receipt per member");
    // Inspect at the batch reply, before any per-member restore can count.
    assert_paced_fallbacks_where(
        metrics,
        |job| job == JOB,
        &[(JOB, "inventory_rejected", 1.0)],
    );
    let mut pending = Vec::new();
    for receipt in receipts {
        match receipt {
            PeerExportPolicyRestoreReceipt::Deferred { peer } => pending.push(peer),
            PeerExportPolicyRestoreReceipt::Restored { .. } => run.restored += 1,
            PeerExportPolicyRestoreReceipt::NotFound { .. } => run.not_found += 1,
        }
    }
    run.deferred = pending.len();

    let mut cost = None;
    let mut window = 1_usize;
    while !pending.is_empty() {
        let take = window.min(pending.len());
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::RestorePacedExportPolicies {
            replacements: replacements(&pending[..take], old),
            cost,
            reply,
        })
        .await
        .expect("actor accepts a paced restore");
        run.commands += 1;
        run.paced_commands += 1;
        let outcome = response
            .await
            .expect("paced restore reply")
            .expect("paced restore result");
        assert!(
            outcome.applied > 0,
            "a forced one-member turn must apply its first member"
        );
        assert_eq!(
            outcome.applied + outcome.pending.len() + outcome.skipped.len(),
            take,
            "the reply accounts for every offered member"
        );
        run.restored += outcome.applied;
        run.not_found += outcome.skipped.len();
        cost = outcome.cost;
        window = outcome.applied.saturating_mul(2).max(1);
        let rest = pending.split_off(take);
        pending = outcome.pending;
        pending.extend(rest);
    }
    drop(tx);
    run
}

/// One cohort already on NEW is restored to OLD through the real actor. The
/// fixture asserts the exact OLD chain and receiver wire, and reports what
/// the restore cost; it does not pin today's walk shape.
async fn restore_cohort(size: usize) -> Observation {
    let (tx, mut manager) = manager();
    let old = super::super::update_groups::community_chain(OLD);
    let new = super::super::update_groups::community_chain(NEW);
    let mut receivers = members(&mut manager, size, true, Some(&new));
    let group = manager.grouped_member_of(member(0));
    assert!(
        group.is_some() && (0..size).all(|index| manager.grouped_member_of(member(index)) == group),
        "size {size}: one cohort"
    );

    // Seventy percent of the changed rows carry a control form, so the cohort
    // reaches the production transition's shared-inventory decision.
    let mut update = routes_from(external(), 0, 1, ROWS);
    let RibUpdate::RoutesReceived { announced, .. } = &mut update else {
        unreachable!()
    };
    for (index, route) in announced.iter_mut().enumerate() {
        if index % 100 < 70 {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(vec![CONTROL]));
            });
        }
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let seeded = expected_wire(NEW);
    for receiver in &mut receivers {
        assert_eq!(read_wire(receiver), seeded, "initial export");
    }

    let members: Vec<PeerId> = (0..size).map(member).collect();
    let receipts_before = manager.authoritative_transition_receipts.len();
    // Inject the command's own turn budget plus one tick as elapsed, so the
    // real paced predicate hands every member after the first back. No wall
    // clock is read to choose the boundary.
    manager.paced_elapsed_for_test = Some(PACED_TURN_BUDGET + Duration::from_nanos(1));
    let metrics = manager.metrics.clone();

    let mut actor = Box::pin(manager.run_actor());
    let mut total_polls = 0_usize;
    let mut working_polls = 0_usize;
    let driver = poll_fn(|cx| {
        let before = slice_timing::checkpoint_count();
        let state = actor.as_mut().poll(cx);
        total_polls += 1;
        working_polls += usize::from(slice_timing::checkpoint_count() > before);
        state
    });
    let (manager, mut run) = tokio::join!(driver, restore_walk(tx, &metrics, &members, &old));
    run.total_polls = total_polls;
    run.working_polls = working_polls;

    assert_eq!(run.not_found, 0, "size {size}: no member departs");
    assert_eq!(run.restored, size, "size {size}: every member is restored");
    let batch = &manager.authoritative_transition_receipts[receipts_before];
    assert!(
        batch.restore,
        "size {size}: the first command is the rollback batch"
    );
    assert_eq!(batch.input_peers, size, "size {size}: batch input");
    assert_eq!(
        batch.candidate_cohorts, 1,
        "size {size}: one cohort reached the batch"
    );
    assert_eq!(
        batch.destination_builds, 1,
        "size {size}: cold destination built before inventory refusal"
    );

    // Exact OLD policy and wire: the installed chain is the captured OLD
    // instance, every member is back in one cohort, and each receiver holds
    // exactly its OLD rows with the control community scrubbed.
    let expected = expected_wire(OLD);
    for peer in &members {
        assert_eq!(
            manager.export_chains.get(peer),
            Some(&Some(old.clone())),
            "size {size}: {peer} is not back on its exact OLD chain"
        );
    }
    let restored_group = manager.grouped_member_of(member(0));
    assert!(
        restored_group.is_some()
            && (0..size).all(|index| manager.grouped_member_of(member(index)) == restored_group),
        "size {size}: the restored members form one cohort"
    );
    for (index, receiver) in receivers.iter_mut().enumerate() {
        assert_eq!(
            read_wire(receiver),
            expected,
            "size {size}: member {index} restored export wire"
        );
    }
    run
}

/// Active fixture proof: one cohort, the real restore variants, and the exact
/// OLD policy and export witness. Prints the baseline counts the red probe
/// uses; it makes no claim about today's walk cost.
#[tokio::test]
async fn tagged_restore_cohort_restores_exact_old_policy_and_wire() {
    for size in [SMALL, LARGE] {
        let run = Box::pin(restore_cohort(size)).await;
        eprintln!(
            "K={size} rows={ROWS}: commands={} paced={} deferred={} restored={} \
             total_polls={} working_polls={}",
            run.commands,
            run.paced_commands,
            run.deferred,
            run.restored,
            run.total_polls,
            run.working_polls,
        );
    }
}

/// Red probe on the parent: restoring one cohort should cost flat logical
/// commands and physical actor polls, not one command per moved member.
#[tokio::test]
#[ignore = "slice 1 adds the refusal cause only: the tagged cohort still restores one member per command, so K=8/32 costs 9/33 logical commands. Unignore when the batch commits or pages the cohort."]
async fn tagged_restore_cohort_command_and_poll_counts_are_flat_in_members() {
    const SLACK: usize = 4;
    let small = Box::pin(restore_cohort(SMALL)).await;
    let large = Box::pin(restore_cohort(LARGE)).await;
    eprintln!("K={SMALL} rows={ROWS}: {small:?}");
    eprintln!("K={LARGE} rows={ROWS}: {large:?}");
    assert!(
        large.commands <= small.commands + 1,
        "logical restore commands grew from {} at K={SMALL} to {} at K={LARGE} \
         (rows={ROWS}, forced elapsed={PACED_TURN_BUDGET:?}+1ns): the walk is still \
         one member per command",
        small.commands,
        large.commands,
    );
    assert!(
        large.total_polls <= small.total_polls + SLACK,
        "physical actor polls grew from {} at K={SMALL} to {} at K={LARGE} \
         (rows={ROWS}, forced elapsed={PACED_TURN_BUDGET:?}+1ns)",
        small.total_polls,
        large.total_polls,
    );
    assert!(
        large.working_polls <= small.working_polls + SLACK,
        "checkpoint-bearing actor polls grew from {} at K={SMALL} to {} at K={LARGE} \
         (rows={ROWS}, forced elapsed={PACED_TURN_BUDGET:?}+1ns)",
        small.working_polls,
        large.working_polls,
    );
}
