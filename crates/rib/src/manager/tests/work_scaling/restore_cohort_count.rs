//! One tagged route-server cohort restored through the real RIB actor,
//! counting the logical restore commands, the physical actor polls and the
//! checkpoints they pass.
//!
//! Seventy percent of the changed rows carry an RFC 7947 control community
//! naming no member, and ten percent carry `0:<member 0>`, so the restore
//! needs per-target rule classes. The fixture sends the peer manager's
//! sequence: the clean restore first; after a zero-move handoff, the
//! authoritative batch once; then a paced command for each member either
//! hands back, derived from the reply (applied, pending, cost) rather than
//! one fixed command per member.
//!
//! The paced boundary is forced with the command's own turn budget injected
//! as elapsed time, so no wall clock decides how many members a command
//! applies. Nor does one split a poll: the counting tests run on paused
//! Tokio time and an unreachable flush poll budget, so a slow poll never
//! ends a clean-transition stride early. The restore always ends on the
//! exact OLD chain and wire, and member 0 never receives a row that names
//! it.

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, poll_fn};
use std::time::Duration;

use super::*;
use crate::manager::distribution::PACED_TURN_BUDGET;
use crate::manager::slice_timing;
use crate::update::{
    ExportPolicyRestoreOutcome, PeerExportPolicyReplacement, PeerExportPolicyRestoreReceipt,
};

const OLD: u32 = 0xFC00_0001;
const NEW: u32 = 0xFC00_0011;
/// Rows each member holds, fixed across cohort sizes.
const ROWS: usize = 512;
/// `0:64999` is an RFC 7947 control community (administrator 0) naming no
/// member: it tags the changed rows without suppressing a receiver. Seventy
/// percent of them carry it, matching the measured tagged route-server fleet.
const CONTROL: u32 = 64_999;
/// `0:<member 0's ASN>`: do not announce to member 0. Ten percent of the
/// rows, none of them carrying [`CONTROL`], name it.
const NOT_MEMBER_0: u32 = 65_100;

fn names_member_0(row: usize) -> bool {
    row % 100 >= 90
}

type Wire = BTreeMap<Prefix, (PeerId, u32, Vec<u32>)>;

const JOB: &str = "authoritative_cohort";
const CLEAN: &str = "clean_transition";

/// What the whole restore cost, split into the two units the contract names.
#[derive(Debug, Default)]
struct Observation {
    /// Logical restore commands completed: the clean restore, an
    /// authoritative batch after a handoff, and every paced command.
    commands: usize,
    /// Zero-move handoffs of the clean restore.
    handoffs: usize,
    paced_commands: usize,
    deferred: usize,
    restored: usize,
    not_found: usize,
    /// Every physical poll of `run_actor`.
    total_polls: usize,
    /// The subset of polls that passed a readiness checkpoint, i.e. executed
    /// actor work.
    working_polls: usize,
    /// Checkpoints passed across every poll.
    checkpoints: usize,
}

/// Member `index`'s view under `tag`: every seeded row, less the rows that
/// name member 0 when it is member 0, with the control communities scrubbed
/// at the egress seam.
fn expected_wire(tag: u32, index: usize) -> Wire {
    (0..ROWS)
        .filter(|&row| index != 0 || !names_member_0(row))
        .map(|row| (Prefix::V4(prefix(1, row)), (external(), 100, vec![tag])))
        .collect()
}

/// Replay one receiver's updates into the prefixes and attributes it holds
/// now. Shared announcements are row payloads delivered to several receivers;
/// `announces` applies this receiver's source and rule exclusions, which is
/// the view the transport actually forwards.
///
/// Also returns every prefix announced at any point, so a row the receiver
/// must never get is caught even if a later withdrawal removes it.
fn read_wire(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) -> (Wire, BTreeSet<Prefix>) {
    let mut wire = Wire::new();
    let mut announced = BTreeSet::new();
    while let Ok(update) = receiver.try_recv() {
        for &(prefix, _) in update.unicast_withdrawals() {
            wire.remove(&prefix);
        }
        for (index, row) in update.announce.iter().enumerate() {
            if update.announces(index) {
                announced.insert(row.prefix);
                wire.insert(
                    row.prefix,
                    (row.peer, row.local_pref(), row.communities().to_vec()),
                );
            }
        }
    }
    (wire, announced)
}

/// Read member `index`'s wire and check that member 0 never got a row that
/// names it.
fn read_member_wire(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    index: usize,
    context: &str,
) -> Wire {
    let (wire, announced) = read_wire(receiver);
    if index == 0 {
        let leaked: Vec<_> = (0..ROWS)
            .filter(|&row| names_member_0(row))
            .map(|row| Prefix::V4(prefix(1, row)))
            .filter(|prefix| announced.contains(prefix))
            .collect();
        assert!(
            leaked.is_empty(),
            "{context}: member 0 received rows tagged 0:{NOT_MEMBER_0}: {leaked:?}"
        );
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

/// The peer manager's restore sequence for one prior chain: the clean
/// restore; after a zero-move handoff, the authoritative batch once; then the
/// paced walk over the members either hands back, driven by each reply's
/// applied/pending/cost.
async fn restore_walk(
    tx: mpsc::Sender<RibUpdate>,
    metrics: &BgpMetrics,
    members: &[PeerId],
    old: &rustbgpd_policy::PolicyChain,
) -> Observation {
    let mut run = Observation::default();
    let jobs = |job: &str| job == JOB || job == CLEAN;
    assert_paced_fallbacks_where(metrics, jobs, &[]);
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::RestorePeerExportPolicies {
        replacements: replacements(members, old),
        reply,
    })
    .await
    .expect("actor accepts the clean restore");
    run.commands += 1;
    let receipts = match response
        .await
        .expect("clean restore reply")
        .expect("clean restore result")
    {
        ExportPolicyRestoreOutcome::Committed(receipts) => receipts,
        ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore => {
            run.handoffs += 1;
            let (reply, response) = oneshot::channel();
            tx.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements: replacements(members, old),
                reply,
            })
            .await
            .expect("actor accepts the rollback batch");
            run.commands += 1;
            response
                .await
                .expect("rollback batch reply")
                .expect("rollback batch result")
        }
    };
    assert_eq!(receipts.len(), members.len(), "one receipt per member");
    assert!(
        receipts
            .iter()
            .map(PeerExportPolicyRestoreReceipt::peer)
            .eq(members.iter().rev().copied()),
        "receipts in rollback execution order"
    );
    // Inspect at the first reply, before any per-member restore can count.
    assert_paced_fallbacks_where(metrics, jobs, &[]);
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
    // A clean-transition stride ends when its poll has run the flush budget
    // (a std clock) or the actor's service deadline passes (Tokio time), so
    // a slow poll would split a phase into extra polls. With this budget and
    // the callers' paused Tokio time, neither clock ends a stride and the
    // poll count depends only on the input.
    manager.flush_poll_budget = Duration::from_secs(3600);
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
        let tag = if index % 100 < 70 {
            CONTROL
        } else if names_member_0(index) {
            NOT_MEMBER_0
        } else {
            continue;
        };
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![tag]));
        });
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    for (index, receiver) in receivers.iter_mut().enumerate() {
        assert_eq!(
            read_member_wire(receiver, index, "initial export"),
            expected_wire(NEW, index),
            "member {index} initial export"
        );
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
    let mut checkpoints = 0_usize;
    let driver = poll_fn(|cx| {
        let before = slice_timing::checkpoint_count();
        let state = actor.as_mut().poll(cx);
        total_polls += 1;
        let passed = slice_timing::checkpoint_count() - before;
        working_polls += usize::from(passed > 0);
        checkpoints += passed;
        state
    });
    let (manager, mut run) = tokio::join!(driver, restore_walk(tx, &metrics, &members, &old));
    run.total_polls = total_polls;
    run.working_polls = working_polls;
    run.checkpoints = checkpoints;

    assert_eq!(run.not_found, 0, "size {size}: no member departs");
    assert_eq!(run.restored, size, "size {size}: every member is restored");
    assert_eq!(
        (run.handoffs, run.deferred),
        (0, 0),
        "size {size}: the clean restore commits the whole cohort"
    );
    assert_eq!(
        manager.authoritative_transition_receipts.len(),
        receipts_before,
        "size {size}: no authoritative batch runs after a clean commit"
    );

    // Exact OLD policy and wire: the installed chain is the captured OLD
    // instance, every member is back in one cohort, and each receiver holds
    // exactly its OLD rows with the control community scrubbed.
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
            read_member_wire(receiver, index, &format!("size {size} restore")),
            expected_wire(OLD, index),
            "size {size}: member {index} restored export wire"
        );
    }
    run
}

/// Active fixture proof: one cohort, the real restore variants, and the exact
/// OLD policy and export witness. Prints the baseline counts the red probe
/// uses; it makes no claim about today's walk cost.
#[tokio::test(start_paused = true)]
async fn tagged_restore_cohort_restores_exact_old_policy_and_wire() {
    for size in [SMALL, LARGE] {
        let run = Box::pin(restore_cohort(size)).await;
        eprintln!(
            "K={size} rows={ROWS}: commands={} handoffs={} paced={} deferred={} restored={} \
             total_polls={} working_polls={} checkpoints={}",
            run.commands,
            run.handoffs,
            run.paced_commands,
            run.deferred,
            run.restored,
            run.total_polls,
            run.working_polls,
            run.checkpoints,
        );
    }
}

/// Restoring one cohort costs flat logical commands, physical actor polls
/// and checkpoints, not one command per moved member. Red on the parent,
/// whose batch refused the tagged cohort: 9/33 commands and 20/68 polls.
#[tokio::test(start_paused = true)]
async fn tagged_restore_cohort_command_and_poll_counts_are_flat_in_members() {
    const SLACK: usize = 4;
    let small = Box::pin(restore_cohort(SMALL)).await;
    let large = Box::pin(restore_cohort(LARGE)).await;
    eprintln!("K={SMALL} rows={ROWS}: {small:?}");
    eprintln!("K={LARGE} rows={ROWS}: {large:?}");
    assert!(
        small.commands <= 2 && large.commands <= 2,
        "the clean restore takes one or two logical commands at K={SMALL} and \
         K={LARGE}, not {} and {}",
        small.commands,
        large.commands,
    );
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
    assert!(
        large.checkpoints * 10 <= small.checkpoints * 11,
        "checkpoints grew from {} at K={SMALL} to {} at K={LARGE}, over 1.10x \
         (rows={ROWS})",
        small.checkpoints,
        large.checkpoints,
    );
}

/// The clean restore's receipts, in rollback execution order: a member not
/// registered at acceptance is `NotFound`, and a committed member is
/// `Restored`, matched only when its witness still names the live writer.
#[tokio::test]
async fn clean_restore_receipts_name_absent_and_matched_members() {
    let (tx, mut manager) = manager();
    let old = super::super::update_groups::community_chain(OLD);
    let new = super::super::update_groups::community_chain(NEW);
    let _receivers = members(&mut manager, 3, true, Some(&new));
    manager.handle_update(routes_from(external(), 0, 1, 16));
    drain_route_chunks(&mut manager);

    let absent = member(9);
    let live = manager.outbound_peers[&member(0)].clone();
    let (stale, _stale_rx) = mpsc::channel(1);
    let mut batch = replacements(&[member(0), member(1), absent, member(2)], &old);
    batch[0].original_registration =
        Some(crate::update::ExportRegistration::new(member(0), 1, &live));
    batch[1].original_registration =
        Some(crate::update::ExportRegistration::new(member(1), 1, &stale));
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::RestorePeerExportPolicies {
        replacements: batch,
        reply,
    })
    .await
    .unwrap();
    drop(tx);
    let (manager, outcome) = tokio::join!(manager.run_actor(), response);
    assert_eq!(
        outcome.unwrap().unwrap(),
        ExportPolicyRestoreOutcome::Committed(vec![
            PeerExportPolicyRestoreReceipt::Restored {
                peer: member(2),
                original_matched: false,
            },
            PeerExportPolicyRestoreReceipt::NotFound { peer: absent },
            PeerExportPolicyRestoreReceipt::Restored {
                peer: member(1),
                original_matched: false,
            },
            PeerExportPolicyRestoreReceipt::Restored {
                peer: member(0),
                original_matched: true,
            },
        ])
    );
    for index in 0..3 {
        assert_eq!(
            manager.export_chains.get(&member(index)),
            Some(&Some(old.clone()))
        );
    }
}

/// A member the clean restore sets aside (an outbound prefix limit with its
/// channel gone) is handed back `Deferred` and keeps NEW; only the others
/// are `Restored`.
#[tokio::test]
async fn clean_restore_hands_back_a_set_aside_member_deferred() {
    let (tx, mut manager) = manager();
    let old = super::super::update_groups::community_chain(OLD);
    let new = super::super::update_groups::community_chain(NEW);
    let mut receivers = members(&mut manager, 3, true, Some(&new));
    manager.handle_update(routes_from(external(), 0, 1, 16));
    drain_route_chunks(&mut manager);
    drop(receivers.remove(2));
    manager.outbound_prefix_limits.insert(
        member(2),
        crate::manager::outbound_prefix_limits::OutboundPrefixLimits::default(),
    );
    let batch = replacements(&[member(0), member(1), member(2)], &old);
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::RestorePeerExportPolicies {
        replacements: batch,
        reply,
    })
    .await
    .unwrap();
    drop(tx);
    let (manager, outcome) = tokio::join!(manager.run_actor(), response);
    let outcome = outcome.unwrap().unwrap();
    assert_eq!(
        outcome,
        ExportPolicyRestoreOutcome::Committed(vec![
            PeerExportPolicyRestoreReceipt::Deferred { peer: member(2) },
            PeerExportPolicyRestoreReceipt::Restored {
                peer: member(1),
                original_matched: false,
            },
            PeerExportPolicyRestoreReceipt::Restored {
                peer: member(0),
                original_matched: false,
            },
        ])
    );
    assert_eq!(
        manager.export_chains.get(&member(2)),
        Some(&Some(new.clone()))
    );
    assert_eq!(
        manager.export_chains.get(&member(0)),
        Some(&Some(old.clone()))
    );
}

/// A clean restore the transition hands back (a duplicate member falls back
/// as an ineligible shape) replies `RequiresAuthoritativeRestore` and
/// changes no chain.
#[tokio::test]
async fn clean_restore_handoff_changes_no_chain() {
    let (tx, mut manager) = manager();
    let old = super::super::update_groups::community_chain(OLD);
    let new = super::super::update_groups::community_chain(NEW);
    let _receivers = members(&mut manager, 2, true, Some(&new));
    manager.handle_update(routes_from(external(), 0, 1, 16));
    drain_route_chunks(&mut manager);
    let batch = replacements(&[member(0), member(1), member(0)], &old);
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::RestorePeerExportPolicies {
        replacements: batch,
        reply,
    })
    .await
    .unwrap();
    drop(tx);
    let (manager, outcome) = tokio::join!(manager.run_actor(), response);
    assert_eq!(
        outcome.unwrap(),
        Ok(ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore)
    );
    for index in 0..2 {
        assert_eq!(
            manager.export_chains.get(&member(index)),
            Some(&Some(new.clone()))
        );
    }
}
