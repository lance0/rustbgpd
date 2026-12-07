//! Actual `GroupRibOut::add_rs_member` posting visits for the qualified clean
//! and authoritative moves, via the existing `group_work` counters. Every cell
//! runs real forward and restore; a qualified install registers the member,
//! builds the first control index once and makes zero repeated posting visits,
//! with count and wire consumers checked. All cells print; failures aggregate.

use super::*;
use crate::attr_set::AttrSet;
use crate::manager::distribution::CleanPolicyTransitionAdvance;
use crate::manager::slice_timing::group_work;
use crate::update::{
    ExportPolicyCohortOutcome, ExportPolicyRestoreOutcome, PeerExportPolicyRestoreReceipt,
};
use rustbgpd_wire::{Ipv4Prefix, LargeCommunity, PathAttribute};

use super::commit_source_retirement::drain_retirement;

const RS_ASN: u32 = 64_512;
const MEMBER_BASE: u32 = 65_000;
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
const COMMIT_STAGE: &str = "shared_transition_member_commits";
const OLD_TAG: u32 = 0xFDE8_0001;
const NEW_TAG: u32 = 0xFDE8_0002;

/// `early, scan, post, common, member_named, rs_named, duplicate, adjust`.
fn deltas(before: &Work, after: &Work) -> [usize; 8] {
    let n = |stage: &'static str| {
        after.get(stage).copied().unwrap_or(0) - before.get(stage).copied().unwrap_or(0)
    };
    [
        n("rs_member_install_early_return"),
        n("rs_member_install_index_scan"),
        n("rs_member_install_index_post"),
        n("rs_member_install_common"),
        n("rs_member_install_member_named"),
        n("rs_member_install_rs_named"),
        n("rs_member_install_duplicate"),
        n("rs_member_install_adjust"),
    ]
}

type Work = BTreeMap<&'static str, usize>;

fn fixture_prefix(index: usize) -> Ipv4Prefix {
    let third = u8::try_from(index >> 8).expect("fixture prefixes fit one /16 block");
    let fourth = u8::try_from(index & 0xff).expect("fixture prefixes fit one octet");
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, third, fourth), 32)
}

fn large(function: u32, target: u32) -> LargeCommunity {
    LargeCommunity {
        global_admin: RS_ASN,
        local_data1: function,
        local_data2: target,
    }
}

fn row_controls(index: usize) -> (Vec<u32>, Vec<LargeCommunity>) {
    match index % 20 {
        0 if (index / 20).is_multiple_of(2) => (vec![], vec![large(0, 0), large(1, MEMBER_BASE)]),
        0 => (vec![], vec![large(0, 0)]),
        5 => (vec![MEMBER_BASE], vec![]),
        10 => (vec![RS_ASN], vec![]),
        _ => (vec![], vec![]),
    }
}

fn drain(receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>]) {
    for receiver in receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
}

fn take<T, E: std::fmt::Debug>(mut response: oneshot::Receiver<Result<T, E>>) -> Result<T, String> {
    response
        .try_recv()
        .map_err(|error| format!("{error:?}"))?
        .map_err(|error| format!("{error:?}"))
}

/// Drive the parked transition to its commit, retire its inputs, and send the
/// typed terminal reply. A handoff or a deferred member fails the cell.
pub(super) fn settle(manager: &mut RibManager, peers: &[PeerId]) -> Result<(), String> {
    let mut done = loop {
        let Some(pending) = manager.pending_clean_policy_transition.take() else {
            return Err("command parked no clean transition".into());
        };
        match manager.advance_clean_policy_transition(pending) {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Committed(done) => break done,
            CleanPolicyTransitionAdvance::Fallback(mut failed, cause) => {
                let cleanup = failed.discard_uncommitted_transition(manager);
                return Err(format!("handed off ({cause:?}): {cleanup:?}"));
            }
        }
    };
    let elapsed = done.elapsed();
    let deferred = std::mem::take(&mut done.deferred);
    let restore = done.take_restore_commit(manager);
    let reply = done.take_reply();
    manager.with_replacement_readiness_age(elapsed, |manager| done.retire_inputs(manager));
    if !deferred.is_empty() {
        return Err(format!("deferred members {deferred:?}"));
    }
    match (restore, reply) {
        (Some((sender, result)), None) => {
            let restored = matches!(&result, Ok(ExportPolicyRestoreOutcome::Committed(receipts)) if receipts.len() == peers.len() && receipts.iter().all(|receipt| matches!(receipt, PeerExportPolicyRestoreReceipt::Restored { .. })));
            let _ = sender.send(result);
            restored
                .then_some(())
                .ok_or_else(|| "restore outcome is not fully restored".to_owned())
        }
        (None, Some(sender)) => sender
            .send(Ok(ExportPolicyCohortOutcome::Committed))
            .map_err(|_| "forward reply dropped".to_owned()),
        _ => Err("transition terminal shape mismatch".into()),
    }
}

fn apply(
    manager: &mut RibManager,
    authoritative: bool,
    forward: bool,
    peers: &[PeerId],
    policy: &PolicyChain,
) -> Result<(), String> {
    let replacements = batch_replacements(peers, policy);
    match (authoritative, forward) {
        (false, true) => {
            let (reply, _response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements,
                reply,
            });
            settle(manager, peers)
        }
        (false, false) => {
            let (reply, _response) = oneshot::channel();
            manager.handle_update(RibUpdate::RestorePeerExportPolicies {
                replacements,
                reply,
            });
            settle(manager, peers)
        }
        (true, true) => {
            let (reply, response) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            });
            let deferred = take(response)?;
            deferred
                .is_empty()
                .then_some(())
                .ok_or_else(|| format!("authoritative forward deferred {deferred:?}"))
        }
        (true, false) => {
            let (reply, response) = oneshot::channel();
            manager.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            });
            let receipts = take(response)?;
            (receipts.len() == peers.len()
                && receipts.iter().all(|receipt| {
                    matches!(receipt, PeerExportPolicyRestoreReceipt::Restored { .. })
                }))
            .then_some(())
            .ok_or_else(|| format!("authoritative restore receipts {receipts:?}"))
        }
    }
}

/// Print one cell's tally and check its install, consumers and wire.
#[expect(
    clippy::too_many_arguments,
    reason = "one cell reports every consumer against the same install"
)]
fn check_direction(
    failures: &mut Vec<String>,
    label: &str,
    manager: &RibManager,
    peers: &[PeerId],
    receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    dims: (usize, usize),
    visits: [usize; 8],
    moves: usize,
    eligible: &HashSet<Prefix>,
    counts: (usize, usize),
    tag: u32,
) -> bool {
    let (rows, members) = dims;
    let (suppressed, tagged) = counts;
    let (early, scan, post, common) = (visits[0], visits[1], visits[2], visits[3]);
    let (named_member, named_rs, duplicate, adjust) = (visits[4], visits[5], visits[6], visits[7]);
    let Some(gid) = manager.grouped_member_of(peers[0]) else {
        failures.push(format!("{label}: first member not grouped"));
        return false;
    };
    let group = &manager.group_ribs[&gid];
    let posted = common + named_member + named_rs - duplicate;
    let installed = peers
        .iter()
        .filter(|peer| group.rs_member_installed_for_test(**peer))
        .count();
    println!(
        "posting-visits\t{label}\trows={rows}\tmembers={members}\traw={}\tposted={posted}\tfirst_index_scan={scan}\tfirst_index_post={post}\tcommon={common}\tmember_named={named_member}\trs_named={named_rs}\tduplicate_skips={duplicate}\tslot_adjust={adjust}\tearly_returns={early}\tinstalled={installed}\tsuppressed={suppressed}\tqualified_moves={moves}",
        scan + post + common + named_member + named_rs,
    );
    let mut wire_bad = 0;
    for receiver in receivers.iter_mut() {
        let mut got = HashSet::new();
        let (mut withdrew, mut untagged) = (0, 0);
        while let Ok(update) = receiver.try_recv() {
            let update = delivered(update);
            withdrew += update.unicast_withdrawals().count();
            for (position, route) in update.announce.iter().enumerate() {
                if update.announces(position) {
                    untagged += usize::from(!route.communities().contains(&tag));
                    got.insert(route.prefix);
                }
            }
        }
        wire_bad += usize::from(&got != eligible || withdrew != 0 || untagged != 0);
    }
    let want = rows - suppressed;
    let adjustment = -i64::try_from(suppressed).unwrap_or(i64::MAX);
    let advertised_bad = peers
        .iter()
        .filter(|peer| {
            group.advertised_count_for(**peer) != want
                || group.rs_count_adjust_for_test(**peer) != [adjustment, 0]
        })
        .count();
    let indexed = group.rs_index_rows().len();
    let ok = posted == 0
        && adjust == 0
        && early == 0
        && duplicate == 0
        && ((scan, post) == (0, 0) || (scan, post) == (rows, rows))
        && moves == members
        && group.members.len() == members
        && installed == members
        && group.table.len() == rows
        && indexed == tagged
        && advertised_bad == 0
        && wire_bad == 0;
    if !ok {
        failures.push(format!(
            "{label}: posted={posted} adjust={adjust} early={early} duplicate={duplicate} first_index={scan}/{post} moves={moves} members={} installed={installed} rows={} indexed={indexed}/{tagged} advertised_bad={advertised_bad} wire_bad={wire_bad}",
            group.members.len(),
            group.table.len(),
        ));
    }
    true
}

fn run_cell(name: &str, authoritative: bool, members: usize, rows: usize) -> Vec<String> {
    let mut failures = Vec::new();
    let old = community_chain(OLD_TAG);
    let next = community_chain(NEW_TAG);
    let (mut manager, peers, mut receivers) =
        direct_clean_transition_fixture(&old, members, 0, None, Some(RS_ASN));
    let mut eligible = HashSet::new();
    let (mut suppressed, mut tagged) = (0, 0);
    for first in (0..rows).step_by(128) {
        let mut routes = Vec::new();
        for index in first..(first + 128).min(rows) {
            let (communities, large_communities) = row_controls(index);
            tagged += usize::from(!communities.is_empty() || !large_communities.is_empty());
            let suppressed_here = crate::manager::distribution::rs_control::rs_control_verdict(
                &communities,
                &large_communities,
                RS_ASN,
                MEMBER_BASE,
            )
            .0;
            suppressed += usize::from(suppressed_here);
            if !suppressed_here {
                eligible.insert(Prefix::V4(fixture_prefix(index)));
            }
            let mut route =
                crate::test_support::make_route_with_lp(fixture_prefix(index), SOURCE, 100);
            AttrSet::edit(&mut route.attributes, |attributes| {
                if !communities.is_empty() {
                    attributes.push(PathAttribute::Communities(communities));
                }
                if !large_communities.is_empty() {
                    attributes.push(PathAttribute::LargeCommunities(large_communities));
                }
            });
            routes.push(route);
        }
        churn_fixture_source(&mut manager, routes, vec![]);
        drain(&mut receivers);
    }
    if tagged * 20 < rows * 3 - 20 || suppressed == 0 || suppressed >= rows {
        failures.push(format!(
            "{name}: fixture tagged={tagged} suppressed={suppressed}/{rows}"
        ));
        return failures;
    }

    for forward in [true, false] {
        let policy = if forward { &next } else { &old };
        if !forward {
            drain_retirement(&mut manager);
            while manager.process_next_route_chunk() {}
            drain(&mut receivers);
        }
        let before = group_work();
        let result = apply(&mut manager, authoritative, forward, &peers, policy);
        let after = group_work();
        let stage = if forward { "forward" } else { "restore" };
        let label = format!("{name} {stage}");
        if let Err(message) = result {
            failures.push(format!("{label}: {message}"));
            return failures;
        }
        if authoritative {
            crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
        }
        let moves = after.get(COMMIT_STAGE).copied().unwrap_or(0)
            - before.get(COMMIT_STAGE).copied().unwrap_or(0);
        if !check_direction(
            &mut failures,
            &label,
            &manager,
            &peers,
            &mut receivers,
            (rows, members),
            deltas(&before, &after),
            moves,
            &eligible,
            (suppressed, tagged),
            if forward { NEW_TAG } else { OLD_TAG },
        ) {
            return failures;
        }
    }
    failures
}

/// Run all four cells even when one fails, then report every failure together.
fn run_matrix(name: &str, authoritative: bool) {
    let mut failures = Vec::new();
    for members in [8_usize, 32] {
        for rows in [1024_usize, 4096] {
            let label = format!("{name} members={members} rows={rows}");
            let cell = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_cell(name, authoritative, members, rows)
            }))
            .unwrap_or_else(|_| vec!["cell panicked".to_owned()]);
            failures.extend(
                cell.into_iter()
                    .map(|failure| format!("{label}: {failure}")),
            );
        }
    }
    assert!(
        failures.is_empty(),
        "{} posting-visit cell failure(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn add_rs_member_posting_visits_clean_matrix() {
    run_matrix("clean", false);
}

#[test]
fn add_rs_member_posting_visits_authoritative_matrix() {
    run_matrix("authoritative", true);
}
