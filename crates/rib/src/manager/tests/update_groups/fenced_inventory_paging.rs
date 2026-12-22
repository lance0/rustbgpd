//! Bounded physical-slot paging for fenced clean-transition inventory walks.
use super::*;
use crate::PeerExportPolicyReplacement;
use crate::manager::POLICY_TRANSITION_ROUTE_SLICE;
use crate::manager::distribution::{CleanPolicyTransitionAdvance, PendingCleanPolicyTransition};
use crate::manager::slice_timing::group_work;
use crate::update::{
    CohortPreparation, DestinationPreparation, ExportPolicyCohortOutcome,
    ExportPolicyRestoreOutcome, PeerExportPolicyRestoreReceipt, RibReadinessQuery, RouteQueryScope,
};
use commit_source_retirement::{RS_ASN, drain_retirement};
use std::num::NonZeroU64;
use std::time::Duration;

fn slab_visits() -> usize {
    crate::test_support::VISITED_SLAB_SLOTS.get()
}

fn fenced_rows_metric() -> usize {
    group_work()
        .get("fenced_inventory_rows")
        .copied()
        .unwrap_or(0)
}

fn shared_inventory_checkpoints() -> usize {
    crate::manager::slice_timing::checkpoints()
        .get("shared_inventory")
        .copied()
        .unwrap_or(0)
}

fn rs_asn_scans() -> usize {
    group_work()
        .get("inventory_rs_asn_scans")
        .copied()
        .unwrap_or(0)
}

fn inventory_fallback_count(manager: &RibManager, cause: &str) -> f64 {
    counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "policy_inventory"), ("cause", cause)],
    )
}

fn clear_feeds(feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>]) {
    for feed in feeds {
        while feed.try_recv().is_ok() {}
    }
}

fn batch_replacements(peers: &[PeerId], policy: &PolicyChain) -> Vec<PeerExportPolicyReplacement> {
    peers
        .iter()
        .copied()
        .map(|peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: Some(policy.clone()),
        })
        .collect()
}

fn community_chain_with_nh_diff_on_one(
    community: u32,
    special_prefix: Ipv4Prefix,
    special_community: u32,
    set_next_hop_self: bool,
) -> PolicyChain {
    let mut special = deny_statement(special_prefix);
    special.action = PolicyAction::Permit;
    special
        .modifications
        .communities_add
        .push(special_community);
    // A tagged action-only change still stops the clean inventory:
    // RS-control variants and receiver suppression use the same column.
    special.modifications.communities_add.push(0xFDE9);
    if set_next_hop_self {
        special.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
    }
    let mut permit = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.communities_add.push(community);
    PolicyChain::new(vec![Policy {
        entries: vec![special, permit],
        default_action: PolicyAction::Deny,
    }])
}

fn community_chain_denying_one(community: u32, denied: Ipv4Prefix) -> PolicyChain {
    let deny = deny_statement(denied);
    let mut permit = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.communities_add.push(community);
    PolicyChain::new(vec![Policy {
        entries: vec![deny, permit],
        default_action: PolicyAction::Deny,
    }])
}

fn prepare_walk_result(
    manager: &mut RibManager,
    peer: PeerId,
    policy: &PolicyChain,
) -> Result<DestinationPreparation, String> {
    let (reply, mut response) = oneshot::channel();
    manager.begin_destination_prestage(peer, Some(policy), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    response.try_recv().unwrap()
}

struct MaintainedPairFixture {
    manager: RibManager,
    movers: Vec<PeerId>,
    feeds: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    src: usize,
    dst: usize,
    expected: BTreeMap<Prefix, u32>,
}

fn build_maintained_pair_fixture_with_policies(
    movers_count: usize,
    peak_rows: u32,
    live_rows: u32,
    source_policy: &PolicyChain,
    dest_policy: &PolicyChain,
    extra_occupied_policy: Option<&PolicyChain>,
) -> MaintainedPairFixture {
    build_maintained_pair_fixture_with_announce_chunk(
        movers_count,
        peak_rows,
        live_rows,
        source_policy,
        dest_policy,
        extra_occupied_policy,
        512,
    )
}

/// Build the fixture with one prefix announced per input so the destination
/// slab slot order follows the prefix index instead of `HashSet` iteration.
fn build_ordered_pair_fixture_with_policies(
    movers_count: usize,
    peak_rows: u32,
    live_rows: u32,
    source_policy: &PolicyChain,
    dest_policy: &PolicyChain,
    extra_occupied_policy: Option<&PolicyChain>,
) -> MaintainedPairFixture {
    build_maintained_pair_fixture_with_announce_chunk(
        movers_count,
        peak_rows,
        live_rows,
        source_policy,
        dest_policy,
        extra_occupied_policy,
        1,
    )
}

fn build_maintained_pair_fixture_with_announce_chunk(
    movers_count: usize,
    peak_rows: u32,
    live_rows: u32,
    source_policy: &PolicyChain,
    dest_policy: &PolicyChain,
    extra_occupied_policy: Option<&PolicyChain>,
    announce_chunk: u32,
) -> MaintainedPairFixture {
    assert!(live_rows <= peak_rows);
    let extra_incumbent = usize::from(extra_occupied_policy.is_some());
    let total_peers = movers_count + 1 + extra_incumbent;
    let (mut manager, all_peers, mut all_feeds) =
        direct_clean_transition_fixture(source_policy, total_peers, 0, None, Some(RS_ASN));

    let incumbent = all_peers[0];
    let (reply, mut rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&[incumbent], dest_policy),
        reply,
    });
    assert!(rx.try_recv().unwrap().is_ok());

    if let Some(other_policy) = extra_occupied_policy {
        let incumbent_other = all_peers[1];
        let (reply_other, mut rx_other) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&[incumbent_other], other_policy),
            reply: reply_other,
        });
        assert!(rx_other.try_recv().unwrap().is_ok());
    }
    clear_feeds(&mut all_feeds);
    drain_retirement(&mut manager);

    let mover_start = 1 + extra_incumbent;
    let src = manager.grouped_member_of(all_peers[mover_start]).unwrap();
    let dst = manager.grouped_member_of(incumbent).unwrap();
    assert_ne!(src, dst);

    let announce_step = usize::try_from(announce_chunk).unwrap();
    for start in (0..peak_rows).step_by(announce_step) {
        let end = start.saturating_add(announce_chunk).min(peak_rows);
        let routes = (start..end)
            .map(|i| make_route_with_lp(overlap_prefix(i), OVERLAP_SOURCE, 100))
            .collect();
        churn_fixture_source(&mut manager, routes, vec![]);
        clear_feeds(&mut all_feeds);
    }
    assert_eq!(manager.group_ribs[&dst].table.len(), peak_rows as usize);
    assert_eq!(
        manager.group_ribs[&dst].table.unicast_slot_count(),
        peak_rows as usize
    );

    if live_rows < peak_rows {
        for start in (live_rows..peak_rows).step_by(512) {
            let withdrawn = (start..(start + 512).min(peak_rows))
                .map(|i| Prefix::V4(overlap_prefix(i)))
                .collect();
            churn_fixture_source(&mut manager, vec![], withdrawn);
            clear_feeds(&mut all_feeds);
        }
    }
    assert_eq!(manager.group_ribs[&src].table.len(), live_rows as usize);
    assert_eq!(manager.group_ribs[&dst].table.len(), live_rows as usize);
    assert_eq!(
        manager.group_ribs[&dst].table.unicast_slot_count(),
        peak_rows as usize
    );

    let expected: BTreeMap<Prefix, u32> = (0..live_rows)
        .map(|i| (Prefix::V4(overlap_prefix(i)), 100))
        .collect();
    let movers = all_peers[mover_start..].to_vec();
    let feeds = all_feeds.split_off(mover_start);
    MaintainedPairFixture {
        manager,
        movers,
        feeds,
        src,
        dst,
        expected,
    }
}

fn verify_exact_mover_feeds(
    manager: &RibManager,
    movers: &[PeerId],
    feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    expected: &BTreeMap<Prefix, u32>,
    expected_tag: u32,
    expected_group: usize,
    label: &str,
) {
    for (&peer, feed) in movers.iter().zip(feeds.iter_mut()) {
        assert_eq!(
            manager.grouped_member_of(peer),
            Some(expected_group),
            "{label}: mover {peer:?} not in expected group {expected_group}"
        );
        let mut actual = BTreeMap::new();
        while let Ok(update) = feed.try_recv() {
            assert!(
                update.shared_withdraw.is_empty() && update.withdraw.is_empty(),
                "{label}: unexpected withdrawal on mover {peer:?}: shared={} private={:?}",
                update.shared_withdraw.len(),
                update.withdraw
            );
            assert!(
                update.end_of_rib.is_empty(),
                "{label}: unexpected EoR on mover {peer:?}"
            );
            for route in update.announce.iter() {
                assert_eq!(
                    route.peer,
                    peer_v4(OVERLAP_SOURCE),
                    "{label}: source peer mismatch"
                );
                assert_eq!(route.path_id, 0, "{label}: path_id mismatch");
                assert!(
                    route.communities().contains(&expected_tag),
                    "{label}: mover {peer:?} missing tag {expected_tag:#x} on {:?}",
                    route.prefix
                );
                assert!(
                    actual.insert(route.prefix, route.local_pref()).is_none(),
                    "{label}: duplicate announcement for {:?}",
                    route.prefix
                );
            }
        }
        assert_eq!(
            actual, *expected,
            "{label}: mover {peer:?} wire inventory mismatch"
        );
    }
}

struct PollStats {
    outcome: &'static str,
    peak_slab_visits_any_poll: usize,
    total_slab_visits: usize,
    fenced_rows: usize,
    total_shared_checkpoints: usize,
    total_rs_asn_scans: usize,
    walk_rs_asn_scans: usize,
    inv_missing_delta: f64,
    inv_incomplete_delta: f64,
}

fn drive_and_measure_polls(
    manager: &mut RibManager,
    peers: &[PeerId],
    is_restore: bool,
) -> PollStats {
    let missing0 = inventory_fallback_count(manager, "inventory_missing");
    let incomplete0 = inventory_fallback_count(manager, "inventory_incomplete");
    let fenced0 = fenced_rows_metric();
    let cp0 = shared_inventory_checkpoints();
    let asn0 = rs_asn_scans();
    let mut peak_slab_visits_any_poll = 0usize;
    let mut total_slab_visits = 0usize;
    let mut walk_rs_asn_scans = 0usize;

    let final_outcome = loop {
        let pending = manager
            .pending_clean_policy_transition
            .take()
            .expect("parked clean transition");
        let kind = pending.poll_kind().as_str();
        let elapsed = pending.elapsed();
        let sv0 = slab_visits();
        let asn_before = rs_asn_scans();
        let step = manager.with_replacement_readiness_age(elapsed, |manager| {
            manager.advance_clean_policy_transition(pending)
        });
        let sv_delta = slab_visits() - sv0;
        let asn_delta = rs_asn_scans() - asn_before;
        peak_slab_visits_any_poll = peak_slab_visits_any_poll.max(sv_delta);
        total_slab_visits += sv_delta;
        if kind != "prefix_snapshot" {
            walk_rs_asn_scans += asn_delta;
        }

        match step {
            CleanPolicyTransitionAdvance::Continue(next) => {
                manager.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Committed(mut done) => {
                let elapsed = done.elapsed();
                assert!(
                    done.deferred.is_empty(),
                    "unexpected deferred members: {:?}",
                    done.deferred
                );
                let restore = done.take_restore_commit(manager);
                let reply = done.take_reply();
                manager.with_replacement_readiness_age(elapsed, |manager| {
                    done.retire_inputs(manager);
                });
                if is_restore {
                    let (sender, result) = restore.expect("restore commit");
                    let receipts = match &result {
                        Ok(ExportPolicyRestoreOutcome::Committed(r)) => r,
                        other => panic!("unexpected restore result: {other:?}"),
                    };
                    assert_eq!(receipts.len(), peers.len());
                    assert!(
                        receipts
                            .iter()
                            .all(|r| matches!(r, PeerExportPolicyRestoreReceipt::Restored { .. }))
                    );
                    let _ = sender.send(result);
                } else {
                    let sender = reply.expect("forward reply");
                    let _ = sender.send(Ok(ExportPolicyCohortOutcome::Committed));
                }
                break "committed";
            }
            CleanPolicyTransitionAdvance::Fallback(mut failed, _cause) => {
                failed
                    .discard_uncommitted_transition(manager)
                    .expect("fallback cleanup");
                break "fallback";
            }
        }
    };

    PollStats {
        outcome: final_outcome,
        peak_slab_visits_any_poll,
        total_slab_visits,
        fenced_rows: fenced_rows_metric() - fenced0,
        total_shared_checkpoints: shared_inventory_checkpoints() - cp0,
        total_rs_asn_scans: rs_asn_scans() - asn0,
        walk_rs_asn_scans,
        inv_missing_delta: inventory_fallback_count(manager, "inventory_missing") - missing0,
        inv_incomplete_delta: inventory_fallback_count(manager, "inventory_incomplete")
            - incomplete0,
    }
}

struct MatrixPolicies {
    source: PolicyChain,
    dest: PolicyChain,
    other: PolicyChain,
    source_nh: PolicyChain,
    dest_nh: PolicyChain,
    nh_prefix: Ipv4Prefix,
    dest_tag: u32,
}

fn prepare_mode(
    fixture: &mut MaintainedPairFixture,
    policies: &MatrixPolicies,
    shape_name: &str,
    mode: &str,
) {
    let target_policy = if mode == "incomplete_stopped_cleared" {
        &policies.dest_nh
    } else {
        &policies.dest
    };
    match mode {
        "complete_prestage" => {
            assert_eq!(
                prepare_walk_result(&mut fixture.manager, fixture.movers[0], target_policy),
                Ok(DestinationPreparation::Staged)
            );
        }
        "missing_prestage" | "restore_no_prestage" => {
            assert!(fixture.manager.prestaged_inventory.is_none());
        }
        "incomplete_mid_prestage" => {
            let (pre_reply, _pre_rx) = oneshot::channel();
            fixture.manager.begin_destination_prestage(
                fixture.movers[0],
                Some(target_policy),
                pre_reply,
            );
            fixture.manager.flush_poll_budget = Duration::ZERO;
            for _ in 0..2 {
                if fixture.manager.pending_destination_prestage.is_some() {
                    fixture.manager.advance_destination_prestage();
                }
            }
            assert!(
                fixture.manager.pending_destination_prestage.is_some(),
                "{shape_name}: prestage unexpectedly finished in 2 pages"
            );
            fixture.manager.flush_poll_budget = Duration::from_millis(25);
        }
        "incomplete_wrong_dest" => {
            assert_eq!(
                prepare_walk_result(&mut fixture.manager, fixture.movers[0], &policies.other),
                Ok(DestinationPreparation::Staged)
            );
            assert!(fixture.manager.prepared_destination.is_none());
            assert!(fixture.manager.prestaged_inventory.is_some());
        }
        "incomplete_stopped_cleared" => {
            churn_fixture_source(
                &mut fixture.manager,
                vec![],
                vec![Prefix::V4(overlap_prefix(0))],
            );
            churn_fixture_source(
                &mut fixture.manager,
                vec![make_route_with_lp(policies.nh_prefix, OVERLAP_SOURCE, 100)],
                vec![],
            );
            clear_feeds(&mut fixture.feeds);
            assert_eq!(
                prepare_walk_result(&mut fixture.manager, fixture.movers[0], target_policy),
                Ok(DestinationPreparation::InventoryRejected)
            );
            churn_fixture_source(
                &mut fixture.manager,
                vec![],
                vec![Prefix::V4(policies.nh_prefix)],
            );
            churn_fixture_source(
                &mut fixture.manager,
                vec![make_route_with_lp(overlap_prefix(0), OVERLAP_SOURCE, 100)],
                vec![],
            );
            clear_feeds(&mut fixture.feeds);
        }
        _ => unreachable!(),
    }
}

fn assert_matrix_cell_stats(
    stats: &PollStats,
    movers_count: usize,
    dest_live: usize,
    dest_slots: usize,
    mode: &str,
    label: &str,
) {
    assert_eq!(stats.total_rs_asn_scans, movers_count, "{label}");
    assert_eq!(stats.walk_rs_asn_scans, 0, "{label}");
    if mode == "complete_prestage" {
        assert_eq!(stats.peak_slab_visits_any_poll, 0, "{label}");
        assert_eq!(stats.total_slab_visits, 0, "{label}");
        assert_eq!(stats.fenced_rows, 0, "{label}");
        assert_eq!(stats.inv_missing_delta, 0.0, "{label}");
        assert_eq!(stats.inv_incomplete_delta, 0.0, "{label}");
        return;
    }
    assert!(
        stats.peak_slab_visits_any_poll <= POLICY_TRANSITION_ROUTE_SLICE,
        "{label}: peak physical slab visits per poll {} exceeded page slice {} (dest_live={dest_live}, dest_slots={dest_slots})",
        stats.peak_slab_visits_any_poll,
        POLICY_TRANSITION_ROUTE_SLICE
    );
    assert!(stats.peak_slab_visits_any_poll >= 1, "{label}");
    assert_eq!(stats.total_slab_visits, dest_slots, "{label}");
    assert_eq!(stats.fenced_rows, dest_live, "{label}");
    assert!(
        stats.total_shared_checkpoints >= dest_slots,
        "{label}: readiness checkpoints ({}) must cover vacant holes too ({dest_slots})",
        stats.total_shared_checkpoints
    );
    let (expect_missing, expect_incomplete) =
        if matches!(mode, "incomplete_wrong_dest" | "incomplete_stopped_cleared") {
            (0.0, 1.0)
        } else {
            (1.0, 0.0)
        };
    assert_eq!(stats.inv_missing_delta, expect_missing, "{label}");
    assert_eq!(stats.inv_incomplete_delta, expect_incomplete, "{label}");
}

fn run_matrix_cell(
    policies: &MatrixPolicies,
    movers_count: usize,
    shape_name: &str,
    peak_rows: u32,
    live_rows: u32,
    mode: &str,
) {
    let mut fixture = match mode {
        "incomplete_wrong_dest" => build_maintained_pair_fixture_with_policies(
            movers_count,
            peak_rows,
            live_rows,
            &policies.source,
            &policies.dest,
            Some(&policies.other),
        ),
        "incomplete_stopped_cleared" => build_maintained_pair_fixture_with_policies(
            movers_count,
            peak_rows,
            live_rows,
            &policies.source_nh,
            &policies.dest_nh,
            None,
        ),
        _ => build_maintained_pair_fixture_with_policies(
            movers_count,
            peak_rows,
            live_rows,
            &policies.source,
            &policies.dest,
            None,
        ),
    };
    fixture.manager.flush_poll_budget = Duration::from_millis(25);
    prepare_mode(&mut fixture, policies, shape_name, mode);

    let target_policy = if mode == "incomplete_stopped_cleared" {
        &policies.dest_nh
    } else {
        &policies.dest
    };
    let dest_live = fixture.manager.group_ribs[&fixture.dst].table.len();
    let dest_slots = fixture.manager.group_ribs[&fixture.dst]
        .table
        .unicast_slot_count();
    let is_restore = mode == "restore_no_prestage";
    let (mut fwd_rx, mut rst_rx) = (None, None);
    if is_restore {
        let (reply, rx) = oneshot::channel();
        fixture
            .manager
            .handle_update(RibUpdate::RestorePeerExportPolicies {
                replacements: batch_replacements(&fixture.movers, target_policy),
                reply,
            });
        rst_rx = Some(rx);
    } else {
        let (reply, rx) = oneshot::channel();
        fixture
            .manager
            .handle_update(RibUpdate::ReplacePeerExportPolicies {
                preparation: matches!(
                    mode,
                    "complete_prestage" | "incomplete_wrong_dest" | "incomplete_stopped_cleared"
                )
                .then_some(CohortPreparation::Initial(NonZeroU64::MIN)),
                replacements: batch_replacements(&fixture.movers, target_policy),
                reply,
            });
        fwd_rx = Some(rx);
    }

    let stats = drive_and_measure_polls(&mut fixture.manager, &fixture.movers, is_restore);
    let label = format!("movers={movers_count} shape={shape_name} mode={mode}");
    assert_eq!(stats.outcome, "committed", "{label}");
    if let Some(mut rx) = fwd_rx {
        assert_eq!(
            rx.try_recv().unwrap(),
            Ok(ExportPolicyCohortOutcome::Committed),
            "{label}"
        );
    }
    if let Some(mut rx) = rst_rx {
        assert!(
            matches!(
                rx.try_recv().unwrap(),
                Ok(ExportPolicyRestoreOutcome::Committed(_))
            ),
            "{label}"
        );
    }
    verify_exact_mover_feeds(
        &fixture.manager,
        &fixture.movers,
        &mut fixture.feeds,
        &fixture.expected,
        policies.dest_tag,
        fixture.dst,
        &label,
    );
    assert_matrix_cell_stats(&stats, movers_count, dest_live, dest_slots, mode, &label);
}

#[test]
fn fenced_inventory_bounds_physical_slot_visits_per_poll() {
    let tag_a = 0xFDE8_3601;
    let tag_b = 0xFDE8_3602;
    let tag_c = 0xFDE8_3603;
    let nh_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let policies = MatrixPolicies {
        source: community_chain(tag_a),
        dest: community_chain(tag_b),
        other: community_chain(tag_c),
        source_nh: community_chain_with_nh_diff_on_one(tag_a, nh_prefix, tag_a, false),
        dest_nh: community_chain_with_nh_diff_on_one(tag_b, nh_prefix, tag_a, true),
        nh_prefix,
        dest_tag: tag_b,
    };

    let shapes = [
        ("dense_1024", 1_024_u32, 1_024_u32),
        ("dense_4096", 4_096_u32, 4_096_u32),
        ("sparse_1024_of_8192", 8_192_u32, 1_024_u32),
        ("sparse_512_of_16384", 16_384_u32, 512_u32),
    ];

    for movers_count in [8_usize, 32] {
        for (shape_name, peak_rows, live_rows) in shapes {
            for mode in [
                "complete_prestage",
                "missing_prestage",
                "incomplete_mid_prestage",
                "incomplete_wrong_dest",
                "incomplete_stopped_cleared",
                "restore_no_prestage",
            ] {
                run_matrix_cell(
                    &policies,
                    movers_count,
                    shape_name,
                    peak_rows,
                    live_rows,
                    mode,
                );
            }
        }
    }
}

fn drive_forward_with_seam_withdrawal(
    fixture: &mut MaintainedPairFixture,
    primary_tx: &mpsc::Sender<RibUpdate>,
    seam_withdrawn: Prefix,
) -> usize {
    let mut seam_injected = false;
    let mut peak_slab = 0usize;
    loop {
        if !seam_injected
            && fixture
                .manager
                .pending_clean_policy_transition
                .as_ref()
                .and_then(PendingCleanPolicyTransition::sealed_pair)
                .is_some()
        {
            seam_injected = true;
            primary_tx
                .try_send(RibUpdate::RoutesReceived {
                    session_id: 0,
                    peer: peer_v4(OVERLAP_SOURCE),
                    announced: vec![],
                    withdrawn: vec![(seam_withdrawn, 0)],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .unwrap();
            assert!(fixture.manager.admit_clean_transition_seam());
            fixture.expected.remove(&seam_withdrawn);
        }
        let pending = fixture
            .manager
            .pending_clean_policy_transition
            .take()
            .expect("parked clean transition");
        let elapsed = pending.elapsed();
        let sv0 = slab_visits();
        let step = fixture
            .manager
            .with_replacement_readiness_age(elapsed, |m| {
                m.advance_clean_policy_transition(pending)
            });
        peak_slab = peak_slab.max(slab_visits() - sv0);
        match step {
            CleanPolicyTransitionAdvance::Continue(next) => {
                fixture.manager.pending_clean_policy_transition = Some(next);
            }
            CleanPolicyTransitionAdvance::Committed(mut done) => {
                let elapsed = done.elapsed();
                let reply = done.take_reply().unwrap();
                fixture
                    .manager
                    .with_replacement_readiness_age(elapsed, |m| done.retire_inputs(m));
                let _ = reply.send(Ok(ExportPolicyCohortOutcome::Committed));
                break;
            }
            CleanPolicyTransitionAdvance::Fallback(..) => panic!("unexpected fallback"),
        }
    }
    assert!(seam_injected);
    peak_slab
}

#[test]
fn fenced_inventory_exact_forward_and_restore_with_seam_withdrawal() {
    let tag_a = 0xFDE8_3611;
    let tag_b = 0xFDE8_3612;
    let policy_a = community_chain(tag_a);
    let policy_b = community_chain(tag_b);

    let mut fixture =
        build_maintained_pair_fixture_with_policies(9, 256, 64, &policy_a, &policy_b, None);
    let movers = fixture.movers[1..].to_vec();
    let mut feeds = fixture.feeds.split_off(1);
    fixture.manager.flush_poll_budget = Duration::from_millis(25);
    let (primary_tx, primary_rx) = mpsc::channel(16);
    fixture.manager.rx = primary_rx;
    let seam_withdrawn = Prefix::V4(overlap_prefix(17));
    let (reply, mut fwd_rx) = oneshot::channel();
    fixture
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: batch_replacements(&movers, &policy_b),
            reply,
        });

    let peak_slab = drive_forward_with_seam_withdrawal(&mut fixture, &primary_tx, seam_withdrawn);
    assert!(peak_slab <= POLICY_TRANSITION_ROUTE_SLICE);
    assert_eq!(
        fwd_rx.try_recv().unwrap(),
        Ok(ExportPolicyCohortOutcome::Committed)
    );
    for (&peer, feed) in movers.iter().zip(feeds.iter_mut()) {
        assert_eq!(fixture.manager.grouped_member_of(peer), Some(fixture.dst));
        let mut wire = BTreeMap::new();
        let mut saw_withdrawal = false;
        while let Ok(update) = feed.try_recv() {
            for (prefix, path_id) in update
                .shared_withdraw
                .iter()
                .copied()
                .chain(update.withdraw.iter().copied())
            {
                assert_eq!(path_id, 0);
                if prefix == seam_withdrawn {
                    saw_withdrawal = true;
                }
                wire.remove(&prefix);
            }
            for route in update.announce.iter() {
                assert!(route.communities().contains(&tag_b));
                wire.insert(route.prefix, route.local_pref());
            }
        }
        assert!(saw_withdrawal, "mover {peer:?} missed post-seal withdrawal");
        assert_eq!(
            wire, fixture.expected,
            "mover {peer:?} forward wire state mismatch"
        );
    }

    assert_eq!(
        fixture.manager.group_ribs[&fixture.src].table.len(),
        fixture.expected.len()
    );
    assert_eq!(
        fixture.manager.group_ribs[&fixture.src]
            .table
            .unicast_slot_count(),
        256
    );
    let (reply, mut rst_rx) = oneshot::channel();
    fixture
        .manager
        .handle_update(RibUpdate::RestorePeerExportPolicies {
            replacements: batch_replacements(&movers, &policy_a),
            reply,
        });
    let stats = drive_and_measure_polls(&mut fixture.manager, &movers, true);
    assert_eq!(stats.outcome, "committed");
    assert!(stats.peak_slab_visits_any_poll <= POLICY_TRANSITION_ROUTE_SLICE);
    assert_eq!(stats.total_slab_visits, 256);
    assert_eq!(stats.total_rs_asn_scans, movers.len());
    assert_eq!(stats.walk_rs_asn_scans, 0);
    assert!(matches!(
        rst_rx.try_recv().unwrap(),
        Ok(ExportPolicyRestoreOutcome::Committed(_))
    ));
    verify_exact_mover_feeds(
        &fixture.manager,
        &movers,
        &mut feeds,
        &fixture.expected,
        tag_a,
        fixture.src,
        "restore_after_seam_withdrawal",
    );
}

#[test]
fn fenced_inventory_late_rejection_cleans_up_and_authoritative_emits_withdrawals() {
    let tag_a = 0xFDE8_3615;
    let tag_b = 0xFDE8_3616;
    let late_index = 19;
    let late_nh = overlap_prefix(late_index);
    let denied_prefix = overlap_prefix(5);
    let source_policy = community_chain_with_nh_diff_on_one(tag_a, late_nh, tag_a, false);
    let late_fail_policy = community_chain_with_nh_diff_on_one(tag_b, late_nh, tag_a, true);
    let deny_policy = community_chain_denying_one(tag_b, denied_prefix);

    let mut fixture = build_ordered_pair_fixture_with_policies(
        8,
        128,
        32,
        &source_policy,
        &late_fail_policy,
        None,
    );
    fixture.manager.flush_poll_budget = Duration::from_millis(25);

    let (reply, mut rx) = oneshot::channel();
    fixture
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: batch_replacements(&fixture.movers, &late_fail_policy),
            reply,
        });
    let stats = drive_and_measure_polls(&mut fixture.manager, &fixture.movers, false);
    assert_eq!(stats.outcome, "fallback");
    assert!(stats.peak_slab_visits_any_poll <= POLICY_TRANSITION_ROUTE_SLICE);
    // Ordered fixture insertion puts `late_nh` in slab slot `late_index`;
    // the scan must stop there instead of visiting all 128 slots.
    assert_eq!(
        stats.total_slab_visits,
        usize::try_from(late_index).unwrap() + 1
    );
    assert!(fixture.manager.pending_clean_policy_transition.is_none());
    let _ = rx.try_recv();
    for (&peer, feed) in fixture.movers.iter().zip(fixture.feeds.iter_mut()) {
        assert_eq!(fixture.manager.grouped_member_of(peer), Some(fixture.src));
        assert!(feed.try_recv().is_err(), "fallback must emit nothing");
    }

    let (reply, mut auth_rx) = oneshot::channel();
    fixture
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&fixture.movers, &deny_policy),
            reply,
        });
    assert!(auth_rx.try_recv().unwrap().is_ok());
    fixture.expected.remove(&Prefix::V4(denied_prefix));
    for (&peer, feed) in fixture.movers.iter().zip(fixture.feeds.iter_mut()) {
        let mut saw_deny_withdraw = false;
        let mut announced = BTreeMap::new();
        while let Ok(update) = feed.try_recv() {
            for (prefix, path_id) in update
                .shared_withdraw
                .iter()
                .copied()
                .chain(update.withdraw.iter().copied())
            {
                assert_eq!(path_id, 0);
                if prefix == Prefix::V4(denied_prefix) {
                    saw_deny_withdraw = true;
                }
            }
            for route in update.announce.iter() {
                assert!(route.communities().contains(&tag_b));
                announced.insert(route.prefix, route.local_pref());
            }
        }
        assert!(
            saw_deny_withdraw,
            "mover {peer:?} missed authoritative withdrawal for denied prefix"
        );
        assert_eq!(announced, fixture.expected);
    }

    let (reply, mut rst_rx) = oneshot::channel();
    fixture
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&fixture.movers, &source_policy),
            reply,
        });
    assert!(rst_rx.try_recv().unwrap().is_ok());
    fixture.expected.insert(Prefix::V4(denied_prefix), 100);
    let restored_gid = fixture
        .manager
        .grouped_member_of(fixture.movers[0])
        .unwrap();
    for (&peer, feed) in fixture.movers.iter().zip(fixture.feeds.iter_mut()) {
        let mut announced = BTreeMap::new();
        while let Ok(update) = feed.try_recv() {
            assert!(update.shared_withdraw.is_empty() && update.withdraw.is_empty());
            for route in update.announce.iter() {
                assert!(route.communities().contains(&tag_a));
                announced.insert(route.prefix, route.local_pref());
            }
        }
        assert_eq!(announced, fixture.expected);
        assert_eq!(fixture.manager.grouped_member_of(peer), Some(restored_gid));
    }
}

struct PreCommitSeamState {
    readiness_tx: mpsc::Sender<RibReadinessQuery>,
    query_tx: mpsc::Sender<RibUpdate>,
    pre_commit_reads_checked: usize,
    readiness_reads_checked: usize,
    mutation_parked: bool,
}

impl PreCommitSeamState {
    fn probe(&mut self, fixture: &mut MaintainedPairFixture, tag_a: u32, elapsed: Duration) {
        assert!(
            fixture
                .manager
                .pending_clean_policy_transition
                .as_ref()
                .is_some_and(PendingCleanPolicyTransition::in_build_inventory),
            "pre-commit read probe must execute inside BuildInventory"
        );
        let (r_tx, mut r_rx) = oneshot::channel();
        self.readiness_tx
            .try_send(RibReadinessQuery::LocRibCount {
                reply: r_tx,
                enqueued: std::time::Instant::now(),
            })
            .unwrap();
        fixture.manager.drain_readiness_queries(Some(elapsed));
        assert_eq!(r_rx.try_recv().unwrap().unwrap(), fixture.expected.len());
        self.readiness_reads_checked += 1;

        if self.mutation_parked {
            assert!(
                fixture.manager.parked_general.is_some(),
                "parked mutation must not drain before commit"
            );
            return;
        }

        let mover = fixture.movers[0];
        let (q_tx, mut q_rx) = oneshot::channel();
        self.query_tx
            .try_send(RibUpdate::QueryRoutesPage {
                scope: RouteQueryScope::Advertised { peer: mover },
                filter: None,
                accept_releasing: false,
                live: false,
                after: None,
                expected_version: None,
                page_size: 16,
                reply: q_tx,
            })
            .unwrap();
        fixture
            .manager
            .drain_general_queries_between_transition_polls();
        let page = q_rx.try_recv().unwrap().unwrap();
        assert_eq!(page.routes.len(), 16);
        assert!(
            page.routes.iter().all(|r| r.communities().contains(&tag_a)),
            "pre-commit read observed non-pre-commit policy during BuildInventory"
        );
        assert_eq!(fixture.manager.grouped_member_of(mover), Some(fixture.src));
        self.pre_commit_reads_checked += 1;

        if self.pre_commit_reads_checked == 3 {
            self.query_tx
                .try_send(RibUpdate::RoutesReceived {
                    session_id: 0,
                    peer: peer_v4(OVERLAP_SOURCE),
                    announced: vec![],
                    withdrawn: vec![],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .unwrap();
            fixture
                .manager
                .drain_general_queries_between_transition_polls();
            assert!(
                fixture.manager.parked_general.is_some(),
                "mutation on query_rx must remain parked during BuildInventory"
            );
            self.mutation_parked = true;
        }
    }
}

#[test]
fn fenced_inventory_atomic_pre_commit_reads_and_readiness() {
    let tag_a = 0xFDE8_3621;
    let tag_b = 0xFDE8_3622;
    let policy_a = community_chain(tag_a);
    let policy_b = community_chain(tag_b);

    let mut fixture =
        build_maintained_pair_fixture_with_policies(8, 256, 32, &policy_a, &policy_b, None);
    fixture.manager.flush_poll_budget = Duration::from_millis(25);

    let (query_tx, query_rx) = mpsc::channel(16);
    fixture.manager.query_rx = query_rx;
    let (readiness_tx, readiness_rx) = mpsc::channel(16);
    fixture.manager.readiness_rx = Some(readiness_rx);
    let mut seam = PreCommitSeamState {
        readiness_tx,
        query_tx,
        pre_commit_reads_checked: 0,
        readiness_reads_checked: 0,
        mutation_parked: false,
    };

    let (reply, mut fwd_rx) = oneshot::channel();
    fixture
        .manager
        .handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: batch_replacements(&fixture.movers, &policy_b),
            reply,
        });

    let mut polls = 0usize;
    loop {
        let pending = fixture
            .manager
            .pending_clean_policy_transition
            .take()
            .expect("parked clean transition");
        let kind = pending.poll_kind().as_str();
        let in_build_inventory = pending.in_build_inventory();
        let step = fixture.manager.advance_clean_policy_transition(pending);
        polls += 1;

        match step {
            CleanPolicyTransitionAdvance::Continue(next) => {
                let elapsed = next.elapsed();
                let still_in_build_inventory = next.in_build_inventory();
                fixture.manager.pending_clean_policy_transition = Some(next);
                if in_build_inventory
                    && still_in_build_inventory
                    && kind == "bounded"
                    && polls.is_multiple_of(17)
                {
                    seam.probe(&mut fixture, tag_a, elapsed);
                }
            }
            CleanPolicyTransitionAdvance::Committed(mut done) => {
                let elapsed = done.elapsed();
                let reply = done.take_reply().unwrap();
                fixture
                    .manager
                    .with_replacement_readiness_age(elapsed, |m| done.retire_inputs(m));
                let _ = reply.send(Ok(ExportPolicyCohortOutcome::Committed));
                break;
            }
            CleanPolicyTransitionAdvance::Fallback(..) => panic!("unexpected fallback"),
        }
    }

    assert!(seam.pre_commit_reads_checked >= 3);
    assert!(seam.readiness_reads_checked >= 3);
    assert!(seam.mutation_parked);
    assert_eq!(
        fwd_rx.try_recv().unwrap(),
        Ok(ExportPolicyCohortOutcome::Committed)
    );
    verify_exact_mover_feeds(
        &fixture.manager,
        &fixture.movers,
        &mut fixture.feeds,
        &fixture.expected,
        tag_b,
        fixture.dst,
        "atomic_reads_post_commit",
    );

    let (q_tx, mut q_rx) = oneshot::channel();
    fixture.manager.handle_update(RibUpdate::QueryRoutesPage {
        scope: RouteQueryScope::Advertised {
            peer: fixture.movers[0],
        },
        filter: None,
        accept_releasing: false,
        live: false,
        after: None,
        expected_version: None,
        page_size: 32,
        reply: q_tx,
    });
    let post_page = q_rx.try_recv().unwrap().unwrap();
    assert_eq!(post_page.routes.len(), 32);
    assert!(
        post_page
            .routes
            .iter()
            .all(|r| r.communities().contains(&tag_b))
    );
}

#[test]
fn fenced_inventory_guards_hold_without_scanning() {
    let tag_a = 0xFDE8_3631;
    let tag_b = 0xFDE8_3632;
    let policy_a = community_chain(tag_a);
    let policy_b = community_chain(tag_b);

    {
        let mut fixture =
            build_maintained_pair_fixture_with_policies(8, 256, 64, &policy_a, &policy_b, None);
        let (reply, mut rx) = oneshot::channel();
        fixture
            .manager
            .handle_update(RibUpdate::ReplacePeerExportPolicies {
                preparation: Some(CohortPreparation::Resume(NonZeroU64::MIN)),
                replacements: batch_replacements(&fixture.movers, &policy_b),
                reply,
            });
        let stats = drive_and_measure_polls(&mut fixture.manager, &fixture.movers, false);
        assert_eq!(stats.outcome, "fallback");
        assert_eq!(stats.peak_slab_visits_any_poll, 0);
        assert_eq!(stats.total_slab_visits, 0);
        assert_eq!(stats.fenced_rows, 0);
        let _ = rx.try_recv();
    }

    {
        let mut fixture =
            build_maintained_pair_fixture_with_policies(8, 256, 64, &policy_a, &policy_b, None);
        assert_eq!(
            prepare_walk_result(&mut fixture.manager, fixture.movers[0], &policy_b),
            Ok(DestinationPreparation::Staged)
        );
        fixture
            .manager
            .group_ribs
            .get_mut(&fixture.dst)
            .unwrap()
            .dirty_members
            .insert(fixture.movers[0]);
        let (reply, _rx) = oneshot::channel();
        fixture
            .manager
            .handle_update(RibUpdate::ReplacePeerExportPolicies {
                preparation: Some(CohortPreparation::Initial(NonZeroU64::MIN)),
                replacements: batch_replacements(&fixture.movers, &policy_b),
                reply,
            });
        let stats = drive_and_measure_polls(&mut fixture.manager, &fixture.movers, false);
        assert_eq!(stats.outcome, "fallback");
        assert_eq!(stats.peak_slab_visits_any_poll, 0);
        assert_eq!(stats.total_slab_visits, 0);
        assert_eq!(stats.fenced_rows, 0);
    }

    {
        let mut fixture =
            build_maintained_pair_fixture_with_policies(8, 256, 64, &policy_a, &policy_b, None);
        fixture
            .manager
            .group_ribs
            .get_mut(&fixture.src)
            .unwrap()
            .dirty_members
            .insert(fixture.movers[0]);
        let (reply, _rx) = oneshot::channel();
        fixture
            .manager
            .handle_update(RibUpdate::ReplacePeerExportPolicies {
                preparation: None,
                replacements: batch_replacements(&fixture.movers, &policy_b),
                reply,
            });
        let stats = drive_and_measure_polls(&mut fixture.manager, &fixture.movers, false);
        assert_eq!(stats.outcome, "fallback");
        assert_eq!(stats.peak_slab_visits_any_poll, 0);
        assert_eq!(stats.total_slab_visits, 0);
        assert_eq!(stats.fenced_rows, 0);
    }
}

#[test]
fn fenced_inventory_slot_or_len_mismatch_fails_closed() {
    use crate::manager::update_groups::CleanPolicyTransitionInventoryBuilder;
    use rustbgpd_telemetry::reason_labels::PacedFallbackCause;

    let tag_a = 0xFDE8_3641;
    let tag_b = 0xFDE8_3642;
    let policy_a = community_chain(tag_a);
    let policy_b = community_chain(tag_b);

    let mut fixture =
        build_maintained_pair_fixture_with_policies(8, 64, 16, &policy_a, &policy_b, None);
    let (slot_limit, _) = fixture
        .manager
        .begin_clean_policy_transition_inventory(fixture.src, fixture.dst)
        .expect("clean pair");
    assert_eq!(slot_limit, 64);

    let mut builder = CleanPolicyTransitionInventoryBuilder::default();
    assert_eq!(
        fixture.manager.extend_clean_policy_transition_inventory(
            fixture.src,
            fixture.dst,
            0..1,
            slot_limit + 1,
            &[],
            &mut builder,
        ),
        Err(PacedFallbackCause::InventoryRejected)
    );

    let extra = overlap_prefix(0);
    fixture
        .manager
        .group_ribs
        .get_mut(&fixture.src)
        .unwrap()
        .table
        .withdraw(&Prefix::V4(extra), 0);
    assert_eq!(
        fixture.manager.extend_clean_policy_transition_inventory(
            fixture.src,
            fixture.dst,
            0..1,
            slot_limit,
            &[],
            &mut builder,
        ),
        Err(PacedFallbackCause::InventoryRejected)
    );
}
