//! Completed prepared export destinations handed across a pre-commit clean
//! transition fallback to the authoritative fallback and settled once.

use super::commit_source_retirement::one_prefix_chain;
use super::*;
use crate::manager::slice_timing::group_work;
use crate::update::{CohortPreparation, DestinationPreparation, ExportPolicyCohortOutcome};
use rustbgpd_policy::NextHopAction;
use std::num::NonZeroU64;

fn row(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0xC633_0000 + (index << 8)), 24)
}

/// Ten-term export filter (1 exact deny + 8 exact prefix tag permits + 1 default
/// tagged permit): exceeds `bounded_reload_policy`'s 2-term cap, so rebuilding in
/// authoritative fallback would be synchronous.
fn ten_term_filter(denied: u32, default_tag: u32) -> PolicyChain {
    let mut entries = Vec::with_capacity(10);
    entries.push(deny_statement(row(denied)));
    for i in 0..8_u32 {
        let mut permit = deny_statement(row(500 + i));
        permit.action = PolicyAction::Permit;
        permit.modifications.communities_add.push(0xFDE8_3100 + i);
        entries.push(permit);
    }
    let mut fallback = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    fallback.prefix = None;
    fallback.action = PolicyAction::Permit;
    fallback.modifications.communities_add.push(default_tag);
    entries.push(fallback);
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Deny,
    }])
}

fn next_hop_only_chain(action: Option<NextHopAction>) -> PolicyChain {
    let mut permit = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.set_next_hop = action;
    PolicyChain::new(vec![Policy {
        entries: vec![permit],
        default_action: PolicyAction::Deny,
    }])
}

type WireView = BTreeMap<(Prefix, u32), (PeerId, IpAddr, u32, Vec<u32>, Option<NextHopAction>)>;

fn apply_wire_updates(writer: &mut mpsc::Receiver<OutboundRouteUpdate>, view: &mut WireView) {
    while let Ok(update) = writer.try_recv().map(delivered) {
        for key in update.unicast_withdrawals() {
            view.remove(key);
        }
        for (route, nh) in update
            .announce
            .iter()
            .zip(update.next_hop_override.iter())
            .filter(|(route, _)| update.announce_source_exclusion != Some(route.peer))
        {
            view.insert(
                (route.prefix, route.path_id),
                (
                    route.peer,
                    route.next_hop,
                    route.local_pref(),
                    route.communities().to_vec(),
                    nh.clone(),
                ),
            );
        }
    }
}

fn populate_rows(
    manager: &mut RibManager,
    writers: &mut [mpsc::Receiver<OutboundRouteUpdate>],
    rows: u32,
) -> Vec<WireView> {
    let mut views = vec![WireView::new(); writers.len()];
    for first in (0..rows).step_by(1024) {
        let end = (first + 1024).min(rows);
        let page = (first..end)
            .map(|i| make_route_with_lp(row(i), OVERLAP_SOURCE, 100))
            .collect();
        churn_fixture_source(manager, page, vec![]);
        for (writer, view) in writers.iter_mut().zip(&mut views) {
            apply_wire_updates(writer, view);
        }
    }
    views
}

fn settle_fixture_startup(manager: &mut RibManager) {
    while manager.registration_runnable() || manager.first_group_build.is_some() {
        if manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        } else {
            manager.advance_pending_initial_registration();
        }
    }
}

fn work_delta(
    before: &BTreeMap<&'static str, usize>,
    after: &BTreeMap<&'static str, usize>,
    name: &'static str,
) -> usize {
    after.get(name).copied().unwrap_or(0) - before.get(name).copied().unwrap_or(0)
}

fn assert_no_memberless_groups(manager: &RibManager) {
    let memberless: Vec<_> = manager
        .group_ribs
        .iter()
        .filter_map(|(&gid, group)| group.members.is_empty().then_some(gid))
        .collect();
    assert!(
        memberless.is_empty(),
        "memberless groups leaked: {memberless:?}"
    );
}

fn assert_no_live_inventory_logs(manager: &RibManager) {
    assert!(manager.prestaged_inventory.is_none());
    for (&gid, group) in &manager.group_ribs {
        assert!(
            group.inventory_log.is_none(),
            "group {gid} still holds an inventory_log after fallback"
        );
    }
}

fn drain_optional_retirement(manager: &mut RibManager) -> usize {
    let mut pages = 0;
    while manager.optional_destination_retirement_active() {
        manager.advance_optional_destination_retirement();
        pages += 1;
        assert!(
            pages < 4096,
            "optional destination retirement did not finish"
        );
    }
    pages
}

fn finish_clean_sync(manager: &mut RibManager) {
    let mut pending = manager
        .pending_clean_policy_transition
        .take()
        .expect("pending clean transition");
    loop {
        match manager.advance_clean_policy_transition(pending) {
            crate::manager::distribution::CleanPolicyTransitionAdvance::Continue(next) => {
                pending = next;
            }
            crate::manager::distribution::CleanPolicyTransitionAdvance::Committed(mut done) => {
                let shared = done.member_count() - done.deferred.len();
                if shared != 0
                    && let Some(id) = done.preparation.map(CohortPreparation::id)
                {
                    manager.prepared_clean_batch.take_if(|owner| *owner == id);
                }
                let reply = done.take_reply();
                done.retire_inputs(manager);
                if let Some(reply) = reply {
                    let _ = reply.send(Ok(ExportPolicyCohortOutcome::Committed));
                }
                return;
            }
            crate::manager::distribution::CleanPolicyTransitionAdvance::Fallback(mut failed, _) => {
                let cleanup = failed.discard_uncommitted_transition(manager);
                let prepared_batch = cleanup
                    .is_ok()
                    .then(|| {
                        failed.preparation.map(CohortPreparation::id).filter(|id| {
                            manager.prepared_clean_batch == Some(*id)
                                && manager.completed_memberless_optional().is_some()
                        })
                    })
                    .flatten();
                let reply = failed.take_reply();
                drop(failed);
                if let Some(reply) = reply
                    && let Err(Ok(ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                        prepared_batch: Some(batch),
                    })) = reply.send(cleanup.map(|()| {
                        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                            prepared_batch,
                        }
                    }))
                {
                    manager.settle_prepared_clean_batch(batch);
                }
                return;
            }
        }
    }
}

/// 1. Changed denial with a 10-term export filter at K=8 and K=32 and two table
/// sizes: Prepare stages the destination once, Clean hands the completed table
/// back with its batch ID, and authoritative adopts it with zero rebuilds.
#[tokio::test]
async fn changed_denial_ten_term_filter_stages_destination_once_across_sizes() {
    let old = ten_term_filter(3, 0xFDE8_2101);
    let new = ten_term_filter(4, 0xFDE8_2101);
    let batch_id = NonZeroU64::new(101).unwrap();

    for (members, rows) in [(8_usize, 1024_u32), (8, 4096), (32, 1024), (32, 4096)] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, members, 0, None, None);
        let mut views = populate_rows(&mut manager, &mut writers, rows);
        settle_fixture_startup(&mut manager);
        assert_eq!(manager.loc_rib.len(), rows as usize);

        let (tx, rx) = mpsc::channel(64);
        manager.rx = rx;
        let before = group_work();
        let actor = tokio::spawn(manager.run_actor());

        let (reply, prepared) = oneshot::channel();
        tx.send(RibUpdate::PrepareExportPolicyDestination {
            preparation: Some(batch_id),
            peer: peers[0],
            export_policy: Some(new.clone()),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            prepared.await.unwrap(),
            Ok(DestinationPreparation::InventoryRejected),
            "members={members} rows={rows}"
        );
        for &peer in &peers {
            tx.send(RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id: 0,
                export_policy: Some(new.clone()),
            })
            .await
            .unwrap();
        }
        let (reply, clean) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(batch_id)),
            replacements: batch_replacements(&peers, &new),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            clean.await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: Some(batch_id),
            },
            "members={members} rows={rows}"
        );

        let (reply, auth) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, &new),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            auth.await.unwrap(),
            Ok(vec![]),
            "members={members} rows={rows}"
        );

        tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        })
        .await
        .unwrap();
        drop(tx);
        let manager = actor.await.unwrap();
        let after = group_work();

        assert_eq!(
            work_delta(&before, &after, "group_staged_key"),
            rows as usize,
            "destination must be staged once, not twice (members={members} rows={rows})"
        );
        assert_eq!(
            work_delta(&before, &after, "synchronous_group_builds"),
            0,
            "authoritative must adopt the prepared table without rebuilding (members={members} rows={rows})"
        );
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert_no_live_inventory_logs(&manager);
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());

        for (writer, view) in writers.iter_mut().zip(&mut views) {
            apply_wire_updates(writer, view);
            assert_eq!(view.len(), (rows - 1) as usize);
            assert!(view.contains_key(&(Prefix::V4(row(3)), 0)));
            assert!(!view.contains_key(&(Prefix::V4(row(4)), 0)));
        }
    }
}

/// 2. Next-hop-only policy change at K=8 and K=32 and two table sizes:
/// Clean falls back with the prepared table, authoritative rejects action-only
/// diff without discarding the table, and the paced walk adopts it -> 1 build
/// instead of 3.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies Prepare, Clean fallback, authoritative rejection, and paced adoption counts together"
)]
async fn next_hop_only_change_builds_destination_once_instead_of_three_times() {
    let old = next_hop_only_chain(None);
    let new = next_hop_only_chain(Some(NextHopAction::Self_));
    let batch_id = NonZeroU64::new(202).unwrap();

    for (members, rows) in [(8_usize, 1024_u32), (8, 4096), (32, 1024), (32, 4096)] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, members, 0, None, None);
        let mut views = populate_rows(&mut manager, &mut writers, rows);
        settle_fixture_startup(&mut manager);

        let (tx, rx) = mpsc::channel(64);
        manager.rx = rx;
        let before = group_work();
        let actor = tokio::spawn(manager.run_actor());

        let (reply, prepared) = oneshot::channel();
        tx.send(RibUpdate::PrepareExportPolicyDestination {
            preparation: Some(batch_id),
            peer: peers[0],
            export_policy: Some(new.clone()),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            prepared.await.unwrap(),
            Ok(DestinationPreparation::InventoryRejected),
            "members={members} rows={rows}"
        );
        for &peer in &peers {
            tx.send(RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id: 0,
                export_policy: Some(new.clone()),
            })
            .await
            .unwrap();
        }
        let (reply, clean) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(batch_id)),
            replacements: batch_replacements(&peers, &new),
            reply,
        })
        .await
        .unwrap();
        assert_eq!(
            clean.await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: Some(batch_id),
            }
        );

        let (reply, auth) = oneshot::channel();
        tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, &new),
            reply,
        })
        .await
        .unwrap();
        let deferred = auth.await.unwrap().unwrap();
        assert_eq!(
            deferred, peers,
            "action-only diff hands all members to paced walk"
        );

        let mut remaining = deferred;
        let mut cost = None;
        while !remaining.is_empty() {
            let (reply, paced) = oneshot::channel();
            tx.send(RibUpdate::ApplyPacedExportPolicies {
                replacements: batch_replacements(&remaining, &new),
                cost,
                reply,
            })
            .await
            .unwrap();
            let outcome = paced.await.unwrap().unwrap();
            cost = outcome.cost;
            remaining = outcome.pending;
            for (writer, view) in writers.iter_mut().zip(&mut views) {
                apply_wire_updates(writer, view);
            }
        }

        tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        })
        .await
        .unwrap();
        drop(tx);
        let manager = actor.await.unwrap();
        let after = group_work();

        assert_eq!(
            work_delta(&before, &after, "group_staged_key"),
            rows as usize,
            "next-hop-only must build once, not three times (members={members} rows={rows})"
        );
        assert_eq!(
            work_delta(&before, &after, "synchronous_group_builds"),
            0,
            "paced walk must adopt the prepared table (members={members} rows={rows})"
        );
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert_no_live_inventory_logs(&manager);
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());

        for (writer, view) in writers.iter_mut().zip(&mut views) {
            apply_wire_updates(writer, view);
            assert_eq!(view.len(), rows as usize);
            assert!(
                view.values()
                    .all(|(_, _, _, _, nh)| *nh == Some(NextHopAction::Self_)),
                "every advertised route must carry NextHopAction::Self_"
            );
        }
    }
}

/// 3. Route added, withdrawn, and changed both between Prepare and Clean and
/// inside the sealed Clean transition seam: owed seam keys are staged into the
/// kept memberless destination on fallback, and final table + wire match a pure
/// authoritative oracle across K=8 and K=32 and two table sizes.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "compares pre-Clean and sealed-seam churn through handback against an authoritative oracle"
)]
async fn churn_between_prepare_and_fallback_and_in_seam_matches_authoritative() {
    let old = one_prefix_chain(0xFDE8_2101);
    let new = one_prefix_chain(0xFDE8_2102);
    let batch_id = NonZeroU64::new(303).unwrap();

    for (members, rows) in [(8_usize, 64_u32), (8, 1024), (32, 64), (32, 1024)] {
        let pre_add = row(rows + 1);
        let pre_withdraw = row(5);
        let pre_change = row(6);
        let seam_add = row(rows + 2);
        let seam_withdraw = row(7);
        let seam_change = row(8);

        // Candidate: Prepare -> pre-Clean churn -> Clean seals -> seam churn ->
        // fallback (non-exemplar writer full) -> authoritative adopts kept table.
        let (mut cand, cand_peers, mut cand_writers) =
            direct_clean_transition_fixture(&old, members, 0, None, None);
        let mut cand_views = populate_rows(&mut cand, &mut cand_writers, rows);
        let before = group_work();

        let (reply, mut prepared) = oneshot::channel();
        cand.prepare_export_policy_destination(Some(batch_id), cand_peers[0], Some(&new), reply);
        while cand.pending_destination_prestage.is_some() {
            cand.advance_destination_prestage();
        }
        assert_eq!(
            prepared.try_recv().unwrap(),
            Ok(DestinationPreparation::Staged)
        );
        let destination = cand.prepared_destination.expect("prepared destination");

        // Pre-Clean churn: add, withdraw, change.
        churn_fixture_source(
            &mut cand,
            vec![
                make_route_with_lp(pre_add, OVERLAP_SOURCE, 110),
                make_route_with_lp(pre_change, OVERLAP_SOURCE, 220),
            ],
            vec![Prefix::V4(pre_withdraw)],
        );
        for (writer, view) in cand_writers.iter_mut().zip(&mut cand_views) {
            apply_wire_updates(writer, view);
        }

        for &peer in &cand_peers {
            cand.handle_update(RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id: 0,
                export_policy: Some(new.clone()),
            });
        }
        let (reply, mut clean_rx) = oneshot::channel();
        cand.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(batch_id)),
            replacements: batch_replacements(&cand_peers, &new),
            reply,
        });

        // Advance Clean until BuildInventory seals, before ProbeAndPrepare finishes.
        let mut sealed = false;
        while let Some(pending) = cand.pending_clean_policy_transition.take() {
            match cand.advance_clean_policy_transition(pending) {
                crate::manager::distribution::CleanPolicyTransitionAdvance::Continue(next) => {
                    sealed = next.sealed_pair().is_some();
                    cand.pending_clean_policy_transition = Some(next);
                    if sealed {
                        break;
                    }
                }
                _ => panic!("unexpected early terminal before seal"),
            }
        }
        assert!(sealed, "Clean must seal before seam admission");

        // Fill a non-exemplar writer so ProbeAndPrepare falls back after the seam.
        let blocker_peer = cand_peers[members - 1];
        let blocker_tx = cand.outbound_peers[&blocker_peer].clone();
        let mut held_permits = Vec::new();
        while let Ok(permit) = blocker_tx.clone().try_reserve_owned() {
            held_permits.push(permit);
        }

        // Queue seam UPDATE (add, withdraw, change) and admit via the real seam.
        let (seam_tx, seam_rx) = mpsc::channel(4);
        cand.rx = seam_rx;
        seam_tx
            .try_send(RibUpdate::RoutesReceived {
                session_id: 0,
                peer: peer_v4(OVERLAP_SOURCE),
                announced: vec![
                    make_route_with_lp(seam_add, OVERLAP_SOURCE, 130),
                    make_route_with_lp(seam_change, OVERLAP_SOURCE, 330),
                ],
                withdrawn: vec![(Prefix::V4(seam_withdraw), 0)],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .unwrap();
        assert!(
            cand.admit_clean_transition_seam(),
            "seam UPDATE must be admitted into pending.owed"
        );
        // While sealed, destination does NOT have the seam changes yet.
        assert!(
            cand.group_ribs[&destination]
                .table
                .get(&Prefix::V4(seam_add), 0)
                .is_none(),
            "sealed destination must hold pre-seam state before fallback"
        );

        // Finish Clean -> falls back due to full writer, staging owed seam keys
        // into the kept memberless destination.
        finish_clean_sync(&mut cand);
        assert_eq!(
            clean_rx.try_recv().unwrap().unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: Some(batch_id),
            }
        );
        assert_eq!(cand.prepared_destination, Some(destination));
        assert_no_live_inventory_logs(&cand);
        // Direct proof: owed seam keys were staged into the kept memberless table!
        assert!(
            cand.group_ribs[&destination]
                .table
                .get(&Prefix::V4(seam_add), 0)
                .is_some(),
            "owed seam addition must be staged into kept destination"
        );
        assert!(
            cand.group_ribs[&destination]
                .table
                .get(&Prefix::V4(seam_withdraw), 0)
                .is_none(),
            "owed seam withdrawal must be staged into kept destination"
        );
        assert_eq!(
            cand.group_ribs[&destination]
                .table
                .get(&Prefix::V4(seam_change), 0)
                .map(Route::local_pref),
            Some(330),
            "owed seam attribute change must be staged into kept destination"
        );

        drop(held_permits);
        for (writer, view) in cand_writers.iter_mut().zip(&mut cand_views) {
            apply_wire_updates(writer, view);
        }

        let (reply, mut auth_rx) = oneshot::channel();
        cand.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&cand_peers, &new),
            reply,
        });
        assert_eq!(auth_rx.try_recv().unwrap(), Ok(vec![]));
        cand.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: cand_peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        });
        for (writer, view) in cand_writers.iter_mut().zip(&mut cand_views) {
            apply_wire_updates(writer, view);
        }
        let after = group_work();
        assert_eq!(
            work_delta(&before, &after, "synchronous_group_builds"),
            0,
            "authoritative must adopt the kept destination (members={members} rows={rows})"
        );
        assert!(cand.prepared_destination.is_none());
        assert!(cand.prepared_clean_batch.is_none());
        assert_no_memberless_groups(&cand);

        // Oracle: pure authoritative apply over identical initial + pre + seam routes.
        let (mut oracle, oracle_peers, mut oracle_writers) =
            direct_clean_transition_fixture(&old, members, 0, None, None);
        let mut oracle_views = populate_rows(&mut oracle, &mut oracle_writers, rows);
        churn_fixture_source(
            &mut oracle,
            vec![
                make_route_with_lp(pre_add, OVERLAP_SOURCE, 110),
                make_route_with_lp(pre_change, OVERLAP_SOURCE, 220),
            ],
            vec![Prefix::V4(pre_withdraw)],
        );
        churn_fixture_source(
            &mut oracle,
            vec![
                make_route_with_lp(seam_add, OVERLAP_SOURCE, 130),
                make_route_with_lp(seam_change, OVERLAP_SOURCE, 330),
            ],
            vec![Prefix::V4(seam_withdraw)],
        );
        for (writer, view) in oracle_writers.iter_mut().zip(&mut oracle_views) {
            apply_wire_updates(writer, view);
        }
        for &peer in &oracle_peers {
            oracle.handle_update(RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id: 0,
                export_policy: Some(new.clone()),
            });
        }
        let (reply, mut oracle_rx) = oneshot::channel();
        oracle.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&oracle_peers, &new),
            reply,
        });
        assert_eq!(oracle_rx.try_recv().unwrap(), Ok(vec![]));
        for (writer, view) in oracle_writers.iter_mut().zip(&mut oracle_views) {
            apply_wire_updates(writer, view);
        }

        assert_eq!(
            cand_views, oracle_views,
            "final wire state must match authoritative oracle (members={members} rows={rows})"
        );
    }
}

/// 4. Every release path cleans up the kept table once with no leak or double
/// release: normal end, closed reply, timeout, rollback, cold client adopts or
/// evicts, peer disappears, shutdown, and partial table discard.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "covers every prepared-table handback release path in one shared fixture"
)]
async fn every_prepared_handback_release_path_cleans_up_once() {
    let old = ten_term_filter(3, 0xFDE8_2101);
    let new = ten_term_filter(4, 0xFDE8_2101);
    let batch_id = NonZeroU64::new(404).unwrap();

    // Helper: set up a fixture whose Prepare(batch_id) + Clean(Initial(batch_id))
    // just fell back and handed back `prepared_batch: Some(batch_id)`.
    let setup_handed_back = |rows: u32| {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 0, None, None);
        populate_rows(&mut manager, &mut writers, rows);
        let (reply, mut prep_rx) = oneshot::channel();
        manager.prepare_export_policy_destination(Some(batch_id), peers[0], Some(&new), reply);
        while manager.pending_destination_prestage.is_some() {
            manager.advance_destination_prestage();
        }
        assert_eq!(
            prep_rx.try_recv().unwrap(),
            Ok(DestinationPreparation::InventoryRejected)
        );
        let gid = manager.prepared_destination.expect("prepared destination");
        let (reply, mut clean_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(batch_id)),
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        finish_clean_sync(&mut manager);
        assert_eq!(
            clean_rx.try_recv().unwrap().unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: Some(batch_id),
            }
        );
        assert_eq!(manager.prepared_destination, Some(gid));
        assert_eq!(manager.prepared_clean_batch, Some(batch_id));
        assert_no_live_inventory_logs(&manager);
        (manager, peers, writers, gid)
    };

    // 4a. Normal end + idempotent second settlement (no double release).
    {
        let (mut manager, peers, _writers, gid) = setup_handed_back(128);
        let (reply, mut auth_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        assert_eq!(auth_rx.try_recv().unwrap(), Ok(vec![]));
        for _ in 0..2 {
            manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
                peer: peers[0],
                export_policy: Some(new.clone()),
                prepared_batch: Some(batch_id),
            });
        }
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert_eq!(manager.group_ribs[&gid].members.len(), peers.len());
        assert!(manager.first_group_slot_available());
    }

    // 4b. Closed reply during Clean fallback: actor retires table in pages.
    {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 0, None, None);
        populate_rows(&mut manager, &mut writers, 2048);
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        let actor = tokio::spawn(manager.run_actor());
        let (reply, prep_rx) = oneshot::channel();
        tx.send(RibUpdate::PrepareExportPolicyDestination {
            preparation: Some(batch_id),
            peer: peers[0],
            export_policy: Some(new.clone()),
            reply,
        })
        .await
        .unwrap();
        prep_rx.await.unwrap().unwrap();
        let (reply, dropped_rx) = oneshot::channel();
        drop(dropped_rx);
        tx.send(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(batch_id)),
            replacements: batch_replacements(&peers, &new),
            reply,
        })
        .await
        .unwrap();
        drop(tx);
        let manager = actor.await.unwrap();
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert!(!manager.optional_destination_retirement_active());
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());
    }

    // 4c. Timeout: Clean precommit ownership budget expires, caller drops reply.
    {
        let tag_old = one_prefix_chain(0xFDE8_2101);
        let tag_new = one_prefix_chain(0xFDE8_2102);
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&tag_old, 4, 0, None, None);
        populate_rows(&mut manager, &mut writers, 128);
        let (reply, mut prep_rx) = oneshot::channel();
        manager.prepare_export_policy_destination(Some(batch_id), peers[0], Some(&tag_new), reply);
        while manager.pending_destination_prestage.is_some() {
            manager.advance_destination_prestage();
        }
        assert_eq!(
            prep_rx.try_recv().unwrap(),
            Ok(DestinationPreparation::Staged)
        );
        let (reply, clean_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(batch_id)),
            replacements: batch_replacements(&peers, &tag_new),
            reply,
        });
        tokio::time::advance(crate::manager::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP).await;
        drop(clean_rx);
        finish_clean_sync(&mut manager);
        assert!(manager.optional_destination_retirement_active());
        drain_optional_retirement(&mut manager);
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());
    }

    // 4d. Rollback before adoption: exact-id settlement retires once; second settle is a no-op.
    {
        let (mut manager, peers, _writers, _gid) = setup_handed_back(2048);
        manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        });
        assert!(manager.optional_destination_retirement_active());
        assert!(drain_optional_retirement(&mut manager) >= 1);
        // Second settlement must not panic or start another retirement.
        manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        });
        assert!(!manager.optional_destination_retirement_active());
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());
    }

    // 4e-i. Cold client adopts the kept prepared table; late settle leaves live group intact.
    {
        let (mut manager, peers, _writers, gid) = setup_handed_back(128);
        let cold = peer_v4(Ipv4Addr::new(10, 42, 0, 200));
        let (cold_tx, _cold_rx) = mpsc::channel(8);
        let before = group_work();
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer: cold,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: cold_tx,
            export_policy: Some(new.clone()),
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            add_path_send_max: 0,
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        let after = group_work();
        assert_eq!(work_delta(&before, &after, "synchronous_group_builds"), 0);
        assert_eq!(manager.grouped_member_of(cold), Some(gid));
        assert!(manager.prepared_destination.is_none());
        manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        });
        assert_eq!(manager.group_ribs[&gid].members.len(), 1);
        assert!(manager.prepared_clean_batch.is_none());
    }

    // 4e-ii. Unrelated cold client evicts the kept table via claim_registration_slot;
    // late settle is a no-op and does not disturb the evictor.
    {
        let (mut manager, peers, _writers, gid) = setup_handed_back(128);
        manager.first_group_build_min_routes = 1;
        let evictor = peer_v4(Ipv4Addr::new(10, 42, 0, 201));
        let other_policy = ten_term_filter(9, 0xFDE8_2199);
        let (ev_tx, _ev_rx) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer: evictor,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx: ev_tx,
            export_policy: Some(other_policy),
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            add_path_send_max: 0,
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        assert!(manager.prepared_destination.is_none());
        assert!(!manager.group_ribs.contains_key(&gid));
        assert!(manager.optional_destination_retirement_active());
        drain_optional_retirement(&mut manager);
        manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        });
        assert!(!manager.optional_destination_retirement_active());
        assert!(manager.prepared_clean_batch.is_none());
    }

    // 4f. All cohort peers disappear before authoritative; post-apply settle retires table.
    {
        let (mut manager, peers, _writers, gid) = setup_handed_back(128);
        for &peer in &peers {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 0,
            });
        }
        let (reply, mut auth_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        assert_eq!(auth_rx.try_recv().unwrap(), Ok(vec![]));
        assert_eq!(manager.prepared_destination, Some(gid));
        manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        });
        assert!(manager.optional_destination_retirement_active());
        drain_optional_retirement(&mut manager);
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());
    }

    // 4g. Shutdown (`BeginClose`) retires an unclaimed handed-back table cleanly.
    {
        let (manager, _peers, _writers, _gid) = setup_handed_back(2048);
        let end = run_shutdown(manager, ShutdownSignal::BeginClose, vec![]);
        assert!(end.manager.prepared_destination.is_none());
        assert!(end.manager.prepared_clean_batch.is_none());
        assert!(!end.manager.optional_destination_retirement_active());
        assert_no_memberless_groups(&end.manager);
    }

    // 4h. Partial table built inside Clean (no Prepare) is discarded on fallback.
    {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 0, None, None);
        populate_rows(&mut manager, &mut writers, 2048);
        let (reply, mut clean_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(batch_id)),
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        // Advance just past Classify into StageDestination::Created (partial!).
        for _ in 0..3 {
            let pending = manager
                .pending_clean_policy_transition
                .take()
                .expect("still staging");
            match manager.advance_clean_policy_transition(pending) {
                crate::manager::distribution::CleanPolicyTransitionAdvance::Continue(next) => {
                    manager.pending_clean_policy_transition = Some(next);
                }
                _ => panic!("unexpected terminal during partial stage"),
            }
        }
        tokio::time::advance(crate::manager::MAX_PRECOMMIT_POLICY_TRANSITION_OWNERSHIP).await;
        finish_clean_sync(&mut manager);
        assert_eq!(
            clean_rx.try_recv().unwrap().unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: None,
            }
        );
        assert!(manager.prepared_destination.is_none());
        assert_no_memberless_groups(&manager);
    }
}

/// 5. Wrong or old batch ID must never use another batch's prepared table, and
/// a stale settlement must never retire a newer batch's prepared table.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "checks wrong batch ID, superseded batch ID, and stale settlement together"
)]
async fn wrong_or_old_batch_id_never_uses_prepared_table() {
    let old = ten_term_filter(3, 0xFDE8_2101);
    let new = ten_term_filter(4, 0xFDE8_2101);
    let first_id = NonZeroU64::new(501).unwrap();
    let second_id = NonZeroU64::new(502).unwrap();
    let wrong_id = NonZeroU64::new(599).unwrap();

    // 5a & 5b: wrong batch ID, and old (superseded) batch ID.
    for (label, supersede, clean_id) in [
        ("wrong_id", false, wrong_id),
        ("old_superseded_id", true, first_id),
    ] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 8, 0, None, None);
        populate_rows(&mut manager, &mut writers, 1024);

        let (reply, mut prep_rx) = oneshot::channel();
        manager.prepare_export_policy_destination(Some(first_id), peers[0], Some(&new), reply);
        while manager.pending_destination_prestage.is_some() {
            manager.advance_destination_prestage();
        }
        assert_eq!(
            prep_rx.try_recv().unwrap(),
            Ok(DestinationPreparation::InventoryRejected),
            "{label}"
        );
        if supersede {
            let (reply, mut prep2_rx) = oneshot::channel();
            manager.prepare_export_policy_destination(Some(second_id), peers[0], Some(&new), reply);
            while manager.pending_destination_prestage.is_some() {
                manager.advance_destination_prestage();
            }
            assert_eq!(
                prep2_rx.try_recv().unwrap(),
                Ok(DestinationPreparation::InventoryRejected),
                "{label}"
            );
            assert_eq!(manager.prepared_clean_batch, Some(second_id));
        }

        let before = group_work();
        let (reply, mut clean_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(clean_id)),
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        finish_clean_sync(&mut manager);
        assert_eq!(
            clean_rx.try_recv().unwrap().unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: None,
            },
            "{label}: mismatched batch ID must not hand back a prepared table"
        );
        assert!(manager.prepared_destination.is_none(), "{label}");
        assert!(manager.prepared_clean_batch.is_none(), "{label}");
        assert_no_memberless_groups(&manager);

        // Following authoritative apply must build fresh rather than reusing the
        // mismatched preparation.
        let (reply, mut auth_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        assert_eq!(auth_rx.try_recv().unwrap(), Ok(vec![]), "{label}");
        let after = group_work();
        assert_eq!(
            work_delta(&before, &after, "synchronous_group_builds"),
            1,
            "{label}: authoritative must rebuild when batch ID did not match"
        );
    }

    // 5c: stale DiscardPreparedExportPolicyDestination(first_id) after second_id
    // superseded first_id leaves second_id's handed-back table intact.
    {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 8, 0, None, None);
        populate_rows(&mut manager, &mut writers, 1024);

        let (reply, mut prep2_rx) = oneshot::channel();
        manager.prepare_export_policy_destination(Some(second_id), peers[0], Some(&new), reply);
        while manager.pending_destination_prestage.is_some() {
            manager.advance_destination_prestage();
        }
        assert_eq!(
            prep2_rx.try_recv().unwrap(),
            Ok(DestinationPreparation::InventoryRejected)
        );
        let gid = manager.prepared_destination.expect("second prepared");
        let (reply, mut clean_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(second_id)),
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        finish_clean_sync(&mut manager);
        assert_eq!(
            clean_rx.try_recv().unwrap().unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: Some(second_id),
            }
        );

        // Stale settle for first_id must NOT disturb second_id's table.
        manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(first_id),
        });
        assert_eq!(manager.prepared_destination, Some(gid));
        assert_eq!(manager.prepared_clean_batch, Some(second_id));
        assert!(manager.group_ribs.contains_key(&gid));
    }
}
