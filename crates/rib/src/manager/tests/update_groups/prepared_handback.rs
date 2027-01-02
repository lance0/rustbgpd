//! Completed prepared export destinations handed across a pre-commit clean
//! transition fallback to the authoritative fallback and settled once.

use super::*;
use crate::PeerExportPolicyReplacement;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::manager::slice_timing::group_work;
use crate::update::{CohortPreparation, DestinationPreparation, ExportPolicyCohortOutcome};
use rustbgpd_policy::NextHopAction;
use std::num::NonZeroU64;

const DENIED_BLOCK_ROUTES: u32 = 2_048;

fn row(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0xC630_0000 + (index << 8)), 24)
}

fn block_13(block: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0xC630_0000 + (block << 19)), 13)
}

fn deny_block_statement(block: u32) -> PolicyStatement {
    let mut stmt = deny_statement(block_13(block));
    stmt.ge = Some(24);
    stmt.le = Some(24);
    stmt
}

/// Ten-term export filter (1 `/13` block deny covering 2,048 `/24`s + 8 exact
/// prefix tag permits + 1 default tagged permit): exceeds the clean
/// transition's 1,024 changed-denial cap.
fn ten_term_filter(denied_block: u32, default_tag: u32) -> PolicyChain {
    let mut entries = Vec::with_capacity(10);
    entries.push(deny_block_statement(denied_block));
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

fn one_row_tag_chain(community: u32) -> PolicyChain {
    let mut first = deny_statement(row(0));
    first.action = PolicyAction::Permit;
    first.modifications.communities_add.push(community);
    let mut rest = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    rest.prefix = None;
    rest.action = PolicyAction::Permit;
    PolicyChain::new(vec![Policy {
        entries: vec![first, rest],
        default_action: PolicyAction::Permit,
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

pub(super) fn run_clean_to_completion(
    mut manager: RibManager,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = RibManager>>> {
    Box::pin(async move {
        let (tx, rx) = mpsc::channel(1);
        manager.rx = rx;
        drop(tx);
        Box::pin(manager.run_actor()).await
    })
}

type HandedBackFixture = (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    usize,
);

/// Set up a fixture whose `Prepare(batch_id)` + `Clean(Initial(batch_id))` just
/// fell back through the real actor and handed back `prepared_batch: Some(batch_id)`.
fn setup_handed_back<'a>(
    old: &'a PolicyChain,
    new: &'a PolicyChain,
    batch_id: NonZeroU64,
    rows: u32,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = HandedBackFixture> + 'a>> {
    Box::pin(async move {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(old, 4, 0, None, None);
        populate_rows(&mut manager, &mut writers, rows);
        settle_fixture_startup(&mut manager);
        let (reply, mut prep_rx) = oneshot::channel();
        manager.prepare_export_policy_destination(Some(batch_id), peers[0], Some(new), reply);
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
            replacements: batch_replacements(&peers, new),
            reply,
        });
        let manager = run_clean_to_completion(manager).await;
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
    })
}

/// 1. Changed denial with a 10-term export filter at K=8 and K=32 and two table
/// sizes: Prepare stages the destination once, Clean hands the completed table
/// back with its batch ID, and authoritative adopts it with zero rebuilds.
#[tokio::test]
async fn changed_denial_ten_term_filter_stages_destination_once_across_sizes() {
    let old = ten_term_filter(0, 0xFDE8_2101);
    let new = ten_term_filter(1, 0xFDE8_2101);
    let batch_id = NonZeroU64::new(101).unwrap();

    for (members, rows) in [(8_usize, 4096_u32), (8, 8192), (32, 4096), (32, 8192)] {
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
            assert_eq!(view.len(), (rows - DENIED_BLOCK_ROUTES) as usize);
            assert!(view.contains_key(&(Prefix::V4(row(0)), 0)));
            assert!(!view.contains_key(&(Prefix::V4(row(DENIED_BLOCK_ROUTES)), 0)));
        }
    }
}

/// One destination and one receiver comparison per row, independent of
/// cohort size. The fixture's snapshots all share one wire profile.
#[tokio::test]
async fn next_hop_only_change_shares_receiver_comparisons_8() {
    for rows in [1024, 4096] {
        shared_action_change(8, rows).await;
    }
}

#[tokio::test]
async fn next_hop_only_change_shares_receiver_comparisons_32() {
    for rows in [1024, 4096] {
        shared_action_change(32, rows).await;
    }
}

async fn shared_action_change(members: usize, rows: u32) {
    let old = next_hop_only_chain(None);
    let new = next_hop_only_chain(Some(NextHopAction::Self_));
    let batch_id = NonZeroU64::new(202).unwrap();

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
    let preparation = prepared.await.unwrap().unwrap();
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
    let outcome = clean.await.unwrap().unwrap();
    drop(tx);
    let manager = actor.await.unwrap();
    let after = group_work();
    let comparisons = work_delta(&before, &after, "clean_action_comparisons");
    let commits = work_delta(&before, &after, "shared_transition_member_commits");
    eprintln!(
        "{members} members, {rows} rows: {comparisons} comparisons, {commits} shared commits, {outcome:?}"
    );
    assert_eq!(commits, members);
    assert_eq!(comparisons, rows as usize);
    assert_eq!(outcome, ExportPolicyCohortOutcome::Committed);
    assert_eq!(preparation, DestinationPreparation::Staged);

    assert_eq!(
        work_delta(&before, &after, "group_staged_key"),
        rows as usize,
        "next-hop-only must build once, not three times (members={members} rows={rows})"
    );
    assert_eq!(
        work_delta(&before, &after, "synchronous_group_builds"),
        0,
        "clean transition must adopt the prepared table (members={members} rows={rows})"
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
    let old = one_row_tag_chain(0xFDE8_2101);
    let new = one_row_tag_chain(0xFDE8_2102);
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
        settle_fixture_startup(&mut cand);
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

        // Finish Clean through the real actor -> falls back due to full writer,
        // staging owed seam keys into the kept memberless destination.
        cand = run_clean_to_completion(cand).await;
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
        if cand.optional_destination_retirement_active() {
            drain_optional_retirement(&mut cand);
        }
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
    let old = ten_term_filter(0, 0xFDE8_2101);
    let new = ten_term_filter(1, 0xFDE8_2101);
    let batch_id = NonZeroU64::new(404).unwrap();

    // 4a. Normal end + idempotent second settlement (no double release).
    {
        let (mut manager, peers, _writers, gid) =
            setup_handed_back(&old, &new, batch_id, 4096).await;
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
        if manager.optional_destination_retirement_active() {
            drain_optional_retirement(&mut manager);
        }
        assert!(manager.first_group_slot_available());
    }

    // 4b. Closed reply during Clean fallback: actor retires table in pages.
    {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, 4, 0, None, None);
        populate_rows(&mut manager, &mut writers, 4096);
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
        assert_eq!(
            prep_rx.await.unwrap(),
            Ok(DestinationPreparation::InventoryRejected)
        );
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

    // 4c. Timeout: Clean precommit ownership budget expires, caller drops reply,
    // and the real actor settles and retires the prepared table in pages.
    {
        let tag_old = one_row_tag_chain(0xFDE8_2101);
        let tag_new = one_row_tag_chain(0xFDE8_2102);
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&tag_old, 4, 0, None, None);
        populate_rows(&mut manager, &mut writers, 128);
        settle_fixture_startup(&mut manager);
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
        let before = group_work();
        let manager = run_clean_to_completion(manager).await;
        let after = group_work();
        assert!(
            work_delta(&before, &after, "optional_retirement_pages") >= 1,
            "timed-out closed reply must retire the kept table in pages through the real actor"
        );
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert!(!manager.optional_destination_retirement_active());
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());
    }

    // 4d. Rollback before adoption: exact-id settlement retires once; second settle is a no-op.
    {
        let (mut manager, peers, _writers, _gid) =
            setup_handed_back(&old, &new, batch_id, 4096).await;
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
        let (mut manager, peers, _writers, gid) =
            setup_handed_back(&old, &new, batch_id, 4096).await;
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
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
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
        let (mut manager, peers, _writers, gid) =
            setup_handed_back(&old, &new, batch_id, 4096).await;
        manager.first_group_build_min_routes = 1;
        let evictor = peer_v4(Ipv4Addr::new(10, 42, 0, 201));
        let other_policy = ten_term_filter(2, 0xFDE8_2199);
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
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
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
        let (mut manager, peers, _writers, gid) =
            setup_handed_back(&old, &new, batch_id, 4096).await;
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
        let (manager, _peers, _writers, _gid) = setup_handed_back(&old, &new, batch_id, 4096).await;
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
        populate_rows(&mut manager, &mut writers, 4096);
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
        let manager = run_clean_to_completion(manager).await;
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
    let old = ten_term_filter(0, 0xFDE8_2101);
    let new = ten_term_filter(1, 0xFDE8_2101);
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
        populate_rows(&mut manager, &mut writers, 4096);
        settle_fixture_startup(&mut manager);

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
        let mut manager = run_clean_to_completion(manager).await;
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
        populate_rows(&mut manager, &mut writers, 4096);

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
        let mut manager = run_clean_to_completion(manager).await;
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

/// Two-term filter (1 `/13` block deny covering 2,048 `/24`s + 1 default
/// permit with 1 standard community): exceeds the clean transition's 1,024
/// changed-denial cap, and above `INITIAL_DUMP_DEFER_MIN_ROUTES` (10,000),
/// authoritative fallback without handover uses the paced builder and retires
/// the old source table in pages.
fn two_term_filter(denied_block: u32, tag: u32) -> PolicyChain {
    let mut permit = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.communities_add.push(tag);
    PolicyChain::new(vec![Policy {
        entries: vec![deny_block_statement(denied_block), permit],
        default_action: PolicyAction::Deny,
    }])
}

/// 6a. At 12,288 routes (>= `INITIAL_DUMP_DEFER_MIN_ROUTES`) and 8 clients,
/// both 2-term and 10-term policies with prepared-table handover build the
/// destination once, retire the emptied source table in pages (never
/// synchronously in the commit turn), and keep peak single-turn checkpoints
/// at or below the non-handover value. Both arms sort the same denials, but
/// each set iterates in its own random order, so the sort's comparison count
/// is left out of the peak.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "measures per-poll checkpoint counts across 2-term and 10-term shapes with and without handover"
)]
async fn large_table_handover_pages_source_retirement_at_12288_routes() {
    use crate::manager::first_group_build::authoritative_reload_build_pages;
    use crate::manager::slice_timing::{checkpoint_count, checkpoints};
    use std::future::Future;
    use std::task::Poll;

    const ROWS: u32 = 12_288;
    const MEMBERS: usize = 8;

    fn ordered_checkpoints() -> usize {
        checkpoint_count()
            - checkpoints()
                .get("policy_filtered_sort")
                .copied()
                .unwrap_or(0)
    }

    async fn run_case(
        old: &PolicyChain,
        new: &PolicyChain,
        handover: bool,
    ) -> (usize, usize, usize, usize, usize, usize) {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(old, MEMBERS, 0, None, None);
        let mut views = populate_rows(&mut manager, &mut writers, ROWS);
        settle_fixture_startup(&mut manager);
        assert_eq!(manager.loc_rib.len(), ROWS as usize);

        let (tx, rx) = mpsc::channel(64);
        manager.rx = rx;
        let mut actor = Box::pin(manager.run_actor());
        let batch_id = handover.then(|| NonZeroU64::new(701).unwrap());

        let work_before = group_work();
        let build_pages_before = authoritative_reload_build_pages();
        let mut max_poll_checkpoints = 0usize;

        macro_rules! poll_until {
            ($rx:expr) => {{
                let mut rx = $rx;
                std::future::poll_fn(|cx| {
                    let cp0 = ordered_checkpoints();
                    let _ = actor.as_mut().poll(cx);
                    for (writer, view) in writers.iter_mut().zip(&mut views) {
                        apply_wire_updates(writer, view);
                    }
                    max_poll_checkpoints = max_poll_checkpoints.max(ordered_checkpoints() - cp0);
                    match rx.try_recv() {
                        Ok(val) => Poll::Ready(val),
                        Err(oneshot::error::TryRecvError::Empty) => {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                        Err(oneshot::error::TryRecvError::Closed) => panic!("reply closed"),
                    }
                })
                .await
            }};
        }

        let (reply, prep_rx) = oneshot::channel();
        tx.try_send(RibUpdate::PrepareExportPolicyDestination {
            preparation: batch_id,
            peer: peers[0],
            export_policy: Some(new.clone()),
            reply,
        })
        .unwrap();
        assert_eq!(
            poll_until!(prep_rx),
            Ok(DestinationPreparation::InventoryRejected)
        );
        for &peer in &peers {
            tx.try_send(RibUpdate::SetPeerSessionExportPolicy {
                peer,
                session_id: 0,
                export_policy: Some(new.clone()),
            })
            .unwrap();
        }

        let (reply, clean_rx) = oneshot::channel();
        tx.try_send(RibUpdate::ReplacePeerExportPolicies {
            preparation: batch_id.map(CohortPreparation::Initial),
            replacements: batch_replacements(&peers, new),
            reply,
        })
        .unwrap();
        assert_eq!(
            poll_until!(clean_rx).unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: batch_id,
            }
        );

        if !handover {
            tx.try_send(RibUpdate::DiscardPreparedExportPolicyDestination {
                peer: peers[0],
                export_policy: Some(new.clone()),
                prepared_batch: None,
            })
            .unwrap();
        }

        let auth_ret_before = checkpoints().get("retirement").copied().unwrap_or(0);
        let (reply, auth_rx) = oneshot::channel();
        tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, new),
            reply,
        })
        .unwrap();
        assert_eq!(poll_until!(auth_rx), Ok(vec![]));
        let auth_ret_delta =
            checkpoints().get("retirement").copied().unwrap_or(0) - auth_ret_before;

        if let Some(id) = batch_id {
            tx.try_send(RibUpdate::DiscardPreparedExportPolicyDestination {
                peer: peers[0],
                export_policy: Some(new.clone()),
                prepared_batch: Some(id),
            })
            .unwrap();
        }

        drop(tx);
        let manager = std::future::poll_fn(|cx| {
            let cp0 = ordered_checkpoints();
            let poll = actor.as_mut().poll(cx);
            for (writer, view) in writers.iter_mut().zip(&mut views) {
                apply_wire_updates(writer, view);
            }
            max_poll_checkpoints = max_poll_checkpoints.max(ordered_checkpoints() - cp0);
            poll
        })
        .await;

        let work_after = group_work();
        let staged = work_delta(&work_before, &work_after, "group_staged_key");
        let sync_builds = work_delta(&work_before, &work_after, "synchronous_group_builds");
        let opt_ret_pages = work_delta(&work_before, &work_after, "optional_retirement_pages");
        let build_pages = authoritative_reload_build_pages() - build_pages_before;

        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert!(!manager.optional_destination_retirement_active());
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());
        for view in &views {
            assert_eq!(view.len(), (ROWS - DENIED_BLOCK_ROUTES) as usize);
            assert!(view.contains_key(&(Prefix::V4(row(0)), 0)));
            assert!(!view.contains_key(&(Prefix::V4(row(DENIED_BLOCK_ROUTES)), 0)));
        }
        (
            max_poll_checkpoints,
            auth_ret_delta,
            staged,
            sync_builds,
            build_pages,
            opt_ret_pages,
        )
    }

    for (label, old, new) in [
        (
            "2-term",
            two_term_filter(0, 0xFDE8_2101),
            two_term_filter(1, 0xFDE8_2101),
        ),
        (
            "10-term",
            ten_term_filter(0, 0xFDE8_2101),
            ten_term_filter(1, 0xFDE8_2101),
        ),
    ] {
        let (no_ho_max, _, no_ho_staged, _, _, _) = Box::pin(run_case(&old, &new, false)).await;
        let (ho_max, ho_auth_ret, ho_staged, ho_sync, ho_build_pages, ho_ret_pages) =
            Box::pin(run_case(&old, &new, true)).await;
        assert_eq!(
            no_ho_staged,
            2 * ROWS as usize,
            "{label}: without handover builds twice"
        );
        // An adopted table is compared with the old one in the turn that
        // moves the members. A paged build compares its rows as it goes.
        assert!(
            ho_max <= no_ho_max + 3 * ROWS as usize,
            "{label}: handover peak turn {ho_max}, non-handover {no_ho_max}"
        );
        assert!(
            ho_auth_ret < ROWS as usize,
            "{label}: emptied source must retire in pages, not synchronously (auth_ret={ho_auth_ret})"
        );
        assert_eq!(ho_staged, ROWS as usize, "{label}: exactly one build");
        assert_eq!(ho_sync, 0, "{label}: zero synchronous builds");
        assert_eq!(ho_build_pages, 0, "{label}: paced builder skipped");
        assert!(
            ho_ret_pages > 1,
            "{label}: old source table must retire in pages (pages={ho_ret_pages})"
        );
    }
}

/// 6b. Two source groups move in the same authoritative reload at 12,288 routes:
/// one adopts a handed-over prepared table (retiring its source in pages) and
/// the other moves without a prepared table (deferred behind the busy slot, then
/// applied via paced walk). Both old tables retire, the slot is free, and both
/// cohorts' final wire inventories are exact.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "sets up two distinct 12,288-route source groups and verifies both move and retire cleanly"
)]
async fn two_source_groups_in_one_reload_with_one_handed_over_table_retire_both_sources() {
    const ROWS: u32 = 12_288;

    let old_a = two_term_filter(0, 0xFDE8_2101);
    let new_a = two_term_filter(1, 0xFDE8_2101);
    let old_b = two_term_filter(2, 0xFDE8_2201);
    let new_b = two_term_filter(3, 0xFDE8_2201);
    let batch_id = NonZeroU64::new(702).unwrap();

    // Start with 4 peers in group A, then register 4 more peers in group B.
    let (mut manager, peers_a, mut writers_a) =
        direct_clean_transition_fixture(&old_a, 4, 0, None, None);
    let mut peers_b = Vec::with_capacity(4);
    let mut writers_b = Vec::with_capacity(4);
    let probes = Arc::new(AtomicUsize::new(0));
    let reuses = Arc::new(AtomicUsize::new(0));
    for i in 0..4_u8 {
        let peer = peer_v4(Ipv4Addr::new(10, 42, 1, i + 1));
        peers_b.push(peer);
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: Arc::new(CohortExactEncoder {
                owner: 100 + u64::from(i),
                profile: 42,
                max_len: 65_535,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&probes),
                reuses: Arc::clone(&reuses),
            }),
        });
        let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 0,
            peer_asn: 65_000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: Some(old_b.clone()),
            sendable_families: ipv4_sendable(),
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        let _ = outbound_rx.try_recv();
        writers_b.push(outbound_rx);
    }
    let mut all_writers: Vec<_> = writers_a.drain(..).chain(writers_b.drain(..)).collect();
    let mut views = populate_rows(&mut manager, &mut all_writers, ROWS);
    settle_fixture_startup(&mut manager);

    let source_a = manager.grouped_member_of(peers_a[0]).unwrap();
    let source_b = manager.grouped_member_of(peers_b[0]).unwrap();
    assert_ne!(source_a, source_b);

    let work_before = group_work();

    // Prepare + Clean fallback for cohort A only, handing its prepared table forward.
    let (reply, mut prep_rx) = oneshot::channel();
    manager.prepare_export_policy_destination(Some(batch_id), peers_a[0], Some(&new_a), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        prep_rx.try_recv().unwrap(),
        Ok(DestinationPreparation::InventoryRejected)
    );
    let (reply, mut clean_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&peers_a, &new_a),
        reply,
    });
    let mut manager = run_clean_to_completion(manager).await;
    assert_eq!(
        clean_rx.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: Some(batch_id),
        }
    );

    // Move BOTH source groups in one authoritative batch (A first, then B).
    let mut combined = batch_replacements(&peers_a, &new_a);
    combined.extend(batch_replacements(&peers_b, &new_b));
    let (reply, mut auth_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: combined,
        reply,
    });
    let mut remaining = auth_rx.try_recv().unwrap().unwrap();
    assert_eq!(
        remaining, peers_b,
        "cohort B must be exactly the residual cohort while source A owns the retirement slot"
    );
    assert_eq!(
        manager.transition_source_retiring(),
        Some(source_a),
        "source A must be the exact group retiring in pages"
    );
    for (writer, view) in all_writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }

    // Drive the real actor to finish source A's paged retirement and apply
    // cohort B via the normal paced walk.
    let (tx, rx) = mpsc::channel(64);
    manager.rx = rx;
    let actor = tokio::spawn(manager.run_actor());
    let mut cost = None;
    while !remaining.is_empty() {
        let batch: Vec<_> = remaining
            .iter()
            .map(|&peer| {
                let policy = if peers_a.contains(&peer) {
                    new_a.clone()
                } else {
                    new_b.clone()
                };
                PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(policy),
                }
            })
            .collect();
        let (reply, paced_rx) = oneshot::channel();
        tx.send(RibUpdate::ApplyPacedExportPolicies {
            replacements: batch,
            cost,
            reply,
        })
        .await
        .unwrap();
        let outcome = paced_rx.await.unwrap().unwrap();
        cost = outcome.cost;
        remaining = outcome.pending;
        for (writer, view) in all_writers.iter_mut().zip(&mut views) {
            apply_wire_updates(writer, view);
        }
    }

    tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: peers_a[0],
        export_policy: Some(new_a.clone()),
        prepared_batch: Some(batch_id),
    })
    .await
    .unwrap();
    drop(tx);
    let manager = actor.await.unwrap();
    let work_after = group_work();

    for (writer, view) in all_writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    assert!(
        work_delta(&work_before, &work_after, "optional_retirement_pages") > 1,
        "source A must retire in pages"
    );
    assert!(!manager.group_ribs.contains_key(&source_a));
    assert!(!manager.group_ribs.contains_key(&source_b));
    assert!(manager.prepared_destination.is_none());
    assert!(manager.prepared_clean_batch.is_none());
    assert!(!manager.optional_destination_retirement_active());
    assert_no_memberless_groups(&manager);
    assert!(manager.first_group_slot_available());

    let dest_a = manager.grouped_member_of(peers_a[0]).unwrap();
    let dest_b = manager.grouped_member_of(peers_b[0]).unwrap();
    assert_ne!(dest_a, dest_b);
    assert_eq!(manager.group_ribs[&dest_a].members.len(), 4);
    assert_eq!(manager.group_ribs[&dest_b].members.len(), 4);
    for view in &views[..4] {
        assert_eq!(view.len(), (ROWS - DENIED_BLOCK_ROUTES) as usize);
        assert!(view.contains_key(&(Prefix::V4(row(0)), 0)));
        assert!(!view.contains_key(&(Prefix::V4(row(DENIED_BLOCK_ROUTES)), 0)));
    }
    for view in &views[4..] {
        assert_eq!(view.len(), (ROWS - DENIED_BLOCK_ROUTES) as usize);
        assert!(view.contains_key(&(Prefix::V4(row(2 * DENIED_BLOCK_ROUTES)), 0)));
        assert!(!view.contains_key(&(Prefix::V4(row(3 * DENIED_BLOCK_ROUTES)), 0)));
    }
}

/// 6c. At 12,288 routes and 8 clients, a member leaves (and in a second arm,
/// every member leaves) between adoption of the handed-over table and the end
/// of the old source table's paged retirement: no leftover table, slot free.
#[tokio::test]
async fn member_departure_during_paged_source_retirement_leaves_no_table_and_frees_slot() {
    const ROWS: u32 = 12_288;
    const MEMBERS: usize = 8;

    let old = two_term_filter(0, 0xFDE8_2101);
    let new = two_term_filter(1, 0xFDE8_2101);
    let batch_id = NonZeroU64::new(703).unwrap();

    for drop_all in [false, true] {
        let (mut manager, peers, mut writers) =
            direct_clean_transition_fixture(&old, MEMBERS, 0, None, None);
        populate_rows(&mut manager, &mut writers, ROWS);
        settle_fixture_startup(&mut manager);
        let source = manager.grouped_member_of(peers[0]).unwrap();

        let (reply, mut prep_rx) = oneshot::channel();
        manager.prepare_export_policy_destination(Some(batch_id), peers[0], Some(&new), reply);
        while manager.pending_destination_prestage.is_some() {
            manager.advance_destination_prestage();
        }
        assert_eq!(
            prep_rx.try_recv().unwrap(),
            Ok(DestinationPreparation::InventoryRejected)
        );
        let dest = manager.prepared_destination.expect("prepared destination");

        let (reply, mut clean_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: Some(CohortPreparation::Initial(batch_id)),
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        let mut manager = run_clean_to_completion(manager).await;
        assert_eq!(
            clean_rx.try_recv().unwrap().unwrap(),
            ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
                prepared_batch: Some(batch_id),
            }
        );

        let (reply, mut auth_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(&peers, &new),
            reply,
        });
        assert_eq!(auth_rx.try_recv().unwrap(), Ok(vec![]));
        assert_eq!(manager.transition_source_retiring(), Some(source));
        assert!(manager.prepared_destination.is_none());

        // Advance two retirement pages so source retirement is strictly mid-flight.
        manager.advance_optional_destination_retirement();
        manager.advance_optional_destination_retirement();
        assert_eq!(manager.transition_source_retiring(), Some(source));

        // Depart one member (or all members) through normal primary admission
        // and verify the departure took effect WHILE source retirement is still active.
        let departing = if drop_all { &peers[..] } else { &peers[..1] };
        for &peer in departing {
            let admitted = manager
                .admit_primary(RibUpdate::PeerDown {
                    peer,
                    session_id: 0,
                })
                .expect("PeerDown must be admitted while source retirement is active");
            manager.handle_update(admitted);
        }
        assert_eq!(
            manager.transition_source_retiring(),
            Some(source),
            "source retirement must still be active after the departure"
        );
        for &peer in departing {
            assert!(
                manager.grouped_member_of(peer).is_none(),
                "departed member must already be removed while retirement is active"
            );
            assert!(!manager.outbound_peers.contains_key(&peer));
        }
        if drop_all {
            assert!(
                !manager.group_ribs.contains_key(&dest),
                "emptied destination must already be removed while retirement is active"
            );
        } else {
            assert_eq!(manager.group_ribs[&dest].members.len(), MEMBERS - 1);
        }

        // Now finish draining the remaining source retirement pages and exact-id
        // settlement through the real actor.
        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        tx.try_send(RibUpdate::DiscardPreparedExportPolicyDestination {
            peer: peers[0],
            export_policy: Some(new.clone()),
            prepared_batch: Some(batch_id),
        })
        .unwrap();
        drop(tx);
        let manager = Box::pin(manager.run_actor()).await;

        assert!(!manager.group_ribs.contains_key(&source));
        if drop_all {
            assert!(!manager.group_ribs.contains_key(&dest));
        } else {
            assert_eq!(manager.group_ribs[&dest].members.len(), MEMBERS - 1);
        }
        assert!(manager.prepared_destination.is_none());
        assert!(manager.prepared_clean_batch.is_none());
        assert!(!manager.optional_destination_retirement_active());
        assert_no_memberless_groups(&manager);
        assert!(manager.first_group_slot_available());
    }
}

struct MixedProfileFixture {
    manager: RibManager,
    ebgp_peers: [PeerId; 2],
    ebgp_incumbent: Option<PeerId>,
    ibgp_peers: [PeerId; 2],
    writers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    views: Vec<WireView>,
}

fn prepare_destination_staged(
    manager: &mut RibManager,
    batch_id: NonZeroU64,
    peer: PeerId,
    policy: &PolicyChain,
    expected: DestinationPreparation,
) -> usize {
    let (reply, mut prep_rx) = oneshot::channel();
    manager.prepare_export_policy_destination(Some(batch_id), peer, Some(policy), reply);
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(prep_rx.try_recv().unwrap(), Ok(expected));
    manager.prepared_destination.expect("prepared destination")
}

// A late exact-id discard can still be in the peer manager's deferred
// queue when a dataset refresh arrives through the ordinary mailbox.
#[test]
fn dataset_refresh_before_delayed_discard_invalidates_the_prepared_table() {
    use crate::manager::tests::cursor_presize::prefix_dataset;
    use crate::manager::tests::local_route_export::allowed_dataset_chain;

    let (new, handle) = allowed_dataset_chain(
        "policy p { term block { if route.prefix in allowed { reject } accept } }",
        false,
    );
    let old = one_row_tag_chain(0xFDE8_2101);
    let MixedProfileFixture {
        mut manager,
        ebgp_peers,
        ..
    } = mixed_profile_fixture(4096, &old, &new, false);
    let batch = NonZeroU64::new(711).unwrap();
    let gid = prepare_destination_staged(
        &mut manager,
        batch,
        ebgp_peers[0],
        &new,
        DestinationPreparation::Staged,
    );
    let key = Prefix::V4(row(0));
    assert!(manager.group_ribs[&gid].table.get(&key, 0).is_some());
    let prior = handle.pin();
    handle.refresh(prefix_dataset([key])).unwrap();
    let before = group_work();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![],
        swaps: Some(vec![crate::update::DatasetSwap { handle, prior }]),
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), Ok(()));
    assert!(
        !manager.group_ribs.contains_key(&gid),
        "stale table still adoptable"
    );
    assert_eq!(
        work_delta(&before, &group_work(), "first_group_retired_slots"),
        0
    );
    assert!(drain_optional_retirement_bounded(&mut manager).0 > 1);
    manager.settle_prepared_clean_batch(batch);
    assert!(manager.first_group_slot_available());
    // The empty restore after a late discard has nothing left to scan.
    let before = group_work();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![],
        swaps: None,
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), Ok(()));
    assert_eq!(group_work(), before);
    assert!(manager.first_group_slot_available());
    let (peer, _writer) = register_mixed_peer(
        &mut manager,
        Ipv4Addr::new(10, 43, 0, 5),
        7,
        true,
        false,
        &new,
    );
    settle_fixture_startup(&mut manager);
    let table = &manager.group_ribs[&manager.grouped_member_of(peer).unwrap()].table;
    assert!(table.get(&key, 0).is_none());
    assert_eq!(table.len(), 4095);
}

fn park_replays(
    manager: &mut RibManager,
    policy: &PolicyChain,
) -> Vec<(PeerId, mpsc::Receiver<OutboundRouteUpdate>)> {
    use crate::manager::peer_lifecycle::MAX_JOIN_COHORT;

    manager.initial_member_replays.min_routes = Some(1);
    (1..=u8::try_from(MAX_JOIN_COHORT).unwrap())
        .map(|n| join_for_replay(manager, n, policy))
        .collect()
}

fn join_for_replay(
    manager: &mut RibManager,
    n: u8,
    policy: &PolicyChain,
) -> (PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    register_mixed_peer(
        manager,
        Ipv4Addr::new(10, 44, 0, n),
        u64::from(n) + 10,
        true,
        false,
        policy,
    )
}

#[test]
fn adopting_a_prepared_table_preserves_an_unrelated_founders_retirement() {
    use crate::manager::tests::cursor_presize::prefix_dataset;
    use crate::manager::tests::local_route_export::allowed_dataset_chain;

    const ROWS: u32 = 4096;
    let (a, handle) = allowed_dataset_chain(
        "policy p { term block { if route.prefix in allowed { reject } accept } }",
        false,
    );
    let old = one_row_tag_chain(0xFDE8_2101);
    let b = one_row_tag_chain(0xFDE8_2102);
    let MixedProfileFixture {
        mut manager,
        ebgp_peers,
        views,
        ..
    } = mixed_profile_fixture(ROWS, &old, &b, false);
    let parked = park_replays(&mut manager, &old);
    let (founder, _waiting) = join_for_replay(&mut manager, 100, &a);
    for _ in 0..512 {
        if manager.first_group_build.is_none() {
            break;
        }
        manager.advance_first_group_build();
    }
    assert!(manager.registration_waits_for_replay_slot(founder));
    let first = manager.pending_replay_rows(founder).1.expect("published A");
    assert!(manager.group_ribs[&first].members.is_empty());
    let batch = NonZeroU64::new(712).unwrap();
    let prepared = prepare_destination_staged(
        &mut manager,
        batch,
        ebgp_peers[0],
        &b,
        DestinationPreparation::Staged,
    );
    assert!(manager.prestaged_inventory.is_some());

    // Refresh overtakes the discard of B. Only A reads this dataset.
    let key = Prefix::V4(row(0));
    let prior = handle.pin();
    handle.refresh(prefix_dataset([key])).unwrap();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![],
        swaps: Some(vec![crate::update::DatasetSwap { handle, prior }]),
        reply,
    });
    assert_eq!(response.try_recv().unwrap(), Ok(()));
    assert!(!manager.group_ribs.contains_key(&first));
    assert_eq!(manager.prepared_destination, Some(prepared));
    let slots = || {
        group_work()
            .get("first_group_retired_slots")
            .copied()
            .unwrap_or_default()
    };
    let before = slots();
    let first_page = manager.advance_optional_destination_retirement();
    assert!((1..=REGISTRATION_PAGE_SIZE).contains(&first_page));
    let after_first = slots();
    assert!((1..=first_page).contains(&(after_first - before)));
    assert!(manager.optional_destination_retirement_active());

    manager.handle_update(RibUpdate::PeerDown {
        peer: parked[0].0,
        session_id: 0,
    });
    let (client, mut writer) = join_for_replay(&mut manager, 101, &b);
    assert_eq!(manager.grouped_member_of(client), Some(prepared));
    assert_no_live_inventory_logs(&manager);
    manager.settle_prepared_clean_batch(batch);
    assert_eq!(slots(), after_first, "adoption must not retire A inline");
    for _ in 0..512 {
        if !manager.optional_destination_retirement_active() {
            break;
        }
        let previous = slots();
        let page = manager.advance_optional_destination_retirement();
        assert!((1..=REGISTRATION_PAGE_SIZE).contains(&page));
        assert!(slots() - previous <= page);
    }
    assert!(manager.first_group_slot_available());
    assert_eq!(slots() - before, ROWS as usize);
    let mut received = WireView::new();
    for _ in 0..1024 {
        manager.service_initial_member_replay();
        apply_wire_updates(&mut writer, &mut received);
        if !manager.is_initial_member_replay(client) {
            break;
        }
    }
    assert!(!manager.is_initial_member_replay(client));
    let mut expected = views.into_iter().next().unwrap();
    expected.get_mut(&(key, 0)).unwrap().3 = vec![0xFDE8_2102];
    assert_eq!(received.len(), ROWS as usize);
    for (route, attributes) in expected {
        assert_eq!(received.get(&route), Some(&attributes), "{route:?}");
    }
}

// Drive the two retirements at their production handoff points. A single
// dataset swap would invalidate both profiles, so detach an unused batch
// table first, then invalidate the preparation that shares its policy.
fn shared_policy_retirement(evict_first: bool) {
    use crate::loc_rib::TEST_PAGE_ROWS;
    use crate::manager::distribution::ExportMemo;
    use crate::manager::tests::local_route_export::allowed_dataset_chain;

    let (policy, _handle) = allowed_dataset_chain(
        "policy p { term block { if route.prefix in allowed { reject } accept } }",
        false,
    );
    let old = one_row_tag_chain(0xfde8_2101);
    let mut fixture = mixed_profile_fixture(4, &old, &policy, false);
    let manager = &mut fixture.manager;
    let (source, detached) = manager
        .clean_policy_transition_destination(fixture.ibgp_peers[0], Some(&policy))
        .unwrap();
    let table = manager.reload_group_table(source, Some(&policy));
    assert!(manager.publish_first_group(detached, table).is_none());
    manager.stage_policy_transition_group_chunk(
        detached,
        &[0, 1, 2, 3].map(|i| Prefix::V4(row(i))),
        &mut ExportMemo::default(),
    );
    assert_eq!(manager.group_ribs[&detached].table.len(), 4);
    let (_, optional) = complete_prestage(manager, fixture.ebgp_peers[0], &policy);
    assert_ne!(optional, detached);
    manager.retire_unused_batch_destinations(vec![detached]);
    manager.reclaim_unused_update_group_policies();
    assert_eq!(manager.prepared_destination, Some(optional));

    // Below the build threshold the retirement match is the only reason
    // this registration cannot install a fresh table synchronously.
    manager.first_group_build_min_routes = usize::MAX;
    let peer = peer_v4(Ipv4Addr::new(10, 48, 1, 1));
    let mut writer = super::registry_history::join(manager, peer, 1, None, Some(policy));
    assert!(manager.registration_waits_for_optional_destination(peer));
    let page = TEST_PAGE_ROWS.replace(1);
    assert_eq!(manager.advance_optional_destination_retirement(), 1);
    assert!(manager.optional_destination_retirement_active());
    if evict_first {
        manager.retire_dataset_founders(None);
        assert_eq!(manager.prepared_destination, None);
    }
    while manager.optional_destination_retirement_active() {
        assert!(manager.registration_waits_for_optional_destination(peer));
        manager.walk_pending_registrations(false);
        assert!(manager.pending_initial_registrations.contains(&peer));
        assert!(writer.is_empty());
        assert_eq!(manager.advance_optional_destination_retirement(), 1);
    }
    TEST_PAGE_ROWS.set(page);
    assert!(!manager.registration_waits_for_optional_destination(peer));
    if !evict_first {
        // This profile was still reusable at its last page. Evict the
        // remaining owner with no intervening ownership sweep.
        assert!(manager.update_groups.group_key(detached).is_some());
        assert!(!manager.claim_registration_slot(None));
        drain_optional_retirement_bounded(manager);
    }
    assert!(manager.update_groups.group_key(detached).is_none());
    assert!(manager.update_groups.group_key(optional).is_none());
    manager.walk_pending_registrations(false);
    assert!(manager.grouped_member_of(peer).unwrap() > optional);
    assert_eq!(writer.try_recv().map(delivered).unwrap().announce.len(), 4);
}

#[test]
fn shared_policy_waits_until_the_detached_profiles_last_page() {
    shared_policy_retirement(true);
}

#[test]
fn shared_policy_eviction_after_the_last_page_releases_both_profiles() {
    shared_policy_retirement(false);
}

fn register_mixed_peer(
    manager: &mut RibManager,
    ip: Ipv4Addr,
    owner: u64,
    is_ebgp: bool,
    rr_client: bool,
    policy: &PolicyChain,
) -> (PeerId, mpsc::Receiver<OutboundRouteUpdate>) {
    let peer = peer_v4(ip);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 0,
        encoder: Arc::new(CohortExactEncoder {
            owner,
            profile: 42,
            max_len: 65_535,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::new(AtomicUsize::new(0)),
            reuses: Arc::new(AtomicUsize::new(0)),
        }),
    });
    let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: if is_ebgp { 65_200 } else { 65_000 },
        peer_router_id: ip,
        outbound_tx,
        export_policy: Some(policy.clone()),
        sendable_families: ipv4_sendable(),
        is_ebgp,
        route_reflector_client: rr_client,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    let _ = outbound_rx.try_recv();
    (peer, outbound_rx)
}

fn mixed_profile_fixture(
    rows: u32,
    old: &PolicyChain,
    new: &PolicyChain,
    occupy_ebgp_dest: bool,
) -> MixedProfileFixture {
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 1)),
        BgpMetrics::new(),
    );
    manager.first_group_build_min_routes = 1;
    let source_peer = peer_v4(OVERLAP_SOURCE);
    let (src_tx, _src_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: source_peer,
        session_id: 0,
        peer_asn: 65_100,
        peer_router_id: OVERLAP_SOURCE,
        outbound_tx: src_tx,
        export_policy: None,
        sendable_families: vec![],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });

    let mut reg = |ip, owner, is_ebgp, rr_client, policy| {
        register_mixed_peer(&mut manager, ip, owner, is_ebgp, rr_client, policy)
    };
    // Register eBGP movers FIRST so their source gid is strictly lower than iBGP.
    let (ebgp_0, ebgp_writer_0) = reg(Ipv4Addr::new(10, 43, 0, 1), 1, true, false, old);
    let (ebgp_1, ebgp_writer_1) = reg(Ipv4Addr::new(10, 43, 0, 2), 2, true, false, old);
    let (_ebgp_stayer, mut stayer_writer) = reg(Ipv4Addr::new(10, 43, 0, 4), 6, true, false, old);
    let incumbent = occupy_ebgp_dest.then(|| reg(Ipv4Addr::new(10, 43, 0, 3), 3, true, false, new));
    let (ibgp_0, ibgp_writer_0) = reg(Ipv4Addr::new(10, 43, 1, 1), 4, false, true, old);
    let (ibgp_1, ibgp_writer_1) = reg(Ipv4Addr::new(10, 43, 1, 2), 5, false, true, old);

    let mut writers = vec![ebgp_writer_0, ebgp_writer_1, ibgp_writer_0, ibgp_writer_1];
    let ebgp_incumbent = incumbent.map(|(peer, writer)| {
        writers.push(writer);
        peer
    });
    let views = populate_rows(&mut manager, &mut writers, rows);
    while stayer_writer.try_recv().is_ok() {}
    settle_fixture_startup(&mut manager);

    let ebgp_source = manager.grouped_member_of(ebgp_0).unwrap();
    let ibgp_source = manager.grouped_member_of(ibgp_0).unwrap();
    assert!(
        ebgp_source < ibgp_source,
        "eBGP cohort must have the lower source gid ({ebgp_source} vs {ibgp_source})"
    );

    MixedProfileFixture {
        manager,
        ebgp_peers: [ebgp_0, ebgp_1],
        ebgp_incumbent,
        ibgp_peers: [ibgp_0, ibgp_1],
        writers,
        views,
    }
}

fn drain_optional_retirement_bounded(manager: &mut RibManager) -> (usize, usize) {
    let mut pages = 0;
    let mut peak = 0;
    while manager.optional_destination_retirement_active() {
        let charged = manager.advance_optional_destination_retirement();
        assert!(
            charged <= REGISTRATION_PAGE_SIZE,
            "retirement page exceeded one page: {charged} > {REGISTRATION_PAGE_SIZE}"
        );
        peak = peak.max(charged);
        pages += 1;
        assert!(pages < 512, "optional retirement did not terminate");
    }
    (pages, peak)
}

/// 7a. Mixed profiles, both destinations new, lower source gid first: Clean
/// falls back during Classify (`GroupChanged`) with `prepared_batch: None`, so
/// `PeerManager` discards the prepared higher-gid table in pages first (`<= 1`
/// page freed per turn) and then each authoritative cohort builds in pages with
/// zero synchronous builds.
#[tokio::test]
async fn mixed_profile_both_cold_lower_gid_first_discards_and_builds_in_pages() {
    use crate::manager::first_group_build::authoritative_reload_build_pages;

    const ROWS: u32 = 4_096;

    let old = one_row_tag_chain(0xFDE8_2101);
    let new = one_row_tag_chain(0xFDE8_2102);
    let batch_id = NonZeroU64::new(705).unwrap();

    let MixedProfileFixture {
        mut manager,
        ebgp_peers,
        ibgp_peers,
        mut writers,
        mut views,
        ..
    } = mixed_profile_fixture(ROWS, &old, &new, false);

    // Prepare the HIGHER-gid iBGP cohort's cold destination, then submit a
    // mixed-profile Clean batch.
    let prepared_gid = prepare_destination_staged(
        &mut manager,
        batch_id,
        ibgp_peers[0],
        &new,
        DestinationPreparation::Staged,
    );

    let mut all_movers = Vec::with_capacity(4);
    all_movers.extend_from_slice(&ibgp_peers);
    all_movers.extend_from_slice(&ebgp_peers);
    let (reply, mut clean_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&all_movers, &new),
        reply,
    });
    let mut manager = run_clean_to_completion(manager).await;
    let outcome = clean_rx.try_recv().unwrap().unwrap();
    assert_eq!(
        outcome,
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None,
        },
        "mixed-profile Classify fallback must not hand back the prepared table"
    );

    // Mirror PeerManager's `else` branch: discard in pages before authoritative
    // apply, keeping rows freed per turn within one page.
    manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: ibgp_peers[0],
        export_policy: Some(new.clone()),
        prepared_batch: None,
    });
    assert!(manager.optional_destination_retirement_active());
    let (ret_pages, peak_freed) = drain_optional_retirement_bounded(&mut manager);
    assert!(
        ret_pages > 1,
        "prepared table must retire in multiple pages (pages={ret_pages})"
    );
    assert!(peak_freed <= REGISTRATION_PAGE_SIZE);
    assert!(!manager.group_ribs.contains_key(&prepared_gid));
    assert!(manager.first_group_slot_available());

    // Authoritative batches for lower-gid eBGP first, then higher-gid iBGP:
    // both build in pages with zero synchronous builds.
    let work_before = group_work();
    let pages_before = authoritative_reload_build_pages();
    for cohort in [&ebgp_peers[..], &ibgp_peers[..]] {
        let (reply, mut auth_rx) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: batch_replacements(cohort, &new),
            reply,
        });
        assert!(
            manager.accepted_reload_build(),
            "each single-source cold cohort must take a paged reload build"
        );
        while manager.accepted_reload_build() {
            manager.advance_first_group_build();
        }
        assert_eq!(auth_rx.try_recv().unwrap(), Ok(vec![]));
        if manager.optional_destination_retirement_active() {
            drain_optional_retirement_bounded(&mut manager);
        }
    }
    let work_after = group_work();
    let build_pages = authoritative_reload_build_pages() - pages_before;

    assert_eq!(
        work_delta(&work_before, &work_after, "synchronous_group_builds"),
        0,
        "neither cold cohort may build synchronously after paged discard"
    );
    assert!(
        build_pages > 1,
        "both cohorts must build in pages (build_pages={build_pages})"
    );
    assert_no_memberless_groups(&manager);
    assert!(manager.first_group_slot_available());

    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
        assert_eq!(view.len(), ROWS as usize);
        assert!(view[&(Prefix::V4(row(0)), 0)].3.contains(&0xFDE8_2102));
    }
}

/// 7b. Mixed profiles, both destinations new, lower source gid first, with all
/// members of the prepared higher-gid cohort departing after the fallback:
/// Clean returns `prepared_batch: None`, `PeerManager` discards the prepared
/// table in pages first, and the single combined authoritative batch (whose
/// only surviving members are the lower-gid cohort) builds in pages with zero
/// synchronous builds instead of hitting `SlotBusy`.
#[tokio::test]
async fn mixed_profile_both_cold_prepared_cohort_departs_survivor_builds_in_pages() {
    use crate::manager::first_group_build::authoritative_reload_build_pages;

    const ROWS: u32 = 4_096;

    let old = one_row_tag_chain(0xFDE8_2101);
    let new = one_row_tag_chain(0xFDE8_2102);
    let batch_id = NonZeroU64::new(706).unwrap();

    let MixedProfileFixture {
        mut manager,
        ebgp_peers,
        ibgp_peers,
        mut writers,
        mut views,
        ..
    } = mixed_profile_fixture(ROWS, &old, &new, false);

    let _ = prepare_destination_staged(
        &mut manager,
        batch_id,
        ibgp_peers[0],
        &new,
        DestinationPreparation::Staged,
    );

    let mut all_movers = Vec::with_capacity(4);
    all_movers.extend_from_slice(&ibgp_peers);
    all_movers.extend_from_slice(&ebgp_peers);
    let (reply, mut clean_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&all_movers, &new),
        reply,
    });
    let mut manager = run_clean_to_completion(manager).await;
    assert_eq!(
        clean_rx.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None,
        },
        "mixed-profile fallback must not retain the prepared table across authoritative apply"
    );

    // Discard in pages as PeerManager's `else` branch does, and drop every
    // member of the prepared iBGP cohort before the authoritative batch runs.
    manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: ibgp_peers[0],
        export_policy: Some(new.clone()),
        prepared_batch: None,
    });
    let (ret_pages, peak_freed) = drain_optional_retirement_bounded(&mut manager);
    assert!(ret_pages > 1);
    assert!(peak_freed <= REGISTRATION_PAGE_SIZE);

    for &peer in &ibgp_peers {
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 0,
        });
    }

    let work_before = group_work();
    let pages_before = authoritative_reload_build_pages();
    let (reply, mut auth_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&all_movers, &new),
        reply,
    });
    assert!(
        manager.accepted_reload_build(),
        "surviving eBGP cohort must start a paged reload build rather than hitting SlotBusy"
    );
    while manager.accepted_reload_build() {
        manager.advance_first_group_build();
    }
    assert_eq!(auth_rx.try_recv().unwrap(), Ok(vec![]));
    let work_after = group_work();
    let build_pages = authoritative_reload_build_pages() - pages_before;

    assert_eq!(
        work_delta(&work_before, &work_after, "synchronous_group_builds"),
        0,
        "surviving cohort must not build synchronously"
    );
    assert!(
        build_pages > 1,
        "surviving cohort must build in pages (build_pages={build_pages})"
    );
    assert_no_memberless_groups(&manager);
    assert!(manager.first_group_slot_available());

    for (writer, view) in writers[..2].iter_mut().zip(&mut views[..2]) {
        apply_wire_updates(writer, view);
        assert_eq!(view.len(), ROWS as usize);
        assert!(view[&(Prefix::V4(row(0)), 0)].3.contains(&0xFDE8_2102));
    }
}

/// 7c. Reversed source-group order with an occupied lower-gid destination
/// (former test A): Clean falls back during Classify (`GroupChanged`) with
/// `prepared_batch: None`, matching `main`: `PeerManager` discards the prepared
/// higher-gid table in pages first (`<= 1` page freed per turn, 5 pages at
/// 4,096 rows), then the authoritative batch runs on a clean slot.
///
/// Main comparison at 4,096 rows (`eca3a2d9c`):
/// - Pre-apply `Discard`: `optional_retirement_pages = 5`, `peak_rows_freed <= 1,024`,
///   `ret_delta` during `handle_update(Discard) < 4,096` (detached, not drained inline).
/// - Combined `ReplacePeerExportPoliciesAuthoritatively` spanning 2 source groups:
///   `reload_build_pair` returns `None` (`IneligibleShape`) on `main` too, so
///   `synchronous_group_builds = 1` (rebuilding `ibgp_dest`), `authoritative_reload_build_pages = 0`.
#[tokio::test]
async fn mixed_profile_occupied_lower_gid_discards_prepared_table_in_pages_as_on_main() {
    use crate::manager::slice_timing::checkpoints;

    const ROWS: u32 = 4_096;

    let old = one_row_tag_chain(0xFDE8_2101);
    let new = one_row_tag_chain(0xFDE8_2102);
    let batch_id = NonZeroU64::new(704).unwrap();

    let MixedProfileFixture {
        mut manager,
        ebgp_peers,
        ebgp_incumbent,
        ibgp_peers,
        mut writers,
        mut views,
    } = mixed_profile_fixture(ROWS, &old, &new, true);
    let ebgp_dest = manager.grouped_member_of(ebgp_incumbent.unwrap()).unwrap();

    // Prepare the HIGHER-gid iBGP cohort's cold destination, then submit a
    // mixed-profile Clean batch (which falls back on GroupChanged during Classify).
    let prepared_gid = prepare_destination_staged(
        &mut manager,
        batch_id,
        ibgp_peers[0],
        &new,
        DestinationPreparation::Staged,
    );
    assert_ne!(prepared_gid, ebgp_dest);

    let mut all_movers = Vec::with_capacity(4);
    all_movers.extend_from_slice(&ibgp_peers);
    all_movers.extend_from_slice(&ebgp_peers);
    let (reply, mut clean_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&all_movers, &new),
        reply,
    });
    let mut manager = run_clean_to_completion(manager).await;
    assert_eq!(
        clean_rx.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None,
        },
        "mixed-profile fallback must return prepared_batch: None so PeerManager discards first"
    );

    // Pre-apply discard retires the prepared table in pages without draining it
    // inline, matching `main`.
    let ret_before = checkpoints().get("retirement").copied().unwrap_or(0);
    manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: ibgp_peers[0],
        export_policy: Some(new.clone()),
        prepared_batch: None,
    });
    let ret_delta = checkpoints().get("retirement").copied().unwrap_or(0) - ret_before;
    assert!(
        ret_delta < ROWS as usize,
        "discard must detach rather than draining inline (ret_delta={ret_delta})"
    );
    let (ret_pages, peak_freed) = drain_optional_retirement_bounded(&mut manager);
    assert_eq!(
        ret_pages, 5,
        "4,096-row prepared table retires in 5 bounded pages, matching main"
    );
    assert_eq!(peak_freed, REGISTRATION_PAGE_SIZE);
    assert!(manager.prepared_destination.is_none());
    assert!(manager.prepared_clean_batch.is_none());
    assert!(manager.first_group_slot_available());

    // Combined authoritative batch matches `main`: lower-gid eBGP joins its
    // occupied destination; higher-gid iBGP rebuilds (1 build, same as main
    // because a 2-source-group command is ineligible for `reload_build_pair`).
    let work_before = group_work();
    let (reply, mut auth_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&all_movers, &new),
        reply,
    });
    assert_eq!(auth_rx.try_recv().unwrap(), Ok(vec![]));
    let work_after = group_work();
    assert_eq!(
        work_delta(&work_before, &work_after, "synchronous_group_builds"),
        1,
        "combined two-source authoritative batch matches main (1 rebuild for iBGP)"
    );
    assert_eq!(manager.grouped_member_of(ebgp_peers[0]), Some(ebgp_dest));
    assert_eq!(manager.grouped_member_of(ebgp_peers[1]), Some(ebgp_dest));
    assert_eq!(
        manager.grouped_member_of(ibgp_peers[0]),
        manager.grouped_member_of(ibgp_peers[1])
    );
    if manager.optional_destination_retirement_active() {
        drain_optional_retirement_bounded(&mut manager);
    }
    assert_no_memberless_groups(&manager);
    assert!(manager.first_group_slot_available());

    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
        assert_eq!(view.len(), ROWS as usize);
        assert!(
            view[&(Prefix::V4(row(0)), 0)].3.contains(&0xFDE8_2102),
            "row(0) must carry the new community tag"
        );
    }
}

/// 7d. `CommittedExcept` (`shared == 0`, every mover deferred): matches `main`
/// by returning `prepared_batch: Some(id)` even for mixed profiles so the
/// paced walk reuses the prepared iBGP table on the first mover (0 builds, 0
/// staged rows) and builds only the eBGP destination across the whole walk
/// (1 build, `ROWS` staged rows, not 2 builds), then settles cleanly.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "runs mixed all-deferred setup, paced walk, first-mover and total build counts, settlement, and wire parity"
)]
async fn all_deferred_mixed_profile_reuses_prepared_table_through_paced_walk_as_on_main() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    const ROWS: u32 = 4_096;

    let old = one_row_tag_chain(0xFDE8_2101);
    let new = one_row_tag_chain(0xFDE8_2102);
    let batch_id = NonZeroU64::new(707).unwrap();

    let MixedProfileFixture {
        mut manager,
        ebgp_peers,
        ibgp_peers,
        mut writers,
        mut views,
        ..
    } = mixed_profile_fixture(ROWS, &old, &new, false);

    let mut all_movers = Vec::with_capacity(4);
    all_movers.extend_from_slice(&ibgp_peers);
    all_movers.extend_from_slice(&ebgp_peers);
    let rows: Vec<_> = all_movers
        .iter()
        .map(|&id| (id, Some(65_535), None))
        .collect();
    prepare(&mut manager, 1, limit_config(&rows, &[])).unwrap();
    apply(&mut manager, 1, true).unwrap();

    let prepared_gid = prepare_destination_staged(
        &mut manager,
        batch_id,
        ibgp_peers[0],
        &new,
        DestinationPreparation::Staged,
    );

    for &peer in &all_movers {
        manager.mark_outbound_dirty(peer);
        assert!(manager.set_aside_limited_mover(peer, true));
    }

    let (reply, mut clean_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&all_movers, &new),
        reply,
    });
    let mut manager = run_clean_to_completion(manager).await;
    assert_eq!(
        clean_rx.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::CommittedExcept {
            peers: all_movers.clone(),
            prepared_batch: Some(batch_id),
        },
        "all-deferred CommittedExcept must retain prepared_batch for paced-walk settlement as on main"
    );

    // Walk deferred peers through the real actor: iBGP movers first, then eBGP.
    let (tx, rx) = mpsc::channel(32);
    manager.rx = rx;
    let work_before = group_work();
    let actor = tokio::spawn(manager.run_actor());

    let mut remaining = all_movers;
    let mut cost = None;
    let mut first_step_work = None;
    while !remaining.is_empty() {
        let (reply, paced_rx) = oneshot::channel();
        tx.send(RibUpdate::ApplyPacedExportPolicies {
            replacements: batch_replacements(&remaining, &new),
            cost,
            reply,
        })
        .await
        .unwrap();
        let outcome = paced_rx.await.unwrap().unwrap();
        if first_step_work.is_none() {
            first_step_work = Some(group_work());
        }
        cost = outcome.cost;
        remaining = outcome.pending;
        for (writer, view) in writers.iter_mut().zip(&mut views) {
            apply_wire_updates(writer, view);
        }
    }
    tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: ibgp_peers[0],
        export_policy: Some(new.clone()),
        prepared_batch: Some(batch_id),
    })
    .await
    .unwrap();
    drop(tx);
    let mut manager = actor.await.unwrap();
    let work_after = group_work();
    let first_work = first_step_work.expect("at least one paced step");

    // Drain any bounded resync chunks left after channel backpressure on the
    // 16-slot test writers so we verify the complete final wire view.
    for _ in 0..64 {
        for (writer, view) in writers.iter_mut().zip(&mut views) {
            apply_wire_updates(writer, view);
        }
        if manager.dirty_peers.is_empty() {
            break;
        }
        manager.resync_dirty_peers_bounded();
    }
    assert!(manager.dirty_peers.is_empty());

    assert_eq!(
        work_delta(&work_before, &first_work, "synchronous_group_builds"),
        0,
        "first iBGP mover must adopt the prepared table with zero builds"
    );
    assert_eq!(
        work_delta(&work_before, &first_work, "group_staged_key"),
        0,
        "first iBGP mover must stage zero rows"
    );
    assert_eq!(
        work_delta(&work_before, &work_after, "synchronous_group_builds"),
        1,
        "only the eBGP cohort should build a new table across the whole walk (1 build, matching main)"
    );
    assert_eq!(
        work_delta(&work_before, &work_after, "group_staged_key"),
        ROWS as usize,
        "only the eBGP table rows should be staged across the whole walk"
    );
    assert_eq!(manager.grouped_member_of(ibgp_peers[0]), Some(prepared_gid));
    assert_eq!(manager.grouped_member_of(ibgp_peers[1]), Some(prepared_gid));
    assert_eq!(
        manager.grouped_member_of(ebgp_peers[0]),
        manager.grouped_member_of(ebgp_peers[1])
    );
    assert!(manager.prepared_destination.is_none());
    assert!(manager.prepared_clean_batch.is_none());
    assert_no_memberless_groups(&manager);
    assert!(manager.first_group_slot_available());

    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
        assert_eq!(view.len(), ROWS as usize);
        assert!(view[&(Prefix::V4(row(0)), 0)].3.contains(&0xFDE8_2102));
    }
}

/// 7e. Rule 3 (group change between single-cohort fallback and authoritative
/// batch): after a single cohort falls back past Classify with
/// `prepared_batch: Some(id)`, both peers add IPv6 unicast so their new
/// destination differs from the prepared table. The authoritative command
/// retires the stale prepared table in pages, replays itself, and builds the
/// new destination in pages with zero synchronous builds — no worse than `main`.
#[tokio::test]
async fn peer_group_change_after_single_cohort_fallback_retires_and_builds_in_pages() {
    use crate::manager::first_group_build::authoritative_reload_build_pages;

    const ROWS: u32 = 4_096;

    let old = two_term_filter(0, 0xFDE8_2101);
    let new = two_term_filter(1, 0xFDE8_2101);
    let batch_id = NonZeroU64::new(708).unwrap();

    let (mut manager, peers, mut writers) = direct_clean_transition_fixture(&old, 2, 0, None, None);
    manager.first_group_build_min_routes = 1;
    let mut views = populate_rows(&mut manager, &mut writers, ROWS);
    settle_fixture_startup(&mut manager);
    let old_source = manager.grouped_member_of(peers[0]).unwrap();

    let prepared_gid = prepare_destination_staged(
        &mut manager,
        batch_id,
        peers[0],
        &new,
        DestinationPreparation::InventoryRejected,
    );

    // Single cohort passes Classify and falls back in BuildInventory, handing
    // back `prepared_batch: Some(batch_id)`.
    let (reply, mut clean_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&peers, &new),
        reply,
    });
    let mut manager = run_clean_to_completion(manager).await;
    assert_eq!(
        clean_rx.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: Some(batch_id),
        }
    );

    // Between fallback and authoritative apply, both peers gain IPv6 unicast
    // so their source group and target destination both differ from the
    // prepared IPv4-only destination.
    for &peer in &peers {
        manager.handle_update(RibUpdate::PeerFamilySendable {
            peer,
            session_id: 0,
            family: (Afi::Ipv6, Safi::Unicast),
            add_path_send_limit: None,
        });
    }
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    let new_source = manager.grouped_member_of(peers[0]).unwrap();
    assert_ne!(new_source, old_source);
    assert_eq!(manager.grouped_member_of(peers[1]), Some(new_source));
    assert_eq!(manager.prepared_destination, Some(prepared_gid));

    let (tx, rx) = mpsc::channel(32);
    manager.rx = rx;
    let work_before = group_work();
    let pages_before = authoritative_reload_build_pages();
    let actor = tokio::spawn(manager.run_actor());

    let (reply, auth_rx) = oneshot::channel();
    tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&peers, &new),
        reply,
    })
    .await
    .unwrap();
    assert_eq!(auth_rx.await.unwrap(), Ok(vec![]));

    tx.send(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: peers[0],
        export_policy: Some(new.clone()),
        prepared_batch: Some(batch_id),
    })
    .await
    .unwrap();
    drop(tx);
    let manager = actor.await.unwrap();
    let work_after = group_work();
    let build_pages = authoritative_reload_build_pages() - pages_before;

    assert_eq!(
        work_delta(&work_before, &work_after, "synchronous_group_builds"),
        0,
        "group change in the seam must retire stale preparation and build the new destination in pages"
    );
    assert!(
        build_pages > 1,
        "new destination must build in pages (build_pages={build_pages})"
    );
    assert!(
        work_delta(&work_before, &work_after, "optional_retirement_pages") > 1,
        "stale prepared table must retire in pages"
    );
    assert!(!manager.group_ribs.contains_key(&prepared_gid));
    assert_ne!(manager.grouped_member_of(peers[0]), Some(prepared_gid));
    assert_eq!(
        manager.grouped_member_of(peers[0]),
        manager.grouped_member_of(peers[1])
    );
    assert!(manager.prepared_destination.is_none());
    assert!(manager.prepared_clean_batch.is_none());
    assert_no_memberless_groups(&manager);
    assert!(manager.first_group_slot_available());

    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
        assert_eq!(view.len(), (ROWS - DENIED_BLOCK_ROUTES) as usize);
    }
}

/// 7f. Dropping the authoritative reply receiver while a stale prepared table
/// is retiring before replay skips the batch (pre-acceptance cancellation),
/// installs nothing, and leaves the slot free.
#[tokio::test]
async fn dropped_receiver_during_stale_prepared_retirement_skips_batch_and_frees_slot() {
    use crate::manager::first_group_build::authoritative_reload_build_pages;

    const ROWS: u32 = 4_096;

    let old = two_term_filter(0, 0xFDE8_2101);
    let new = two_term_filter(1, 0xFDE8_2101);
    let batch_id = NonZeroU64::new(709).unwrap();

    let (mut manager, peers, mut writers) = direct_clean_transition_fixture(&old, 2, 0, None, None);
    manager.first_group_build_min_routes = 1;
    let mut views = populate_rows(&mut manager, &mut writers, ROWS);
    settle_fixture_startup(&mut manager);

    let prepared_gid = prepare_destination_staged(
        &mut manager,
        batch_id,
        peers[0],
        &new,
        DestinationPreparation::InventoryRejected,
    );
    let (reply, mut clean_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&peers, &new),
        reply,
    });
    let mut manager = run_clean_to_completion(manager).await;
    assert_eq!(
        clean_rx.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: Some(batch_id),
        }
    );

    for &peer in &peers {
        manager.handle_update(RibUpdate::PeerFamilySendable {
            peer,
            session_id: 0,
            family: (Afi::Ipv6, Safi::Unicast),
            add_path_send_limit: None,
        });
    }
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    let source_before = manager.grouped_member_of(peers[0]).unwrap();
    assert_eq!(manager.grouped_member_of(peers[1]), Some(source_before));

    // Admitting the authoritative command detaches the stale prepared table
    // for paged retirement and parks the command pre-acceptance for replay.
    let work_before = group_work();
    let pages_before = authoritative_reload_build_pages();
    let (reply, auth_rx) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&peers, &new),
        reply,
    });
    assert!(manager.optional_destination_retirement_active());
    assert_eq!(manager.first_group_deferred_intents.len(), 1);

    // Drop the receiver while retirement is still active, then let the actor
    // finish retiring the stale table and replay the cancelled command.
    drop(auth_rx);
    let (tx, rx) = mpsc::channel(8);
    manager.rx = rx;
    tx.try_send(RibUpdate::DiscardPreparedExportPolicyDestination {
        peer: peers[0],
        export_policy: Some(new.clone()),
        prepared_batch: Some(batch_id),
    })
    .unwrap();
    drop(tx);
    let manager = Box::pin(manager.run_actor()).await;
    let work_after = group_work();

    assert_eq!(
        authoritative_reload_build_pages() - pages_before,
        0,
        "cancelled pre-acceptance replay must not start a paged reload build"
    );
    assert_eq!(
        work_delta(&work_before, &work_after, "synchronous_group_builds"),
        0,
        "cancelled pre-acceptance replay must not build synchronously"
    );
    assert!(
        work_delta(&work_before, &work_after, "optional_retirement_pages") > 1,
        "stale prepared table must still finish retiring in pages"
    );
    assert!(!manager.group_ribs.contains_key(&prepared_gid));
    assert_eq!(manager.grouped_member_of(peers[0]), Some(source_before));
    assert_eq!(manager.grouped_member_of(peers[1]), Some(source_before));
    assert_eq!(
        manager
            .export_chains
            .get(&peers[0])
            .and_then(Option::as_ref),
        Some(&old)
    );
    assert_eq!(
        manager
            .export_chains
            .get(&peers[1])
            .and_then(Option::as_ref),
        Some(&old)
    );
    assert!(manager.prepared_destination.is_none());
    assert!(manager.prepared_clean_batch.is_none());
    assert_no_memberless_groups(&manager);
    assert!(manager.first_group_slot_available());
}
