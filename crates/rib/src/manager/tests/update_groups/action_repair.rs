//! Clean action-only policy reloads: repaired rows, seam catch-up, a
//! barrier cut with rollback, and one member's exact-probe refusal.

use super::prepared_handback::run_clean_to_completion;
use super::*;
use crate::update::{
    CohortPreparation, DestinationPreparation, ExactExportEncoder, ExactExportError,
    ExactExportResult, ExactExportSnapshot, ExportPolicyCohortOutcome, ExportPolicyRestoreOutcome,
    PeerExportPolicyRestoreReceipt,
};
use rustbgpd_policy::NextHopAction;
use std::any::Any;
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicUsize, Ordering};

fn policy_row(index: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0xC613_0000 + (index << 8)), 24)
}

fn action_policy(special: &[Ipv4Prefix], default_self: bool) -> PolicyChain {
    let mut entries: Vec<PolicyStatement> = special
        .iter()
        .map(|&prefix| {
            let mut statement = deny_statement(prefix);
            statement.action = PolicyAction::Permit;
            statement.modifications.set_next_hop = Some(NextHopAction::Self_);
            statement
        })
        .collect();
    let mut rest = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    rest.prefix = None;
    rest.action = PolicyAction::Permit;
    if default_self {
        rest.modifications.set_next_hop = Some(NextHopAction::Self_);
    }
    entries.push(rest);
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Deny,
    }])
}

/// Two wire classes can have the same mixed mask. A repair to local
/// preference can also change which rows a class needs.
#[derive(Clone, Copy)]
struct ActionEncoder(u64);

impl ExactExportSnapshot for ActionEncoder {
    fn owner_id(&self) -> u64 {
        self.0
    }

    fn generation(&self) -> u64 {
        1
    }

    fn unicast_next_hop_actions_equal(
        &self,
        route: &Route,
        old: Option<&NextHopAction>,
        new: Option<&NextHopAction>,
    ) -> bool {
        old == new
            || (route.local_pref() == 100
                && [0, 2, 3]
                    .into_iter()
                    .any(|i| route.prefix == Prefix::V4(policy_row(i))))
    }

    fn probe_announcement(
        &self,
        _: crate::update::ExactExportCandidate<'_>,
    ) -> Result<ExactExportResult, ExactExportError> {
        Ok(ExactExportResult {
            encoded_len: 64,
            max_len: 65_535,
            generation: 1,
        })
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl ExactExportEncoder for ActionEncoder {
    fn owner_id(&self) -> u64 {
        self.0
    }

    fn snapshot(&self) -> Arc<dyn ExactExportSnapshot> {
        Arc::new(*self)
    }
}

type WireView = BTreeMap<(Prefix, u32), (Option<NextHopAction>, u32)>;

fn apply_wire_updates(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>, view: &mut WireView) {
    while let Ok(update) = receiver.try_recv().map(delivered) {
        for key in update.unicast_withdrawals() {
            view.remove(key);
        }
        for (index, route) in update.announce.iter().enumerate() {
            if update.announces(index) {
                let action = update.next_hop_override.get(index).cloned().flatten();
                view.insert((route.prefix, route.path_id), (action, route.local_pref()));
            }
        }
    }
}

fn prestage_destination(
    manager: &mut RibManager,
    peer: PeerId,
    policy: &PolicyChain,
    preparation: Option<NonZeroU64>,
) -> (usize, usize) {
    let source = manager
        .grouped_member_of(peer)
        .expect("peer starts in a group");
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation,
        peer,
        export_policy: Some(policy.clone()),
        reply,
    });
    let destination = manager
        .pending_destination_prestage
        .as_ref()
        .expect("destination prestage must start")
        .destination;
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(DestinationPreparation::Staged)
    );
    assert!(manager.prestaged_inventory.is_some());
    (source, destination)
}

/// Repaired changed and added rows before Clean carry their own necessary
/// verdict, not one inherited from the prestaged payload. Unchanged silent
/// rows stay silent. A row changed or added inside the sealed seam is caught
/// up with its own verdict, not the sealed inventory's mask.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "checks pre-clean repair, a sealed seam catch-up, and per-member effective wire state"
)]
fn action_only_clean_repair_and_seam_catch_up_get_their_own_verdicts() {
    let old = action_policy(&[policy_row(1)], false);
    let new = action_policy(&[], true);
    let (mut manager, peers, mut writers) = direct_clean_transition_fixture(&old, 3, 0, None, None);
    for (i, peer) in peers.iter().enumerate() {
        manager.peer_export_encoders.insert(
            *peer,
            Arc::new(ActionEncoder(u64::try_from(i + 1).unwrap())),
        );
    }

    churn_fixture_source(
        &mut manager,
        (0..8)
            .map(|index| make_route_with_lp(policy_row(index), OVERLAP_SOURCE, 100))
            .collect(),
        vec![],
    );
    let mut views = vec![WireView::new(); peers.len()];
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    let key = |index: u32| (Prefix::V4(policy_row(index)), 0);
    assert_eq!(views[0][&key(0)], (None, 100));
    assert_eq!(views[0][&key(1)], (Some(NextHopAction::Self_), 100));
    let (_source, _destination) = prestage_destination(&mut manager, peers[0], &new, None);

    // Repair both a changed row and an added row before Clean seals; each
    // must get its own necessary verdict in the rebuilt payload.
    churn_fixture_source(
        &mut manager,
        vec![
            make_route_with_lp(policy_row(0), OVERLAP_SOURCE, 150),
            make_route_with_lp(policy_row(8), OVERLAP_SOURCE, 100),
        ],
        vec![],
    );
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    assert_eq!(views[0][&key(0)], (None, 150));
    assert_eq!(views[0][&key(8)], (None, 100));

    let mut reply = start_clean_transition(&mut manager, &peers, &new);
    let (seam_tx, seam_rx) = mpsc::channel(4);
    manager.rx = seam_rx;
    let mut seam_sent = false;
    loop {
        if !seam_sent
            && manager
                .pending_clean_policy_transition
                .as_ref()
                .is_some_and(|pending| pending.sealed_pair().is_some())
        {
            seam_tx
                .try_send(RibUpdate::RoutesReceived {
                    session_id: 0,
                    peer: peer_v4(OVERLAP_SOURCE),
                    announced: vec![
                        make_route_with_lp(policy_row(1), OVERLAP_SOURCE, 250),
                        make_route_with_lp(policy_row(9), OVERLAP_SOURCE, 100),
                    ],
                    withdrawn: vec![],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .unwrap();
            assert!(
                manager.admit_clean_transition_seam(),
                "seam UPDATE must be admitted while the inventory is sealed"
            );
            seam_sent = true;
        }
        let (phase, outcome) = step_parked_transition(&mut manager);
        match outcome {
            "continue" => {}
            "committed" => break,
            other => panic!("clean transition {phase} reached {other}"),
        }
    }
    assert!(seam_sent);
    assert_eq!(
        reply.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::Committed
    );
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }

    let mut expected = BTreeMap::new();
    // Changed before Clean: its new route attributes and necessary action
    // must both survive prestaged repair.
    expected.insert(key(0), (Some(NextHopAction::Self_), 150));
    // Changed inside the sealed seam: owed catch-up carries the new attribute
    // and the new policy's action.
    expected.insert(key(1), (Some(NextHopAction::Self_), 250));
    // Action-only silent rows in the mixed class stay suppressed.
    expected.insert(key(2), (None, 100));
    expected.insert(key(3), (None, 100));
    for index in 4..=7 {
        expected.insert(key(index), (Some(NextHopAction::Self_), 100));
    }
    // Added before Clean and inside the seam, respectively.
    expected.insert(key(8), (Some(NextHopAction::Self_), 100));
    expected.insert(key(9), (Some(NextHopAction::Self_), 100));

    for (index, view) in views.iter().enumerate() {
        assert_eq!(
            *view, expected,
            "member {index} final effective wire state diverges"
        );
    }
}

/// A barrier at the commit boundary cuts the cohort after its first committed
/// batch. Rolling back every member restores the members that moved and leaves
/// the uncommitted suffix on the old wire state, per member.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "drives a barrier cut, checks each committed and uncommitted member, then rolls all back"
)]
async fn action_only_partial_commit_cut_by_barrier_then_rollback_restores_every_member() {
    let old = action_policy(&[policy_row(0), policy_row(1)], false);
    let new = action_policy(&[], true);
    let members = 2 * crate::manager::COMMIT_MEMBERS_PER_POLL + 3;
    let (mut manager, peers, mut writers) =
        direct_clean_transition_fixture(&old, members, 0, None, None);
    churn_fixture_source(
        &mut manager,
        (0..6)
            .map(|index| make_route_with_lp(policy_row(index), OVERLAP_SOURCE, 100))
            .collect(),
        vec![],
    );
    let mut views = vec![WireView::new(); members];
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    let initial = views[0].clone();
    let key = |index: u32| (Prefix::V4(policy_row(index)), 0);
    assert_eq!(initial[&key(0)], (Some(NextHopAction::Self_), 100));
    assert_eq!(initial[&key(1)], (Some(NextHopAction::Self_), 100));
    assert_eq!(initial[&key(2)], (None, 100));

    let batch_id = NonZeroU64::new(4113).unwrap();
    let (source, destination) = prestage_destination(&mut manager, peers[0], &new, Some(batch_id));
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&peers, &new),
        reply,
    });

    while manager
        .pending_clean_policy_transition
        .as_ref()
        .unwrap()
        .sealed_pair()
        .is_none()
    {
        assert_eq!(step_parked_transition(&mut manager).1, "continue");
    }

    // A queued refresh is a barrier; admitting it seals intake and lets the
    // next commit boundary cut the uncommitted suffix.
    let (barrier_tx, barrier_rx) = mpsc::channel(4);
    manager.rx = barrier_rx;
    barrier_tx
        .try_send(RibUpdate::RouteRefreshRequest {
            peer: peers[members - 1],
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            queued: Arc::new(AtomicBool::new(true)),
        })
        .unwrap();
    assert!(!manager.admit_clean_transition_seam());
    drop(barrier_tx);
    let mut manager = Box::pin(manager.run_actor()).await;
    let partial = crate::manager::COMMIT_MEMBERS_PER_POLL;
    assert_eq!(
        response.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::Yielded {
            first: peers[partial],
            exemplar: peers[partial],
        }
    );

    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    let mut new_view = BTreeMap::new();
    for index in 0..6 {
        new_view.insert(key(index), (Some(NextHopAction::Self_), 100));
    }
    for (index, view) in views.iter().enumerate() {
        if index < partial {
            assert_eq!(
                *view, new_view,
                "committed member {index} must carry the new action"
            );
            assert_eq!(manager.grouped_member_of(peers[index]), Some(destination));
        } else {
            assert_eq!(
                *view, initial,
                "uncommitted member {index} must not receive a partial forward update"
            );
            assert_eq!(manager.grouped_member_of(peers[index]), Some(source));
        }
    }
    assert_eq!(
        manager.group_ribs[&source].export_chain.as_ref(),
        Some(&old)
    );
    assert_eq!(
        manager.group_ribs[&destination].export_chain.as_ref(),
        Some(&new)
    );

    let (restore_reply, mut restored) = oneshot::channel();
    manager.handle_update(RibUpdate::RestorePeerExportPolicies {
        replacements: batch_replacements(&peers, &old),
        reply: restore_reply,
    });
    let mut manager = run_clean_to_completion(manager).await;
    let receipts = match restored.try_recv().unwrap().unwrap() {
        ExportPolicyRestoreOutcome::Committed(receipts) => receipts,
        ExportPolicyRestoreOutcome::RequiresAuthoritativeRestore => manager
            .restore_export_policy_replacements_synchronously(batch_replacements(&peers, &old))
            .expect("authoritative restore succeeds"),
    };
    assert_eq!(receipts.len(), members);
    let mut restored_peers = Vec::with_capacity(members);
    for receipt in receipts {
        match receipt {
            PeerExportPolicyRestoreReceipt::Restored { peer, .. } => restored_peers.push(peer),
            other => panic!("restore did not settle {other:?}"),
        }
    }
    restored_peers.sort_unstable();
    let mut expected_peers = peers.clone();
    expected_peers.sort_unstable();
    assert_eq!(restored_peers, expected_peers);

    assert!(manager.pending_clean_policy_transition.is_none());
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    for (index, view) in views.iter().enumerate() {
        assert_eq!(
            *view, initial,
            "rolled-back member {index} must match its old effective wire state"
        );
        assert_eq!(
            manager.grouped_member_of(peers[index]),
            Some(source),
            "member {index} must return to the old source group"
        );
    }
    assert_eq!(
        manager.group_ribs[&source].export_chain.as_ref(),
        Some(&old)
    );
}

/// One member's snapshot refuses the new payload's exact probe. The clean
/// transition must hand back before committing or emitting anything, leaving
/// every member's old group, policy, and wire state unchanged.
#[tokio::test]
async fn action_only_one_member_probe_refusal_falls_back_before_commit_for_every_member() {
    let old = action_policy(&[policy_row(0), policy_row(1)], false);
    let new = action_policy(&[], true);
    let (mut manager, peers, mut writers) = direct_clean_transition_fixture(&old, 3, 0, None, None);
    churn_fixture_source(
        &mut manager,
        (0..6)
            .map(|index| make_route_with_lp(policy_row(index), OVERLAP_SOURCE, 100))
            .collect(),
        vec![],
    );
    for writer in &mut writers {
        while writer.try_recv().map(delivered).is_ok() {}
    }
    let (source, destination) = prestage_destination(&mut manager, peers[0], &new, None);
    // Admit OLD normally. Only the new exact probe should refuse.
    let refused_probes = Arc::new(AtomicUsize::new(0));
    manager.peer_export_encoders.insert(
        peers[1],
        Arc::new(CohortExactEncoder {
            owner: 2,
            profile: 99,
            max_len: 1,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::clone(&refused_probes),
            reuses: Arc::new(AtomicUsize::new(0)),
        }),
    );
    let mut reply = start_clean_transition(&mut manager, &peers, &new);
    let manager = run_clean_to_completion(manager).await;
    assert_eq!(
        reply.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::RequiresAuthoritativePerPeerApply {
            prepared_batch: None,
        }
    );
    assert!(
        refused_probes.load(Ordering::Relaxed) > 0,
        "the refused member's exact snapshot must have been probed"
    );
    assert!(manager.pending_clean_policy_transition.is_none());
    for (index, (peer, writer)) in peers.iter().zip(&mut writers).enumerate() {
        let peer = *peer;
        assert!(
            writer.try_recv().is_err(),
            "member {index} must receive no envelope after pre-commit refusal"
        );
        assert_eq!(
            manager.grouped_member_of(peer),
            Some(source),
            "member {index} must stay in the old group"
        );
        assert_eq!(
            manager.group_ribs[&source].export_chain.as_ref(),
            Some(&old),
            "member {index} must retain its old policy"
        );
    }
    assert!(
        manager
            .group_ribs
            .get(&destination)
            .is_none_or(|group| group.members.is_empty()),
        "the refused destination must have gained no members"
    );
}

/// The caller gave up before a refused cohort of more than one page. The
/// actor then retires the kept destination beside the unsent payload: the
/// retirement owner must keep both, and release each one in pages.
#[tokio::test]
async fn action_only_refusal_with_a_closed_reply_retires_payload_and_table_in_pages() {
    const ROWS: u32 = 2 * 1024 + 1;
    let old = action_policy(&[], false);
    let new = action_policy(&[], true);
    let (mut manager, peers, mut writers) = direct_clean_transition_fixture(&old, 3, 0, None, None);
    for first in (0..ROWS).step_by(1024) {
        churn_fixture_source(
            &mut manager,
            (first..(first + 1024).min(ROWS))
                .map(|index| make_route_with_lp(policy_row(index), OVERLAP_SOURCE, 100))
                .collect(),
            vec![],
        );
    }
    for writer in &mut writers {
        while writer.try_recv().is_ok() {}
    }
    let batch_id = NonZeroU64::new(4114).unwrap();
    let (source, destination) = prestage_destination(&mut manager, peers[0], &new, Some(batch_id));
    manager.peer_export_encoders.insert(
        peers[1],
        Arc::new(CohortExactEncoder {
            owner: 2,
            profile: 99,
            max_len: 1,
            generation: AtomicUsize::new(0),
            advance_generation: false,
            probes: Arc::default(),
            reuses: Arc::default(),
        }),
    );
    let (reply, closed) = oneshot::channel();
    drop(closed);
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: Some(CohortPreparation::Initial(batch_id)),
        replacements: batch_replacements(&peers, &new),
        reply,
    });
    let pages = |work: &BTreeMap<&'static str, usize>| {
        work.get("optional_retirement_pages").copied().unwrap_or(0)
    };
    let before = pages(&crate::manager::slice_timing::group_work());
    let manager = run_clean_to_completion(manager).await;
    let retired = pages(&crate::manager::slice_timing::group_work()) - before;
    // The payload's rows and the table's slots each cost their own page.
    let rows = usize::try_from(ROWS).unwrap();
    assert!(
        retired >= 2 * rows / crate::loc_rib::REGISTRATION_PAGE_SIZE,
        "payload and table must both be retired in pages, not {retired}"
    );
    assert!(manager.prepared_destination.is_none());
    assert!(manager.prepared_clean_batch.is_none());
    assert!(!manager.group_ribs.contains_key(&destination));
    assert!(manager.first_group_slot_available());
    for (peer, writer) in peers.iter().zip(&mut writers) {
        assert!(writer.try_recv().is_err());
        assert_eq!(manager.grouped_member_of(*peer), Some(source));
    }
}

/// A member whose next hops do not change needs no writer slot to move, even
/// when its queue is full. Its next change is owed against the new table.
#[test]
fn action_only_silent_member_with_a_full_writer_moves_and_owes_its_next_change() {
    let old = action_policy(&[], false);
    let new = action_policy(&[], true);
    let (mut manager, peers, mut writers) = direct_clean_transition_fixture(&old, 3, 0, None, None);
    for (i, peer) in peers.iter().enumerate() {
        manager.peer_export_encoders.insert(
            *peer,
            Arc::new(ActionEncoder(u64::try_from(i + 1).unwrap())),
        );
    }
    let mut views = vec![WireView::new(); peers.len()];
    churn_fixture_source(
        &mut manager,
        [0, 2, 3]
            .map(|index| make_route_with_lp(policy_row(index), OVERLAP_SOURCE, 100))
            .to_vec(),
        vec![],
    );
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
    }
    let full = manager.outbound_peers[&peers[1]].clone();
    let mut permits = Vec::new();
    while let Ok(permit) = full.clone().try_reserve_owned() {
        permits.push(permit);
    }
    let mut reply = start_clean_transition(&mut manager, &peers, &new);
    while manager.pending_clean_policy_transition.is_some() {
        step_parked_transition(&mut manager);
    }
    assert_eq!(
        reply.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::Committed
    );
    drop(permits);
    for writer in &mut writers {
        assert!(writer.try_recv().is_err(), "a silent member gets nothing");
    }
    let mut permits = Vec::new();
    while let Ok(permit) = full.clone().try_reserve_owned() {
        permits.push(permit);
    }
    churn_fixture_source(
        &mut manager,
        vec![make_route_with_lp(policy_row(0), OVERLAP_SOURCE, 200)],
        vec![Prefix::V4(policy_row(2))],
    );
    assert!(manager.dirty_peers.contains(&peers[1]));
    drop(permits);
    while manager.resync_dirty_peers_bounded() {}
    for (writer, view) in writers.iter_mut().zip(&mut views) {
        apply_wire_updates(writer, view);
        assert_eq!(view.len(), 2);
        assert_eq!(
            view[&(Prefix::V4(policy_row(0)), 0)],
            (Some(NextHopAction::Self_), 200)
        );
    }
}
