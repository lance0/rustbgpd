//! A different policy destination competes with a private or prepared table.

use super::*;
use crate::manager::tests::lifecycle::{test_peer_up, test_routes_received};

#[derive(Clone, Copy)]
enum Command {
    Clean,
    Batch,
    Restore,
}

impl Command {
    fn submit(
        self,
        manager: &mut RibManager,
        members: &[PeerId],
        target: &PolicyChain,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()>>> {
        let replacements = members
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(target.clone()),
            })
            .collect();
        match self {
            Self::Clean => {
                let (reply, response) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
                    preparation: None,
                    replacements,
                    reply,
                });
                Box::pin(async move {
                    assert_eq!(
                        response.await.unwrap(),
                        Ok(crate::update::ExportPolicyCohortOutcome::Committed)
                    );
                })
            }
            Self::Batch => {
                let (reply, response) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                });
                Box::pin(async move {
                    assert_eq!(response.await.unwrap(), Ok(Vec::new()));
                })
            }
            Self::Restore => {
                let (reply, response) = oneshot::channel();
                manager.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements,
                    reply,
                });
                Box::pin(async move {
                    let receipts = response.await.unwrap().unwrap();
                    assert_eq!(receipts.len(), 2);
                    assert!(receipts.iter().all(|r| matches!(
                        r,
                        crate::update::PeerExportPolicyRestoreReceipt::Restored { .. }
                    )));
                })
            }
        }
    }
}

/// Finish the founder's private table, then the comparison a waiting Prepare
/// runs on it before it answers.
pub(super) fn compare_handed_off_destination(manager: &mut RibManager) {
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    assert!(manager.pending_destination_prestage.is_some());
    while manager.pending_destination_prestage.is_some() {
        manager.advance_destination_prestage();
    }
}

fn acknowledge_founders_destination(manager: &mut RibManager, peer: PeerId) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer,
        export_policy: None,
        reply,
    });
    compare_handed_off_destination(manager);
    assert_eq!(
        response.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::Staged)
    );
    assert!(manager.paced_policy_destination.is_some());
    assert_eq!(
        manager.paced_policy_destination,
        manager.prepared_destination
    );
}

// These direct fixtures own the actor and must drive any accepted build
// after the preceding founder releases its slot.
fn finish_replayed_reload(manager: &mut RibManager, member: PeerId, source: usize) {
    assert!(manager.accepted_reload_build());
    for _ in 0..32 {
        assert_eq!(manager.grouped_member_of(member), Some(source));
        manager.advance_first_group_build();
        if !manager.accepted_reload_build() {
            return;
        }
    }
    panic!("replayed authoritative reload did not settle");
}

async fn distinct_cold_destination(command: Command, acknowledge: bool) {
    let (mut manager, members, mut receivers) = direct_clean_transition_manager(2, 0, None);
    manager.outbound_row_credit_override = None;
    distribute_direct_routes(&mut manager, OVERLAP_SOURCE, (0..2050).map(overlap_prefix));
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    manager.first_group_build_min_routes = 1;
    let mut founder = join_overlap_founder(&mut manager, 1);
    manager.advance_first_group_build();
    assert!(manager.first_group_build.is_some());
    if acknowledge {
        acknowledge_founders_destination(&mut manager, members[0]);
    }
    let old = manager.grouped_member_of(members[0]).unwrap();
    let policy = community_chain(0xfde8_2415);
    let has_target = |manager: &RibManager| {
        manager
            .group_ribs
            .values()
            .any(|group| group.export_chain.as_ref() == Some(&policy))
    };
    let response = command.submit(&mut manager, &members, &policy);
    assert!(
        manager.pending_clean_policy_transition.is_none(),
        "a competing clean fence would block ordinary UPDATEs"
    );
    assert!(
        !has_target(&manager),
        "a second provisional table was created"
    );
    assert_eq!(manager.grouped_member_of(members[0]), Some(old));
    assert_eq!(
        manager.optional_destination_retirement_active(),
        acknowledge
    );

    let marker = overlap_prefix(2050);
    distribute_direct_route(&mut manager, OVERLAP_SOURCE, marker);
    for receiver in &mut receivers {
        let update = delivered(receiver.try_recv().unwrap());
        assert!(
            update
                .announce
                .iter()
                .any(|route| route.prefix == Prefix::V4(marker)
                    && route.communities().contains(&OVERLAP_TAG))
        );
    }
    while manager.first_group_build.is_some() || manager.optional_destination_retirement_active() {
        assert!(!has_target(&manager));
        assert!(manager.take_first_group_deferred_intent().is_none());
        if acknowledge {
            assert!(
                manager.advance_optional_destination_retirement()
                    <= crate::loc_rib::REGISTRATION_PAGE_SIZE
            );
        } else {
            manager.advance_first_group_build();
        }
    }
    if !acknowledge {
        assert!(
            std::iter::from_fn(|| founder.try_recv().ok().map(delivered))
                .any(|update| update.end_of_rib == ipv4_sendable())
        );
    }
    let intent = manager
        .take_first_group_deferred_intent()
        .expect("oldest command released");
    manager.handle_update(intent);
    if matches!(command, Command::Batch | Command::Restore) {
        finish_replayed_reload(&mut manager, members[0], old);
    }
    while manager.pending_clean_policy_transition.is_some() {
        step_parked_transition(&mut manager);
    }
    response.await;
    let target = manager.grouped_member_of(members[0]).unwrap();
    assert_ne!(old, target);
    for member in members {
        assert_eq!(manager.grouped_member_of(member), Some(target));
        assert_eq!(manager.export_policy_for(member), Some(&policy));
    }
    assert_eq!(manager.group_ribs[&target].table.len(), 2051);
}

fn marker_from(peer: PeerId, prefix: Ipv4Prefix) -> RibUpdate {
    let IpAddr::V4(address) = peer.addr() else {
        unreachable!()
    };
    super::super::lifecycle::test_routes_received(
        peer,
        vec![make_route_with_lp(prefix, address, 170)],
    )
}

fn assert_replayed_marker_delivery(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    independent: Ipv4Prefix,
    stale: Ipv4Prefix,
    tag: Option<u32>,
) {
    let mut seen = false;
    while let Ok(update) = receiver.try_recv() {
        for row in update.announce.iter() {
            assert_ne!(row.prefix, Prefix::V4(stale), "route from ended session");
            if row.prefix == Prefix::V4(independent) {
                assert_eq!(row.communities(), tag.as_slice());
                seen = true;
            }
        }
    }
    assert!(
        seen,
        "surviving receiver did not receive the unrelated marker"
    );
}

#[tokio::test]
async fn replayed_reload_keeps_later_routes_behind_retained_session_and_policy_changes() {
    for (late_end, older_policy) in [(false, false), (true, false), (false, true)] {
        let (mut manager, members, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let (primary, rx) = mpsc::channel(8);
        manager.rx = rx;
        manager.outbound_row_credit_override = None;
        distribute_direct_routes(&mut manager, OVERLAP_SOURCE, (0..2050).map(overlap_prefix));
        for rx in &mut receivers {
            while rx.try_recv().is_ok() {}
        }
        manager.first_group_build_min_routes = 1;
        let _founder = join_overlap_founder(&mut manager, 1);
        let target = community_chain(0xfde8_2415);
        let applied = Command::Batch.submit(&mut manager, &members, &target);
        let down = RibUpdate::PeerDown {
            peer: members[0],
            session_id: 0,
        };
        primary
            .try_send(if late_end {
                RibUpdate::LateSessionEnd(Box::new(down))
            } else {
                down
            })
            .unwrap();
        assert!(manager.drain_ready_updates().await);
        let (reply, mut policy_response) = oneshot::channel();
        if older_policy {
            // The surviving receiver must remove its tag before it sees new input.
            primary
                .try_send(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: members[1],
                    export_policy: None,
                    reply,
                })
                .unwrap();
            assert!(manager.drain_ready_updates().await);
        }
        assert!(manager.session_end_retained());
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
        let accepted = manager.take_first_group_deferred_intent().unwrap();
        assert!(matches!(
            accepted,
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
        ));
        manager.handle_update(accepted);
        manager.advance_first_group_build();
        assert!(manager.accepted_reload_build() && manager.session_end_retained());
        assert_eq!(manager.current_session_id(members[0]), Some(0));

        let independent = overlap_prefix(2050);
        let stale = overlap_prefix(2051);
        let source = peer_v4(OVERLAP_SOURCE);
        primary.try_send(marker_from(source, independent)).unwrap();
        if !older_policy {
            assert!(manager.drain_ready_updates().await);
            drain_route_chunks(&mut manager);
            assert_eq!(
                manager.loc_rib.get(&Prefix::V4(independent)).unwrap().peer,
                source
            );
            let old = receivers[1]
                .try_recv()
                .expect("unrelated marker before reload commit");
            assert!(old.announce.iter().any(|row| {
                row.prefix == Prefix::V4(independent) && row.communities() == [OVERLAP_TAG]
            }));
        }
        primary.try_send(marker_from(members[0], stale)).unwrap();
        // Exercise admission and normal chunk application while the old session
        // still exists: a later teardown could hide the bad transient installation.
        while manager.drain_ready_updates().await {}
        assert!(manager.accepted_reload_build() && manager.session_end_retained());
        assert!(manager.loc_rib.get(&Prefix::V4(stale)).is_none());
        if older_policy {
            assert!(manager.loc_rib.get(&Prefix::V4(independent)).is_none());
        }
        assert!(manager.parked.head().is_some_and(|head| {
            head.session_peer() == Some(if older_policy { source } else { members[0] })
        }));

        drop(primary);
        let manager = Box::pin(manager.run_actor()).await;
        applied.await;
        assert!(manager.current_session_id(members[0]).is_none());
        assert!(manager.loc_rib.get(&Prefix::V4(stale)).is_none());
        assert_eq!(
            manager.loc_rib.get(&Prefix::V4(independent)).unwrap().peer,
            source
        );
        if older_policy {
            assert_eq!(policy_response.try_recv().unwrap(), Ok(()));
        }
        assert_replayed_marker_delivery(
            &mut receivers[1],
            independent,
            stale,
            (!older_policy).then_some(0xfde8_2415),
        );
    }
}

#[tokio::test]
async fn distinct_clean_destination_waits_for_founder_and_paced_prepare() {
    for acknowledged in [false, true] {
        distinct_cold_destination(Command::Clean, acknowledged).await;
    }
}

#[tokio::test]
async fn distinct_authoritative_destination_waits_for_founder_and_paced_prepare() {
    for acknowledged in [false, true] {
        distinct_cold_destination(Command::Batch, acknowledged).await;
        distinct_cold_destination(Command::Restore, acknowledged).await;
    }
}

#[test]
fn refused_cold_batch_replies_without_displacing_founder_or_prepared_destination() {
    for acknowledged in [false, true] {
        let (mut manager, members, mut receivers) = direct_clean_transition_manager(2, 0, None);
        distribute_direct_route(&mut manager, OVERLAP_SOURCE, overlap_prefix(0));
        for rx in &mut receivers {
            assert_eq!(delivered(rx.try_recv().unwrap()).announce.len(), 1);
        }
        let mut target = community_chain(OVERLAP_TAG);
        target.policies[0].policy.entries[0]
            .modifications
            .set_next_hop = Some(rustbgpd_policy::NextHopAction::Self_);
        manager.first_group_build_min_routes = 1;
        let mut founder = join_overlap_founder(&mut manager, 1);
        assert!(manager.first_group_build.is_some());
        if acknowledged {
            acknowledge_founders_destination(&mut manager, members[0]);
        }
        let held = manager.paced_policy_destination;
        let replacements = || batch_replacements(&members, &target);
        let (reply, mut forward) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: replacements(),
            reply,
        });
        assert_eq!(forward.try_recv().unwrap(), Ok(members.clone()));
        let (reply, mut restore) = oneshot::channel();
        manager.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements: replacements(),
            reply,
        });
        let receipts = restore.try_recv().unwrap().unwrap();
        assert_eq!(
            receipts,
            members
                .iter()
                .rev()
                .map(|&peer| crate::update::PeerExportPolicyRestoreReceipt::Deferred { peer })
                .collect::<Vec<_>>()
        );
        assert!(manager.first_group_pending_writer().is_none());
        assert!(manager.first_group_deferred_intents.is_empty());
        assert!(!manager.optional_destination_retirement_active());
        assert_eq!(manager.paced_policy_destination, held);
        assert_eq!(manager.prepared_destination, held);
        assert_eq!(manager.first_group_build.is_some(), !acknowledged);
        assert!(
            manager
                .group_ribs
                .values()
                .all(|group| group.export_chain.as_ref() != Some(&target))
        );
        assert_eq!(manager.authoritative_transition_receipts.len(), 2);
        for receipt in &manager.authoritative_transition_receipts {
            assert_eq!(
                (receipt.destination_builds, receipt.destination_ensures),
                (0, 0)
            );
        }
        let marker = overlap_prefix(1);
        distribute_direct_route(&mut manager, OVERLAP_SOURCE, marker);
        for rx in &mut receivers {
            let update = delivered(rx.try_recv().unwrap());
            assert!(
                update
                    .announce
                    .iter()
                    .any(|row| row.prefix == Prefix::V4(marker)
                        && row.communities().contains(&OVERLAP_TAG))
            );
        }
        for _ in 0..64 {
            if manager.first_group_build.is_none()
                && manager.pending_initial_registrations.is_empty()
            {
                break;
            }
            manager.advance_pending_initial_registration();
        }
        let mut expected = HashSet::from([Prefix::V4(overlap_prefix(0)), Prefix::V4(marker)]);
        let mut eors = 0;
        while let Ok(update) = founder.try_recv().map(delivered) {
            for row in update.announce.iter() {
                assert_eq!(eors, 0);
                assert!(expected.remove(&row.prefix));
            }
            if !update.end_of_rib.is_empty() {
                assert_eq!(update.end_of_rib, ipv4_sendable());
                eors += 1;
            }
        }
        assert!(expected.is_empty());
        assert_eq!(eors, 1);
    }
}

fn replay_republished_writer(manager: &mut RibManager) {
    assert!(manager.try_recv_primary().is_none());
    let writer = manager.take_first_group_deferred_intent().unwrap();
    assert!(matches!(
        writer,
        RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
    ));
    manager.handle_update(writer);
    for _ in 0..32 {
        if !manager.accepted_reload_build() {
            break;
        }
        manager.advance_first_group_build();
    }
    assert!(!manager.accepted_reload_build());
}

fn install_destination(manager: &mut RibManager, peer: PeerId, policy: &PolicyChain) {
    let (reply, mut applied) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer,
        export_policy: Some(policy.clone()),
        reply,
    });
    assert_eq!(applied.try_recv().unwrap(), Ok(()));
}

#[tokio::test]
async fn republished_founder_writer_precedes_eight_retained_policy_requests() {
    use tokio::sync::oneshot::error::TryRecvError::Empty;

    let (mut manager, peers, mut receivers) = direct_clean_transition_manager(4, 1, None);
    let (primary, rx) = mpsc::channel(16);
    manager.rx = rx;
    let target = community_chain(0xfde8_8100);
    install_destination(&mut manager, peers[2], &target);
    manager.first_group_build_min_routes = 1;
    let _founder = join_overlap_founder(&mut manager, 1);
    let founder_gid = manager.first_group_build.as_ref().unwrap().gid;
    let (reply, mut original) = oneshot::channel();
    primary
        .try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: vec![
                crate::update::PeerExportPolicyReplacement {
                    original_registration: None,
                    peer: peers[0],
                    export_policy: None,
                },
                crate::update::PeerExportPolicyReplacement {
                    original_registration: None,
                    peer: peers[1],
                    export_policy: Some(target),
                },
            ],
            reply,
        })
        .unwrap();
    assert!(manager.drain_ready_updates().await);
    assert!(manager.first_group_pending_writer().is_some());
    assert!(manager.first_group_deferred_intents.is_empty());

    // The second target becomes cold before the held writer re-enters dispatch.
    primary
        .try_send(RibUpdate::PeerDown {
            peer: peers[2],
            session_id: 0,
        })
        .unwrap();
    let mut younger = Vec::new();
    for n in 0..8 {
        let policy = community_chain(0xfde8_8200 + n);
        let (reply, response) = oneshot::channel();
        primary
            .try_send(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: peers[3],
                export_policy: Some(policy.clone()),
                reply,
            })
            .unwrap();
        younger.push((policy, response));
    }
    for _ in 0..32 {
        manager.advance_first_group_build();
        if manager.first_group_commit_remaining.is_some() {
            break;
        }
    }
    assert_eq!(manager.first_group_commit_remaining, Some(9));
    for left in (0..9).rev() {
        assert!(manager.drain_ready_updates().await);
        assert_eq!(manager.first_group_commit_remaining, Some(left));
    }
    assert_eq!(manager.current_session_id(peers[2]), None);
    assert_eq!(manager.first_group_deferred_intents.len(), 8);
    assert_eq!(original.try_recv(), Err(Empty));
    manager.advance_first_group_build();
    assert!(!manager.optional_destination_retirement_active());
    assert!(manager.first_group_replay_due());
    assert_eq!(manager.first_group_deferred_intents.len(), 9);
    assert_eq!(original.try_recv(), Err(Empty));
    assert!(
        younger
            .iter_mut()
            .all(|(_, reply)| reply.try_recv() == Err(Empty))
    );

    let (reply, mut fresh) = oneshot::channel();
    primary
        .try_send(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: peers[3],
            export_policy: None,
            reply,
        })
        .unwrap();
    replay_republished_writer(&mut manager);
    original.try_recv().unwrap().unwrap();
    assert!(manager.group_ribs.contains_key(&founder_gid));
    for (policy, response) in &mut younger {
        while receivers[3].try_recv().map(delivered).is_ok() {}
        assert_eq!(response.try_recv(), Err(Empty));
        assert!(manager.try_recv_primary().is_none());
        let next = manager.take_first_group_deferred_intent().unwrap();
        manager.handle_update(next);
        assert_eq!(response.try_recv().unwrap(), Ok(()));
        assert_eq!(manager.export_policy_for(peers[3]), Some(&*policy));
        assert_eq!(fresh.try_recv(), Err(Empty));
    }
    assert!(manager.drain_ready_updates().await);
    assert_eq!(fresh.try_recv().unwrap(), Ok(()));
    assert!(manager.export_policy_for(peers[3]).is_none());
}

// The founder builds the plain table. Removing the community policy has
// to advertise the new attributes, but never rebuild that table.
fn reload_reusing_founders_table(wait_for_founder: bool) {
    use crate::manager::{GROUP_TABLE_BUILD_ROW, slice_timing};

    let (mut manager, members, mut receivers) = direct_clean_transition_manager(2, 1, None);
    manager.first_group_build_min_routes = 1;
    let _founder = join_overlap_founder(&mut manager, 1);
    let destination = manager.first_group_build.as_ref().unwrap().gid;
    if !wait_for_founder {
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
        assert!(manager.group_ribs.contains_key(&destination));
        assert!(manager.first_group_slot_available());
    }
    let rows = || {
        slice_timing::checkpoints()
            .get(GROUP_TABLE_BUILD_ROW)
            .copied()
            .unwrap_or(0)
    };
    let before = rows();
    let mut reply = replace_exports(&mut manager, &members, None);
    if wait_for_founder {
        assert!(manager.first_group_pending_writer().is_some());
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
    }
    assert_eq!(reply.try_recv().unwrap(), Ok(vec![]));
    assert_eq!(rows() - before, 0, "synchronous destination build rows");
    for (peer, rx) in members.into_iter().zip(&mut receivers) {
        assert_eq!(manager.grouped_member_of(peer), Some(destination));
        let update = delivered(rx.try_recv().unwrap());
        assert_eq!(update.announce.len(), 1);
        let route = &update.announce[0];
        assert_eq!(
            route.prefix,
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 0, 0), 24))
        );
        assert_eq!(route.communities(), &[] as &[u32]);
    }
    crate::manager::tests::assert_paced_fallbacks_where(
        &manager.metrics,
        |job| job == "reload_build",
        &[],
    );
}

#[test]
fn reload_reusing_a_published_table_has_no_build_fallback() {
    reload_reusing_founders_table(false);
}

#[test]
fn reload_waiting_for_the_founders_table_has_no_build_fallback() {
    reload_reusing_founders_table(true);
}

#[tokio::test]
async fn occupied_policy_destination_can_commit_while_an_unrelated_founder_scans() {
    let (mut manager, members, _receivers) = direct_clean_transition_manager(3, 1, None);
    let policy = community_chain(0xfde8_2416);
    install_destination(&mut manager, members[2], &policy);
    let warm = manager.grouped_member_of(members[2]).unwrap();
    manager.first_group_build_min_routes = 1;
    let _founder = join_overlap_founder(&mut manager, 1);
    assert!(manager.first_group_build.is_some());
    Command::Batch
        .submit(&mut manager, &members[..2], &policy)
        .await;
    assert!(manager.first_group_build.is_some());
    assert!(manager.first_group_pending_writer().is_none());
    assert!(
        members
            .iter()
            .all(|peer| manager.grouped_member_of(*peer) == Some(warm))
    );
}

#[tokio::test]
async fn policy_removal_waits_for_a_different_plain_registration_profile() {
    let (mut manager, members, _receivers) = direct_clean_transition_manager(2, 1, None);
    manager.first_group_build_min_routes = 1;
    let (out, _founder) = mpsc::channel(16);
    let peer = peer_v4(Ipv4Addr::new(10, 43, 0, 55));
    let mut up = super::super::lifecycle::test_peer_up(peer, 18, out);
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        route_reflector_client,
        ..
    } = &mut up
    {
        *is_ebgp = false;
        *route_reflector_client = true;
        sendable_families.push((Afi::Ipv6, Safi::Unicast));
    }
    manager.handle_update(up);
    assert!(manager.first_group_build.is_some());
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: members
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: None,
            })
            .collect(),
        reply,
    });
    assert_eq!(
        result.try_recv().unwrap_err(),
        oneshot::error::TryRecvError::Empty
    );
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    let intent = manager
        .take_first_group_deferred_intent()
        .expect("single-stack cohort waits for the dual-stack founder");
    let source = manager.grouped_member_of(members[0]).unwrap();
    manager.handle_update(intent);
    finish_replayed_reload(&mut manager, members[0], source);
    assert_eq!(result.try_recv().unwrap(), Ok(Vec::new()));
    assert_ne!(
        manager.grouped_member_of(peer),
        manager.grouped_member_of(members[0])
    );
    assert!(manager.export_policy_for(members[0]).is_none());
}

#[tokio::test]
async fn queued_distinct_policy_allows_old_policy_update_during_paced_prepare_retirement() {
    const ROWS: u32 = 10_240;
    let (mut manager, members, mut receivers) = direct_clean_transition_manager(3, 0, None);
    manager.outbound_row_credit_override = None;
    for start in (0..ROWS).step_by(512) {
        distribute_direct_routes(
            &mut manager,
            OVERLAP_SOURCE,
            (start..start + 512).map(overlap_prefix),
        );
        for receiver in &mut receivers {
            while receiver.try_recv().map(delivered).is_ok() {}
        }
    }
    manager.first_group_build_min_routes = 1;
    let _founder = join_overlap_founder(&mut manager, 1);
    let (reply, mut prepared) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: members[0],
        export_policy: None,
        reply,
    });
    compare_handed_off_destination(&mut manager);
    assert_eq!(
        prepared.try_recv().unwrap(),
        Ok(crate::update::DestinationPreparation::Staged)
    );
    let held = manager.paced_policy_destination.unwrap();
    assert_eq!(manager.group_ribs[&held].table.len(), ROWS as usize);
    let old = manager.grouped_member_of(members[0]).unwrap();
    manager.flush_poll_budget = std::time::Duration::MAX;
    let (primary, rx) = mpsc::channel(8);
    manager.rx = rx;
    let (queries, rx) = mpsc::channel(4);
    manager.query_rx = rx;
    let policy = community_chain(0xfde8_2421);
    let (reply, mut applied) = oneshot::channel();
    primary
        .try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: members[..2]
                .iter()
                .map(|&peer| crate::update::PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(policy.clone()),
                })
                .collect(),
            reply,
        })
        .unwrap();
    let prefix = overlap_prefix(ROWS);
    primary
        .try_send(super::super::lifecycle::test_routes_received(
            peer_v4(OVERLAP_SOURCE),
            vec![make_route_with_lp(prefix, OVERLAP_SOURCE, 170)],
        ))
        .unwrap();
    let mut actor = Box::pin(manager.run_actor());
    let wire = observe_policy_during_retirement(
        actor.as_mut(),
        ROWS as usize,
        &mut receivers,
        query_update_group(&queries, members[0]),
        old,
    );
    assert!(matches!(
        applied.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    for witness in &wire {
        assert!(witness.iter().any(|update| {
            update.announce.iter().any(|row| {
                row.prefix == Prefix::V4(prefix)
                    && row.local_pref() == 170
                    && row.communities().contains(&OVERLAP_TAG)
            })
        }));
    }
    let actor = tokio::spawn(actor);
    assert_eq!(applied.await.unwrap(), Ok(Vec::new()));
    drop(primary);
    drop(queries);
    let manager = actor.await.unwrap();
    for peer in &members[..2] {
        assert_eq!(manager.export_policy_for(*peer), Some(&policy));
        assert_ne!(manager.grouped_member_of(*peer), Some(old));
    }
    assert_eq!(manager.grouped_member_of(members[2]), Some(old));
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Settle {
    Batch,
    Discard,
    Cancel,
    OtherPolicy,
    Join,
}

const HANDED_OFF_BATCH: std::num::NonZeroU64 = std::num::NonZeroU64::new(7).unwrap();

type Prepared = oneshot::Receiver<Result<crate::update::DestinationPreparation, String>>;

/// A permit-all first-member build that has just handed its table to a
/// waiting Prepare for the first member.
fn hand_off_founders_table(
    old: &PolicyChain,
) -> (
    RibManager,
    Vec<PeerId>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    Prepared,
) {
    let (mut manager, members, mut receivers) =
        direct_clean_transition_manager_with_policy(old, 2, 0, None);
    manager.outbound_row_credit_override = None;
    distribute_direct_routes(&mut manager, OVERLAP_SOURCE, (0..2050).map(overlap_prefix));
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    manager.first_group_build_min_routes = 1;
    receivers.push(join_overlap_founder(&mut manager, 1));
    let (reply, response) = oneshot::channel();
    manager.handle_update(RibUpdate::PrepareExportPolicyDestination {
        preparation: Some(HANDED_OFF_BATCH),
        peer: members[0],
        export_policy: None,
        reply,
    });
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    (manager, members, receivers, response)
}

fn replace_exports(
    manager: &mut RibManager,
    members: &[PeerId],
    policy: Option<&PolicyChain>,
) -> oneshot::Receiver<Result<Vec<PeerId>, crate::update::RibCommandError>> {
    let (reply, result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: members
            .iter()
            .map(|&peer| crate::update::PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: policy.cloned(),
            })
            .collect(),
        reply,
    });
    result
}

impl Settle {
    fn run(
        self,
        manager: &mut RibManager,
        members: &[PeerId],
        gid: usize,
        mut response: Prepared,
        case: &str,
    ) {
        let source = manager.grouped_member_of(members[0]).unwrap();
        let mut expected = Some(source);
        match self {
            Self::Batch => {
                let mut result = replace_exports(manager, members, None);
                assert_eq!(result.try_recv().unwrap(), Ok(Vec::new()), "{case}");
                let receipt = manager.authoritative_transition_receipts.last().unwrap();
                assert_eq!(receipt.destination_adoptions, 1, "{case}");
                assert_eq!(receipt.destination_builds, 0, "{case}");
                expected = Some(gid);
            }
            Self::Discard => {
                manager.handle_update(RibUpdate::DiscardPreparedExportPolicyDestination {
                    prepared_batch: Some(HANDED_OFF_BATCH),
                    peer: members[0],
                    export_policy: None,
                });
            }
            Self::Cancel => {
                drop(response);
                manager.advance_destination_prestage();
            }
            Self::OtherPolicy => {
                let policy = community_chain(0xfde8_2421);
                let mut result = replace_exports(manager, members, Some(&policy));
                assert!(manager.pending_destination_prestage.is_none(), "{case}");
                assert_eq!(
                    response.try_recv().unwrap_err(),
                    oneshot::error::TryRecvError::Closed,
                    "{case}"
                );
                assert!(!manager.group_ribs.contains_key(&gid), "{case}");
                commit_source_retirement::drain_retirement(manager);
                let intent = manager.take_first_group_deferred_intent().unwrap();
                manager.handle_update(intent);
                while manager.accepted_reload_build() {
                    manager.advance_first_group_build();
                }
                assert_eq!(result.try_recv().unwrap(), Ok(Vec::new()), "{case}");
                expected = None;
            }
            Self::Join => {
                let (reply, mut result) = oneshot::channel();
                manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: members[1],
                    export_policy: None,
                    reply,
                });
                result.try_recv().unwrap().unwrap();
                assert!(response.try_recv().unwrap().is_err(), "{case}");
                assert_eq!(manager.grouped_member_of(members[1]), Some(gid), "{case}");
                assert_eq!(manager.group_ribs[&gid].table.len(), 2050, "{case}");
            }
        }
        if expected.is_some() {
            assert_eq!(manager.grouped_member_of(members[0]), expected, "{case}");
        }
    }
}

/// `Staged` lets the caller switch every session before the RIB commits, so
/// a handed-off table must first be compared with the source like any other.
fn assert_handed_off_table_is_compared(blocked: bool, settle: Settle) {
    let case = format!("blocked={blocked} settle={settle:?}");
    let (old, answer) = if blocked {
        (
            // Releasing all 2,050 denials exceeds the clean delta limit.
            deny_all_chain(),
            crate::update::DestinationPreparation::InventoryRejected,
        )
    } else {
        (
            community_chain(OVERLAP_TAG),
            crate::update::DestinationPreparation::Staged,
        )
    };
    let (mut manager, members, mut receivers, mut response) = hand_off_founders_table(&old);
    let gid = manager.paced_policy_destination.expect("handed-off table");
    assert_eq!(manager.group_ribs[&gid].table.len(), 2050, "{case}");
    assert_eq!(
        response.try_recv().unwrap_err(),
        oneshot::error::TryRecvError::Empty,
        "{case}: no answer before the comparison"
    );
    if matches!(settle, Settle::Batch | Settle::Discard) {
        compare_handed_off_destination(&mut manager);
        assert_eq!(response.try_recv().unwrap(), Ok(answer), "{case}");
        assert_eq!(manager.prepared_destination, Some(gid), "{case}");
        assert_eq!(
            manager.prepared_clean_batch,
            Some(HANDED_OFF_BATCH),
            "{case}"
        );
    }
    settle.run(&mut manager, &members, gid, response, &case);

    commit_source_retirement::drain_retirement(&mut manager);
    assert!(manager.pending_destination_prestage.is_none(), "{case}");
    assert!(manager.prestaged_inventory.is_none(), "{case}");
    assert!(manager.paced_policy_destination.is_none(), "{case}");
    assert!(manager.prepared_destination.is_none(), "{case}");
    for group in manager.group_ribs.values() {
        assert!(group.inventory_log.is_none(), "{case}");
        assert!(!group.members.is_empty(), "{case}");
    }

    // The founder still gets its whole table from whoever owns the slot now.
    for _ in 0..64 {
        manager.advance_pending_initial_registration();
        commit_source_retirement::drain_retirement(&mut manager);
    }
    let mut rows = 0;
    while let Ok(update) = receivers[2].try_recv().map(delivered) {
        rows += update.announce.len();
    }
    assert_eq!(rows, 2050, "{case}");
}

#[test]
fn handed_off_table_is_compared_before_prepare_answers() {
    for blocked in [true, false] {
        for settle in [
            Settle::Batch,
            Settle::Discard,
            Settle::Cancel,
            Settle::OtherPolicy,
            Settle::Join,
        ] {
            assert_handed_off_table_is_compared(blocked, settle);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ReloadRouteInput {
    Evpn,
    MixedEvpn,
    FlowSpec,
    MixedFlowSpec,
    Labeled,
    Vpn,
    BgpLs,
    Rtc,
}

fn reload_route_input(kind: ReloadRouteInput, source: Ipv4Addr) -> RibUpdate {
    let peer = peer_v4(source);
    let plain = |with_unicast: bool| {
        let announced = if with_unicast {
            vec![make_route(overlap_prefix(2050), source)]
        } else {
            vec![]
        };
        test_routes_received(peer, announced)
    };
    match kind {
        ReloadRouteInput::Evpn => {
            let mut update = plain(false);
            let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update else {
                unreachable!()
            };
            evpn_announced.push(make_evpn_imet(source, 1));
            update
        }
        ReloadRouteInput::MixedEvpn => {
            let mut update = plain(true);
            let RibUpdate::RoutesReceived { evpn_withdrawn, .. } = &mut update else {
                unreachable!()
            };
            evpn_withdrawn.push(make_evpn_imet(source, 2).key());
            update
        }
        ReloadRouteInput::FlowSpec => {
            let mut update = plain(false);
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = &mut update
            else {
                unreachable!()
            };
            flowspec_announced.push(make_flowspec_route(source));
            update
        }
        ReloadRouteInput::MixedFlowSpec => {
            let mut update = plain(true);
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = &mut update
            else {
                unreachable!()
            };
            flowspec_announced.push(make_flowspec_route(source));
            update
        }
        ReloadRouteInput::Labeled => RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![make_labeled_rib_route(source, 7, 100, 100)],
            withdrawn: vec![],
        },
        ReloadRouteInput::Vpn => RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![make_vpn_rib_route(source, 7, 100, 100)],
            withdrawn: vec![],
        },
        ReloadRouteInput::BgpLs => RibUpdate::BgpLsRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![make_bgpls_route(source, 1, 100)],
            withdrawn: vec![],
        },
        ReloadRouteInput::Rtc => RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![make_rtc_rib_route(source, 1, 100)],
            withdrawn: vec![],
        },
    }
}

// An accepted reload build admits only ordinary unicast route input. Every
// non-unicast family holds at the FIFO head until the build and its retained
// session end finish.
#[tokio::test]
async fn non_unicast_route_input_holds_behind_an_accepted_reload_build() {
    let source = OVERLAP_SOURCE;
    let source_peer = peer_v4(source);
    for kind in [
        ReloadRouteInput::Evpn,
        ReloadRouteInput::MixedEvpn,
        ReloadRouteInput::FlowSpec,
        ReloadRouteInput::MixedFlowSpec,
        ReloadRouteInput::Labeled,
        ReloadRouteInput::Vpn,
        ReloadRouteInput::BgpLs,
        ReloadRouteInput::Rtc,
    ] {
        let (mut manager, members, mut receivers) = direct_clean_transition_manager(2, 0, None);
        let (primary, rx) = mpsc::channel(8);
        manager.rx = rx;
        manager.outbound_row_credit_override = None;
        distribute_direct_routes(&mut manager, source, (0..2050).map(overlap_prefix));
        for receiver in &mut receivers {
            while receiver.try_recv().is_ok() {}
        }
        manager.first_group_build_min_routes = 1;
        let _founder = join_overlap_founder(&mut manager, 1);
        let target = community_chain(0xfde8_2415);
        let _applied = Command::Batch.submit(&mut manager, &members, &target);
        primary
            .try_send(RibUpdate::PeerDown {
                peer: members[0],
                session_id: 0,
            })
            .unwrap();
        assert!(manager.drain_ready_updates().await);
        while manager.first_group_build.is_some() {
            manager.advance_first_group_build();
        }
        let accepted = manager.take_first_group_deferred_intent().unwrap();
        assert!(matches!(
            accepted,
            RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
        ));
        manager.handle_update(accepted);
        manager.advance_first_group_build();
        assert!(
            manager.accepted_reload_build() && manager.session_end_retained(),
            "{kind:?}"
        );

        primary.try_send(reload_route_input(kind, source)).unwrap();
        while manager.drain_ready_updates().await {}
        assert!(
            manager.accepted_reload_build() && manager.session_end_retained(),
            "{kind:?}"
        );
        assert!(
            manager
                .parked
                .head()
                .is_some_and(|head| head.session_peer() == Some(source_peer)),
            "{kind:?}: non-unicast route input passed the reload build"
        );
    }
}

/// Send one command and wait for its answer.
async fn ask<T: std::fmt::Debug, E: std::fmt::Debug>(
    primary: &mpsc::Sender<RibUpdate>,
    command: impl FnOnce(oneshot::Sender<Result<T, E>>) -> RibUpdate,
) -> T {
    let (reply, answer) = oneshot::channel();
    primary.send(command(reply)).await.unwrap();
    answer.await.unwrap().unwrap()
}

/// The commands of the peer manager for two clients that lose their export
/// policy. Only one of them is registered, so no shared move can use the
/// table that the removal waited for, and its founder has left. That client
/// does not take the table either: it leaves, or the removal runs out of time
/// and is `undone`. The table must not keep the build slot from the next cold
/// client.
async fn cold_client_joins_after_an_unused_policy_table(undone: bool) {
    use crate::update::{
        ExportPolicyCohortOutcome as Cohort, ExportPolicyRestoreOutcome as Restore,
        PeerExportPolicyReplacement, PeerExportPolicyRestoreReceipt as Receipt,
    };

    let (mut manager, members, mut receivers) = direct_clean_transition_manager(2, 0, None);
    let prior = manager.export_policy_for(members[0]).cloned();
    let (primary, rx) = mpsc::channel(16);
    manager.rx = rx;
    manager.outbound_row_credit_override = None;
    distribute_direct_routes(&mut manager, OVERLAP_SOURCE, (0..2050).map(overlap_prefix));
    for receiver in &mut receivers {
        while receiver.try_recv().map(delivered).is_ok() {}
    }
    let down = |peer, session_id| RibUpdate::PeerDown { peer, session_id };
    let to = |policy: &Option<PolicyChain>| -> Vec<_> {
        let replacement = |&peer| PeerExportPolicyReplacement {
            original_registration: None,
            peer,
            export_policy: policy.clone(),
        };
        members.iter().map(replacement).collect()
    };
    manager.handle_update(down(members[1], 0));
    manager.first_group_build_min_routes = 1;
    let _founder = join_overlap_founder(&mut manager, 1);

    // A reload whose Prepare was refused, or a rollback, which sends none.
    let (replace, replaced) = oneshot::channel();
    let (restore, restored) = oneshot::channel();
    let removal = if undone {
        RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: to(&None),
            reply: replace,
        }
    } else {
        RibUpdate::RestorePeerExportPolicies {
            replacements: to(&None),
            reply: restore,
        }
    };
    primary.try_send(removal).unwrap();
    assert!(manager.drain_ready_updates().await);
    assert!(manager.first_group_pending_writer().is_some());
    let founder = down(peer_v4(Ipv4Addr::new(10, 43, 0, 1)), 17);
    primary.try_send(founder).unwrap();
    if !undone {
        primary.try_send(down(members[0], 0)).unwrap();
    }
    let actor = tokio::spawn(manager.run());

    if undone {
        assert_eq!(
            replaced.await.unwrap(),
            Ok(Cohort::RequiresAuthoritativePerPeerApply {
                prepared_batch: None
            })
        );
        // The caller's time ran out before the RIB took its next command.
        let (reply, expired) = oneshot::channel();
        drop(expired);
        let batch = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: to(&None),
            reply,
        };
        primary.send(batch).await.unwrap();
        let restored = ask(&primary, |reply| RibUpdate::RestorePeerExportPolicies {
            replacements: to(&prior),
            reply,
        });
        assert_eq!(restored.await, Restore::RequiresAuthoritativeRestore);
    } else {
        assert_eq!(
            restored.await.unwrap(),
            Ok(Restore::RequiresAuthoritativeRestore)
        );
    }
    let policy = if undone { &prior } else { &None };
    let receipts = ask(&primary, |reply| {
        RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements: to(policy),
            reply,
        }
    });
    let receipts = receipts.await;
    assert!(matches!(receipts[0], Receipt::NotFound { .. }));
    let restored = matches!(receipts[1], Receipt::Restored { .. });
    assert_eq!(restored, undone, "{receipts:?}");

    let (tx, mut table) = mpsc::channel(16);
    let mut up = test_peer_up(peer_v4(Ipv4Addr::new(10, 44, 0, 1)), 18, tx);
    if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
        *export_policy = Some(community_chain(0xfde8_2416));
    }
    primary.send(up).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while delivered(table.recv().await.unwrap()).end_of_rib != ipv4_sendable() {}
    })
    .await
    .expect("the unused table keeps the build slot");
    actor.abort();
}

#[tokio::test]
async fn cold_client_joins_after_a_rollback_whose_clients_left() {
    cold_client_joins_after_an_unused_policy_table(false).await;
}

#[tokio::test]
async fn cold_client_joins_after_an_undone_reload() {
    cold_client_joins_after_an_unused_policy_table(true).await;
}
