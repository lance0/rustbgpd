use super::evpn_group_storage::{fixture, received, register, stage};
use super::exportability::MockExactExportEncoder;
use super::*;
use crate::PeerId;
use crate::manager::distribution::OutboundCommitBatch;
use crate::manager::eor_hold::EorTrigger;
use rustbgpd_wire::RouteRefreshSubtype;
use std::sync::atomic::{AtomicUsize, Ordering};

const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);

fn admit_waiting_for_eor(manager: &mut RibManager, peer: PeerId, gid: usize, route: &EvpnRibRoute) {
    admit_waiting_for_marker(manager, peer, gid, route, false);
}

fn admit_waiting_for_marker(
    manager: &mut RibManager,
    peer: PeerId,
    gid: usize,
    route: &EvpnRibRoute,
    eorr: bool,
) {
    stage(manager, gid, route);
    assert!(manager.capture_private_evpn_admitted(peer));
    let mut feed = manager
        .prepare_complete_evpn_feed(peer, gid, None, true)
        .unwrap();
    assert_eq!(feed.announce.len(), 1);
    feed.seal.required_markers = if eorr {
        RibManager::evpn_admitted_marker_bits(&[], &[(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)])
    } else {
        manager.owe_eor(peer, EVPN);
        RibManager::evpn_admitted_marker_bits(&[EVPN], &[])
    };
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_announce: feed.announce.into(),
                    evpn_withdraw: feed.withdraw,
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    assert!(manager.evpn_feed_is_current(peer));
    assert!(
        !manager
            .evpn_recovery
            .is_dormant(manager.evpn_recovery_handle(peer).unwrap())
    );
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
}

#[test]
fn admitted_feed_keeps_proof_until_actual_ordered_marker_admission() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(1);
    admit_waiting_for_eor(&mut manager, peer, gid, &route);
    let data = output.try_recv().map(delivered).unwrap();
    assert_eq!(data.evpn_announce.len(), 1);
    assert_eq!(data.evpn_announce[0].key(), route.key());
    assert_eq!(data.end_of_rib, [] as [(Afi, Safi); 0]);
    assert!(output.try_recv().map(delivered).is_err());
    assert!(manager.evpn_advertised_resync_in_progress(peer));
    manager.settle_eor_now(peer);
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert!(marker.evpn_announce.is_empty());
    assert_eq!(marker.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
    assert!(
        manager
            .evpn_recovery
            .is_dormant(manager.evpn_recovery_handle(peer).unwrap())
    );
    assert!(!manager.evpn_advertised_resync_in_progress(peer));
}

#[test]
fn held_marker_survives_polls_without_data_replay_or_reset() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(1));
    output.try_recv().map(delivered).unwrap();
    // Controlled internal hold, released explicitly; no wall-clock race.
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    for _ in 0..3 {
        manager.settle_eor_now(peer);
        manager.retry_eor_markers_bounded();
        assert!(output.try_recv().map(delivered).is_err());
        assert!(manager.evpn_feed_is_current(peer));
        assert!(!manager.evpn_recovery_reset_pending(peer));
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(!manager.resync_tick_pending());
    }
    manager.end_rt_membership_hold(peer);
    manager.settle_eor_now(peer);
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
}

#[test]
fn refused_marker_retries_on_existing_timer_without_data_dirty() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(1));
    output.try_recv().map(delivered).unwrap();
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    manager.settle_eor_now(peer);
    assert!(manager.eor_pending(peer).contains(&EVPN));
    assert!(manager.evpn_feed_is_current(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert!(manager.resync_tick_pending());
    while output.try_recv().map(delivered).is_ok() {}
    manager.resync_dirty_peers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    assert!(output.try_recv().map(delivered).is_err());
    assert!(!manager.resync_tick_pending());
}

#[test]
fn invalidated_coverage_cannot_send_or_settle_a_pending_marker() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(1));
    output.try_recv().map(delivered).unwrap();
    manager.invalidate_evpn_feed_completion(peer);
    for _ in 0..3 {
        manager.settle_eor_now(peer);
        manager.retry_eor_markers_bounded();
        assert!(output.try_recv().map(delivered).is_err());
        assert!(manager.eor_pending(peer).contains(&EVPN));
        assert!(!manager.evpn_feed_is_current(peer));
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(!manager.evpn_recovery_reset_pending(peer));
        assert!(manager.evpn_advertised_resync_in_progress(peer));
    }
}

#[test]
fn stale_completion_cannot_invalidate_a_newer_complete_feed() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(1));
    output.try_recv().map(delivered).unwrap();
    let old = manager
        .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
        .unwrap();
    // A new group incarnation with identical values still has a fresh fence.
    let stamp = manager.next_evpn_table_stamp().unwrap();
    manager.group_ribs.get_mut(&gid).unwrap().evpn_table_stamp = stamp;
    let current = manager
        .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
        .unwrap();
    assert!(current.announce.is_empty() && current.withdraw.is_empty());
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_complete_feed: Some(current.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    assert!(manager.evpn_feed_is_current(peer));
    assert!(!manager.complete_evpn_feed_admitted(peer, old.seal, 0));
    assert!(manager.evpn_feed_is_current(peer));
    assert!(manager.eor_pending(peer).contains(&EVPN));
    manager.settle_eor_now(peer);
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
    }
    assert!(!manager.evpn_advertised_resync_in_progress(peer));
}

#[test]
fn retiring_provenance_drops_its_fixed_completion_receipt() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(1));
    output.try_recv().map(delivered).unwrap();
    manager.retire_evpn_recovery(peer);
    assert!(
        manager.live_sessions[&peer]
            .iter()
            .all(|record| record.evpn_feed_completion.is_none())
    );
    manager.settle_eor_now(peer);
    assert!(output.try_recv().map(delivered).is_err());
}

#[test]
fn full_producer_reads_displaced_attributes_instead_of_current_values_as_old() {
    let (mut manager, peer, gid, _output) = fixture();
    let old = received(100);
    stage(&mut manager, gid, &old);
    let new = received(200);
    let changed = stage(&mut manager, gid, &new);
    assert_eq!(old.key(), new.key());
    let feed = manager
        .prepare_complete_evpn_feed_before_deltas(peer, gid, Some(gid), true, &changed.deltas)
        .unwrap();
    assert_eq!(feed.announce.len(), 1);
    assert_eq!(
        feed.announce[0].extended_communities(),
        new.extended_communities()
    );
    assert_eq!(feed.withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
    let no_op = stage(&mut manager, gid, &new);
    assert!(no_op.deltas.is_empty());
    let feed = manager
        .prepare_complete_evpn_feed_before_deltas(peer, gid, Some(gid), true, &no_op.deltas)
        .unwrap();
    assert!(feed.announce.is_empty() && feed.withdraw.is_empty());
}

#[test]
fn complete_feed_reannounces_a_reflected_source_identifier_change() {
    let reopened = Ipv4Addr::new(198, 51, 100, 10);
    for (is_ebgp, carried) in [(false, false), (true, false), (false, true)] {
        let (mut manager, peer, gid, _output) = fixture();
        manager.group_ribs.get_mut(&gid).unwrap().is_ebgp = is_ebgp;
        let mut old = received(100);
        if carried {
            old.attributes = AttrSet::new(vec![
                PathAttribute::ExtendedCommunities(vec![rt(100)]),
                PathAttribute::OriginatorId(Ipv4Addr::new(192, 0, 2, 99)),
            ]);
        }
        stage(&mut manager, gid, &old);
        let mut updated = old.clone();
        updated.peer_router_id = reopened;
        let changed = stage(&mut manager, gid, &updated);
        assert_eq!(changed.deltas.len(), 1);
        let feed = manager
            .prepare_complete_evpn_feed_before_deltas(peer, gid, Some(gid), true, &changed.deltas)
            .unwrap();
        let replacement = !is_ebgp && !carried;
        assert_eq!(
            feed.announce.len(),
            usize::from(replacement),
            "eBGP={is_ebgp}, carried={carried}"
        );
        if replacement {
            assert_eq!(feed.announce[0].peer_router_id, reopened);
        }
        assert_eq!(feed.withdraw, Vec::new());
    }
}

#[test]
fn displaced_projection_preserves_removed_old_rows_without_including_new_rows() {
    let (mut manager, peer, gid, _output) = fixture();
    let old = received(100);
    stage(&mut manager, gid, &old);
    let new = make_evpn_imet(Ipv4Addr::new(192, 0, 2, 11), 2);
    manager
        .loc_rib
        .recompute_evpn(old.key(), std::iter::empty());
    manager
        .loc_rib
        .recompute_evpn(new.key(), [&new].into_iter());
    let changed = manager.stage_group_evpn_keys(gid, &HashSet::from([old.key(), new.key()]));
    assert_eq!(changed.deltas.len(), 2);
    let mut visits = 0;
    let projection: Vec<_> = manager.group_ribs[&gid]
        .evpn_member_projection_before_deltas(
            &changed.deltas,
            peer,
            manager.cluster_id,
            None,
            None,
            || visits += 1,
        )
        .map(EvpnRibRoute::key)
        .collect();
    assert_eq!(projection, [old.key()]);
    assert_eq!(visits, 3, "one current row plus both displaced-row records");
    let feed = manager
        .prepare_complete_evpn_feed_before_deltas(peer, gid, Some(gid), true, &changed.deltas)
        .unwrap();
    assert_eq!(feed.announce.len(), 1);
    assert_eq!(feed.announce[0].key(), new.key());
    assert_eq!(feed.withdraw, [old.key()]);
}

#[test]
fn late_capture_uses_displaced_admitted_keys_instead_of_advanced_group_rows() {
    assert_late_capture_uses_displaced_keys(false);
}

#[test]
fn late_capture_after_released_slots_keeps_displaced_admitted_keys() {
    assert_late_capture_uses_displaced_keys(true);
}

fn assert_late_capture_uses_displaced_keys(released_slots: bool) {
    let (mut manager, peer, gid, _output) = fixture();
    let old = received(100);
    stage(&mut manager, gid, &old);
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    if released_slots {
        assert!(manager.capture_shared_evpn_admitted(peer));
        assert_eq!(manager.evpn_recovery.slot_usage().live, 1);
        assert!(manager.evpn_recovery.finish_recovery(handle).unwrap());
        // The finished proof was the only holder; its slot is gone.
        assert_eq!(manager.evpn_recovery.slot_usage().live, 0);
    }
    let resets = count_reset_attempts(&mut manager);
    let new = make_evpn_imet(Ipv4Addr::new(192, 0, 2, 11), 2);
    manager
        .loc_rib
        .recompute_evpn(old.key(), std::iter::empty());
    manager
        .loc_rib
        .recompute_evpn(new.key(), [&new].into_iter());
    let changed = manager.stage_group_evpn_keys(gid, &HashSet::from([old.key(), new.key()]));
    assert!(manager.capture_shared_evpn_before_deltas(peer, &changed.deltas));
    let proof = manager.evpn_recovery.proof(handle).unwrap().unwrap();
    assert_eq!(proof.len(), 1);
    assert!(proof.contains(&old.key()));
    assert!(!proof.contains(&new.key()));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn owned_initial_missing_full_producer_cannot_emit_private_data_or_terminal() {
    for missing_input in [false, true] {
        let (mut manager, peer, gid, mut output) = fixture();
        let route = received(100);
        stage(&mut manager, gid, &route);
        assert!(manager.capture_private_evpn_admitted(peer));
        let group = manager.group_ribs.get_mut(&gid).unwrap();
        if missing_input {
            group.evpn_inputs.clear();
        } else {
            group.evpn_table_stamp = 0;
        }
        manager.send_initial_table(peer);
        assert!(
            output.try_recv().map(delivered).is_err(),
            "owned refusal aborts the mixed initial dump"
        );
        assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
        assert!(manager.eor_pending(peer).contains(&EVPN));
        assert!(!manager.evpn_feed_is_current(peer));
        assert!(manager.dirty_peers.contains(&peer));
        assert!(manager.evpn_recovery_reset_pending(peer));
        manager.settle_eor_now(peer);
        assert!(output.try_recv().map(delivered).is_err());
        assert!(manager.eor_pending(peer).contains(&EVPN));
    }
}

fn reregister_owned(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, output) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 30),
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn), EVPN],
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
    output
}

/// A live whole-table operation of an earlier session defers the owned
/// member's initial dump on re-registration, after a flap and after a
/// collision supersede alike: no recovery reset or exhaustion, at most one
/// live operation, and once the old envelopes drop the current table and
/// then the End-of-RIB. Red with the latch treated as a missing producer:
/// the fresh recovery owner fails admission and requests a reset.
#[test]
fn owned_reregistration_behind_a_live_operation_defers_without_reset() {
    for collision in [false, true] {
        let (mut manager, peer, gid, mut output) = fixture();
        let keeper = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 31).into());
        let (sender, mut keeper_output) = mpsc::channel(64);
        register(&mut manager, keeper, sender);
        while keeper_output.try_recv().is_ok() {}
        assert_eq!(manager.evpn_grouped_member_of(keeper), Some(gid));
        let route = received(100);
        stage(&mut manager, gid, &route);
        assert!(manager.capture_private_evpn_admitted(peer));
        manager.send_initial_table(peer);
        let old: Vec<_> = std::iter::from_fn(|| output.try_recv().ok()).collect();
        assert!(
            old.iter().any(|update| update.latch.is_some()),
            "a live operation"
        );
        let resets = count_reset_attempts(&mut manager);
        if !collision {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 7,
            });
        }
        let mut fresh = reregister_owned(&mut manager, peer, 8);
        assert_eq!(
            manager.evpn_grouped_member_of(peer),
            Some(gid),
            "{collision}"
        );
        let queued: Vec<_> = std::iter::from_fn(|| fresh.try_recv().ok()).collect();
        assert!(
            queued.iter().all(|update| update.evpn_announce.is_empty()),
            "{collision}: deferred behind the old operation"
        );
        let live: HashSet<usize> = old
            .iter()
            .chain(&queued)
            .filter_map(|update| {
                update
                    .latch
                    .as_ref()
                    .map(|latch| Arc::as_ptr(latch) as usize)
            })
            .collect();
        assert!(
            live.len() <= 1,
            "{collision}: {} live operations",
            live.len()
        );
        assert_eq!(resets.load(Ordering::SeqCst), 0, "{collision}: no reset");
        assert!(!manager.evpn_recovery_reset_pending(peer), "{collision}");
        assert!(
            manager.eor_pending(peer).contains(&EVPN),
            "{collision}: EoR owed"
        );
        assert!(manager.dirty_peers.contains(&peer));
        drop((old, queued));
        let mut sent = Vec::new();
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            sent.extend(std::iter::from_fn(|| fresh.try_recv().ok().map(delivered)));
        }
        let table = sent
            .iter()
            .position(|update| update.evpn_announce.iter().any(|r| r.key() == route.key()));
        let eor = sent
            .iter()
            .position(|update| update.end_of_rib.contains(&EVPN));
        assert!(
            matches!((table, eor), (Some(table), Some(eor)) if table < eor),
            "{collision}: table {table:?} then EoR {eor:?}"
        );
        assert_eq!(resets.load(Ordering::SeqCst), 0, "{collision}");
        assert!(!manager.dirty_peers.contains(&peer), "{collision}");
    }
}

/// An owned member whose admitted routes are captured, with a complete
/// feed sent through the commit ladder outside any operation; the feed
/// envelope is returned unsent, as a stalled session would hold it.
fn owned_member_with_a_queued_complete_feed() -> (
    RibManager,
    PeerId,
    EvpnRibRoute,
    mpsc::Receiver<OutboundRouteUpdate>,
    OutboundRouteUpdate,
) {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    stage(&mut manager, gid, &route);
    assert!(manager.capture_private_evpn_admitted(peer));
    let mut feed = manager
        .prepare_complete_evpn_feed(peer, gid, None, true)
        .unwrap();
    assert_eq!(feed.announce.len(), 1);
    manager.owe_eor(peer, EVPN);
    feed.seal.required_markers = RibManager::evpn_admitted_marker_bits(&[EVPN], &[]);
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_announce: feed.announce.into(),
                    evpn_withdraw: feed.withdraw,
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    let queued = output.try_recv().unwrap();
    (manager, peer, route, output, queued)
}

/// A complete feed sent outside an operation is its own whole-table
/// operation: its envelope holds the latch. Red with every seal taken for
/// a sparse renewal: the feed goes as an ordinary envelope.
#[test]
fn a_complete_feed_outside_an_operation_is_its_own_operation() {
    let (manager, peer, _route, _output, queued) = owned_member_with_a_queued_complete_feed();
    assert!(queued.latch.is_some(), "a whole-table operation");
    assert!(manager.outbound_operation_live(peer));
}

#[test]
fn owned_initial_postadmission_mismatch_keeps_enqueue_truth_but_holds_terminal() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    stage(&mut manager, gid, &route);
    assert!(manager.capture_private_evpn_admitted(peer));
    // This hook is consumed only after the actual mixed enqueue and proof
    // application; it cannot make the pre-admission caller vacuously fail.
    manager.adj_rib_out_commit_stats = AdjRibOutCommitStats::default();
    manager.adj_rib_out_commit_stats.fail_evpn_feed_completion = true;
    manager.send_initial_table(peer);
    let mut data = Vec::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(!update.end_of_rib.contains(&EVPN));
        assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
        data.extend(update.evpn_announce.iter().cloned());
    }
    assert_eq!(
        data.len(),
        1,
        "the already-admitted batch did not roll back"
    );
    assert_eq!(data[0].key(), route.key());
    assert_eq!(manager.adj_rib_out_commit_stats.successful_enqueues, 1);
    assert!(manager.eor_pending(peer).contains(&EVPN));
    assert!(!manager.evpn_feed_is_current(peer));
    assert!(manager.evpn_recovery_reset_pending(peer));
    for _ in 0..3 {
        manager.settle_eor_now(peer);
        assert!(
            output.try_recv().map(delivered).is_err(),
            "marker polling must not replay data"
        );
        assert!(manager.eor_pending(peer).contains(&EVPN));
    }
}

fn admit_converged_owned(
    manager: &mut RibManager,
    peer: PeerId,
    gid: usize,
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
    route: &EvpnRibRoute,
) -> EvpnRibRoute {
    assert_eq!(manager.evpn_grouped_member_of(peer), Some(gid));
    manager
        .ribs
        .entry(route.peer)
        .or_insert_with(|| AdjRibIn::new(route.peer));
    manager.process_evpn_announce_chunk(route.peer, vec![route.clone()]);
    let update = output.try_recv().map(delivered).unwrap();
    assert_eq!(update.evpn_announce.len(), 1);
    let admitted = update.evpn_announce[0].clone();
    assert!(matches!(
        output.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(
        manager
            .evpn_recovery
            .is_dormant(manager.evpn_recovery_handle(peer).unwrap())
    );
    admitted
}

fn count_reset_attempts(manager: &mut RibManager) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    manager.evpn_recovery_reset = Some(Arc::new(move |_, _reply| {
        seen.fetch_add(1, Ordering::SeqCst);
        false
    }));
    calls
}

#[test]
fn clean_last_owned_member_seeds_actual_private_routes_before_full_queue_fallback() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    let admitted = admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let resets = count_reset_attempts(&mut manager);
    let sender = manager.outbound_peers[&peer].clone();
    let mut filled = 0;
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {
        filled += 1;
    }
    assert!(filled > 0);
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(
        !manager.group_ribs.contains_key(&gid),
        "last OLD table retired"
    );
    let private = manager.adj_ribs_out[&peer].get_evpn(&route.key()).unwrap();
    assert!(crate::manager::helpers::evpn_routes_equal(
        private, &admitted
    ));
    assert_eq!(manager.evpn_recovery_handle(peer), Some(handle));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
    }
    manager.resync_dirty_peers_bounded();
    assert!(matches!(
        output.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(manager.adj_ribs_out[&peer].get_evpn(&route.key()).is_some());
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);

    manager
        .loc_rib
        .recompute_evpn(route.key(), std::iter::empty());
    manager.distribute_evpn_keys_to_peer(peer, &HashSet::from([route.key()]), &mut || {});
    let withdrawal = output.try_recv().map(delivered).unwrap();
    assert!(withdrawal.evpn_announce.is_empty());
    assert_eq!(withdrawal.evpn_withdraw, [route.key()]);
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
    assert!(matches!(
        output.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn dirty_private_handoff_heals_old_only_proof_key_once_without_route_bodies_or_reset() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    assert!(manager.capture_shared_evpn_admitted(peer));
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let retained = manager.evpn_recovery.peer_usage(peer).retained;
    manager
        .loc_rib
        .recompute_evpn(route.key(), std::iter::empty());
    let changed = manager.stage_group_evpn_keys(gid, &HashSet::from([route.key()]));
    assert_eq!(changed.deltas.len(), 1);
    assert_eq!(manager.group_ribs[&gid].table.evpn_len(), 0);
    manager.mark_outbound_dirty_inner(peer, false);
    let resets = count_reset_attempts(&mut manager);
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(!manager.group_ribs.contains_key(&gid));
    assert!(manager.loc_rib.get_evpn(&route.key()).is_none());
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
    assert!(
        manager
            .evpn_recovery
            .proof(handle)
            .unwrap()
            .unwrap()
            .contains(&route.key())
    );
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
    }
    manager.resync_dirty_peers_bounded();
    let update = output
        .try_recv()
        .map(delivered)
        .expect("one targeted private heal");
    assert!(update.evpn_announce.is_empty());
    assert_eq!(update.evpn_withdraw, [route.key()]);
    assert!(matches!(
        output.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert!(manager.evpn_recovery.peer_usage(peer).retained < retained);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn incomplete_old_capture_retains_owned_membership_and_fenced_reset_duty() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .evpn_inputs
        .clear();
    let resets = count_reset_attempts(&mut manager);
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    assert_eq!(manager.evpn_grouped_member_of(peer), Some(gid));
    assert!(manager.group_ribs[&gid].members.contains(&peer));
    assert!(
        manager.group_ribs[&gid]
            .table
            .get_evpn(&route.key())
            .is_some()
    );
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
    assert!(manager.evpn_recovery_reset_pending(peer));
    assert!(resets.load(Ordering::SeqCst) > 0);
    assert!(matches!(
        output.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[test]
fn dirty_private_rejected_replacement_withdraws_actual_proof_without_private_old_body() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    assert!(manager.capture_shared_evpn_admitted(peer));
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    manager.mark_outbound_dirty_inner(peer, false);
    let encoder = MockExactExportEncoder::accepting(10);
    encoder.set_profile(11, [crate::update::ExactExportKey::Evpn(route.key())]);
    manager.peer_export_encoders.insert(peer, encoder);
    let resets = count_reset_attempts(&mut manager);
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(!manager.group_ribs.contains_key(&gid));
    let update = output
        .try_recv()
        .map(delivered)
        .expect("one exact-rejection withdrawal");
    assert!(update.evpn_announce.is_empty());
    assert_eq!(update.evpn_withdraw, [route.key()]);
    assert!(matches!(
        output.try_recv().map(delivered),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
    assert!(
        manager.peer_unexportable[&peer]
            .contains(&crate::update::ExactExportKey::Evpn(route.key()))
    );
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn private_handoff_keeps_held_eor_and_eorr_then_rejoins_without_inherited_debt() {
    for eorr in [false, true] {
        let (mut manager, peer, gid, mut output) = fixture();
        let route = received(100);
        admit_waiting_for_marker(&mut manager, peer, gid, &route, eorr);
        output.try_recv().map(delivered).unwrap();
        let resets = count_reset_attempts(&mut manager);
        manager.hold_eor_for_rt_membership(
            peer,
            tokio::time::Instant::now() + Duration::from_secs(60),
        );
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 7,
            slow: true,
        });
        assert!(manager.grouped_member_of(peer).is_none());
        assert!(!manager.group_ribs.contains_key(&gid));
        assert!(manager.adj_ribs_out[&peer].get_evpn(&route.key()).is_some());
        assert!(manager.has_private_evpn_handoff(peer));
        assert!(manager.evpn_feed_is_current(peer));
        let handle = manager.evpn_recovery_handle(peer).unwrap();
        assert!(!manager.evpn_recovery.is_dormant(handle));
        for _ in 0..2 {
            manager.retry_eor_markers_bounded();
            assert!(output.try_recv().map(delivered).is_err());
            assert!(!manager.dirty_peers.contains(&peer));
        }
        manager.end_rt_membership_hold(peer);
        let builds = manager.adj_rib_out_commit_stats.resync_builds;
        manager.retry_eor_markers_bounded();
        let marker = output.try_recv().map(delivered).unwrap();
        assert_eq!(marker.end_of_rib, if eorr { vec![] } else { vec![EVPN] });
        assert_eq!(
            marker.refresh_markers,
            if eorr {
                vec![(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
            } else {
                vec![]
            }
        );
        assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
        assert!(manager.evpn_recovery.is_dormant(handle));
        assert!(!manager.has_evpn_feed_completion(peer));

        // Recreate an occupied destination, then join using the actual private
        // OLD. Identical R must transfer storage without another ANN/marker.
        let keeper = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 31).into());
        let (sender, mut keeper_output) = mpsc::channel(8);
        register(&mut manager, keeper, sender);
        while keeper_output.try_recv().map(delivered).is_ok() {}
        let destination = manager.grouped_member_of(keeper).unwrap();
        manager
            .group_ribs
            .get_mut(&destination)
            .unwrap()
            .set_evpn_ownership_for_test(true);
        stage(&mut manager, destination, &route);
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 7,
            slow: false,
        });
        assert_eq!(manager.evpn_grouped_member_of(peer), Some(destination));
        assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
        while let Ok(update) = output.try_recv().map(delivered) {
            assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
            assert!(!update.end_of_rib.contains(&EVPN));
            assert!(
                !update
                    .refresh_markers
                    .iter()
                    .any(|&(afi, safi, _)| (afi, safi) == EVPN)
            );
        }
        assert!(!manager.has_evpn_feed_completion(peer));
        manager.retry_eor_markers_bounded();
        assert!(output.try_recv().map(delivered).is_err());
        assert_eq!(resets.load(Ordering::SeqCst), 0);
    }
}

/// A member that leaves for the private path and rejoins an owned group
/// while its whole-table operation is live keeps the private hand-off
/// receipt: no grouped feed was admitted. An EVPN refresh after the
/// operation drains answers from the grouped feed. Red with the refresh
/// checking the receipt for a grouped member: no private seal exists, so
/// recovery fails admission and requests a session reset.
#[test]
fn grouped_refresh_with_a_stale_private_handoff_receipt_answers_without_reset() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    // An earlier refresh answer is the live whole-table operation; no
    // End-of-RIB is owed, so a later refresh is not deferred behind one.
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    let queued: Vec<_> = std::iter::from_fn(|| output.try_recv().ok()).collect();
    assert!(queued.iter().any(|update| update.latch.is_some()));
    assert!(manager.outbound_operation_live(peer));
    assert!(!manager.eor_pending(peer).contains(&EVPN));
    let resets = count_reset_attempts(&mut manager);
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(manager.has_private_evpn_handoff(peer));

    let keeper = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 31).into());
    let (sender, mut keeper_output) = mpsc::channel(8);
    register(&mut manager, keeper, sender);
    while keeper_output.try_recv().is_ok() {}
    let destination = manager.grouped_member_of(keeper).unwrap();
    manager
        .group_ribs
        .get_mut(&destination)
        .unwrap()
        .set_evpn_ownership_for_test(true);
    stage(&mut manager, destination, &route);
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: false,
    });
    // The precondition: grouped, yet still holding the private receipt.
    assert_eq!(manager.evpn_grouped_member_of(peer), Some(destination));
    assert!(manager.has_private_evpn_handoff(peer));
    assert!(manager.outbound_operation_live(peer));
    assert!(manager.dirty_peers.contains(&peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);

    drop(queued);
    while output.try_recv().is_ok() {}
    assert!(!manager.outbound_operation_live(peer));
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    assert_eq!(resets.load(Ordering::SeqCst), 0, "no session reset");
    assert!(!manager.evpn_recovery_reset_pending(peer));
    // Answered now, before any resync tick: BoRR with the group's route.
    let data = output.try_recv().map(delivered).unwrap();
    assert_eq!(
        data.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::BoRR)]
    );
    assert_eq!(data.evpn_announce.len(), 1);
    assert_eq!(data.evpn_announce[0].key(), route.key());
    assert!(
        !manager.has_private_evpn_handoff(peer),
        "the admitted answer moves the receipt to the group"
    );
    let mut rest = Vec::new();
    for _ in 0..4 {
        rest.extend(std::iter::from_fn(|| output.try_recv().ok().map(delivered)));
        manager.resync_dirty_peers_bounded();
    }
    assert!(
        rest.iter().any(|update| update.refresh_markers.contains(&(
            EVPN.0,
            EVPN.1,
            RouteRefreshSubtype::EoRR
        ))),
        "the answer closes with EoRR"
    );
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one controlled handoff pins actual OLD retention through refusal, changed and removed routes, then successful storage release"
)]
fn private_join_refusal_retains_old_values_until_changed_and_removed_routes_are_admitted() {
    let (mut manager, peer, gid, mut output) = fixture();
    let old = received(100);
    let mut removed = received(200);
    if let EvpnRoute::Imet(ref mut imet) = removed.route {
        imet.ethernet_tag = EthernetTagId(2);
    } else {
        panic!("IMET fixture");
    }
    stage(&mut manager, gid, &old);
    stage(&mut manager, gid, &removed);
    assert!(manager.capture_private_evpn_admitted(peer));
    let feed = manager
        .prepare_complete_evpn_feed(peer, gid, None, true)
        .unwrap();
    assert_eq!(feed.announce.len(), 2);
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_announce: feed.announce.into(),
                    evpn_withdraw: feed.withdraw,
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    while output.try_recv().map(delivered).is_ok() {}
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    while output.try_recv().map(delivered).is_ok() {}
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 2);
    let actual_old = manager.adj_ribs_out[&peer]
        .get_evpn(&old.key())
        .unwrap()
        .clone();
    let actual_removed = manager.adj_ribs_out[&peer]
        .get_evpn(&removed.key())
        .unwrap()
        .clone();
    manager
        .loc_rib
        .recompute_evpn(removed.key(), std::iter::empty());
    let changed = received(300);
    manager
        .loc_rib
        .recompute_evpn(changed.key(), [&changed].into_iter());
    let keeper = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 31).into());
    let (sender, mut keeper_output) = mpsc::channel(8);
    register(&mut manager, keeper, sender);
    while keeper_output.try_recv().map(delivered).is_ok() {}
    let destination = manager.grouped_member_of(keeper).unwrap();
    manager
        .group_ribs
        .get_mut(&destination)
        .unwrap()
        .set_evpn_ownership_for_test(true);
    stage(&mut manager, destination, &changed);
    let resets = count_reset_attempts(&mut manager);
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: false,
    });
    assert_eq!(manager.evpn_grouped_member_of(peer), Some(destination));
    assert!(crate::manager::helpers::evpn_routes_equal(
        manager.adj_ribs_out[&peer].get_evpn(&old.key()).unwrap(),
        &actual_old
    ));
    assert!(crate::manager::helpers::evpn_routes_equal(
        manager.adj_ribs_out[&peer]
            .get_evpn(&removed.key())
            .unwrap(),
        &actual_removed
    ));
    assert!(manager.dirty_peers.contains(&peer));
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    assert_eq!(
        manager.evpn_recovery.proof(handle).unwrap().unwrap().len(),
        2
    );
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
    }
    // These other-family actual stores are intentionally present at the
    // family-specific release point; successful EVPN ownership keeps them.
    let unicast = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(192, 0, 2, 10),
    );
    let vpn = make_vpn_rib_route(Ipv4Addr::new(192, 0, 2, 10), 1, 100, 100);
    manager
        .adj_ribs_out
        .get_mut(&peer)
        .unwrap()
        .insert(unicast.clone());
    manager
        .adj_ribs_out
        .get_mut(&peer)
        .unwrap()
        .insert_vpn(vpn.clone());
    let feed = manager
        .prepare_complete_evpn_feed(peer, destination, None, false)
        .unwrap();
    assert_eq!(feed.announce.len(), 1);
    assert_eq!(feed.withdraw, [removed.key()]);
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_announce: feed.announce.into(),
                    evpn_withdraw: feed.withdraw,
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    let update = output.try_recv().map(delivered).unwrap();
    assert_eq!(update.evpn_announce.len(), 1);
    assert_eq!(update.evpn_announce[0].key(), changed.key());
    assert_eq!(update.evpn_withdraw, [removed.key()]);
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
    assert!(
        manager.adj_ribs_out[&peer]
            .get(&unicast.prefix, unicast.path_id)
            .is_some()
    );
    assert!(manager.adj_ribs_out[&peer].get_vpn(&vpn.key()).is_some());
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn marker_retry_rotates_past_thirty_two_full_receivers_without_rebuilding_routes() {
    let (mut manager, original, gid, mut original_output) = fixture();
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(false);
    let route = received(100);
    manager
        .loc_rib
        .recompute_evpn(route.key(), [&route].into_iter());
    let mut outputs = Vec::new();
    let resets = count_reset_attempts(&mut manager);
    for host in 40..73 {
        let peer = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, host).into());
        let (sender, mut output) = mpsc::channel(8);
        register(&mut manager, peer, sender);
        while output.try_recv().map(delivered).is_ok() {}
        let group = manager.grouped_member_of(peer).unwrap();
        manager
            .group_ribs
            .get_mut(&group)
            .unwrap()
            .set_evpn_ownership_for_test(true);
        assert!(manager.capture_private_evpn_admitted(peer));
        assert!(manager.begin_private_evpn_handoff(peer));
        manager
            .group_ribs
            .get_mut(&group)
            .unwrap()
            .set_evpn_ownership_for_test(false);
        manager.owe_eor(peer, EVPN);
        manager.hold_eor_for_rt_membership(
            peer,
            tokio::time::Instant::now() + Duration::from_secs(60),
        );
        manager.mark_outbound_dirty_inner(peer, false);
        manager.resync_dirty_peers_bounded();
        while let Ok(update) = output.try_recv().map(delivered) {
            assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
        }
        assert!(manager.evpn_feed_is_current(peer));
        assert!(!manager.dirty_peers.contains(&peer));
        // The release meets a full writer, so every marker is left to the
        // tick's retry lane; only the last receiver gets room back.
        while manager.outbound_peers[&peer]
            .try_send(OutboundRouteUpdate::default())
            .is_ok()
        {}
        manager.end_rt_membership_hold(peer);
        assert!(!manager.dirty_peers.contains(&peer));
        if host == 72 {
            while output.try_recv().is_ok() {}
        }
        outputs.push((peer, output));
    }
    while original_output.try_recv().map(delivered).is_ok() {}
    assert!(!manager.has_evpn_feed_completion(original));
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    manager.evpn_marker_cursor = None;
    for _ in 0..32_usize.div_ceil(crate::manager::RESYNC_PEERS_PER_TICK) {
        manager.retry_eor_markers_bounded();
        assert!(
            outputs
                .last_mut()
                .unwrap()
                .1
                .try_recv()
                .map(delivered)
                .is_err()
        );
    }
    manager.retry_eor_markers_bounded();
    let marker = outputs
        .last_mut()
        .unwrap()
        .1
        .try_recv()
        .map(delivered)
        .unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.has_evpn_feed_completion(outputs.last().unwrap().0));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn settled_private_handoff_does_not_gate_ordinary_dirty_private_admission() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    while output.try_recv().map(delivered).is_ok() {}
    assert!(!manager.has_evpn_feed_completion(peer));
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    assert!(manager.evpn_recovery.is_dormant(handle));
    let resets = count_reset_attempts(&mut manager);
    let changed = received(200);
    manager
        .loc_rib
        .recompute_evpn(changed.key(), [&changed].into_iter());
    manager.mark_outbound_dirty_inner(peer, false);
    manager.resync_dirty_peers_bounded();
    let mut announced = Vec::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        announced.extend(update.evpn_announce.iter().cloned());
    }
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].key(), changed.key());
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn absent_destination_is_built_before_private_handoff_and_keeps_actual_old() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    let admitted = admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    let old_policy = manager.export_policy_for(peer).cloned();
    let policy = deny_default_prefix_chain();
    manager.export_chains.insert(peer, Some(policy));
    let crate::manager::update_groups::GroupMembership::Grouped(destination) =
        manager.compute_update_group_membership(peer)
    else {
        panic!("groupable replacement");
    };
    assert_ne!(destination, gid);
    assert!(!manager.group_ribs.contains_key(&destination));
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    let resets = count_reset_attempts(&mut manager);
    let feed = manager.recompute_update_group(peer);
    assert!(
        feed.is_none(),
        "the current constructor remains EVPN-private"
    );
    assert_eq!(manager.grouped_member_of(peer), Some(destination));
    assert!(!manager.group_ribs[&destination].owns_evpn_routes());
    assert!(!manager.group_ribs.contains_key(&gid));
    assert!(crate::manager::helpers::evpn_routes_equal(
        manager.adj_ribs_out[&peer].get_evpn(&route.key()).unwrap(),
        &admitted
    ));
    assert!(manager.has_private_evpn_handoff(peer));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    assert!(old_policy.is_none());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one owned fanout transcript checks rejections, withdrawals and counts together"
)]
fn ordinary_owned_fanout_preserves_exact_rejection_withdrawals_and_actual_counts() {
    let (mut manager, first, gid, mut first_output) = fixture();
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(false);
    let second = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 31).into());
    let (sender, mut second_output) = mpsc::channel(8);
    register(&mut manager, second, sender);
    while second_output.try_recv().map(delivered).is_ok() {}
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(true);
    assert!(manager.register_evpn_recovery(second, false));
    let route = received(100);
    manager.ribs.insert(route.peer, AdjRibIn::new(route.peer));
    let resets = count_reset_attempts(&mut manager);
    manager.process_evpn_announce_chunk(route.peer, vec![route.clone()]);
    for (peer, output) in [(first, &mut first_output), (second, &mut second_output)] {
        let update = output.try_recv().map(delivered).unwrap();
        assert_eq!(update.evpn_announce.len(), 1);
        assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
        assert_eq!(manager.evpn_admitted_count(peer), 1);
        assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
        assert!(output.try_recv().map(delivered).is_err());
    }
    manager.process_evpn_announce_chunk(route.peer, vec![route.clone()]);
    assert!(
        first_output.try_recv().map(delivered).is_err()
            && second_output.try_recv().map(delivered).is_err()
    );
    let encoder = MockExactExportEncoder::accepting(11);
    encoder.set_profile(12, [crate::update::ExactExportKey::Evpn(route.key())]);
    manager.peer_export_encoders.insert(first, encoder.clone());
    let changed = received(200);
    manager.process_evpn_announce_chunk(changed.peer, vec![changed.clone()]);
    let rejected = first_output.try_recv().map(delivered).unwrap();
    assert!(rejected.evpn_announce.is_empty());
    assert_eq!(rejected.evpn_withdraw, [route.key()]);
    assert_eq!(manager.evpn_admitted_count(first), 0);
    let accepted = second_output.try_recv().map(delivered).unwrap();
    assert_eq!(accepted.evpn_announce.len(), 1);
    assert_eq!(
        accepted.evpn_withdraw,
        [] as [rustbgpd_wire::EvpnRouteKey; 0]
    );
    assert_eq!(
        manager.evpn_admitted_count(second),
        1,
        "same-key replacement"
    );
    assert!(
        manager
            .evpn_recovery
            .is_dormant(manager.evpn_recovery_handle(first).unwrap())
    );
    encoder.set_profile(13, []);
    let replacement = received(300);
    manager.process_evpn_announce_chunk(replacement.peer, vec![replacement]);
    assert_eq!(
        first_output
            .try_recv()
            .map(delivered)
            .unwrap()
            .evpn_announce
            .len(),
        1
    );
    assert_eq!(
        second_output
            .try_recv()
            .map(delivered)
            .unwrap()
            .evpn_announce
            .len(),
        1
    );
    assert_eq!(manager.evpn_admitted_count(first), 1);
    assert_eq!(manager.evpn_admitted_count(second), 1);
    manager.process_evpn_withdraw_chunk(route.peer, vec![route.key()]);
    assert_eq!(
        first_output
            .try_recv()
            .map(delivered)
            .unwrap()
            .evpn_withdraw,
        [route.key()]
    );
    assert_eq!(
        second_output
            .try_recv()
            .map(delivered)
            .unwrap()
            .evpn_withdraw,
        [route.key()]
    );
    assert_eq!(manager.evpn_admitted_count(first), 0);
    assert_eq!(manager.evpn_admitted_count(second), 0);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn owned_late_full_queue_captures_actual_displaced_old_before_delta_retirement() {
    let (mut manager, peer, gid, mut output) = fixture();
    let old = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &old);
    assert_eq!(manager.evpn_admitted_count(peer), 1);
    let changed = received(200);
    manager
        .loc_rib
        .recompute_evpn(changed.key(), [&changed].into_iter());
    let sender = manager.outbound_peers[&peer].clone();
    let resets = count_reset_attempts(&mut manager);
    let mut checkpoints = 0;
    manager.distribute_evpn_keys_to_peer(peer, &HashSet::from([changed.key()]), &mut || {
        checkpoints += 1;
        // The injected existing member checkpoint runs AFTER shared staging
        // has passed its opportunistic full probe and retained displaced OLD.
        while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    });
    assert!(checkpoints > 0);
    assert!(manager.dirty_peers.contains(&peer));
    assert_eq!(
        manager.evpn_admitted_count(peer),
        1,
        "refusal keeps actual count"
    );
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    assert_eq!(
        manager.evpn_recovery.proof(handle).unwrap().unwrap().len(),
        1
    );
    assert!(
        manager
            .evpn_recovery
            .proof(handle)
            .unwrap()
            .unwrap()
            .contains(&old.key())
    );
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
    }
    manager.resync_dirty_peers_bounded();
    let update = output.try_recv().map(delivered).unwrap();
    assert_eq!(update.evpn_announce.len(), 1);
    assert_eq!(
        update.evpn_announce[0].attributes,
        manager.group_ribs[&gid]
            .table
            .get_evpn(&changed.key())
            .unwrap()
            .attributes
    );
    assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
    assert_eq!(manager.evpn_admitted_count(peer), 1);
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

/// An owned refresh replays the full inventory, and the terminal markers it
/// stripped from the data follow right behind it once the admission has
/// verified complete coverage, with no wait for the resync tick. A failed
/// verification never releases them: the proof match runs for a member that
/// carries a proof, so the fault arm refreshes one.
#[test]
fn owned_refresh_sends_terminal_markers_right_after_verified_coverage() {
    for late_fault in [false, true] {
        let (mut manager, peer, gid, mut output) = fixture();
        let route = received(100);
        admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
        if late_fault {
            assert!(manager.capture_shared_evpn_admitted(peer));
        }
        manager.adj_rib_out_commit_stats.fail_evpn_feed_completion = late_fault;
        manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
        let data = output.try_recv().map(delivered).unwrap();
        assert_eq!(
            data.evpn_announce.len(),
            1,
            "a requested refresh replays full ANN"
        );
        assert_eq!(data.evpn_announce[0].key(), route.key());
        assert_eq!(data.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
        assert_eq!(
            data.refresh_markers,
            [(EVPN.0, EVPN.1, RouteRefreshSubtype::BoRR)]
        );
        assert!(!data.end_of_rib.contains(&EVPN));
        assert_eq!(manager.evpn_admitted_count(peer), 1);
        let builds = manager.adj_rib_out_commit_stats.resync_builds;
        if late_fault {
            assert!(output.try_recv().map(delivered).is_err());
            manager.retry_eor_markers_bounded();
            assert!(output.try_recv().map(delivered).is_err());
            assert!(manager.evpn_recovery_reset_pending(peer));
        } else {
            // No resync tick has run: the markers came with the refresh.
            let marker = output.try_recv().map(delivered).unwrap();
            assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
            assert_eq!(marker.end_of_rib, [EVPN]);
            assert_eq!(
                marker.refresh_markers,
                [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
            );
            assert!(!manager.has_evpn_feed_completion(peer));
            assert!(output.try_recv().map(delivered).is_err());
        }
        assert!(
            !manager.adj_rib_out_commit_stats.fail_evpn_feed_completion,
            "the proof match consumed its fault"
        );
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    }
}

/// An owned refresh replays the group's own table. Loc-RIB rows outside it
/// add no per-row work and leave the replayed data and its terminal markers
/// unchanged: only private staging inventories Loc-RIB keys.
#[test]
fn owned_refresh_does_not_inventory_loc_rib_rows_outside_the_group_table() {
    // Everything a receiver can observe in one envelope of the replay.
    let content = |update: &OutboundRouteUpdate| {
        (
            update
                .evpn_announce
                .iter()
                .map(|route| (route.key(), route.attributes.clone()))
                .collect::<Vec<_>>(),
            update.evpn_withdraw.clone(),
            update.refresh_markers.clone(),
            update.end_of_rib.clone(),
        )
    };
    let replay = |outside: u8| {
        let (mut manager, peer, gid, mut output) = fixture();
        let route = received(100);
        admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
        for suffix in 1..=outside {
            let other = make_evpn_imet(Ipv4Addr::new(198, 51, 100, suffix), 2);
            assert_ne!(other.key(), route.key());
            assert!(
                manager
                    .loc_rib
                    .recompute_evpn(other.key(), [&other].into_iter())
            );
        }
        let work = super::work_scaling::checkpoints_in(|| {
            manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
        });
        let data = output.try_recv().map(delivered).unwrap();
        assert_eq!(data.evpn_announce.len(), 1);
        assert_eq!(data.evpn_announce[0].key(), route.key());
        assert_eq!(
            data.refresh_markers,
            [(EVPN.0, EVPN.1, RouteRefreshSubtype::BoRR)]
        );
        // The terminal markers follow in their own envelope, and nothing else.
        let markers = output.try_recv().map(delivered).unwrap();
        assert_eq!(
            markers.refresh_markers,
            [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
        );
        assert!(output.try_recv().map(delivered).is_err());
        (work, content(&data), content(&markers))
    };
    assert_eq!(replay(0), replay(64));
}

fn assert_dirty_owned_refresh_resync(common_delta: bool) {
    let (mut manager, peer, gid, mut output) = fixture();
    let old = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &old);
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let resets = count_reset_attempts(&mut manager);
    let sender = manager.outbound_peers[&peer].clone();
    let mut queued = 0;
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {
        queued += 1;
    }
    assert!(queued > 0);
    assert!(matches!(
        sender.try_send(OutboundRouteUpdate::default()),
        Err(mpsc::error::TrySendError::Full(_))
    ));
    let unicast = if common_delta {
        Some(review_announce_unicast(&mut manager, 94))
    } else {
        let changed = received(200);
        manager.process_evpn_announce_chunk(changed.peer, vec![changed]);
        None
    };
    assert!(manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_feed_is_current(peer));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert_eq!(
        manager.evpn_recovery.proof_keys(handle).unwrap(),
        Some(vec![old.key()])
    );
    for _ in 0..queued {
        output.try_recv().map(delivered).unwrap();
    }
    assert!(output.try_recv().map(delivered).is_err());

    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    let refresh = output.try_recv().map(delivered).unwrap();
    assert_eq!(refresh.evpn_announce.len(), 1);
    assert_eq!(refresh.evpn_announce[0].key(), old.key());
    assert_eq!(
        refresh.evpn_withdraw,
        [] as [rustbgpd_wire::EvpnRouteKey; 0]
    );
    assert_eq!(refresh.end_of_rib, [] as [(Afi, Safi); 0]);
    assert_eq!(
        refresh.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::BoRR)]
    );
    assert!(manager.dirty_peers.contains(&peer));
    assert!(manager.evpn_feed_is_current(peer));
    assert!(output.try_recv().map(delivered).is_err());

    manager.resync_dirty_peers_bounded();
    assert!(
        !manager.evpn_recovery_reset_pending(peer),
        "a current refresh feed already covers the dirty peer's EVPN data"
    );
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.evpn_feed_is_current(peer));
    let mut unicast_announced = Vec::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
        unicast_announced.extend(update.announce.iter().map(|route| route.prefix));
        assert!(update.end_of_rib.is_empty() && update.refresh_markers.is_empty());
    }
    assert_eq!(
        unicast_announced,
        unicast.iter().map(|route| route.prefix).collect::<Vec<_>>()
    );
    assert_eq!(manager.evpn_admitted_count(peer), 1);

    manager.resync_dirty_peers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert!(marker.announce.is_empty() && marker.unicast_withdrawals().next().is_none());
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert_eq!(
        marker.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
    );
    assert!(output.try_recv().map(delivered).is_err());
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert!(!manager.has_evpn_feed_completion(peer));
    assert!(!manager.resync_tick_pending());
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn dirty_owned_refresh_preserves_coverage_through_noop_resync() {
    assert_dirty_owned_refresh_resync(false);
}

#[test]
fn dirty_owned_refresh_preserves_coverage_through_mixed_resync() {
    assert_dirty_owned_refresh_resync(true);
}

#[test]
fn full_mutable_input_reevaluation_proves_noop_without_reannouncing_owned_routes() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let stamp = manager.group_ribs[&gid].evpn_table_stamp;
    let resets = count_reset_attempts(&mut manager);
    let (reply, mut receipt) = oneshot::channel();
    manager.handle_reevaluate_peer_export_policies(&[peer], None, reply);
    assert!(receipt.try_recv().unwrap().is_ok());
    assert_eq!(manager.group_ribs[&gid].evpn_table_stamp, stamp);
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(manager.evpn_admitted_count(peer), 1);
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert!(!manager.has_evpn_feed_completion(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

/// A sparse renewal seal rides an ordinary delta, not a whole-table
/// operation: two EVPN deltas to a member whose recovery is retained queue
/// side by side, with neither delivered, and no resync follows. Red with the
/// renewal latched as a complete feed: the second delta is refused behind
/// the first's latch and the member goes dirty.
#[test]
fn sparse_renewals_while_recovery_is_retained_queue_without_a_resync() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    manager.ribs.insert(route.peer, AdjRibIn::new(route.peer));
    manager.process_evpn_announce_chunk(route.peer, vec![route.clone()]);
    output.try_recv().map(delivered).unwrap();
    assert!(manager.capture_shared_evpn_admitted(peer));
    let mut feed = manager
        .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
        .unwrap();
    manager.owe_eor(peer, EVPN);
    feed.seal.required_markers = RibManager::evpn_admitted_marker_bits(&[EVPN], &[]);
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_announce: feed.announce.into(),
                    evpn_withdraw: feed.withdraw,
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    while output.try_recv().map(delivered).is_ok() {}
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    manager
        .ribs
        .entry(route.peer)
        .or_insert_with(|| AdjRibIn::new(route.peer))
        .insert_evpn(route.clone());
    let resets = count_reset_attempts(&mut manager);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let mut queued = Vec::new();
    for value in [200, 250] {
        let changed = received(value);
        manager.process_evpn_announce_chunk(changed.peer, vec![changed]);
        queued.extend(std::iter::from_fn(|| output.try_recv().ok()));
    }
    let deltas = queued
        .iter()
        .filter(|update| !update.evpn_announce.is_empty())
        .count();
    assert_eq!(deltas, 2, "both deltas queued");
    assert!(
        queued.iter().all(|update| update.latch.is_none()),
        "ordinary envelopes"
    );
    assert!(!manager.dirty_peers.contains(&peer), "no resync");
    assert!(manager.evpn_feed_is_current(peer));
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn successful_replacement_during_held_eor_or_eorr_preserves_sparse_sequence() {
    for eorr in [false, true] {
        let (mut manager, peer, gid, mut output) = fixture();
        let route = received(100);
        let mut untouched = received(300);
        if let EvpnRoute::Imet(ref mut imet) = untouched.route {
            imet.ethernet_tag = EthernetTagId(2);
        } else {
            panic!("IMET fixture");
        }
        manager.ribs.insert(route.peer, AdjRibIn::new(route.peer));
        manager.process_evpn_announce_chunk(route.peer, vec![route.clone(), untouched.clone()]);
        assert_eq!(
            output
                .try_recv()
                .map(delivered)
                .unwrap()
                .evpn_announce
                .len(),
            2
        );
        assert!(manager.capture_shared_evpn_admitted(peer));
        let mut feed = manager
            .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
            .unwrap();
        assert!(feed.announce.is_empty() && feed.withdraw.is_empty());
        feed.seal.required_markers = if eorr {
            RibManager::evpn_admitted_marker_bits(
                &[],
                &[(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)],
            )
        } else {
            manager.owe_eor(peer, EVPN);
            RibManager::evpn_admitted_marker_bits(&[EVPN], &[])
        };
        assert!(
            manager
                .try_send_and_commit_outbound_update(
                    peer,
                    OutboundCommitBatch {
                        evpn_announce: feed.announce.into(),
                        evpn_withdraw: feed.withdraw,
                        evpn_complete_feed: Some(feed.seal),
                        ..OutboundCommitBatch::default()
                    }
                )
                .is_ok()
        );
        assert!(output.try_recv().map(delivered).is_err());
        manager.hold_eor_for_rt_membership(
            peer,
            tokio::time::Instant::now() + Duration::from_secs(60),
        );
        let rib = manager
            .ribs
            .entry(route.peer)
            .or_insert_with(|| AdjRibIn::new(route.peer));
        rib.insert_evpn(route.clone());
        rib.insert_evpn(untouched.clone());
        let resets = count_reset_attempts(&mut manager);
        let builds = manager.adj_rib_out_commit_stats.resync_builds;
        let changed = received(200);
        manager.process_evpn_announce_chunk(changed.peer, vec![changed.clone()]);
        let update = output.try_recv().map(delivered).unwrap();
        assert_eq!(update.evpn_announce.len(), 1);
        assert_eq!(update.evpn_announce[0].key(), changed.key());
        assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
        assert!(!update.end_of_rib.contains(&EVPN));
        assert_eq!(
            update.refresh_markers,
            [] as [(Afi, Safi, RouteRefreshSubtype); 0]
        );
        assert!(
            output.try_recv().map(delivered).is_err(),
            "no duplicate or unchanged-key ANN"
        );
        assert_eq!(manager.evpn_admitted_count(peer), 2);
        assert!(manager.evpn_feed_is_current(peer));
        assert!(!manager.dirty_peers.contains(&peer));
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
        manager.end_rt_membership_hold(peer);
        manager.retry_eor_markers_bounded();
        let marker = output.try_recv().map(delivered).unwrap();
        assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
        assert_eq!(marker.end_of_rib, if eorr { vec![] } else { vec![EVPN] });
        assert_eq!(
            marker.refresh_markers,
            if eorr {
                vec![(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
            } else {
                vec![]
            }
        );
        assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
        assert_eq!(resets.load(Ordering::SeqCst), 0);
    }
}

fn review_announce_unicast(manager: &mut RibManager, octet: u8) -> Route {
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32),
        source,
    );

    register_test_peer(manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![route.clone()],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
    route
}

#[test]
fn review_forced_settled_owned_replay_emits_the_actual_inventory() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    let resets = count_reset_attempts(&mut manager);
    let (reply, mut response) = tokio::sync::oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    assert!(response.try_recv().unwrap().is_ok());
    let mut announced = Vec::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        announced.extend(update.evpn_announce.iter().map(EvpnRibRoute::key));
        assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
    }
    assert_eq!(
        announced,
        [route.key()],
        "explicit force must reach transport"
    );
    assert!(!manager.force_outbound_peers.contains(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn review_forced_private_handoff_replay_preserves_held_marker_debt() {
    for eorr in [false, true] {
        let (mut manager, peer, gid, mut output) = fixture();
        let route = received(100);
        admit_waiting_for_marker(&mut manager, peer, gid, &route, eorr);
        output.try_recv().map(delivered).unwrap();
        manager.hold_eor_for_rt_membership(
            peer,
            tokio::time::Instant::now() + Duration::from_secs(60),
        );
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 7,
            slow: true,
        });
        assert!(manager.has_private_evpn_handoff(peer));
        assert!(manager.evpn_feed_is_current(peer));
        assert!(output.try_recv().map(delivered).is_err());
        let resets = count_reset_attempts(&mut manager);
        let (reply, mut response) = tokio::sync::oneshot::channel();
        manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer,
            reply,
            done: None,
        });
        assert!(response.try_recv().unwrap().is_ok());
        let mut announced = Vec::new();
        while let Ok(update) = output.try_recv().map(delivered) {
            announced.extend(update.evpn_announce.iter().map(EvpnRibRoute::key));
            assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
            assert!(!update.end_of_rib.contains(&EVPN));
            assert!(
                !update
                    .refresh_markers
                    .iter()
                    .any(|&(afi, safi, _)| (afi, safi) == EVPN)
            );
        }
        assert_eq!(
            announced,
            [route.key()],
            "a private completion seal must not consume explicit force"
        );
        assert!(manager.evpn_feed_is_current(peer));
        manager.end_rt_membership_hold(peer);
        manager.retry_eor_markers_bounded();
        let marker = output.try_recv().map(delivered).unwrap();
        assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
        assert_eq!(marker.end_of_rib, if eorr { vec![] } else { vec![EVPN] });
        assert_eq!(
            marker.refresh_markers,
            if eorr {
                vec![(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
            } else {
                vec![]
            }
        );
        assert!(output.try_recv().map(delivered).is_err());
        assert_eq!(resets.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn review_common_deferral_captures_actual_evpn_before_dirty_churn() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let resets = count_reset_attempts(&mut manager);
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    let unicast = review_announce_unicast(&mut manager, 90);
    assert!(manager.dirty_peers.contains(&peer));
    assert_eq!(
        manager.evpn_recovery.proof_keys(handle).unwrap(),
        Some(vec![route.key()]),
        "another family's refused admission must capture EVPN before making its owner dirty"
    );
    manager.process_evpn_withdraw_chunk(route.peer, vec![route.key()]);
    assert!(manager.loc_rib.get_evpn(&route.key()).is_none());
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
    }
    manager.resync_dirty_peers_bounded();
    let mut withdrawn = Vec::new();
    let mut unicast_announced = Vec::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty());
        withdrawn.extend(update.evpn_withdraw);
        unicast_announced.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert_eq!(withdrawn, [route.key()]);
    assert_eq!(unicast_announced, [unicast.prefix]);
    assert_eq!(manager.evpn_admitted_count(peer), 0);
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

fn assert_review_dirty_mixed_resync_terminal(fault: u8) {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    assert!(manager.capture_shared_evpn_admitted(peer));
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    let unicast = review_announce_unicast(&mut manager, 91);
    assert!(manager.dirty_peers.contains(&peer));
    while output.try_recv().map(delivered).is_ok() {}
    manager.owe_eor(peer, (Afi::Ipv4, Safi::Unicast));
    manager.owe_eor(peer, EVPN);
    if fault == 0 {
        manager.group_ribs.get_mut(&gid).unwrap().evpn_table_stamp = 0;
    } else if fault == 1 {
        manager
            .group_ribs
            .get_mut(&gid)
            .unwrap()
            .evpn_inputs
            .clear();
    } else {
        manager.adj_rib_out_commit_stats.fail_evpn_feed_completion = true;
    }
    assert!(
        !manager.evpn_recovery_reset_pending(peer),
        "the fault control must not start behind a reset fence"
    );
    let enqueues = manager.adj_rib_out_commit_stats.successful_enqueues;
    manager.resync_dirty_peers_bounded();
    let updates = std::iter::from_fn(|| output.try_recv().map(delivered).ok()).collect::<Vec<_>>();
    assert!(
        updates.iter().any(|update| update
            .announce
            .iter()
            .any(|route| route.prefix == unicast.prefix)),
        "the actual mixed-family data transaction must admit"
    );
    assert!(manager.adj_rib_out_commit_stats.successful_enqueues > enqueues);
    if fault == 2 {
        assert!(
            !manager.adj_rib_out_commit_stats.fail_evpn_feed_completion,
            "the fault must reach the real post-admission coverage check"
        );
    }
    assert!(
        updates
            .iter()
            .all(|update| !update.end_of_rib.contains(&EVPN)),
        "dirty data admission cannot authorize EVPN EoR before current coverage"
    );
    assert!(manager.eor_pending(peer).contains(&EVPN));
    assert!(!manager.evpn_feed_is_current(peer));
    assert!(manager.dirty_peers.contains(&peer));
}

#[test]
fn review_dirty_mixed_resync_invalid_stamp_holds_evpn_terminal() {
    assert_review_dirty_mixed_resync_terminal(0);
}

#[test]
fn review_dirty_mixed_resync_missing_input_holds_evpn_terminal() {
    assert_review_dirty_mixed_resync_terminal(1);
}

#[test]
fn review_dirty_mixed_resync_postadmission_failure_holds_evpn_terminal() {
    assert_review_dirty_mixed_resync_terminal(2);
}

#[test]
fn review_mixed_family_marker_refusal_retries_every_ready_family_without_data() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(100));
    output.try_recv().map(delivered).unwrap();
    let unicast = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor(peer, unicast);
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    manager.settle_eor_now(peer);
    assert_eq!(manager.eor_pending(peer), HashSet::from([unicast, EVPN]));
    assert!(!manager.dirty_peers.contains(&peer));
    while output.try_recv().map(delivered).is_ok() {}
    assert!(manager.resync_tick_pending());
    manager.resync_dirty_peers_bounded();
    let mut markers = HashSet::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.announce.is_empty() && update.unicast_withdrawals().next().is_none());
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
        markers.extend(update.end_of_rib);
    }
    assert_eq!(
        markers,
        HashSet::from([unicast, EVPN]),
        "the EVPN receipt must not strand another ready family"
    );
    assert!(manager.eor_pending(peer).is_empty());
    assert!(!manager.has_evpn_feed_completion(peer));
    assert!(!manager.resync_tick_pending());
}

fn count_marker_work(manager: &mut RibManager, stage: &'static str) -> Arc<AtomicUsize> {
    let visits = Arc::new(AtomicUsize::new(0));
    manager.marker_retry_test_hook = Some(Arc::new({
        let visits = visits.clone();
        move |seam| {
            if seam == stage {
                visits.fetch_add(1, Ordering::SeqCst);
            }
        }
    }));
    visits
}

#[test]
fn review_inactive_marker_scheduler_visits_no_ordinary_peers() {
    let (mut manager, peer, gid, mut output) = fixture();
    manager.retire_evpn_recovery(peer);
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(false);
    let mut receivers = Vec::new();
    for suffix in 31..=62 {
        let (sender, mut receiver) = mpsc::channel(8);
        register(
            &mut manager,
            PeerId::from_addr(Ipv4Addr::new(192, 0, 2, suffix).into()),
            sender,
        );
        while receiver.try_recv().map(delivered).is_ok() {}
        receivers.push(receiver);
    }
    assert_eq!(receivers.len(), 32);
    assert_eq!(manager.live_sessions.len(), 33);
    assert!(manager.dirty_peers.is_empty());
    let visits = count_marker_work(&mut manager, "evpn_marker_candidate");
    for _ in 0..2 {
        assert!(!manager.resync_tick_pending());
        manager.retry_eor_markers_bounded();
    }
    assert_eq!(
        visits.load(Ordering::SeqCst),
        0,
        "inactive actor turns must not walk ordinary peers"
    );
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(true);
    assert!(manager.register_evpn_recovery(peer, false));
    admit_waiting_for_eor(&mut manager, peer, gid, &received(100));
    output.try_recv().map(delivered).unwrap();
    visits.store(0, Ordering::SeqCst);
    assert!(manager.resync_tick_pending());
    manager.retry_eor_markers_bounded();
    assert!(
        visits.load(Ordering::SeqCst) > 0,
        "the visit observer must see real active debt"
    );
    assert_eq!(output.try_recv().map(delivered).unwrap().end_of_rib, [EVPN]);
    visits.store(0, Ordering::SeqCst);
    assert!(!manager.resync_tick_pending());
    manager.retry_eor_markers_bounded();
    assert_eq!(
        visits.load(Ordering::SeqCst),
        0,
        "settled actor turns must return to the zero-scan path"
    );
}

/// A dirty resync that completes an owned EVPN feed sends the EVPN
/// End-of-RIB the session owes in its own operation, behind the feed. The
/// resync envelope cannot carry that marker (its coverage is only known
/// after admission), so the settle after the commit is what sends it;
/// without it the marker would wait for the feed ledger's tick retry.
#[test]
fn dirty_resync_sends_the_evpn_marker_behind_the_feed_it_completes() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_converged_owned(&mut manager, peer, gid, &mut output, &received(100));
    manager.owe_eor(peer, EVPN);
    assert!(!manager.evpn_feed_is_current(peer));
    manager.mark_outbound_dirty_inner(peer, false);
    manager.resync_dirty_peers_bounded();
    let sent: Vec<_> = std::iter::from_fn(|| output.try_recv().map(delivered).ok()).collect();
    assert_eq!(
        sent.last().map(|update| update.end_of_rib.as_slice()),
        Some([EVPN].as_slice()),
        "the marker closes the resync's own operation"
    );
    assert!(manager.eor_pending(peer).is_empty());
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.resync_tick_pending());
}

#[test]
fn review_ready_unicast_marker_does_not_wait_for_held_evpn() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(100));
    output.try_recv().map(delivered).unwrap();
    let unicast = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor(peer, unicast);
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    // The event that owes the unicast marker offers it; no tick is involved.
    manager.settle_eor_now(peer);
    assert!(!manager.resync_tick_pending());
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [unicast]);
    assert!(marker.announce.is_empty() && marker.evpn_announce.is_empty());
    assert!(marker.unicast_withdrawals().next().is_none() && marker.evpn_withdraw.is_empty());
    assert_eq!(manager.eor_pending(peer), HashSet::from([EVPN]));
    assert!(manager.evpn_feed_is_current(peer));
    assert_eq!(manager.evpn_feed_receipt_count, 1);
    assert!(!manager.resync_tick_pending());
    manager.end_rt_membership_hold(peer);
    manager.resync_dirty_peers_bounded();
    assert_eq!(output.try_recv().map(delivered).unwrap().end_of_rib, [EVPN]);
    assert_eq!(manager.evpn_feed_receipt_count, 0);
    assert!(output.try_recv().map(delivered).is_err());
}

/// The EVPN End-of-RIB a current complete feed still owes is that feed's
/// own tick retry, not a release that missed its marker: it passes the
/// check after an actor turn, leaves on the next tick, and the fallback
/// does not report it.
#[test]
fn feed_owed_evpn_marker_passes_the_checks_and_leaves_on_the_tick_unreported() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(100));
    output.try_recv().map(delivered).unwrap();
    assert!(manager.evpn_feed_is_current(peer));
    assert_eq!(manager.eor_pending(peer), HashSet::from([EVPN]));
    assert!(manager.eor_holds(peer, EVPN).is_empty());
    manager.handle_update(RibUpdate::RetireEorGraceInterface {
        interface: "unused0".into(),
    });
    assert!(output.try_recv().map(delivered).is_err());
    manager.resync_dirty_peers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert_eq!(manager.eor.unsettled_tick_finds, 0);
    assert!(manager.eor_pending(peer).is_empty());
}

/// The two ways a refused marker of an ORF-gated family is offered again
/// keep their own rule: the resync tick waits for the RFC 5291 §6 gate,
/// and a release does not (the family's honest-empty marker is immediate
/// for a peer that never refreshes).
#[test]
fn refused_marker_of_an_orf_gated_family_waits_on_the_tick_but_not_on_a_release() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(100));
    output.try_recv().map(delivered).unwrap();
    let unicast = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor(peer, unicast);
    manager
        .peer_orf_pending
        .entry(peer)
        .or_default()
        .insert(unicast);
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    manager.settle_eor_now(peer);
    assert!(!manager.dirty_peers.contains(&peer));
    while output.try_recv().is_ok() {}

    manager.resync_dirty_peers_bounded();
    assert!(output.try_recv().is_err(), "the tick waits for the gate");
    assert_eq!(manager.eor_pending(peer), HashSet::from([unicast, EVPN]));

    manager.settle_eor_now(peer);
    assert_eq!(
        output.try_recv().map(delivered).unwrap().end_of_rib,
        [unicast]
    );
    assert_eq!(manager.eor_pending(peer), HashSet::from([EVPN]));
}

#[test]
fn review_refused_unicast_marker_preserves_held_evpn_coverage() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = review_announce_unicast(&mut manager, 94);
    while output.try_recv().is_ok() {}
    admit_waiting_for_eor(&mut manager, peer, gid, &received(100));
    output.try_recv().map(delivered).unwrap();
    let unicast = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor(peer, unicast);
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    let resets = count_reset_attempts(&mut manager);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let sender = manager.outbound_peers[&peer].clone();
    let mut queued = 0;
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {
        queued += 1;
    }
    assert!(queued > 0);
    assert!(matches!(
        sender.try_send(OutboundRouteUpdate::default()),
        Err(mpsc::error::TrySendError::Full(_))
    ));

    manager.settle_eor_now(peer);
    assert!(manager.evpn_feed_is_current(peer));
    assert_eq!(manager.eor_pending(peer), HashSet::from([unicast, EVPN]));
    assert_eq!(manager.evpn_feed_receipt_count, 1);
    assert_eq!(manager.evpn_admitted_count(peer), 1);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    for _ in 0..queued {
        output.try_recv().map(delivered).unwrap();
    }
    assert!(output.try_recv().map(delivered).is_err());

    // The writer drained, but its initial unicast EoR has yet to be retried.
    assert!(!manager.owes(peer, unicast));
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: unicast.0,
        safi: unicast.1,
        queued: Arc::default(),
    });
    assert_eq!(
        output
            .try_recv()
            .map(|u| (u.announce.len(), u.end_of_rib, u.refresh_markers)),
        Err(mpsc::error::TryRecvError::Empty),
        "a clean receiver's initial EoR must precede the refresh"
    );
    assert!(manager.pending_refresh[&peer].contains(&unicast));
    manager.resync_dirty_peers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [unicast]);
    assert!(marker.announce.is_empty() && marker.unicast_withdrawals().next().is_none());
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    let answer = output.try_recv().map(delivered).unwrap();
    assert_eq!(answer.announce.len(), 1);
    assert_eq!(answer.announce[0].prefix, route.prefix);
    assert_eq!(answer.end_of_rib, [unicast]);
    assert_eq!(
        answer.refresh_markers,
        [
            (unicast.0, unicast.1, RouteRefreshSubtype::BoRR),
            (unicast.0, unicast.1, RouteRefreshSubtype::EoRR),
        ]
    );
    assert!(!manager.pending_refresh.contains_key(&peer));
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(manager.eor_pending(peer), HashSet::from([EVPN]));
    assert!(manager.evpn_feed_is_current(peer));
    assert!(!manager.resync_tick_pending());

    let handle = manager.evpn_recovery_handle(peer).unwrap();
    manager.end_rt_membership_hold(peer);
    manager.resync_dirty_peers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert!(marker.announce.is_empty() && marker.unicast_withdrawals().next().is_none());
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    assert!(output.try_recv().map(delivered).is_err());
    assert!(manager.eor_pending(peer).is_empty());
    assert_eq!(manager.evpn_feed_receipt_count, 0);
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    assert!(!manager.resync_tick_pending());
}

#[test]
fn review_held_unicast_marker_outlives_retired_evpn_proof_without_route_replay() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(100));
    output.try_recv().map(delivered).unwrap();
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let unicast = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor_behind_orf_table(peer, unicast);
    manager.resync_dirty_peers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert!(marker.announce.is_empty() && marker.evpn_announce.is_empty());
    assert!(marker.unicast_withdrawals().next().is_none() && marker.evpn_withdraw.is_empty());
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert_eq!(manager.evpn_feed_receipt_count, 0);
    assert!(!manager.has_evpn_feed_completion(peer));
    assert_eq!(manager.eor_behind_orf_table(peer), HashSet::from([unicast]));
    assert!(!manager.resync_tick_pending());
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    // The release of the hold sends the marker; no tick is involved.
    manager.release_eor_orf_table(peer, [unicast], EorTrigger::Release);
    assert!(!manager.resync_tick_pending());
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [unicast]);
    assert!(marker.announce.is_empty() && marker.evpn_announce.is_empty());
    assert!(marker.unicast_withdrawals().next().is_none() && marker.evpn_withdraw.is_empty());
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(manager.eor_pending(peer).is_empty());
    assert!(!manager.resync_tick_pending());
    assert!(output.try_recv().map(delivered).is_err());
}

#[test]
fn review_receipt_count_tracks_replacement_retirement_and_teardown() {
    fn assert_count(manager: &RibManager) {
        let actual = manager
            .live_sessions
            .values()
            .flatten()
            .filter(|record| record.evpn_feed_completion.is_some())
            .count();
        assert_eq!(manager.evpn_feed_receipt_count, actual);
    }
    let (mut manager, peer, gid, mut output) = fixture();
    let keeper = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 31).into());
    let (keeper_sender, mut keeper_output) = mpsc::channel(8);
    register(&mut manager, keeper, keeper_sender);
    while keeper_output.try_recv().map(delivered).is_ok() {}
    admit_waiting_for_eor(&mut manager, peer, gid, &received(100));
    output.try_recv().map(delivered).unwrap();
    assert_count(&manager);
    assert_eq!(manager.evpn_feed_receipt_count, 1);
    let (sender, mut replacement) = mpsc::channel(8);
    register(&mut manager, peer, sender);
    while replacement.try_recv().map(delivered).is_ok() {}
    assert_count(&manager);
    assert_eq!(manager.evpn_feed_receipt_count, 0);
    manager.retire_evpn_recovery(peer);
    assert_count(&manager);
    assert_eq!(manager.evpn_feed_receipt_count, 0);
    assert!(manager.register_evpn_recovery(peer, false));
    let destination = manager.evpn_grouped_member_of(peer).unwrap();
    assert!(manager.capture_shared_evpn_admitted(peer));
    assert!(
        manager
            .prepare_complete_evpn_feed(peer, destination, None, true)
            .is_some()
    );
    assert_count(&manager);
    assert_eq!(manager.evpn_feed_receipt_count, 1);
    manager.peer_down_teardown(peer);
    assert_count(&manager);
    assert_eq!(manager.evpn_feed_receipt_count, 0);
}

fn evpn_marker_receivers() -> (
    RibManager,
    usize,
    Vec<(PeerId, mpsc::Receiver<OutboundRouteUpdate>)>,
) {
    let (mut manager, original, gid, output) = fixture();
    let mut outputs = vec![(original, output)];
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(false);
    for host in 40..56 {
        let peer = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, host).into());
        let (tx, mut rx) = mpsc::channel(8);
        register(&mut manager, peer, tx);
        while rx.try_recv().map(delivered).is_ok() {}
        assert_eq!(manager.grouped_member_of(peer), Some(gid));
        outputs.push((peer, rx));
    }
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(true);
    for (peer, _) in &outputs {
        assert!(manager.register_evpn_recovery(*peer, false));
    }
    (manager, gid, outputs)
}

#[test]
fn evpn_release_hands_a_live_operation_to_dirty_recovery_once() {
    let (mut manager, peer, gid, mut output) = fixture();
    stage(&mut manager, gid, &received(100));
    manager.owe_eor(peer, EVPN);
    let operation = manager.begin_outbound_operation(peer, 1).unwrap();
    for _ in 0..2 {
        manager.finish_selection_marker_peer(EVPN, peer, false, true);
        assert!(manager.dirty_peers.contains(&peer));
        assert!(manager.eor.owes(peer, EVPN));
        assert!(output.try_recv().is_err());
    }
    super::assert_paced_fallbacks(
        &manager.metrics,
        &[("release_fanout", "outbound_credit", 1.0)],
    );
    assert_eq!(
        super::counter_metric_value(
            &manager.metrics,
            "bgp_outbound_commit_refusals_total",
            &[("peer", &peer.label()), ("reason", "outbound_credit")]
        ),
        1.0
    );
    assert_eq!(
        super::counter_metric_value(
            &manager.metrics,
            "bgp_rib_outbound_owing_fallback_total",
            &[]
        ),
        0.0
    );
    drop(operation);
}

#[test]
fn selection_release_wakes_a_receipt_only_evpn_end_of_refresh() {
    const LIMIT: usize = crate::manager::RESYNC_PEERS_PER_TICK;
    let (manager, gid, mut outputs) = evpn_marker_receivers();
    let route = received(100);
    let source = route.peer;
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: source.into(),
            families: vec![EVPN],
        }],
    });
    assert!(outputs.len() > LIMIT);
    for (peer, output) in &mut outputs {
        admit_waiting_for_marker(&mut manager, *peer, gid, &route, true);
        let data = output.try_recv().map(delivered).unwrap();
        assert_eq!(data.evpn_announce[0].key(), route.key());
    }
    let metrics = manager.metrics.clone();
    let wait = manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .classify_session(source, 12, false, &HashSet::from([EVPN]), &metrics);
    assert_eq!(wait, []);
    assert!(manager.selection_convergence_held(EVPN));
    let visits = count_marker_work(&mut manager, "evpn_marker_candidate");
    for _ in 0..outputs.len() {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.retry_eor_markers_bounded();
        assert!(visits.swap(0, Ordering::SeqCst) <= LIMIT);
    }
    assert!(!manager.resync_tick_pending());
    manager.retry_eor_markers_bounded();
    assert_eq!(visits.swap(0, Ordering::SeqCst), 0);
    for (peer, output) in &mut outputs {
        assert!(output.try_recv().is_err());
        assert!(manager.eor_pending(*peer).is_empty());
        assert_eq!(manager.evpn_feed_owed_markers(*peer), (false, true));
    }

    let eligibility = count_marker_work(&mut manager, "evpn_marker_eligibility");
    manager.refresh_eor_retry(outputs[0].0);
    assert_eq!(eligibility.swap(0, Ordering::SeqCst), 1);
    let release = manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .end_of_rib(source, 12, EVPN, &metrics)
        .unwrap();
    manager.apply_selection_deferral_transitions([release], "waiter supplied EVPN EoR");
    assert!(!manager.selection_convergence_held(EVPN));
    assert!(manager.resync_tick_pending());
    assert_eq!(
        eligibility.swap(0, Ordering::SeqCst),
        0,
        "release and timer arming must not reclassify every waiter"
    );
    let visits = count_marker_work(&mut manager, "evpn_marker_candidate");
    let mut total_visits = 0;
    let mut ticks = 0;
    for _ in 0..outputs.len() * 2 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.retry_eor_markers_bounded();
        let examined = visits.swap(0, Ordering::SeqCst);
        assert!(
            (1..=LIMIT).contains(&examined),
            "examined {examined} candidates"
        );
        total_visits += examined;
        ticks += 1;
    }
    assert!(ticks > 1);
    assert!((outputs.len()..=2 * outputs.len()).contains(&total_visits));
    assert!(!manager.resync_tick_pending());
    for (peer, output) in &mut outputs {
        let marker = output.try_recv().map(delivered).unwrap();
        assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
        assert_eq!(marker.end_of_rib, []);
        assert_eq!(
            marker.refresh_markers,
            [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
        );
        assert!(output.try_recv().is_err());
        assert!(manager.eor_pending(*peer).is_empty());
        assert!(!manager.has_evpn_feed_completion(*peer));
    }
}

#[test]
fn released_evpn_receipt_survives_other_family_debt_until_its_first_offer() {
    for resync_due in [false, true] {
        let (manager, peer, gid, mut output) = fixture();
        let route = received(100);
        let mut manager = stage_evpn_until_refresh(manager, route.peer);
        admit_waiting_for_marker(&mut manager, peer, gid, &route, true);
        let data = output.try_recv().map(delivered).unwrap();
        assert_eq!(data.evpn_announce[0].key(), route.key());
        release_staged_evpn(&mut manager, route.peer);

        // This unrelated family's table still waits for its first refresh.
        let v4 = (Afi::Ipv4, Safi::Unicast);
        manager.owe_eor_behind_orf_table(peer, v4);
        assert!(
            manager.marker_release_pending(),
            "lost the EVPN release wake"
        );
        let sender = manager.outbound_peers[&peer].clone();
        while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
        let visits = count_marker_work(&mut manager, "evpn_marker_candidate");
        if resync_due {
            manager.retry_eor_markers_bounded();
        } else {
            manager.service_marker_release_backlog(crate::manager::RESYNC_PEERS_PER_TICK);
        }
        assert_eq!(visits.load(Ordering::SeqCst), 1, "one refused offer");
        assert!(!manager.marker_release_pending());
        assert!(manager.marker_retry_pending());
        while let Ok(update) = output.try_recv().map(delivered) {
            assert!(update.end_of_rib.is_empty() && update.refresh_markers.is_empty());
        }

        manager.service_marker_release_backlog(crate::manager::RESYNC_PEERS_PER_TICK);
        assert!(
            output.try_recv().is_err(),
            "release tick retried the refusal"
        );
        manager.retry_eor_markers_bounded();
        let marker = output.try_recv().map(delivered).unwrap();
        assert_eq!(
            marker.refresh_markers,
            [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
        );
        assert_eq!(marker.end_of_rib, []);
        assert!(output.try_recv().is_err());
        assert!(manager.eor.behind_orf_table(peer, v4));
        assert!(!manager.resync_tick_pending());
    }
}

fn assert_review2_selection_release(nonempty: bool, staged: bool) {
    use crate::manager::selection_deferral::SelectionDeferralTransition;
    let (manager, peer, gid, mut output) = fixture();
    let route = received(100);
    let survivor = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 99).into());
    let mut waiters = vec![crate::SelectionDeferralWaiterConfig {
        peer: route.peer.into(),
        families: vec![EVPN],
    }];
    if staged {
        waiters.push(crate::SelectionDeferralWaiterConfig {
            peer: survivor.into(),
            families: vec![EVPN],
        });
    }
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters,
    });
    let gr = HashSet::from([EVPN]);
    let metrics = manager.metrics.clone();
    let selection = manager.selection_deferral.as_mut().unwrap();
    assert_eq!(
        selection.classify_session(route.peer, 12, false, &gr, &metrics),
        [] as [SelectionDeferralTransition; 0]
    );
    if staged {
        assert_eq!(
            selection.await_collision_failback_refresh(survivor, 11, false, &gr, true, &metrics),
            Some(vec![])
        );
    }
    assert!(manager.capture_private_evpn_admitted(peer));
    manager.send_initial_table(peer);
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(!update.end_of_rib.contains(&EVPN));
        assert!(update.evpn_announce.is_empty());
    }
    let resets = count_reset_attempts(&mut manager);
    if nonempty {
        manager
            .ribs
            .entry(route.peer)
            .or_insert_with(|| AdjRibIn::new(route.peer));
        manager.process_evpn_announce_chunk(route.peer, vec![route.clone()]);
        assert!(manager.loc_rib.get_evpn(&route.key()).is_none());
    }
    let transition = manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .end_of_rib(route.peer, 12, EVPN, &metrics)
        .unwrap();
    assert_eq!(
        matches!(transition, SelectionDeferralTransition::Stage { .. }),
        staged
    );
    manager.apply_selection_deferral_transitions(
        [transition],
        "test EVPN completion stage or release",
    );
    let mut announces = Vec::new();
    let mut eors = 0;
    while let Ok(update) = output.try_recv().map(delivered) {
        announces.extend(update.evpn_announce.iter().map(EvpnRibRoute::key));
        eors += usize::from(update.end_of_rib.contains(&EVPN));
        assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
    }
    if staged {
        assert_eq!(eors, 0);
        assert!(manager.eor_withheld(peer, EVPN));
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert!(selection.begin_route_refresh(survivor, 11, EVPN).is_none());
        let release = selection
            .end_route_refresh(survivor, 11, EVPN, &metrics)
            .unwrap();
        assert!(matches!(
            release,
            SelectionDeferralTransition::Release {
                already_staged: true,
                ..
            }
        ));
        manager
            .apply_selection_deferral_transitions([release], "test EVPN staged refresh completion");
        while let Ok(update) = output.try_recv().map(delivered) {
            announces.extend(update.evpn_announce.iter().map(EvpnRibRoute::key));
            eors += usize::from(update.end_of_rib.contains(&EVPN));
            assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
        }
    }
    assert_eq!(announces, if nonempty { vec![route.key()] } else { vec![] });
    assert_eq!(
        eors, 1,
        "selection release owes one covered terminal even for an empty inventory"
    );
    assert!(!manager.eor_pending(peer).contains(&EVPN));
    assert!(!manager.has_evpn_feed_completion(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(manager.evpn_grouped_member_of(peer), Some(gid));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn review2_selection_release_covers_empty_owned_inventory() {
    assert_review2_selection_release(false, false);
}

#[test]
fn review2_selection_release_covers_nonempty_owned_inventory() {
    assert_review2_selection_release(true, false);
}

#[test]
fn review2_selection_stage_then_release_keeps_terminal_without_reannouncement() {
    assert_review2_selection_release(true, true);
}

fn assert_review2_direct_family_refusal(family: u8) {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    let source = Ipv4Addr::new(192, 0, 2, 10);
    register_test_peer(&mut manager, peer_v4(source), 0);
    let extra = if family == 0 {
        (Afi::Ipv4, Safi::FlowSpec)
    } else {
        (Afi::BgpLs, Safi::BgpLs)
    };
    manager
        .peer_sendable_families
        .get_mut(&peer)
        .unwrap()
        .push(extra);
    let fill = if family < 2 {
        let fill = FillChannelOnSnapshot::install(&mut manager, peer);
        fill.arm();
        Some(fill)
    } else {
        // Group-owned VPN still takes the full-channel refusal path.
        let sender = manager.outbound_peers[&peer].clone();
        while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
        None
    };
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let resets = count_reset_attempts(&mut manager);
    if family == 0 {
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![make_flowspec_route(source)],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while manager.process_next_route_chunk() {}
    } else if family == 1 {
        manager.handle_update(RibUpdate::BgpLsRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![make_bgpls_route(source, 42, 100)],
            withdrawn: vec![],
        });
    } else {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: vec![make_vpn_rib_route(source, 42, 100, 100)],
            withdrawn: vec![],
        });
    }
    if let Some(fill) = &fill {
        fill.assert_full();
    }
    assert!(
        manager.dirty_peers.contains(&peer),
        "the actual direct family send must refuse"
    );
    assert_eq!(
        manager.evpn_recovery.proof_keys(handle).unwrap(),
        Some(vec![route.key()]),
        "direct refusal must retain actual EVPN OLD before another change"
    );
    manager.process_evpn_withdraw_chunk(route.peer, vec![route.key()]);
    if let Some(fill) = &fill {
        fill.release();
    }
    while output.try_recv().map(delivered).is_ok() {}
    manager.resync_dirty_peers_bounded();
    let mut family_announces = 0;
    let mut withdrawals = Vec::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        family_announces += match family {
            0 => update.flowspec_announce.len(),
            1 => update.bgpls_announce.len(),
            _ => update.vpn_announce.len(),
        };
        assert!(update.evpn_announce.is_empty());
        withdrawals.extend(update.evpn_withdraw);
    }
    assert_eq!(family_announces, 1);
    assert_eq!(withdrawals, [route.key()]);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.evpn_recovery.is_dormant(handle));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn review2_direct_flowspec_refusal_preserves_evpn_recovery() {
    assert_review2_direct_family_refusal(0);
}

#[test]
fn review2_direct_bgpls_refusal_preserves_evpn_recovery() {
    assert_review2_direct_family_refusal(1);
}

#[test]
fn review2_direct_grouped_vpn_refusal_preserves_evpn_recovery() {
    assert_review2_direct_family_refusal(2);
}

#[test]
fn review2_conditional_attachment_removal_preserves_complete_sparse_handoff() {
    let (mut manager, peer, gid, mut output) = fixture();
    let keeper = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 31).into());
    let (keeper_sender, mut keeper_output) = mpsc::channel(8);
    register(&mut manager, keeper, keeper_sender);
    while keeper_output.try_recv().map(delivered).is_ok() {}
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    while keeper_output.try_recv().map(delivered).is_ok() {}
    let definition = crate::ConditionalAdvertisement {
        name: Arc::from("conditional"),
        advertise_policy: rustbgpd_policy::PolicyChain::default(),
        advertise_if: crate::ConditionalAdvertiseIf::Absent,
        condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(Prefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 254), 32),
        ))],
        condition_policy: None,
        settle_time: Duration::ZERO,
        retiring: false,
    };
    let _ = manager.handle_install_conditional_advertisements(
        crate::ConditionalAdvertisementSet {
            definitions: vec![definition.clone()],
            attachments: [(peer.addr().into(), vec![Arc::from("conditional")])]
                .into_iter()
                .collect(),
        },
        &[],
    );
    assert!(manager.evpn_grouped_member_of(peer).is_none());
    assert!(manager.adj_ribs_out[&peer].get_evpn(&route.key()).is_some());
    while output.try_recv().map(delivered).is_ok() {}
    let resets = count_reset_attempts(&mut manager);
    let _ = manager.handle_install_conditional_advertisements(
        crate::ConditionalAdvertisementSet {
            definitions: vec![definition],
            attachments: std::collections::BTreeMap::new(),
        },
        &[],
    );
    assert_eq!(manager.evpn_grouped_member_of(peer), Some(gid));
    assert!(
        !manager.dirty_peers.contains(&peer),
        "the prepared complete no-op must survive regroup dirty bookkeeping"
    );
    manager.resync_dirty_peers_bounded();
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
    }
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn review2_implicit_capture_does_not_trust_dirty_or_incomplete_old() {
    for incomplete in [false, true] {
        let (mut manager, peer, gid, mut output) = fixture();
        admit_converged_owned(&mut manager, peer, gid, &mut output, &received(100));
        let handle = manager.evpn_recovery_handle(peer).unwrap();
        if incomplete {
            assert!(
                manager
                    .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
                    .is_some()
            );
            assert!(manager.has_evpn_feed_completion(peer));
        } else {
            // An already-dirty caller has no right to reinterpret current
            // desired values as OLD, even when an old handle is dormant.
            manager.dirty_peers.insert(peer);
        }
        assert!(manager.evpn_recovery.is_dormant(handle));
        assert!(manager.mark_outbound_dirty_inner(peer, false));
        assert_eq!(manager.evpn_recovery.proof_keys(handle).unwrap(), None);
        assert!(manager.evpn_recovery.is_dormant(handle));
    }
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    assert!(manager.capture_shared_evpn_admitted(peer));
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    assert!(
        manager
            .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
            .is_some()
    );
    assert!(manager.mark_outbound_dirty_inner(peer, false));
    assert_eq!(
        manager.evpn_recovery.proof_keys(handle).unwrap(),
        Some(vec![route.key()])
    );
    assert!(!manager.evpn_recovery_reset_pending(peer));
}

#[test]
fn review2_implicit_capture_allocation_refusal_returns_without_recursion() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_converged_owned(&mut manager, peer, gid, &mut output, &received(100));
    let resets = count_reset_attempts(&mut manager);
    // Optional sharing can fall back successfully. Refuse that optional
    // allocation and the following required authoritative flat reservation.
    manager
        .evpn_recovery
        .fail_allocation_after_for_test(Some(0));
    manager.evpn_recovery.fail_next_allocation_for_test();
    assert!(manager.mark_outbound_dirty_inner(peer, false));
    assert!(manager.dirty_peers.contains(&peer));
    assert!(manager.evpn_recovery_reset_pending(peer));
    assert!(resets.load(Ordering::SeqCst) > 0);
    assert!(output.try_recv().map(delivered).is_err());
}

fn assert_review2_selection_resync_terminal(private: bool) {
    let (mut manager, peer, gid, mut output) = fixture();
    assert!(manager.capture_private_evpn_admitted(peer));
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    manager.send_initial_table(peer);
    assert!(manager.evpn_feed_is_current(peer));
    assert!(manager.eor_pending(peer).contains(&EVPN));
    while output.try_recv().map(delivered).is_ok() {}
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    if private {
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 7,
            slow: true,
        });
        assert!(manager.has_private_evpn_handoff(peer));
        assert!(manager.evpn_grouped_member_of(peer).is_none());
    } else {
        review_announce_unicast(&mut manager, 93);
        assert_eq!(manager.evpn_grouped_member_of(peer), Some(gid));
    }
    assert!(manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_feed_is_current(peer));
    while output.try_recv().map(delivered).is_ok() {}
    let source = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 99).into());
    manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: source.into(),
            families: vec![EVPN],
        }],
    });
    manager.end_rt_membership_hold(peer);
    let metrics = manager.metrics.clone();
    let selection = manager.selection_deferral.as_mut().unwrap();
    assert_eq!(
        selection.classify_session(source, 12, false, &HashSet::from([EVPN]), &metrics),
        [] as [crate::manager::selection_deferral::SelectionDeferralTransition; 0]
    );
    let release = selection.end_of_rib(source, 12, EVPN, &metrics).unwrap();
    let resets = count_reset_attempts(&mut manager);
    manager.apply_selection_deferral_transitions([release], "test EVPN dirty completion");
    let mut eors = 0;
    while let Ok(update) = output.try_recv().map(delivered) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
        eors += usize::from(update.end_of_rib.contains(&EVPN));
    }
    assert_eq!(
        eors, 1,
        "the resync's admitted terminal cannot be reinserted"
    );
    assert!(
        !manager.eor_pending(peer).contains(&EVPN),
        "completed selection must not recreate terminal debt"
    );
    assert!(!manager.has_evpn_feed_completion(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

#[test]
fn review2_private_selection_resync_does_not_duplicate_its_terminal() {
    assert_review2_selection_resync_terminal(true);
}

#[test]
fn review2_dirty_owned_selection_resync_does_not_recreate_its_terminal_debt() {
    assert_review2_selection_resync_terminal(false);
}

/// Readiness checkpoints of one incremental update to a group whose member
/// holds `untouched + 1` admitted routes in a complete, current feed with an
/// End-of-RIB still owed: a one-route attribute change, or the withdrawal of
/// the first and the last route in key order. The churn renews the feed from
/// its delta alone.
fn owned_debt_churn_checkpoints(untouched: u32, withdraw_ends: bool) -> usize {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    let mut routes = vec![route.clone()];
    for tag in 0..untouched {
        let mut other = received(300);
        if let EvpnRoute::Imet(ref mut imet) = other.route {
            imet.ethernet_tag = EthernetTagId(tag + 2);
        } else {
            panic!("IMET fixture");
        }
        routes.push(other);
    }
    manager.ribs.insert(route.peer, AdjRibIn::new(route.peer));
    manager.process_evpn_announce_chunk(route.peer, routes.clone());
    assert_eq!(
        output
            .try_recv()
            .map(delivered)
            .unwrap()
            .evpn_announce
            .len(),
        routes.len()
    );
    assert!(manager.capture_shared_evpn_admitted(peer));
    let mut feed = manager
        .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
        .unwrap();
    assert!(feed.announce.is_empty() && feed.withdraw.is_empty());
    manager.owe_eor(peer, EVPN);
    feed.seal.required_markers = RibManager::evpn_admitted_marker_bits(&[EVPN], &[]);
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    assert!(output.try_recv().map(delivered).is_err());
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    let rib = manager
        .ribs
        .entry(route.peer)
        .or_insert_with(|| AdjRibIn::new(route.peer));
    for route in &routes {
        rib.insert_evpn(route.clone());
    }
    let resets = count_reset_attempts(&mut manager);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let changed = received(200);
    let mut ends: Vec<_> = routes.iter().map(EvpnRibRoute::key).collect();
    ends.sort_unstable();
    let ends = vec![ends[0], ends[ends.len() - 1]];
    let work = super::work_scaling::checkpoints_in(|| {
        if withdraw_ends {
            manager.process_evpn_withdraw_chunk(route.peer, ends.clone());
        } else {
            manager.process_evpn_announce_chunk(changed.peer, vec![changed.clone()]);
        }
    });
    let update = output.try_recv().map(delivered).unwrap();
    if withdraw_ends {
        let mut withdrawn = update.evpn_withdraw.clone();
        withdrawn.sort_unstable();
        assert_eq!(withdrawn, ends);
        assert!(update.evpn_announce.is_empty());
    } else {
        assert_eq!(update.evpn_announce.len(), 1);
        assert_eq!(update.evpn_announce[0].key(), changed.key());
        assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
    }
    assert!(!update.end_of_rib.contains(&EVPN));
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(
        manager.evpn_admitted_count(peer),
        routes.len() - if withdraw_ends { 2 } else { 0 }
    );
    assert!(manager.evpn_feed_is_current(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    // The renewed feed still settles on its owed marker.
    manager.end_rt_membership_hold(peer);
    manager.retry_eor_markers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert!(marker.evpn_announce.is_empty() && marker.end_of_rib == vec![EVPN]);
    assert!(
        manager
            .evpn_recovery
            .is_dormant(manager.evpn_recovery_handle(peer).unwrap())
    );
    work["checkpoints"]
}

/// Churn while a complete feed owes its End-of-RIB costs the delta, not the
/// member's inventory: across a 16x larger table the work stays within 2x,
/// for a change and for withdrawals at both ends of the admitted key order.
/// Re-walking the projections (about five visits per route) grows ~12x.
#[test]
fn owned_debt_churn_work_scales_with_the_delta_not_the_inventory() {
    for withdraw_ends in [false, true] {
        let small = owned_debt_churn_checkpoints(64, withdraw_ends);
        let large = owned_debt_churn_checkpoints(1024, withdraw_ends);
        assert!(
            large <= small * 2,
            "churn under terminal debt (withdraw_ends={withdraw_ends}) took {small} \
             checkpoints at 65 routes and {large} at 1025"
        );
    }
}

/// A member with a complete feed current at the group's stamp and an End-of-RIB
/// owed, before any further staging.
fn current_feed_owing_eor() -> (
    RibManager,
    PeerId,
    usize,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    manager.ribs.insert(route.peer, AdjRibIn::new(route.peer));
    manager.process_evpn_announce_chunk(route.peer, vec![route]);
    output.try_recv().map(delivered).unwrap();
    assert!(manager.capture_shared_evpn_admitted(peer));
    let mut feed = manager
        .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
        .unwrap();
    manager.owe_eor(peer, EVPN);
    feed.seal.required_markers = RibManager::evpn_admitted_marker_bits(&[EVPN], &[]);
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    assert!(manager.evpn_feed_is_current(peer));
    (manager, peer, gid, output)
}

fn imet_with_tag(tag: u32) -> EvpnRibRoute {
    let mut route = received(300);
    if let EvpnRoute::Imet(ref mut imet) = route.route {
        imet.ethernet_tag = EthernetTagId(tag);
    } else {
        panic!("IMET fixture");
    }
    route
}

/// The staged keys of one staging, as the distribution root shares them.
fn staged_keys(
    staged: &crate::manager::update_groups::EvpnGroupStageOutput,
) -> std::sync::Arc<[rustbgpd_wire::EvpnRouteKey]> {
    staged.deltas.iter().map(|delta| delta.key).collect()
}

/// A sparse renewal is verified on its delta keys: renewing over a staged
/// key the member never admitted fails, invalidating the feed instead of
/// marking it complete.
#[test]
fn sparse_renewal_without_the_delta_admission_fails_verification() {
    let (mut manager, peer, gid, _output) = current_feed_owing_eor();
    let stamp_before = manager.group_ribs[&gid].evpn_table_stamp;
    let staged = stage(&mut manager, gid, &imet_with_tag(9));
    let stamp_after = manager.group_ribs[&gid].evpn_table_stamp;
    let seal = manager
        .sparse_evpn_feed_seal(
            peer,
            gid,
            (stamp_before, stamp_after),
            &staged_keys(&staged),
        )
        .expect("current before staging");
    assert!(!manager.complete_evpn_feed_admitted(peer, seal, 0));
    assert!(!manager.evpn_feed_is_current(peer));
}

/// Only the staging that moved a current feed's stamp may renew it: a
/// second, unadmitted staging in between needs the full producer, whichever
/// stamps the caller names.
#[test]
fn sparse_renewal_requires_the_feed_current_at_the_pre_stage_stamp() {
    let (mut manager, peer, gid, _output) = current_feed_owing_eor();
    let stamp_before = manager.group_ribs[&gid].evpn_table_stamp;
    let first = stage(&mut manager, gid, &imet_with_tag(9));
    let after_first = manager.group_ribs[&gid].evpn_table_stamp;
    let second = stage(&mut manager, gid, &imet_with_tag(10));
    let after_second = manager.group_ribs[&gid].evpn_table_stamp;
    assert!(
        manager
            .sparse_evpn_feed_seal(
                peer,
                gid,
                (after_first, after_second),
                &staged_keys(&second)
            )
            .is_none(),
        "the feed was never current at the first staging's stamp"
    );
    assert!(
        manager
            .sparse_evpn_feed_seal(peer, gid, (stamp_before, after_first), &staged_keys(&first))
            .is_none(),
        "the group moved past the first staging"
    );
}

/// A member's exact-export rejection of a row the group still stages
/// survives the source's withdrawal while the Loc-RIB keeps the row (as an
/// armed selection deferral does), so a later sparse renewal still sees the
/// row as rejected and never claims it was sent.
#[test]
fn exact_rejection_outlives_its_source_while_the_loc_rib_keeps_the_row() {
    let (mut manager, peer, gid, mut output) = fixture();
    let rejected = imet_with_tag(1);
    let kept = imet_with_tag(2);
    let encoder = MockExactExportEncoder::accepting(10);
    encoder.set_profile(11, [crate::update::ExactExportKey::Evpn(rejected.key())]);
    manager.peer_export_encoders.insert(peer, encoder);
    manager
        .ribs
        .insert(rejected.peer, AdjRibIn::new(rejected.peer));
    manager.process_evpn_announce_chunk(rejected.peer, vec![rejected.clone(), kept.clone()]);
    while output.try_recv().map(delivered).is_ok() {}
    let overlay = |manager: &RibManager| {
        manager
            .peer_unexportable
            .get(&peer)
            .is_some_and(|keys| keys.contains(&crate::update::ExactExportKey::Evpn(rejected.key())))
    };
    assert!(overlay(&manager));
    assert!(manager.capture_shared_evpn_admitted(peer));
    let mut feed = manager
        .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
        .unwrap();
    manager.owe_eor(peer, EVPN);
    feed.seal.required_markers = RibManager::evpn_admitted_marker_bits(&[EVPN], &[]);
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_announce: feed.announce.into(),
                    evpn_withdraw: feed.withdraw,
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    while output.try_recv().map(delivered).is_ok() {}
    let resets = count_reset_attempts(&mut manager);
    // The Loc-RIB still holds the row while its only source withdraws it;
    // the distribution window then retires withdrawn identities.
    assert!(
        manager
            .ribs
            .get_mut(&rejected.peer)
            .unwrap()
            .withdraw_evpn(&rejected.key())
    );
    manager.retire_exact_export_rejections([crate::update::ExactExportKey::Evpn(rejected.key())]);
    assert!(overlay(&manager), "the staged row is still rejected");
    manager
        .ribs
        .get_mut(&rejected.peer)
        .unwrap()
        .insert_evpn(rejected.clone());
    let mut changed = kept.clone();
    changed.attributes = received(200).attributes;
    manager.process_evpn_announce_chunk(changed.peer, vec![changed]);
    while output.try_recv().map(delivered).is_ok() {}
    assert!(manager.evpn_feed_is_current(peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    assert_eq!(manager.evpn_admitted_count(peer), 1);
    // The renewed feed's view is exactly what the member was sent.
    let handle = manager.evpn_recovery_handle(peer).unwrap();
    let mut proof = manager.evpn_recovery.proof_keys(handle).unwrap().unwrap();
    proof.sort_unstable();
    let mut projection: Vec<_> = manager.group_ribs[&gid]
        .evpn_member_projection(
            peer,
            manager.cluster_id,
            None,
            manager.peer_unexportable.get(&peer),
        )
        .map(EvpnRibRoute::key)
        .collect();
    projection.sort_unstable();
    assert_eq!(projection, proof);
    assert_eq!(proof, vec![kept.key()]);
}

/// A sparse renewal whose delta the member's encoder rejects keeps the feed
/// current: the rejection is part of the verified projection.
#[test]
fn sparse_renewal_respects_a_rejected_delta() {
    let (mut manager, peer, _gid, mut output) = current_feed_owing_eor();
    let resets = count_reset_attempts(&mut manager);
    let changed = imet_with_tag(5);
    let encoder = MockExactExportEncoder::accepting(10);
    encoder.set_profile(11, [crate::update::ExactExportKey::Evpn(changed.key())]);
    manager.peer_export_encoders.insert(peer, encoder);
    manager.process_evpn_announce_chunk(changed.peer, vec![changed.clone()]);
    while output.try_recv().map(delivered).is_ok() {}
    assert!(manager.peer_unexportable.get(&peer).is_some_and(|keys| {
        keys.contains(&crate::update::ExactExportKey::Evpn(changed.key()))
    }));
    assert!(manager.evpn_feed_is_current(peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    assert_eq!(manager.evpn_admitted_count(peer), 1);
}

/// An owned refresh whose data takes the last free outbound slot cannot send
/// its markers right behind it: the feed keeps owing them without going
/// dirty, and the resync tick sends them once the queue drains.
#[test]
fn refused_refresh_marker_falls_back_to_the_resync_tick() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    let sender = manager.outbound_peers[&peer].clone();
    while sender.capacity() > 1 {
        sender.try_send(OutboundRouteUpdate::default()).unwrap();
    }
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    assert_eq!(sender.capacity(), 0);
    assert!(manager.evpn_feed_is_current(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.resync_tick_pending());
    let mut updates = Vec::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        updates.push(update);
    }
    let data = updates.pop().unwrap();
    assert_eq!(data.evpn_announce.len(), 1);
    assert_eq!(
        data.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::BoRR)]
    );
    manager.retry_eor_markers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert_eq!(
        marker.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
    );
    assert!(!manager.has_evpn_feed_completion(peer));
}

/// A sparse renewal inherits the End-of-RIB-for-refresh its feed still owes
/// (owed only through the completion): the churn's data goes out, the marker
/// stays owed, and the resync tick sends it after that data.
#[test]
fn sparse_renewal_inherits_the_owed_marker_behind_its_data() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    manager.ribs.insert(route.peer, AdjRibIn::new(route.peer));
    manager.process_evpn_announce_chunk(route.peer, vec![route]);
    output.try_recv().map(delivered).unwrap();
    assert!(manager.capture_shared_evpn_admitted(peer));
    let mut feed = manager
        .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
        .unwrap();
    feed.seal.required_markers =
        RibManager::evpn_admitted_marker_bits(&[], &[(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]);
    assert!(
        manager
            .try_send_and_commit_outbound_update(
                peer,
                OutboundCommitBatch {
                    evpn_complete_feed: Some(feed.seal),
                    ..OutboundCommitBatch::default()
                }
            )
            .is_ok()
    );
    assert!(manager.evpn_feed_is_current(peer));
    assert!(manager.eor_pending(peer).is_empty());
    while output.try_recv().map(delivered).is_ok() {}
    let changed = imet_with_tag(5);
    manager.process_evpn_announce_chunk(changed.peer, vec![changed.clone()]);
    let data = output.try_recv().map(delivered).unwrap();
    assert_eq!(data.evpn_announce.len(), 1);
    assert_eq!(data.evpn_announce[0].key(), changed.key());
    assert!(output.try_recv().map(delivered).is_err());
    assert!(
        manager.evpn_feed_is_current(peer),
        "the renewal kept the owed marker"
    );
    assert!(
        manager.resync_tick_pending(),
        "the EoRR receipt alone arms its retry"
    );
    manager.retry_eor_markers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(
        marker.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
    );
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    assert!(!manager.has_evpn_feed_completion(peer));
    assert!(!manager.resync_tick_pending());
    assert_eq!(manager.evpn_admitted_count(peer), 2);
}

/// Every update one dump produced, in order.
fn drain_all(output: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    let mut updates = Vec::new();
    while let Ok(update) = output.try_recv().map(delivered) {
        updates.push(update);
    }
    updates
}

/// An owned initial dump sends its EVPN End-of-RIB exactly once, leaves
/// nothing pending, and releases the group-admitted proof; a following
/// refresh still carries its BoRR/EoRR demarcation.
#[test]
fn owned_initial_dump_settles_its_marker_once_and_refresh_keeps_demarcation() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    stage(&mut manager, gid, &route);
    assert!(manager.capture_private_evpn_admitted(peer));
    manager.send_initial_table(peer);
    let updates = drain_all(&mut output);
    let eors = updates
        .iter()
        .filter(|update| update.end_of_rib.contains(&EVPN))
        .count();
    assert_eq!(eors, 1, "exactly one EVPN End-of-RIB");
    assert!(!manager.eor_pending(peer).contains(&EVPN));
    assert!(!manager.pending_group_admitted.contains_key(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    manager.retry_eor_markers_bounded();
    let refresh = drain_all(&mut output);
    let has = |subtype| {
        refresh
            .iter()
            .any(|update| update.refresh_markers.contains(&(EVPN.0, EVPN.1, subtype)))
    };
    assert!(has(RouteRefreshSubtype::BoRR) && has(RouteRefreshSubtype::EoRR));
}

/// A private-handoff initial dump sends its EVPN End-of-RIB once, and the
/// resync tick does not send it again.
#[test]
fn private_handoff_initial_dump_sends_one_marker() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    stage(&mut manager, gid, &route);
    assert!(manager.capture_private_evpn_admitted(peer));
    assert!(manager.begin_private_evpn_handoff(peer));
    manager
        .group_ribs
        .get_mut(&gid)
        .unwrap()
        .set_evpn_ownership_for_test(false);
    assert!(manager.has_private_evpn_handoff(peer));
    manager.send_initial_table(peer);
    let mut updates = drain_all(&mut output);
    manager.retry_eor_markers_bounded();
    updates.extend(drain_all(&mut output));
    let eors = updates
        .iter()
        .filter(|update| update.end_of_rib.contains(&EVPN))
        .count();
    assert_eq!(eors, 1, "exactly one EVPN End-of-RIB");
}

/// The refresh tail sends EVPN's own owed markers only: another family's
/// ready pending End-of-RIB stays pending for its own flush and hooks.
#[test]
fn evpn_refresh_markers_leave_other_families_pending_eor() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
    let unicast = (Afi::Ipv4, Safi::Unicast);
    manager.owe_eor(peer, unicast);
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    let updates = drain_all(&mut output);
    let marker = updates.last().unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert_eq!(
        marker.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
    );
    assert!(
        updates
            .iter()
            .all(|update| !update.end_of_rib.contains(&unicast))
    );
    assert!(manager.eor_pending(peer).contains(&unicast));
    assert!(!manager.has_evpn_feed_completion(peer));
}

// A clean member's refresh replays its projection with no proof. The proof
// is captured only when the refresh tail leaves a terminal marker owed.

/// The fixture's owned member, converged and clean on `count` routes.
fn clean_owned_member(
    count: u32,
) -> (
    RibManager,
    PeerId,
    usize,
    mpsc::Receiver<OutboundRouteUpdate>,
    Vec<EvpnRibRoute>,
) {
    let (mut manager, peer, gid, mut output) = fixture();
    let routes: Vec<_> = (1..=count).map(imet_with_tag).collect();
    manager
        .ribs
        .insert(routes[0].peer, AdjRibIn::new(routes[0].peer));
    manager.process_evpn_announce_chunk(routes[0].peer, routes.clone());
    let update = output.try_recv().map(delivered).unwrap();
    assert_eq!(update.evpn_announce.len(), routes.len());
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(proof_keys(&manager, peer), None);
    assert_proof_only_while_owed(&manager, peer);
    (manager, peer, gid, output, routes)
}

fn sorted_keys<'a>(
    routes: impl IntoIterator<Item = &'a EvpnRibRoute>,
) -> Vec<rustbgpd_wire::EvpnRouteKey> {
    let mut keys: Vec<_> = routes.into_iter().map(EvpnRibRoute::key).collect();
    keys.sort_unstable();
    keys
}

/// The member's Ready proof, in key order.
pub(super) fn proof_keys(
    manager: &RibManager,
    peer: PeerId,
) -> Option<Vec<rustbgpd_wire::EvpnRouteKey>> {
    manager
        .evpn_recovery
        .proof_keys(manager.evpn_recovery_handle(peer)?)
        .unwrap()
}

/// A grouped member holds a Ready proof exactly while it is dirty or owes a
/// terminal marker. A pending reset owns recovery instead of a proof.
pub(super) fn assert_proof_only_while_owed(manager: &RibManager, peer: PeerId) {
    if manager.evpn_recovery_reset_pending(peer) {
        return;
    }
    assert_eq!(
        proof_keys(manager, peer).is_some(),
        manager.dirty_peers.contains(&peer) || manager.has_evpn_feed_completion(peer),
    );
}

/// Leave room for the refresh data only: its terminal markers are refused.
fn leave_one_slot(manager: &RibManager, peer: PeerId) {
    let sender = manager.outbound_peers[&peer].clone();
    while sender.capacity() > 1 {
        sender.try_send(OutboundRouteUpdate::default()).unwrap();
    }
}

fn clean_replay_batch(
    feed: crate::manager::evpn_recovery::EvpnCompleteFeed,
) -> OutboundCommitBatch<'static> {
    OutboundCommitBatch {
        evpn_announce: feed.announce.into(),
        evpn_withdraw: feed.withdraw,
        evpn_complete_feed: Some(feed.seal),
        ..OutboundCommitBatch::default()
    }
}

const EVPN_TERMINAL: [(Afi, Safi, RouteRefreshSubtype); 1] =
    [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)];

/// A clean refresh passes zero capture checkpoints and never holds a proof:
/// the member's ledger charge and its peak do not move, on the wire the
/// data and its terminal markers are those of the proof cycle.
#[test]
fn clean_refresh_replays_the_projection_with_no_proof_and_no_capture_work() {
    let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(3);
    let usage = (
        manager.evpn_recovery.peer_usage(peer),
        manager.evpn_recovery.daemon_usage(),
    );
    let work = super::work_scaling::checkpoints_in(|| {
        manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    });
    assert_eq!(work.get("capture_evpn"), None);
    let data = output.try_recv().map(delivered).unwrap();
    assert_eq!(sorted_keys(data.evpn_announce.iter()), sorted_keys(&routes));
    assert_eq!(data.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
    assert_eq!(
        data.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::BoRR)]
    );
    assert!(!data.end_of_rib.contains(&EVPN));
    let marker = output.try_recv().map(delivered).unwrap();
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert_eq!(marker.refresh_markers, EVPN_TERMINAL);
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(proof_keys(&manager, peer), None);
    assert!(!manager.has_evpn_feed_completion(peer));
    assert_eq!(
        (
            manager.evpn_recovery.peer_usage(peer),
            manager.evpn_recovery.daemon_usage(),
        ),
        usage,
        "no proof was held at any point of the replay"
    );
    assert_eq!(manager.evpn_admitted_count(peer), routes.len());
    assert!(!manager.dirty_peers.contains(&peer));
}

/// Without an outbound slot the refresh is deferred before anything is
/// built: its work does not grow with the table, and nothing is captured.
/// The retried answer is a clean replay.
#[test]
fn refresh_without_a_slot_walks_nothing_and_captures_nothing() {
    let deferred = |count| {
        let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(count);
        let sender = manager.outbound_peers[&peer].clone();
        while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
        let usage = manager.evpn_recovery.peer_usage(peer);
        let work = super::work_scaling::checkpoints_in(|| {
            manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
        });
        assert!(manager.pending_refresh[&peer].contains(&EVPN));
        assert_eq!(proof_keys(&manager, peer), None);
        assert_eq!(manager.evpn_recovery.peer_usage(peer), usage);
        assert!(!manager.has_evpn_feed_completion(peer));
        for update in drain_all(&mut output) {
            assert!(update.evpn_announce.is_empty() && update.refresh_markers.is_empty());
        }
        manager.resync_dirty_peers_bounded();
        let answer = drain_all(&mut output);
        assert_eq!(
            sorted_keys(answer[0].evpn_announce.iter()),
            sorted_keys(&routes)
        );
        assert_eq!(answer.last().unwrap().refresh_markers, EVPN_TERMINAL);
        assert_eq!(proof_keys(&manager, peer), None);
        assert_eq!(manager.evpn_recovery.peer_usage(peer), usage);
        assert_proof_only_while_owed(&manager, peer);
        work
    };
    assert_eq!(deferred(1), deferred(48));
}

/// A clean replay's seal is current only while the member is still clean on
/// the table the replay walked. A stale one refuses the commit: nothing is
/// sent and no receipt is left.
#[test]
fn clean_replay_commit_is_refused_once_the_member_or_its_table_moved() {
    use crate::manager::distribution::OutboundCommitFailure;
    use rustbgpd_telemetry::reason_labels::OutboundCommitRefusal;
    for moved_table in [false, true] {
        let (mut manager, peer, gid, mut output, routes) = clean_owned_member(2);
        let feed = manager.clean_evpn_refresh_feed(peer).unwrap();
        assert_eq!(sorted_keys(&feed.announce), sorted_keys(&routes));
        assert_eq!(feed.withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
        if moved_table {
            let stamp = manager.group_ribs[&gid].evpn_table_stamp;
            stage(&mut manager, gid, &received(100));
            assert_ne!(manager.group_ribs[&gid].evpn_table_stamp, stamp);
        } else {
            assert!(manager.mark_outbound_dirty(peer));
            assert_eq!(proof_keys(&manager, peer), Some(sorted_keys(&routes)));
        }
        assert_eq!(
            manager.try_send_and_commit_outbound_update(peer, clean_replay_batch(feed)),
            Err(OutboundCommitFailure::Refused(
                OutboundCommitRefusal::EvpnRecovery
            ))
        );
        assert!(output.try_recv().map(delivered).is_err());
        assert!(!manager.has_evpn_feed_completion(peer));
        assert_eq!(manager.evpn_admitted_count(peer), routes.len());
    }
}

/// A clean replay refused by the selection gate after its walk has sent
/// nothing and left neither proof nor receipt, so the dirty mark that
/// follows a refused refresh captures the admitted set as any first missed
/// admission does.
#[test]
fn clean_replay_refused_by_the_selection_gate_is_captured_when_it_goes_dirty() {
    use crate::manager::distribution::OutboundCommitFailure;
    use rustbgpd_telemetry::reason_labels::OutboundCommitRefusal;
    let (manager, peer, _gid, mut output, routes) = clean_owned_member(2);
    let source = routes[0].peer;
    let feed = manager.clean_evpn_refresh_feed(peer).unwrap();
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: source.into(),
            families: vec![EVPN],
        }],
    });
    let metrics = manager.metrics.clone();
    manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .classify_session(source, 12, false, &HashSet::from([EVPN]), &metrics);
    assert!(manager.selection_deferred(EVPN));
    assert!(manager.clean_evpn_refresh_feed(peer).is_none());
    assert_eq!(
        manager.try_send_and_commit_outbound_update(peer, clean_replay_batch(feed)),
        Err(OutboundCommitFailure::Refused(
            OutboundCommitRefusal::SelectionGate
        ))
    );
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(proof_keys(&manager, peer), None);
    assert!(!manager.has_evpn_feed_completion(peer));
    assert!(manager.mark_outbound_dirty(peer));
    assert_eq!(proof_keys(&manager, peer), Some(sorted_keys(&routes)));
    assert!(!manager.evpn_recovery_reset_pending(peer));
}

/// A row the exact probe rejects during a clean replay was admitted before,
/// so it is withdrawn in the same envelope and leaves the admitted count; a
/// later replay that accepts it announces it again. With no proof to consult,
/// the admitted set stays the eligible projection throughout.
#[test]
fn clean_replay_withdraws_a_row_its_exact_probe_rejects() {
    let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(2);
    let encoder = MockExactExportEncoder::accepting(11);
    encoder.set_profile(12, [crate::update::ExactExportKey::Evpn(routes[0].key())]);
    manager.peer_export_encoders.insert(peer, encoder.clone());
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    let updates = drain_all(&mut output);
    assert_eq!(updates.len(), 2);
    assert_eq!(
        sorted_keys(updates[0].evpn_announce.iter()),
        [routes[1].key()]
    );
    assert_eq!(updates[0].evpn_withdraw, [routes[0].key()]);
    assert_eq!(updates[1].refresh_markers, EVPN_TERMINAL);
    assert_eq!(manager.evpn_admitted_count(peer), 1);
    assert_eq!(proof_keys(&manager, peer), None);
    assert!(!manager.has_evpn_feed_completion(peer));

    encoder.set_profile(13, []);
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    let updates = drain_all(&mut output);
    assert_eq!(
        sorted_keys(updates[0].evpn_announce.iter()),
        sorted_keys(&routes)
    );
    assert_eq!(
        updates[0].evpn_withdraw,
        [] as [rustbgpd_wire::EvpnRouteKey; 0]
    );
    assert_eq!(manager.evpn_admitted_count(peer), 2);
    assert_eq!(proof_keys(&manager, peer), None);

    // The rejection is part of the projection a later capture reads.
    encoder.set_profile(14, [crate::update::ExactExportKey::Evpn(routes[1].key())]);
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    drain_all(&mut output);
    assert!(manager.capture_shared_evpn_admitted(peer));
    assert_eq!(proof_keys(&manager, peer), Some(vec![routes[0].key()]));
}

/// A terminal marker the writer refuses in the refresh tail stays owed past
/// the turn, so the proof is captured in that turn and equals the admitted
/// set. The tick's retries, refused or sent, never capture.
#[test]
fn refused_refresh_marker_captures_the_proof_in_the_refresh_turn() {
    let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(3);
    leave_one_slot(&manager, peer);
    let work = super::work_scaling::checkpoints_in(|| {
        manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    });
    assert!(work.get("capture_evpn").is_some_and(|&count| count > 0));
    assert_eq!(proof_keys(&manager, peer), Some(sorted_keys(&routes)));
    assert_eq!(manager.evpn_feed_owed_markers(peer), (true, true));
    assert!(manager.evpn_feed_is_current(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_recovery_reset_pending(peer));

    let refused = super::work_scaling::checkpoints_in(|| {
        manager.retry_eor_markers_bounded();
    });
    assert_eq!(refused.get("capture_evpn"), None);
    assert_eq!(proof_keys(&manager, peer), Some(sorted_keys(&routes)));
    let data = drain_all(&mut output).pop().unwrap();
    assert_eq!(sorted_keys(data.evpn_announce.iter()), sorted_keys(&routes));
    assert_eq!(
        data.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::BoRR)]
    );

    let sent = super::work_scaling::checkpoints_in(|| {
        manager.retry_eor_markers_bounded();
    });
    assert_eq!(sent.get("capture_evpn"), None);
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert_eq!(marker.refresh_markers, EVPN_TERMINAL);
    assert!(output.try_recv().map(delivered).is_err());
    assert_eq!(proof_keys(&manager, peer), None);
    assert!(!manager.has_evpn_feed_completion(peer));
}

/// A terminal marker a hold keeps back in the refresh tail is owed past the
/// turn like a refused one: the proof is captured in the refresh turn, the
/// polls send nothing, and the release sends the marker and drops the proof.
#[test]
fn held_refresh_marker_captures_the_proof_in_the_refresh_turn() {
    let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(2);
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    let updates = drain_all(&mut output);
    assert_eq!(updates.len(), 1, "the held markers did not follow the data");
    assert_eq!(proof_keys(&manager, peer), Some(sorted_keys(&routes)));
    assert_eq!(manager.evpn_feed_owed_markers(peer), (true, true));
    for _ in 0..2 {
        let poll = super::work_scaling::checkpoints_in(|| {
            manager.retry_eor_markers_bounded();
        });
        assert_eq!(poll.get("capture_evpn"), None);
        assert!(output.try_recv().map(delivered).is_err());
        assert!(!manager.dirty_peers.contains(&peer));
    }
    manager.end_rt_membership_hold(peer);
    manager.retry_eor_markers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert_eq!(marker.refresh_markers, EVPN_TERMINAL);
    assert_eq!(proof_keys(&manager, peer), None);
    assert!(!manager.has_evpn_feed_completion(peer));
}

/// The actor message behind a refresh changes the table. After a clean
/// replay it is an ordinary delta with no proof; after one that left a
/// marker owed it lands in the proof captured in the refresh turn, which
/// then holds the new admitted set until the marker follows that data.
#[test]
fn table_change_queued_behind_the_refresh_lands_on_the_state_it_left() {
    for marker_refused in [false, true] {
        let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(2);
        let resets = count_reset_attempts(&mut manager);
        if marker_refused {
            leave_one_slot(&manager, peer);
        }
        manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
        drain_all(&mut output);
        assert_eq!(manager.has_evpn_feed_completion(peer), marker_refused);

        let added = imet_with_tag(9);
        manager.process_evpn_announce_chunk(added.peer, vec![added.clone()]);
        manager.process_evpn_withdraw_chunk(routes[0].peer, vec![routes[0].key()]);
        let deltas = drain_all(&mut output);
        assert_eq!(deltas.len(), 2);
        assert_eq!(sorted_keys(deltas[0].evpn_announce.iter()), [added.key()]);
        assert_eq!(deltas[1].evpn_withdraw, [routes[0].key()]);
        assert!(
            deltas
                .iter()
                .all(|delta| delta.end_of_rib.is_empty() && delta.refresh_markers.is_empty())
        );
        assert_eq!(manager.evpn_admitted_count(peer), 2);
        assert!(!manager.dirty_peers.contains(&peer));
        if marker_refused {
            assert_eq!(
                proof_keys(&manager, peer),
                Some(sorted_keys([&routes[1], &added]))
            );
            assert!(manager.evpn_feed_is_current(peer));
            manager.retry_eor_markers_bounded();
            let marker = output.try_recv().map(delivered).unwrap();
            assert_eq!(marker.end_of_rib, [EVPN]);
            assert_eq!(marker.refresh_markers, EVPN_TERMINAL);
        }
        assert!(output.try_recv().map(delivered).is_err());
        assert_eq!(proof_keys(&manager, peer), None);
        assert!(!manager.has_evpn_feed_completion(peer));
        assert_eq!(resets.load(Ordering::SeqCst), 0);
    }
}

/// A member that already holds a proof, or owes a terminal marker, keeps the
/// proof cycle for its refresh: the proof match runs, here into its fault.
#[test]
fn refresh_of_a_member_with_a_proof_or_marker_debt_keeps_the_proof_cycle() {
    for debt in [false, true] {
        let (mut manager, peer, _gid, mut output, _routes) = clean_owned_member(2);
        if debt {
            leave_one_slot(&manager, peer);
            manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
            drain_all(&mut output);
            assert!(manager.has_evpn_feed_completion(peer));
        } else {
            assert!(manager.capture_shared_evpn_admitted(peer));
        }
        assert!(manager.clean_evpn_refresh_feed(peer).is_none());
        manager.adj_rib_out_commit_stats.fail_evpn_feed_completion = true;
        manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
        assert!(
            !manager.adj_rib_out_commit_stats.fail_evpn_feed_completion,
            "the proof match ran"
        );
        assert!(manager.evpn_recovery_reset_pending(peer));
    }
}

/// Every state in which the admitted set is not provably the eligible
/// projection refuses the proofless feed, and the refresh falls back to the
/// proof cycle.
#[test]
fn only_a_clean_member_gets_a_proofless_refresh_feed() {
    type Taint = fn(&mut RibManager, PeerId, usize, &EvpnRibRoute);
    let taints: [(&str, Taint); 9] = [
        ("dirty peer", |manager, peer, _, _| {
            manager.dirty_peers.insert(peer);
        }),
        ("dirty member", |manager, peer, gid, _| {
            let group = manager.group_ribs.get_mut(&gid).unwrap();
            group.dirty_members.insert(peer);
        }),
        ("proof", |manager, peer, _, _| {
            assert!(manager.capture_shared_evpn_admitted(peer));
        }),
        ("receipt", |manager, peer, gid, _| {
            assert!(
                manager
                    .prepare_complete_evpn_feed(peer, gid, Some(gid), true)
                    .is_some()
            );
        }),
        ("pending reset", |manager, peer, _, _| {
            let handle = manager.evpn_recovery_handle(peer).unwrap();
            assert!(manager.evpn_recovery.fail_admission(handle));
        }),
        ("missing handle", |manager, peer, _, _| {
            manager.retire_evpn_recovery(peer);
            assert!(manager.evpn_recovery_handle(peer).is_none());
        }),
        ("unreleased private row", |manager, peer, _, route| {
            let private = manager.adj_ribs_out.get_mut(&peer).unwrap();
            private.insert_evpn(route.clone());
        }),
        ("incomplete projection", |manager, _, gid, route| {
            let group = manager.group_ribs.get_mut(&gid).unwrap();
            assert!(group.evpn_inputs.remove(&route.key()).is_some());
        }),
        ("owed End-of-RIB", |manager, peer, _, _| {
            manager.owe_eor(peer, EVPN);
        }),
    ];
    for (name, taint) in taints {
        let (mut manager, peer, gid, _output, routes) = clean_owned_member(2);
        assert!(manager.clean_evpn_refresh_feed(peer).is_some());
        taint(&mut manager, peer, gid, &routes[0]);
        assert!(manager.clean_evpn_refresh_feed(peer).is_none(), "{name}");
    }
}

/// A member that leaves its group while the refresh's markers are still
/// owed takes the proof captured in the refresh turn into the private
/// handoff: its rows and marker debt survive, and the marker settles it.
#[test]
fn member_leaving_its_group_before_the_marker_retry_keeps_the_captured_proof() {
    let (mut manager, peer, gid, mut output, routes) = clean_owned_member(2);
    let resets = count_reset_attempts(&mut manager);
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    assert_eq!(drain_all(&mut output).len(), 1);
    assert_eq!(proof_keys(&manager, peer), Some(sorted_keys(&routes)));

    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(!manager.group_ribs.contains_key(&gid));
    assert!(manager.has_private_evpn_handoff(peer));
    assert!(manager.evpn_feed_is_current(peer));
    for route in &routes {
        assert!(manager.adj_ribs_out[&peer].get_evpn(&route.key()).is_some());
    }
    assert_eq!(proof_keys(&manager, peer), Some(sorted_keys(&routes)));
    manager.retry_eor_markers_bounded();
    for update in drain_all(&mut output) {
        assert!(update.evpn_announce.is_empty() && update.evpn_withdraw.is_empty());
        assert!(update.end_of_rib.is_empty() && update.refresh_markers.is_empty());
    }

    manager.end_rt_membership_hold(peer);
    manager.retry_eor_markers_bounded();
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert_eq!(marker.refresh_markers, EVPN_TERMINAL);
    assert!(marker.evpn_announce.is_empty() && marker.evpn_withdraw.is_empty());
    assert_eq!(proof_keys(&manager, peer), None);
    assert!(!manager.has_evpn_feed_completion(peer));
    assert_eq!(resets.load(Ordering::SeqCst), 0);
}

/// The ledger refuses the capture the refresh tail owes. The member falls
/// back to the reset a refused capture always takes: no marker is owed or
/// sent on a receipt that has no proof behind it.
#[test]
fn ledger_refusal_at_the_tail_capture_resets_and_sends_no_marker() {
    let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(2);
    let resets = count_reset_attempts(&mut manager);
    leave_one_slot(&manager, peer);
    manager
        .evpn_recovery
        .fail_allocation_after_for_test(Some(0));
    manager.evpn_recovery.fail_next_allocation_for_test();
    manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
    assert!(manager.evpn_recovery_reset_pending(peer));
    assert!(resets.load(Ordering::SeqCst) > 0);
    assert!(manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_feed_is_current(peer));
    assert_eq!(manager.evpn_feed_owed_markers(peer), (false, false));
    let data = drain_all(&mut output).pop().unwrap();
    assert_eq!(sorted_keys(data.evpn_announce.iter()), sorted_keys(&routes));
    for _ in 0..2 {
        manager.retry_eor_markers_bounded();
        assert!(output.try_recv().map(delivered).is_err());
    }
}

/// A clean replay puts on the wire what the proof cycle does for the same
/// member: the same envelopes in the same order, with and without a row the
/// exact probe rejects, and the same admitted count.
#[test]
fn clean_refresh_envelopes_equal_the_proof_cycle() {
    let content = |update: &OutboundRouteUpdate| {
        (
            update
                .evpn_announce
                .iter()
                .map(|route| (route.key(), route.attributes.clone()))
                .collect::<Vec<_>>(),
            update.evpn_withdraw.clone(),
            update.refresh_markers.clone(),
            update.end_of_rib.clone(),
        )
    };
    for rejected in [false, true] {
        let replay = |proof_cycle: bool| {
            let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(5);
            if rejected {
                let encoder = MockExactExportEncoder::accepting(11);
                encoder.set_profile(12, [crate::update::ExactExportKey::Evpn(routes[2].key())]);
                manager.peer_export_encoders.insert(peer, encoder);
            }
            if proof_cycle {
                assert!(manager.capture_shared_evpn_admitted(peer));
            }
            assert_eq!(manager.clean_evpn_refresh_feed(peer).is_none(), proof_cycle);
            manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
            let updates = drain_all(&mut output);
            assert_eq!(proof_keys(&manager, peer), None);
            assert!(!manager.has_evpn_feed_completion(peer));
            (
                updates.iter().map(content).collect::<Vec<_>>(),
                manager.evpn_admitted_count(peer),
            )
        };
        let clean = replay(false);
        assert_eq!(clean.0.len(), 2);
        assert_eq!(clean.0[0].1.len(), usize::from(rejected));
        assert_eq!(clean, replay(true));
    }
}

/// Only a peer refresh takes the proofless replay. An operator replay of
/// the same clean member keeps the proof cycle.
#[test]
fn operator_replay_of_a_clean_member_keeps_the_proof_cycle() {
    use crate::manager::route_refresh::FamilyReplayKind;
    let (mut manager, peer, _gid, mut output, routes) = clean_owned_member(2);
    let work = super::work_scaling::checkpoints_in(|| {
        manager.send_route_refresh_response_inner(
            peer,
            EVPN.0,
            EVPN.1,
            FamilyReplayKind::OperatorReplay,
        );
    });
    assert!(work.get("capture_evpn").is_some_and(|&count| count > 0));
    let updates = drain_all(&mut output);
    assert_eq!(
        sorted_keys(updates[0].evpn_announce.iter()),
        sorted_keys(&routes)
    );
    assert_eq!(proof_keys(&manager, peer), None);
}

/// One envelope as the EVPN receiver sees it: ANN count, whether it carries
/// the EVPN End-of-RIB, and its refresh markers.
type EvpnWire = (usize, bool, Vec<RouteRefreshSubtype>);

fn drain_evpn_answer(output: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Vec<EvpnWire>) {
    while let Ok(update) = output.try_recv().map(delivered) {
        assert_eq!(update.evpn_withdraw, [] as [rustbgpd_wire::EvpnRouteKey; 0]);
        let markers = update
            .refresh_markers
            .iter()
            .map(|&(afi, safi, subtype)| {
                assert_eq!((afi, safi), EVPN);
                subtype
            })
            .collect();
        wire.push((
            update.evpn_announce.len(),
            update.end_of_rib.contains(&EVPN),
            markers,
        ));
    }
}

/// A refresh of `peer`'s EVPN family, then up to four resync ticks while
/// the tick has work: everything the peer was sent.
fn refresh_evpn_and_tick(
    manager: &mut RibManager,
    peer: PeerId,
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> Vec<EvpnWire> {
    let mut wire = Vec::new();
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: EVPN.0,
        safi: EVPN.1,
        queued: Arc::default(),
    });
    drain_evpn_answer(output, &mut wire);
    for _ in 0..4 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        drain_evpn_answer(output, &mut wire);
    }
    wire
}

/// The initial End-of-RIB once, then one `BoRR`, the replay of the one
/// admitted route and one `EoRR` (RFC 7313 §4). The answer's own End-of-RIB
/// rides with its `EoRR`.
fn assert_marker_then_bracketed_answer(wire: &[EvpnWire]) {
    let position = |subtype| {
        wire.iter()
            .position(|(_, _, markers)| markers.contains(&subtype))
    };
    let (Some(eor), Some(borr), Some(eorr)) = (
        wire.iter().position(|(_, eor, _)| *eor),
        position(RouteRefreshSubtype::BoRR),
        position(RouteRefreshSubtype::EoRR),
    ) else {
        panic!("the marker or the answer was never sent: {wire:?}");
    };
    assert_eq!(
        wire[..borr].iter().filter(|(_, eor, _)| *eor).count(),
        1,
        "{wire:?}"
    );
    assert!(wire[borr..eorr].iter().all(|(_, eor, _)| !eor), "{wire:?}");
    assert!(wire[eorr + 1..].is_empty(), "{wire:?}");
    assert_eq!(
        wire.iter()
            .flat_map(|(_, _, markers)| markers)
            .copied()
            .collect::<Vec<_>>(),
        [RouteRefreshSubtype::BoRR, RouteRefreshSubtype::EoRR],
        "{wire:?}"
    );
    assert!(eor < borr && borr <= eorr, "{wire:?}");
    let replayed: usize = wire[borr..=eorr].iter().map(|(ann, _, _)| ann).sum();
    assert_eq!(replayed, 1, "{wire:?}");
}

fn assert_refresh_settled(manager: &RibManager, peer: PeerId) {
    assert!(manager.eor_pending(peer).is_empty());
    assert!(!manager.pending_refresh.contains_key(&peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.evpn_recovery_reset_pending(peer));
    assert!(!manager.resync_tick_pending());
}

/// A clean group-owned member whose initial EVPN End-of-RIB waits only for
/// a complete feed that is no longer current. The answer that would build
/// that feed waits for the marker, so the peer is resynced: the resync
/// builds the feed and sends the marker, then answers the request.
#[test]
fn refresh_behind_an_invalidated_owned_feed_resyncs_then_answers() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(1));
    output.try_recv().map(delivered).unwrap();
    manager.invalidate_evpn_feed_completion(peer);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.eor_waits_for_evpn_feed(peer, EVPN));
    let wire = refresh_evpn_and_tick(&mut manager, peer, &mut output);
    assert_marker_then_bracketed_answer(&wire);
    assert_refresh_settled(&manager, peer);
}

/// The private-handoff form of the same hold: the peer left its group
/// still owing the marker, and the handoff's feed is no longer current.
#[test]
fn refresh_behind_an_invalidated_private_handoff_resyncs_then_answers() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(1));
    output.try_recv().map(delivered).unwrap();
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    assert!(manager.has_private_evpn_handoff(peer));
    manager.invalidate_evpn_feed_completion(peer);
    manager.end_rt_membership_hold(peer);
    assert!(output.try_recv().map(delivered).is_err());
    assert!(manager.eor_pending(peer).contains(&EVPN));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.eor_waits_for_evpn_feed(peer, EVPN));
    let wire = refresh_evpn_and_tick(&mut manager, peer, &mut output);
    assert_marker_then_bracketed_answer(&wire);
    assert_refresh_settled(&manager, peer);
}

/// A group-owned member whose feed is current but whose marker is still
/// owed (left to the tick) is not resynced: the marker leaves once, ahead
/// of the bracketed answer.
#[test]
fn refresh_of_an_owned_member_owing_its_marker_sends_it_once_first() {
    let (mut manager, peer, gid, mut output) = fixture();
    admit_waiting_for_eor(&mut manager, peer, gid, &received(1));
    output.try_recv().map(delivered).unwrap();
    assert!(manager.evpn_feed_is_current(peer));
    assert!(!manager.eor_waits_for_evpn_feed(peer, EVPN));
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let wire = refresh_evpn_and_tick(&mut manager, peer, &mut output);
    assert_marker_then_bracketed_answer(&wire);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert_refresh_settled(&manager, peer);
}

/// A collision waiter wants a refresh. Selection can stage the table now,
/// but convergence and the terminal markers wait for the waiter's `EoRR`.
fn stage_evpn_until_refresh(manager: RibManager, source: PeerId) -> RibManager {
    stage_evpn_with_waiter(manager, source, false)
}

pub(super) fn stage_evpn_with_waiter(
    manager: RibManager,
    source: PeerId,
    hold_vpn: bool,
) -> RibManager {
    use crate::manager::selection_deferral::SelectionDeferralTransition;
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let vpn_source = peer_v4(Ipv4Addr::new(192, 0, 2, 240));
    let mut waiters = vec![crate::SelectionDeferralWaiterConfig {
        peer: source.into(),
        families: vec![EVPN],
    }];
    if hold_vpn {
        waiters.push(crate::SelectionDeferralWaiterConfig {
            peer: vpn_source.into(),
            families: vec![vpn],
        });
    }
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters,
    });
    let metrics = manager.metrics.clone();
    let selection = manager.selection_deferral.as_mut().unwrap();
    if hold_vpn {
        assert_eq!(
            selection.classify_session(vpn_source, 19, false, &HashSet::from([vpn]), &metrics),
            []
        );
    }
    let transitions = selection
        .await_collision_failback_refresh(source, 12, false, &HashSet::from([EVPN]), true, &metrics)
        .unwrap();
    assert!(matches!(
        transitions.as_slice(),
        [SelectionDeferralTransition::Stage { family: EVPN }]
    ));
    assert!(selection.begin_route_refresh(source, 12, EVPN).is_none());
    manager.apply_selection_deferral_transitions(transitions, "collision waiter started refresh");
    assert!(manager.selection_convergence_held(EVPN));
    assert!(!manager.selection_deferred(EVPN));
    manager
}

pub(super) fn release_staged_evpn(manager: &mut RibManager, source: PeerId) {
    use crate::manager::selection_deferral::SelectionDeferralTransition;
    let metrics = manager.metrics.clone();
    let release = manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .end_route_refresh(source, 12, EVPN, &metrics)
        .unwrap();
    assert!(matches!(
        release,
        SelectionDeferralTransition::Release {
            already_staged: true,
            ..
        }
    ));
    manager.apply_selection_deferral_transitions([release], "collision waiter completed refresh");
    assert!(!manager.selection_convergence_held(EVPN));
}

fn request_held_refresh(manager: &mut RibManager, peer: PeerId, family: (Afi, Safi)) {
    assert!(manager.selection_convergence_held(family));
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: family.0,
        safi: family.1,
        queued: Arc::default(),
    });
    assert!(manager.orf_refresh_queued(peer, family));
}

fn receipt_only_release_work(unrelated: u16) -> super::work_scaling::Work {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    let mut requesters = Vec::new();
    for host in 80..89 {
        let requester = peer_v4(Ipv4Addr::new(192, 0, 2, host));
        let (tx, mut answers) = mpsc::channel(8);
        register(&mut manager, requester, tx);
        while answers.try_recv().map(delivered).is_ok() {}
        assert!(manager.eor_pending(requester).is_empty());
        requesters.push((requester, answers, Vec::new()));
    }
    let mut manager = stage_evpn_with_waiter(manager, route.peer, true);
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let mut held = Vec::new();
    for n in 0..unrelated {
        let [hi, lo] = n.to_be_bytes();
        let debtor = peer_v4(Ipv4Addr::new(198, 18, hi, lo));
        let (sender, mut receiver) = mpsc::channel(8);
        let mut up = super::lifecycle::test_peer_up(debtor, 7, sender);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vec![crate::route::RtcRibRouteKey::afi_safi(), vpn];
        }
        manager.handle_update(up);
        while receiver.try_recv().map(delivered).is_ok() {}
        assert!(manager.eor.owes(debtor, vpn));
        assert!(!manager.eor.owes(debtor, EVPN));
        request_held_refresh(&mut manager, debtor, vpn);
        assert!(receiver.try_recv().is_err());
        held.push((debtor, receiver));
    }

    admit_waiting_for_marker(&mut manager, peer, gid, &route, true);
    assert_eq!(
        output.try_recv().map(delivered).unwrap().evpn_announce[0].key(),
        route.key()
    );
    assert!(manager.eor_pending(peer).is_empty());
    assert_eq!(manager.evpn_feed_owed_markers(peer), (false, true));
    assert!(!manager.resync_tick_pending());
    for (requester, answers, _) in &mut requesters {
        request_held_refresh(&mut manager, *requester, EVPN);
        assert!(answers.try_recv().is_err());
    }
    let visits = count_marker_work(&mut manager, "evpn_marker_candidate");
    let work =
        super::work_scaling::checkpoints_in(|| release_staged_evpn(&mut manager, route.peer));
    assert!(manager.resync_tick_pending());
    assert!(visits.swap(0, Ordering::SeqCst) <= crate::manager::RESYNC_PEERS_PER_TICK);
    let mut previous_started = 0;
    for _ in 0..2 * requesters.len() {
        let mut started = 0;
        for (_, answers, wire) in &mut requesters {
            drain_evpn_answer(answers, wire);
            started += usize::from(
                wire.iter()
                    .any(|(_, _, markers)| markers.contains(&RouteRefreshSubtype::BoRR)),
            );
        }
        assert!(started - previous_started <= crate::manager::RESYNC_PEERS_PER_TICK);
        previous_started = started;
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        assert!(visits.swap(0, Ordering::SeqCst) <= crate::manager::RESYNC_PEERS_PER_TICK);
    }
    for (_, mut answers, mut wire) in requesters {
        drain_evpn_answer(&mut answers, &mut wire);
        let markers: Vec<_> = wire
            .iter()
            .flat_map(|(_, _, markers)| markers)
            .copied()
            .collect();
        assert_eq!(
            markers,
            [RouteRefreshSubtype::BoRR, RouteRefreshSubtype::EoRR]
        );
        assert_eq!(wire.iter().map(|(ann, _, _)| ann).sum::<usize>(), 1);
    }
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(
        marker.refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::EoRR)]
    );
    assert!(
        marker.end_of_rib.is_empty()
            && marker.evpn_announce.is_empty()
            && marker.evpn_withdraw.is_empty()
    );
    assert!(output.try_recv().is_err());
    assert!(!manager.resync_tick_pending());
    for (debtor, mut receiver) in held {
        assert!(manager.eor.owes(debtor, vpn));
        assert!(manager.orf_refresh_queued(debtor, vpn));
        assert!(receiver.try_recv().is_err());
    }
    work
}

#[test]
fn staged_evpn_feeds_do_not_scan_unrelated_owing_peers() {
    use crate::manager::outbound_owing::OwedFamily;
    let (manager, gid, mut outputs) = evpn_marker_receivers();
    let route = received(100);
    let mut manager = stage_evpn_until_refresh(manager, route.peer);
    for (peer, output) in &mut outputs {
        admit_waiting_for_marker(&mut manager, *peer, gid, &route, false);
        assert_eq!(
            output
                .try_recv()
                .map(delivered)
                .unwrap()
                .evpn_announce
                .len(),
            1
        );
        manager.invalidate_evpn_feed_completion(*peer);
        assert!(manager.eor_waits_for_evpn_feed(*peer, EVPN));
    }
    let mut debtors = Vec::new();
    for host in 1..=8 {
        let peer = peer_v4(Ipv4Addr::new(198, 51, 100, host));
        let (tx, rx) = mpsc::channel(8);
        let mut up = super::lifecycle::test_peer_up(peer, 1, tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vec![(Afi::Ipv4, Safi::LabeledUnicast)];
        }
        manager.handle_update(up);
        manager.owe_whole_family(peer, OwedFamily::IPV4_LABELED);
        debtors.push((peer, rx));
    }
    let before = manager.adj_rib_out_commit_stats.owed_peer_scans;
    release_staged_evpn(&mut manager, route.peer);
    let visits = crate::manager::RESYNC_PEERS_PER_TICK;
    for _ in 0..outputs.len().div_ceil(visits) {
        manager.service_marker_release_backlog(visits);
    }
    assert!(!manager.marker_release_pending());
    let scans = manager.adj_rib_out_commit_stats.owed_peer_scans - before;
    for (peer, mut output) in outputs {
        let markers = std::iter::from_fn(|| output.try_recv().map(delivered).ok())
            .flat_map(|update| update.end_of_rib)
            .filter(|family| *family == EVPN)
            .count();
        assert_eq!(markers, 1, "missing or duplicate marker at {peer}");
    }
    for (peer, _) in debtors {
        assert!(manager.owes_whole(peer, OwedFamily::IPV4_LABELED));
    }
    assert_eq!(scans, 0, "EVPN release visited unrelated owing peers");
}

#[test]
fn staged_evpn_release_work_is_independent_of_unrelated_held_markers() {
    let control = receipt_only_release_work(0);
    let populated = receipt_only_release_work(448);
    // The registered-peer release inventory uses named checkpoints, and
    // the ordinary EoR scan for EVPN coverage uses unnamed checkpoints.
    for stage in ["selection_inventory", ""] {
        assert_eq!(
            populated.get(stage),
            control.get(stage),
            "448 unrelated held markers added release work at {stage:?}: {control:?} -> {populated:?}"
        );
    }
}

#[test]
fn staged_evpn_release_resumes_ordinary_markers_on_their_own_channels() {
    const LIMIT: usize = crate::manager::RESYNC_PEERS_PER_TICK;
    let (manager, gid, mut outputs) = evpn_marker_receivers();
    let route = received(100);
    let mut manager = stage_evpn_until_refresh(manager, route.peer);
    for (peer, output) in &mut outputs {
        admit_waiting_for_marker(&mut manager, *peer, gid, &route, false);
        assert_eq!(
            output.try_recv().map(delivered).unwrap().evpn_announce[0].key(),
            route.key()
        );
        assert!(manager.eor.owes(*peer, EVPN));
        request_held_refresh(&mut manager, *peer, EVPN);
        assert!(output.try_recv().is_err());
    }
    assert!(outputs.len() > 2 * LIMIT);
    let visits = count_marker_work(&mut manager, "evpn_marker_candidate");
    release_staged_evpn(&mut manager, route.peer);
    assert!(visits.swap(0, Ordering::SeqCst) <= LIMIT);
    assert!(manager.resync_tick_pending());
    manager.resync_dirty_peers_bounded();
    assert!((1..=LIMIT).contains(&visits.swap(0, Ordering::SeqCst)));

    // Replace one receiver whose marker has not yet been offered. The
    // new channel negotiates the released family and reuses the numeric ID.
    let (peer, mut old) = outputs.swap_remove(
        outputs
            .iter()
            .rposition(|(peer, _)| manager.eor.release_pending(*peer, EVPN))
            .unwrap(),
    );
    assert!(old.try_recv().is_err());
    let (sender, mut replacement) = mpsc::channel(8);
    let mut up = super::lifecycle::test_peer_up(peer, 7, sender);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![EVPN];
    }
    manager.handle_update(up);
    assert!(
        !manager.eor.release_pending(peer, EVPN),
        "the old release visit must not hold the new session's EVPN marker"
    );
    let fresh: Vec<_> = std::iter::from_fn(|| replacement.try_recv().map(delivered).ok())
        .flat_map(|update| update.end_of_rib)
        .collect();
    assert_eq!(
        fresh,
        [EVPN],
        "the replacement sends its own initial marker"
    );
    visits.store(0, Ordering::SeqCst);
    let mut answers = HashMap::new();
    for _ in 0..2 * outputs.len() {
        for (peer, output) in &mut outputs {
            drain_evpn_answer(output, answers.entry(*peer).or_default());
        }
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        assert!(visits.swap(0, Ordering::SeqCst) <= LIMIT);
    }
    assert!(!manager.resync_tick_pending());
    assert!(replacement.try_recv().is_err());
    assert!(old.try_recv().is_err());
    for (peer, mut output) in outputs {
        let answer = answers.get_mut(&peer).unwrap();
        drain_evpn_answer(&mut output, answer);
        assert_marker_then_bracketed_answer(answer);
        assert_eq!(
            answer.iter().filter(|(_, eor, _)| *eor).count(),
            1,
            "the queued refresh must not duplicate the convergence EoR: {answer:?}"
        );
        assert!(!manager.eor.owes(peer, EVPN));
    }
}

const RECEIPT_WAITER: PeerId = peer_v4(Ipv4Addr::new(203, 0, 113, 7));
const VPN_FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);

fn configured_receipt_waiter(manager: RibManager, families: Vec<(Afi, Safi)>) -> RibManager {
    manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: RECEIPT_WAITER.into(),
            families,
        }],
    })
}

fn register_receipt_waiter(
    manager: &mut RibManager,
    families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: RECEIPT_WAITER,
        session_id: 12,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(families.clone()),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(16);
    let mut up = super::lifecycle::test_peer_up(RECEIPT_WAITER, 12, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = families;
    }
    manager.handle_update(up);
    assert!(manager.selection_convergence_held(EVPN));
    rx
}

fn release_receipt_waiter(manager: &mut RibManager, (afi, safi): (Afi, Safi)) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: RECEIPT_WAITER,
        session_id: 12,
        afi,
        safi,
    });
    assert!(!manager.selection_convergence_held((afi, safi)));
}

fn refuse_refresh_tail(
    manager: &mut RibManager,
    peer: PeerId,
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
) {
    leave_one_slot(manager, peer);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: EVPN.0,
        safi: EVPN.1,
        queued: Arc::default(),
    });
    let sent = drain_all(output);
    assert_eq!(
        sent.last().unwrap().refresh_markers,
        [(EVPN.0, EVPN.1, RouteRefreshSubtype::BoRR)]
    );
    assert_eq!(manager.evpn_feed_owed_markers(peer), (true, true));
    assert!(manager.eor_pending(peer).is_empty());
}

#[test]
fn arming_evpn_selection_parks_existing_receipts_until_an_immediate_release() {
    let (manager, peer, _, mut output, _) = clean_owned_member(1);
    let mut manager = configured_receipt_waiter(manager, vec![EVPN]);
    refuse_refresh_tail(&mut manager, peer, &mut output);
    assert!(manager.marker_retry_pending());
    let _waiter = register_receipt_waiter(&mut manager, vec![EVPN]);
    assert!(
        !manager.marker_retry_pending(),
        "receipt-only retry stayed runnable under selection"
    );
    assert!(output.try_recv().is_err());
    // Release without an intervening retry or any change on the receiver.
    release_receipt_waiter(&mut manager, EVPN);
    manager.service_marker_release_backlog(crate::manager::RESYNC_PEERS_PER_TICK);
    let marker = output.try_recv().map(delivered).unwrap();
    assert_eq!(marker.refresh_markers, EVPN_TERMINAL);
    assert_eq!(marker.end_of_rib, [EVPN]);
    assert!(output.try_recv().is_err());
}

#[test]
fn an_earlier_family_release_cannot_block_an_independent_evpn_receipt() {
    const LIMIT: usize = crate::manager::RESYNC_PEERS_PER_TICK;
    let (manager, ready, _, mut output, _) = clean_owned_member(1);
    let mut manager = configured_receipt_waiter(manager, vec![VPN_FAMILY, EVPN]);
    refuse_refresh_tail(&mut manager, ready, &mut output);

    // More lower-ID members than one receipt slice. Each one-slot channel
    // admits the initial table but refuses its terminal envelope.
    let mut blocked = Vec::new();
    for host in 1..=5 {
        let peer = peer_v4(Ipv4Addr::new(192, 0, 2, host));
        assert!(peer < ready);
        let (tx, mut rx) = mpsc::channel(1);
        register(&mut manager, peer, tx);
        let table = rx.try_recv().map(delivered).unwrap();
        assert!(!table.evpn_announce.is_empty());
        assert!(!table.end_of_rib.contains(&EVPN));
        assert!(manager.eor.owes(peer, EVPN));
        assert!(manager.evpn_feed_owed_markers(peer).0);
        blocked.push((peer, rx, 0_usize));
    }

    let _waiter = register_receipt_waiter(&mut manager, vec![VPN_FAMILY, EVPN]);
    let mut vpn_outputs = Vec::new();
    for host in 1..=40 {
        let peer = peer_v4(Ipv4Addr::new(10, 0, 0, host));
        let (tx, rx) = mpsc::channel(4);
        let mut up = super::lifecycle::test_peer_up(peer, 9, tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vec![VPN_FAMILY];
        }
        manager.handle_update(up);
        assert!(manager.eor.owes(peer, VPN_FAMILY));
        vpn_outputs.push(rx);
    }
    // Let the ordinary timer see the held receipts before either gate opens.
    manager.retry_eor_markers_bounded();
    release_receipt_waiter(&mut manager, VPN_FAMILY);
    release_receipt_waiter(&mut manager, EVPN);
    assert!(
        blocked
            .iter()
            .all(|(peer, _, _)| manager.eor.release_pending(*peer, EVPN))
    );
    assert!(!manager.eor.release_pending(ready, EVPN));
    let visits = count_marker_work(&mut manager, "evpn_marker_candidate");
    // The first receipt share sees four blocked IDs. The second share
    // continues past them while the VPN release still owns the family lane.
    for _ in 0..2 {
        manager.service_marker_release_backlog(LIMIT);
        assert!(visits.swap(0, Ordering::SeqCst) <= LIMIT);
    }
    let marker = output
        .try_recv()
        .map(delivered)
        .expect("independent EVPN receipt blocked behind the VPN release");
    assert_eq!(marker.refresh_markers, EVPN_TERMINAL);
    assert!(
        blocked
            .iter()
            .all(|(peer, _, _)| manager.eor.release_pending(*peer, EVPN))
    );
    for (_, rx, _) in &mut blocked {
        assert!(
            !drain_all(rx)
                .iter()
                .any(|packet| packet.end_of_rib.contains(&EVPN))
        );
    }
    // Each one-slot writer can refuse again when its two families release.
    // Drain between ticks like a reading transport.
    for _ in 0..40 {
        for (_, rx, count) in &mut blocked {
            *count += drain_all(rx)
                .iter()
                .filter(|packet| packet.end_of_rib.contains(&EVPN))
                .count();
        }
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
    }
    assert!(blocked.iter().all(|(_, _, count)| *count == 1));
    assert!(output.try_recv().is_err());
}

// The answer to a refresh deferred under the gate offers the parked receipt
// itself. That offer consumes the release wake, so a full writer must leave
// the terminal on the retry ring: one EoRR at the retry deadline, not one
// from the receipt lane 10 ms later and not none at all.
#[tokio::test(start_paused = true)]
async fn a_refused_refresh_answer_terminal_after_release_is_retried_once() {
    let (manager, peer, _, mut output, _) = clean_owned_member(1);
    let mut manager = configured_receipt_waiter(manager, vec![EVPN]);
    refuse_refresh_tail(&mut manager, peer, &mut output);
    let _waiter = register_receipt_waiter(&mut manager, vec![EVPN]);
    // A second refresh arrives under the hold and waits for the release.
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 7,
        afi: EVPN.0,
        safi: EVPN.1,
        queued: Arc::default(),
    });
    assert!(manager.orf_refresh_queued(peer, EVPN));
    assert!(drain_all(&mut output).is_empty());
    // Room for the deferred answer's data, none for its terminal.
    leave_one_slot(&manager, peer);
    let (input, rx) = mpsc::channel(16);
    manager.rx = rx;
    let barrier = async |input: &mpsc::Sender<RibUpdate>| {
        let (reply, response) = oneshot::channel();
        input
            .send(RibUpdate::QueryLocRibCount { reply })
            .await
            .unwrap();
        response.await.unwrap();
    };
    let actor = tokio::spawn(manager.run_actor());
    barrier(&input).await;
    let released = tokio::time::Instant::now();
    input
        .send(RibUpdate::EndOfRib {
            peer: RECEIPT_WAITER,
            session_id: 12,
            afi: EVPN.0,
            safi: EVPN.1,
        })
        .await
        .unwrap();
    barrier(&input).await;
    // The transport reads everything; the writer is empty from here on.
    let answer = drain_all(&mut output);
    let count = |sent: &[OutboundRouteUpdate], subtype| {
        sent.iter()
            .filter(|update| update.refresh_markers.contains(&(EVPN.0, EVPN.1, subtype)))
            .count()
    };
    assert_eq!(count(&answer, RouteRefreshSubtype::BoRR), 1);
    assert_eq!(count(&answer, RouteRefreshSubtype::EoRR), 0);
    tokio::time::sleep_until(released + Duration::from_millis(999)).await;
    barrier(&input).await;
    assert!(
        drain_all(&mut output).is_empty(),
        "the consumed release wake offered the refused terminal again"
    );
    tokio::time::sleep_until(released + Duration::from_millis(1_001)).await;
    barrier(&input).await;
    let retried = drain_all(&mut output);
    assert_eq!(
        count(&retried, RouteRefreshSubtype::EoRR),
        1,
        "the refused terminal left every retry index"
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    barrier(&input).await;
    assert!(drain_all(&mut output).is_empty());
    drop(input);
    let manager = actor.await.unwrap();
    assert_eq!(manager.evpn_feed_owed_markers(peer), (false, false));
    assert!(!manager.marker_retry_pending());
    assert!(!manager.marker_release_pending());
}

// A full writer that refuses the EVPN End-of-RIB of its family-release visit
// has had its one release offer. The receipt lane must not offer it again;
// the debt waits on the retry ring.
#[test]
fn a_refused_evpn_release_marker_gets_no_second_offer_from_the_receipt_lane() {
    let (manager, _ready, _, _output, _) = clean_owned_member(1);
    let mut manager = configured_receipt_waiter(manager, vec![EVPN]);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
    let (tx, mut rx) = mpsc::channel(1);
    register(&mut manager, peer, tx);
    let table = rx.try_recv().map(delivered).unwrap();
    assert!(!table.evpn_announce.is_empty());
    assert!(manager.eor.owes(peer, EVPN));
    assert!(manager.evpn_feed_owed_markers(peer).0);
    let _waiter = register_receipt_waiter(&mut manager, vec![EVPN]);
    // The one slot is full for the release turn only.
    manager.outbound_peers[&peer]
        .try_send(OutboundRouteUpdate::default())
        .unwrap();
    release_receipt_waiter(&mut manager, EVPN);
    let eors = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        drain_all(rx)
            .iter()
            .filter(|update| update.end_of_rib.contains(&EVPN))
            .count()
    };
    assert_eq!(eors(&mut rx), 0);
    assert!(
        manager.eor.owes(peer, EVPN),
        "the release offer was refused"
    );
    // The writer is empty now, so any further release-lane offer would land.
    for _ in 0..3 {
        manager.service_marker_release_backlog(crate::manager::RESYNC_PEERS_PER_TICK);
    }
    assert_eq!(
        eors(&mut rx),
        0,
        "the receipt lane offered a refused marker again"
    );
    assert!(manager.marker_retry_pending());
    manager.retry_eor_markers_bounded();
    assert_eq!(eors(&mut rx), 1);
    assert!(!manager.eor.owes(peer, EVPN));
    assert!(!manager.marker_retry_pending());
}

#[test]
fn peer_down_takes_a_ready_receipt_off_the_retry_ring() {
    let (mut manager, peer, _, mut output, _) = clean_owned_member(1);
    refuse_refresh_tail(&mut manager, peer, &mut output);
    assert!(manager.marker_retry_pending());
    let session_id = manager.outbound_session_ids[&peer];
    manager.handle_update(RibUpdate::PeerDown { peer, session_id });
    assert!(
        !manager.marker_retry_pending(),
        "teardown left the ended session's receipt on the retry ring"
    );
}

/// Rejoining an installed owned EVPN destination while a prior whole-table
/// operation is still live defers complete-feed construction at the credit
/// preflight: zero feeds built, one outbound-credit refusal counted, peer left
/// dirty with its private handoff intact. When no operation is live, the
/// regroup builds the complete feed immediately with zero refusals.
#[test]
fn owned_evpn_regroup_defers_complete_feed_only_while_operation_is_live() {
    for live_operation in [true, false] {
        let (mut manager, peer, gid, mut output) = fixture();
        let route = received(100);
        admit_converged_owned(&mut manager, peer, gid, &mut output, &route);
        manager.send_route_refresh_response(peer, EVPN.0, EVPN.1);
        let queued: Vec<_> = std::iter::from_fn(|| output.try_recv().ok()).collect();
        assert!(queued.iter().any(|update| update.latch.is_some()));
        assert!(manager.outbound_operation_live(peer));
        let resets = count_reset_attempts(&mut manager);

        // Leave the owned group for private storage so the rejoin enters
        // `recompute_update_group_inner`'s non-clean `new_evpn_owned` branch.
        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 7,
            slow: true,
        });
        assert!(manager.grouped_member_of(peer).is_none());
        assert!(manager.has_private_evpn_handoff(peer));

        // Create an installed owned EVPN destination (`deferred_evpn_destination == false`).
        let keeper = PeerId::from_addr(Ipv4Addr::new(192, 0, 2, 31).into());
        let (sender, mut keeper_output) = mpsc::channel(8);
        register(&mut manager, keeper, sender);
        while keeper_output.try_recv().is_ok() {}
        let destination = manager.grouped_member_of(keeper).unwrap();
        manager
            .group_ribs
            .get_mut(&destination)
            .unwrap()
            .set_evpn_ownership_for_test(true);
        stage(&mut manager, destination, &route);

        let mut queued = Some(queued);
        if !live_operation {
            queued.take();
            while output.try_recv().is_ok() {}
            assert!(!manager.outbound_operation_live(peer));
        }

        let credit_refusals = |m: &RibManager| {
            super::counter_metric_value(
                &m.metrics,
                "bgp_outbound_commit_refusals_total",
                &[("peer", &peer.label()), ("reason", "outbound_credit")],
            )
        };
        let builds_before = manager.evpn_complete_feed_builds;
        let refusals_before = credit_refusals(&manager);
        manager.dirty_peers.remove(&peer);

        manager.handle_update(RibUpdate::PeerSlowState {
            peer,
            session_id: 7,
            slow: false,
        });
        assert_eq!(manager.evpn_grouped_member_of(peer), Some(destination));
        manager.evpn_recovery.assert_consistent();
        assert_eq!(resets.load(Ordering::SeqCst), 0);

        if live_operation {
            assert_eq!(
                manager.evpn_complete_feed_builds, builds_before,
                "preflight must skip complete-feed construction behind a live operation"
            );
            assert_eq!(
                credit_refusals(&manager),
                refusals_before + 1.0,
                "deferred regroup must record one outbound-credit refusal"
            );
            assert!(manager.dirty_peers.contains(&peer));
            assert!(manager.has_private_evpn_handoff(peer));
            assert!(output.try_recv().is_err());

            // Dropping the live operation allows bounded resync to settle cleanly.
            drop(queued.take());
            assert!(!manager.outbound_operation_live(peer));
            for _ in 0..4 {
                manager.resync_dirty_peers_bounded();
                manager.retry_eor_markers_bounded();
                while output.try_recv().is_ok() {}
            }
            assert!(!manager.dirty_peers.contains(&peer));
            assert!(!manager.has_private_evpn_handoff(peer));
            assert_eq!(manager.evpn_admitted_count(peer), 1);
            manager.evpn_recovery.assert_consistent();
            assert_eq!(resets.load(Ordering::SeqCst), 0);
        } else {
            assert_eq!(
                manager.evpn_complete_feed_builds,
                builds_before + 1,
                "idle rejoin into an installed owned destination must build one complete feed"
            );
            assert_eq!(
                credit_refusals(&manager),
                refusals_before,
                "idle rejoin must not record an outbound-credit refusal"
            );
            assert!(!manager.dirty_peers.contains(&peer));
            assert!(!manager.has_private_evpn_handoff(peer));
            assert_eq!(manager.evpn_admitted_count(peer), 1);
            assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 0);
        }
    }
}

/// Shutdown toward an evicted receiver whose EVPN table is still being
/// handed over from its group: the retained proof, not the private table,
/// says what it was sent, so the close flush withdraws none of it.
#[test]
fn close_flush_leaves_a_private_evpn_handoff_alone() {
    let (mut manager, peer, gid, mut output) = fixture();
    let route = received(100);
    admit_waiting_for_eor(&mut manager, peer, gid, &route);
    output.try_recv().map(delivered).unwrap();
    manager.hold_eor_for_rt_membership(peer, tokio::time::Instant::now() + Duration::from_secs(60));
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 7,
        slow: true,
    });
    assert!(manager.has_private_evpn_handoff(peer));
    assert_eq!(manager.adj_ribs_out[&peer].evpn_len(), 1);
    manager
        .loc_rib
        .recompute_evpn(route.key(), std::iter::empty());
    assert!(manager.loc_rib.get_evpn(&route.key()).is_none());
    manager.owed_row_evicted.insert(peer);
    manager.handle_update(RibUpdate::test_begin_close());
    let sent = drain_all(&mut output);
    assert!(sent.iter().all(|update| update.evpn_withdraw.is_empty()));
}
