//! An ordinary input reaches selection between two startup release batches.

use super::*;
use crate::update::{RoutePage, RoutePageError, RoutePageVersion, RouteQueryFilter, RouteQueryKey};
use std::sync::atomic::{AtomicBool, Ordering};

static POLICY_BEFORE_RELEASE_DONE: AtomicBool = AtomicBool::new(false);

pub(in crate::manager) const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const ROUTES: u32 = 2_049;

fn update(announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 1,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

fn held_families(rx: mpsc::Receiver<RibUpdate>, waiters: &[(PeerId, (Afi, Safi))]) -> RibManager {
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_selection_deferral(
        SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
            waiters: waiters
                .iter()
                .map(|&(peer, family)| SelectionDeferralWaiterConfig {
                    peer: peer.into(),
                    families: vec![family],
                })
                .collect(),
        },
    )
}

pub(in crate::manager) fn gated_source(rx: mpsc::Receiver<RibUpdate>) -> RibManager {
    let source = peer_v4(SOURCE);
    let mut manager = held_families(rx, &[(source, FAMILY)]);
    manager.test_force_ungrouped = true;
    for update in receive_only_waiter(source, 1, &[FAMILY]) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(FAMILY));
    manager
}

fn private_receiver(
    manager: &mut RibManager,
    address: Ipv4Addr,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    let mut registration = registering_peer_up(peer, 2);
    let RibUpdate::PeerUp {
        outbound_tx,
        sendable_families,
        ..
    } = &mut registration
    else {
        unreachable!()
    };
    let (tx, rx) = mpsc::channel(64);
    *outbound_tx = tx;
    *sendable_families = vec![FAMILY];
    manager.handle_update(registration);
    assert!(manager.grouped_member_of(peer).is_none());
    assert!(manager.eor_pending(peer).contains(&FAMILY));
    rx
}

fn apply(rows: &mut BTreeSet<Prefix>, update: &OutboundRouteUpdate) {
    for &(prefix, _) in update.unicast_withdrawals() {
        assert!(rows.remove(&prefix), "withdrew an unadvertised prefix");
    }
    for route in update.announce.iter() {
        assert!(
            rows.insert(route.prefix),
            "announced an unchanged prefix twice"
        );
    }
}

fn receive_held_rows(manager: &mut RibManager, evpn: Vec<EvpnRibRoute>) -> BTreeSet<Prefix> {
    let routes: Vec<_> = (0..ROUTES).map(|n| make_indexed_route(n, SOURCE)).collect();
    let expected = routes.iter().map(|r| r.prefix).collect();
    let mut received = update(routes, vec![]);
    if let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut received {
        *evpn_announced = evpn;
    }
    manager.handle_update(received);
    drain_route_chunks(manager);
    assert_eq!(manager.loc_rib.len(), 0);
    expected
}

fn start_release(manager: &mut RibManager) -> BTreeSet<Prefix> {
    let expected = receive_held_rows(manager, vec![]);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(SOURCE),
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });

    expected
}

#[tokio::test(start_paused = true)]
async fn input_queued_mid_release_precedes_the_last_batch_and_its_marker() {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = gated_source(rx);
    let mut outbound = private_receiver(&mut manager, TARGET);
    let mut expected = start_release(&mut manager);

    // Drive the real continuations until this receiver has admitted its first batch.
    let mut admitted = BTreeSet::new();
    for _ in 0..ROUTES * 4 {
        assert!(
            manager.selection_convergence_held(FAMILY),
            "release completed in one turn"
        );
        if !manager.release_delivery_pending() {
            manager.resync_dirty_peers_bounded();
        }
        while let Ok(envelope) = outbound.try_recv() {
            apply(&mut admitted, &envelope);
            assert_eq!(envelope.end_of_rib, []);
        }
        if !admitted.is_empty() && !manager.release_delivery_pending() {
            break;
        }
        let before = manager.loc_rib.len();
        manager.advance_unicast_release();
        assert!(
            manager.loc_rib.len() - before <= 1024,
            "family-sized selection turn"
        );
    }
    let removed = *admitted
        .first()
        .expect("receiver saw the first release batch");
    assert!(admitted.len() < expected.len());
    assert!(expected.remove(&removed));

    // Submit both mutations to the normal primary FIFO while work remains.
    let mut other = make_v6_route(
        Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128),
        Ipv6Addr::LOCALHOST,
    );
    set_peer(&mut other, peer_v4(SOURCE));
    let probe = other.prefix;
    let mut events = manager.route_events_tx.subscribe();
    tx.try_send(update(vec![other], vec![(removed, 0)]))
        .unwrap();
    let task = tokio::spawn(manager.run_actor());
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let envelope = outbound.recv().await.expect("live receiver");
            apply(&mut admitted, &envelope);
            if !envelope.end_of_rib.is_empty() {
                assert_eq!(envelope.end_of_rib, [FAMILY]);
                assert_eq!(
                    admitted, expected,
                    "every live prefix at the initial marker"
                );
                break;
            }
        }
    })
    .await
    .expect("release did not finish");

    drop(tx);
    let final_state = task.await.unwrap();
    assert!(!final_state.eor_pending(peer_v4(TARGET)).contains(&FAMILY));
    assert!(!final_state.owes(peer_v4(TARGET), FAMILY));
    while let Ok(envelope) = outbound.try_recv() {
        assert_eq!(envelope.end_of_rib, []);
        assert!(envelope.announce.is_empty());
        assert_eq!(envelope.unicast_withdrawals().count(), 0);
    }
    let mut saw_probe = false;
    let mut saw_withdrawal = false;
    let mut v4_added_after_probe = 0;
    while let Ok(event) = events.try_recv() {
        if event.prefix == probe && event.event_type == RouteEventType::Added {
            saw_probe = true;
        }
        saw_withdrawal |= event.prefix == removed && event.event_type == RouteEventType::Withdrawn;
        if saw_probe
            && matches!(event.prefix, Prefix::V4(_))
            && event.event_type == RouteEventType::Added
        {
            v4_added_after_probe += 1;
        }
    }
    assert!(saw_probe && saw_withdrawal);
    assert!(
        v4_added_after_probe > 0,
        "the unrelated update waited for all released prefixes"
    );
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "covers the first batch seam, reply timing, final attributes and the single End-of-RIB"
)]
async fn policy_replacement_waits_for_the_running_release_batch_only() {
    use crate::manager::tests::update_groups::community_chain;

    let new_community = 0xFDE8_00C9;
    let (tx, rx) = mpsc::channel(16);
    let mut manager = gated_source(rx);
    let mut outbound = private_receiver(&mut manager, TARGET);
    let expected = start_release(&mut manager);

    // Drive the real continuations until this receiver has admitted its first batch.
    let mut admitted = BTreeSet::new();
    for _ in 0..ROUTES * 4 {
        assert!(
            manager.selection_convergence_held(FAMILY),
            "release completed in one turn"
        );
        if !manager.release_delivery_pending() {
            manager.resync_dirty_peers_bounded();
        }
        while let Ok(envelope) = outbound.try_recv() {
            apply(&mut admitted, &envelope);
            assert_eq!(envelope.end_of_rib, []);
        }
        if !admitted.is_empty() && !manager.release_delivery_pending() {
            break;
        }
        let before = manager.loc_rib.len();
        manager.advance_unicast_release();
        assert!(
            manager.loc_rib.len() - before <= 1024,
            "family-sized selection turn"
        );
    }
    assert!(!admitted.is_empty());
    assert!(admitted.len() < expected.len());

    let (reply, mut response) = oneshot::channel();
    tx.try_send(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: peer_v4(TARGET),
        export_policy: Some(community_chain(new_community)),
        reply,
    })
    .unwrap();
    POLICY_BEFORE_RELEASE_DONE.store(false, Ordering::SeqCst);
    manager.actor_turn_check = Some(|m| {
        if m.export_policy_for(peer_v4(TARGET)).is_some() && m.selection_convergence_held(FAMILY) {
            POLICY_BEFORE_RELEASE_DONE.store(true, Ordering::SeqCst);
        }
    });
    let task = tokio::spawn(manager.run_actor());

    let mut table: std::collections::BTreeMap<Prefix, Vec<u32>> = admitted
        .iter()
        .map(|&prefix| (prefix, Vec::new()))
        .collect();
    let mut markers = 0;
    let mut reply_at = None;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let envelope = if reply_at.is_some() {
                outbound.recv().await.expect("live receiver")
            } else {
                tokio::select! {
                    biased;
                    result = &mut response => {
                        assert!(result.expect("policy reply").is_ok());
                        reply_at = Some(table.len());
                        continue;
                    }
                    envelope = outbound.recv() => envelope.expect("live receiver"),
                }
            };
            for &(prefix, _) in envelope.unicast_withdrawals() {
                assert!(
                    table.remove(&prefix).is_some(),
                    "withdrew an unadvertised prefix"
                );
            }
            for route in envelope.announce.iter() {
                assert_eq!(route.path_id, 0);
                table.insert(route.prefix, route.communities().to_vec());
            }
            if !envelope.end_of_rib.is_empty() {
                assert_eq!(envelope.end_of_rib, [FAMILY]);
                markers += 1;
                if table.len() == expected.len() && reply_at.is_some() {
                    break;
                }
            }
        }
    })
    .await
    .expect("release and policy replacement did not finish");

    let reply_at = reply_at.expect("policy replacement replied");
    assert!(
        POLICY_BEFORE_RELEASE_DONE.load(Ordering::SeqCst),
        "policy replacement ran only after the whole release walk finished"
    );
    assert!(
        reply_at < expected.len(),
        "policy replacement waited for all released rows: {reply_at}/{}",
        expected.len()
    );
    assert_eq!(
        table.keys().copied().collect::<BTreeSet<_>>(),
        expected,
        "final advertised table"
    );
    assert!(
        table
            .values()
            .all(|communities| communities == &vec![new_community]),
        "every advertised route carries the replacement community"
    );
    assert_eq!(markers, 1, "one End-of-RIB after the last released route");

    drop(tx);
    let final_state = task.await.unwrap();
    assert!(!final_state.eor_pending(peer_v4(TARGET)).contains(&FAMILY));
    assert!(!final_state.owes(peer_v4(TARGET), FAMILY));
    while let Ok(envelope) = outbound.try_recv() {
        assert_eq!(envelope.end_of_rib, []);
        assert!(envelope.announce.is_empty());
        assert_eq!(envelope.unicast_withdrawals().count(), 0);
    }
}

#[test]
fn one_release_poll_admits_only_a_bounded_page_of_group_members() {
    let (_tx, rx) = mpsc::channel(8);
    let waiter = peer_v4(Ipv4Addr::new(203, 0, 113, 254));
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![FAMILY],
            }],
        });
    let connect = |manager: &mut RibManager, last| {
        let peer = peer_v4(Ipv4Addr::new(203, 0, 113, last));
        let mut registration = registering_peer_up(peer, u64::from(last));
        let (tx, rx) = mpsc::channel(8);
        let RibUpdate::PeerUp {
            outbound_tx,
            sendable_families,
            ..
        } = &mut registration
        else {
            unreachable!()
        };
        *outbound_tx = tx;
        *sendable_families = vec![FAMILY];
        manager.handle_update(registration);
        assert!(manager.grouped_member_of(peer).is_some());
        rx
    };
    let mut existing = connect(&mut manager, 2);
    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    let route = make_indexed_route(1000, SOURCE);
    let prefix = route.prefix;
    manager.handle_update(update(vec![route], vec![]));
    drain_route_chunks(&mut manager);
    assert!(
        std::iter::from_fn(|| existing.try_recv().ok())
            .any(|message| message.announce.iter().any(|row| row.prefix == prefix))
    );

    for update in receive_only_waiter(waiter, 254, &[FAMILY]) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(FAMILY));
    let mut group: Vec<_> = (3..40)
        .map(|last| (connect(&mut manager, last), false, false))
        .collect();
    for (rx, _, _) in &mut group {
        assert!(rx.try_recv().is_err(), "a held initial row left early");
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 254,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    let mut polls_with_rows = 0;
    for _ in 0..500 {
        if !manager.unicast_release_runnable() {
            break;
        }
        manager.advance_unicast_release();
        let mut rows_this_poll = 0;
        for (rx, saw_row, saw_marker) in &mut group {
            while let Ok(message) = rx.try_recv() {
                for row in message.announce.iter() {
                    assert_eq!(row.prefix, prefix);
                    assert!(!*saw_row && !*saw_marker);
                    *saw_row = true;
                    rows_this_poll += 1;
                }
                if message.end_of_rib.contains(&FAMILY) {
                    assert!(*saw_row && !*saw_marker);
                    *saw_marker = true;
                }
            }
        }
        assert!(rows_this_poll <= 16, "one poll visited the entire group");
        polls_with_rows += usize::from(rows_this_poll != 0);
    }
    assert_eq!(polls_with_rows, 3);
    assert!(!manager.unicast_release_runnable());
    assert!(group.iter().all(|(_, row, marker)| *row && *marker));
    assert!(
        std::iter::from_fn(|| existing.try_recv().ok())
            .all(|message| message.announce.is_empty() && !message.end_of_rib.contains(&FAMILY))
    );
}

/// A plain group member whose writer is full when the release delivers its
/// batch is marked dirty and counted once as a release fallback; its resync
/// sends the released row, then one marker. A member whose session closed
/// its receiver is neither marked dirty nor counted, and its `PeerDown`
/// clears its marker debt. Every other member gets the row, then one marker.
#[test]
fn a_full_or_closed_writer_in_a_release_batch_leaves_the_other_members_whole() {
    let (_tx, rx) = mpsc::channel(8);
    let waiter = peer_v4(Ipv4Addr::new(203, 0, 113, 254));
    let mut manager = held_families(rx, &[(waiter, FAMILY)]);
    for update in receive_only_waiter(waiter, 254, &[FAMILY]) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(FAMILY));
    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    let mut members: Vec<_> = (3..12)
        .map(|last| {
            let peer = peer_v4(Ipv4Addr::new(203, 0, 113, last));
            let (tx, rx) = mpsc::channel(8);
            let mut registration = registration_with_sender(peer, u64::from(last), tx);
            if let RibUpdate::PeerUp {
                sendable_families, ..
            } = &mut registration
            {
                *sendable_families = vec![FAMILY];
            }
            manager.handle_update(registration);
            (peer, rx)
        })
        .collect();
    let gid = manager.grouped_member_of(members[0].0).expect("grouped");
    assert!(
        members
            .iter()
            .all(|(peer, _)| manager.grouped_member_of(*peer) == Some(gid))
    );
    assert!(!manager.group_ribs[&gid].per_client_best);
    let route = make_indexed_route(1000, SOURCE);
    let prefix = route.prefix;
    manager.handle_update(update(vec![route], vec![]));
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.len(), 0, "held");

    // Rows and markers in arrival order; a row after the marker fails.
    let tally = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let (mut rows, mut markers) = (0, 0);
        while let Ok(message) = rx.try_recv() {
            for row in message.announce.iter() {
                assert_eq!(row.prefix, prefix);
                assert_eq!(markers, 0, "row after the marker");
                rows += 1;
            }
            markers += usize::from(message.end_of_rib.contains(&FAMILY));
        }
        (rows, markers)
    };
    for (_, rx) in &mut members {
        assert_eq!(tally(rx), (0, 0), "sent under the hold");
    }
    let full = members[0].0;
    while manager.outbound_peers[&full]
        .try_send(OutboundRouteUpdate::default())
        .is_ok()
    {}
    let (closed, closed_rx) = members.remove(1);
    drop(closed_rx);

    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 254,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    drain_unicast_release(&mut manager);
    assert_eq!(manager.loc_rib.len(), 1);
    assert!(manager.dirty_peers.contains(&full));
    assert!(!manager.dirty_peers.contains(&closed));
    assert_paced_fallbacks(
        &manager.metrics,
        &[("release_fanout", "writer_unavailable", 1.0)],
    );
    for (peer, rx) in &mut members[1..] {
        assert_eq!(tally(rx), (1, 1), "member {peer}");
        assert!(!manager.eor_pending(*peer).contains(&FAMILY));
    }

    // The full writer drains and its resync completes the member.
    assert_eq!(tally(&mut members[0].1), (0, 0));
    drain_resync_ticks(&mut manager);
    assert!(!manager.dirty_peers.contains(&full));
    assert_eq!(tally(&mut members[0].1), (1, 1), "refused member");
    assert!(!manager.eor_pending(full).contains(&FAMILY));
    assert!(!manager.owes(full, FAMILY));

    manager.handle_update(RibUpdate::PeerDown {
        peer: closed,
        session_id: 4,
    });
    assert!(!manager.outbound_peers.contains_key(&closed));
    assert!(manager.grouped_member_of(closed).is_none());
    assert!(manager.eor_pending(closed).is_empty());
    for (_, rx) in &mut members {
        assert_eq!(tally(rx), (0, 0), "a later pass resent the row or marker");
    }
    assert_paced_fallbacks(
        &manager.metrics,
        &[("release_fanout", "writer_unavailable", 1.0)],
    );
}

fn page(
    manager: &mut RibManager,
    accept_releasing: bool,
    filter: Option<RouteQueryFilter>,
    cursor: Option<(RouteQueryKey, RoutePageVersion)>,
) -> oneshot::Receiver<Result<RoutePage, RoutePageError>> {
    let (reply, response) = oneshot::channel();
    let (after, expected_version) = cursor.unzip();
    manager.serve_general_query(RibUpdate::QueryRoutesPage {
        accept_releasing,
        live: false,
        scope: RouteQueryScope::Best,
        filter,
        after,
        expected_version,
        page_size: 1,
        reply,
    });
    response
}

#[tokio::test(start_paused = true)]
async fn marked_pages_report_partial_and_empty_results_while_legacy_reads_wait() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = gated_source(rx);
    let expected = start_release(&mut manager);
    while manager.unicast_release_in_progress(Afi::Ipv4)
        && (manager.loc_rib.len() < 2 || manager.release_delivery_pending())
    {
        manager.advance_unicast_release();
    }
    let first = page(&mut manager, true, None, None)
        .try_recv()
        .unwrap()
        .unwrap();
    assert_eq!(first.releasing, [true, false]);
    assert!(first.has_more && first.total < u64::from(ROUTES));
    let empty = page(&mut manager, true, Some(Box::new(|_| false)), None)
        .try_recv()
        .unwrap()
        .unwrap();
    assert_eq!(empty.releasing, [true, false]);
    assert!(empty.routes.is_empty() && !empty.has_more);
    let mut legacy = page(&mut manager, false, None, None);
    let absent = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 51), 32));
    let (reply, mut missing) = oneshot::channel();
    manager.serve_general_query(RibUpdate::LookupBestPath {
        prefix: absent,
        reply,
    });
    assert!(matches!(
        legacy.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        missing.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    let prior_count = manager.loc_rib.len();
    while manager.unicast_release_runnable() && manager.loc_rib.len() == prior_count {
        manager.advance_unicast_release();
    }
    assert!(manager.loc_rib.len() > prior_count);
    let cursor = (route_query_key(first.routes.last().unwrap()), first.version);
    assert!(matches!(
        page(&mut manager, true, None, Some(cursor)).try_recv(),
        Ok(Err(RoutePageError::Invalidated))
    ));
    let task = tokio::spawn(manager.run_actor());
    let completed = legacy.await.unwrap().unwrap();
    assert_eq!(completed.releasing, [false, false]);
    assert_eq!(completed.total, expected.len() as u64);
    assert!(missing.await.unwrap().is_none());
    drop(tx);
    drop(task.await.unwrap());
}

fn gr_session(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    family: (Afi, Safi),
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let mut up = registering_peer_up(peer, session_id);
    let RibUpdate::PeerUp {
        outbound_tx,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    let (tx, rx) = mpsc::channel(64);
    *outbound_tx = tx;
    *sendable_families = vec![family];
    manager.handle_update(up);
    rx
}

#[derive(Default)]
struct InitialTable {
    rows: BTreeSet<Prefix>,
    markers: usize,
}

impl InitialTable {
    fn receive(&mut self, receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(message) = receiver.try_recv() {
            assert_eq!(self.markers, 0, "delivery after the initial marker");
            apply(&mut self.rows, &message);
            if !message.end_of_rib.is_empty() {
                assert_eq!(message.end_of_rib, [FAMILY]);
                self.markers += 1;
            }
        }
    }
}

// A held IPv4 read keeps service overdue, but a cut in another
// family's drain must still offer ordinary unfenced reads a turn.
async fn check_reads_after_owed_cut(manager: &mut RibManager, pending: Prefix) {
    let (queries, rx) = mpsc::channel(4);
    manager.query_rx = rx;
    let (reply, mut lookup) = oneshot::channel();
    manager.serve_general_query(RibUpdate::LookupBestPath {
        prefix: pending,
        reply,
    });
    let now = tokio::time::Instant::now();
    manager.service_deadline = Some(now);
    let timer = ExpiryTimer::GrStale;
    for blocked in [false, true] {
        if blocked {
            manager.expiry_cutoffs.observe(timer, Some(now), now, 1);
        }
        let (reply, mut groups) = oneshot::channel();
        queries
            .try_send(RibUpdate::QueryPeerGroups { reply })
            .unwrap();
        assert!(!manager.offer_paced_service());
        manager.after_owed_cut().await;
        assert!(groups.try_recv().is_ok());
    }
    let (reply, mut mutation) = oneshot::channel();
    queries
        .try_send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: vec![],
            reply,
        })
        .unwrap();
    manager.after_owed_cut().await;
    assert_eq!(manager.expiry_cutoffs.remaining(timer), 1);
    assert!(matches!(
        mutation.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    manager.expiry_cutoffs.clear(timer);
    manager.after_owed_cut().await;
    assert!(mutation.try_recv().is_ok());
    assert!(matches!(
        lookup.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    manager.service_deadline = None;
}

#[tokio::test(start_paused = true)]
async fn rearmed_collision_stage_keeps_the_private_cursor_open_until_its_live_replay_finishes() {
    let survivor = peer_v4(Ipv4Addr::new(203, 0, 113, 10));
    let new_waiter = peer_v4(Ipv4Addr::new(203, 0, 113, 11));
    let evpn_waiter = peer_v4(Ipv4Addr::new(203, 0, 113, 12));
    let evpn = (Afi::L2Vpn, Safi::Evpn);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = held_families(
        rx,
        &[
            (survivor, FAMILY),
            (new_waiter, FAMILY),
            (evpn_waiter, evpn),
        ],
    );
    manager.test_force_ungrouped = true;
    let _surviving_session = gr_session(&mut manager, survivor, 11, FAMILY);
    let _replacement = gr_session(&mut manager, survivor, 12, FAMILY);
    let _evpn = gr_session(&mut manager, evpn_waiter, 1, evpn);
    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    let mut target = private_receiver(&mut manager, TARGET);
    let mut wanted = receive_held_rows(&mut manager, vec![make_evpn_imet(SOURCE, 7)]);
    manager.handle_update(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    });
    assert!(manager.unicast_release_runnable() && !manager.selection_deferred(FAMILY));
    let mut first = InitialTable::default();
    while first.rows.is_empty() || manager.release_delivery_pending() {
        assert!(manager.unicast_release_runnable());
        manager.advance_unicast_release();
        if !manager.release_delivery_pending() {
            manager.resync_dirty_peers_bounded();
        }
        first.receive(&mut target);
    }
    assert_eq!(first.markers, 0);
    let processed = *first.rows.first().unwrap();
    let pending = *wanted
        .iter()
        .find(|prefix| manager.loc_rib.get(prefix).is_none())
        .unwrap();

    let _new = gr_session(&mut manager, new_waiter, 1, FAMILY);
    assert!(manager.selection_deferred(FAMILY));
    assert!(!manager.unicast_release_runnable());
    assert!(manager.unicast_release_in_progress(FAMILY.0));

    check_reads_after_owed_cut(&mut manager, pending).await;
    let late_address = Ipv4Addr::new(192, 0, 2, 3);
    let mut late = private_receiver(&mut manager, late_address);
    manager.handle_update(update(vec![], vec![(processed, 0), (pending, 0)]));
    drain_route_chunks(&mut manager);
    wanted.remove(&processed);
    wanted.remove(&pending);
    let mut second = InitialTable::default();
    for _ in 0..8 {
        manager.resync_dirty_peers_bounded();
        first.receive(&mut target);
        second.receive(&mut late);
    }
    assert_eq!((first.markers, second.markers), (0, 0));
    assert!(
        manager.owes(peer_v4(TARGET), FAMILY),
        "open cursor lost its tail"
    );
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert!(manager.selection_deferred(FAMILY));
    manager.handle_update(RibUpdate::EndOfRib {
        peer: new_waiter,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    for _ in 0..ROUTES {
        if !manager.unicast_release_runnable() && !manager.resync_tick_pending() {
            break;
        }
        manager.advance_unicast_release();
        if !manager.release_delivery_pending() {
            manager.resync_dirty_peers_bounded();
        }
        first.receive(&mut target);
        second.receive(&mut late);
    }
    for table in [first, second] {
        assert_eq!(table.rows, wanted);
        assert_eq!(table.markers, 1);
    }
    assert!(!manager.selection_convergence_held(FAMILY));
    assert!(manager.selection_deferred(evpn));
    assert_eq!(manager.loc_rib.evpn_len(), 0);
}

#[test]
fn repeated_mutation_of_a_crowded_prefix_allows_cold_release_keys_to_finish() {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = gated_source(rx);
    let mut hot = make_indexed_route(0, SOURCE);
    // More paths than two selection budgets; more cold keys than one
    // inventory batch. The hot prefix is in the first inventory batch.
    let cold: Vec<_> = (1..=300).map(|n| make_indexed_route(n, SOURCE)).collect();
    let mut all = cold.clone();
    all.extend((0..2500).map(|id| {
        let mut route = hot.clone();
        route.path_id = id;
        route
    }));
    manager.handle_update(update(all, vec![]));
    drain_route_chunks(&mut manager);
    assert!(manager.loc_rib.is_empty());
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(SOURCE),
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    let mut mutations = 0;
    for _ in 0..256 {
        manager.advance_unicast_release();
        if cold
            .iter()
            .all(|route| manager.loc_rib.get(&route.prefix).is_some())
        {
            break;
        }
        if !manager.release_delivery_pending() {
            mutations += 1;
            hot.next_hop = if hot.next_hop == IpAddr::V4(SOURCE) {
                IpAddr::V4(TARGET)
            } else {
                IpAddr::V4(SOURCE)
            };
            manager.handle_update(update(vec![hot.clone()], vec![]));
            drain_route_chunks(&mut manager);
        }
    }
    assert!(
        mutations >= 2,
        "the input did not change between release steps"
    );
    assert!(
        cold.iter()
            .all(|route| manager.loc_rib.get(&route.prefix).is_some()),
        "the contested prefix starved cold keys in a later inventory batch"
    );
    drain_unicast_release(&mut manager);
    assert_eq!(manager.loc_rib.len(), cold.len() + 1);
    assert_eq!(
        manager.loc_rib.get(&hot.prefix).unwrap().next_hop,
        hot.next_hop
    );
    assert!(!manager.selection_convergence_held(FAMILY));
}

#[tokio::test(start_paused = true)]
async fn a_late_receiver_replaced_mid_release_gets_a_fresh_table_and_one_marker() {
    let (tx, rx) = mpsc::channel(8);
    let mut m = gated_source(rx);
    let mut witness = private_receiver(&mut m, Ipv4Addr::new(203, 0, 113, 7));
    let expected = start_release(&mut m);
    for _ in 0..128 {
        m.advance_unicast_release();
        if !m.loc_rib.is_empty() && !m.release_delivery_pending() {
            break;
        }
    }
    assert!((1..expected.len()).contains(&m.loc_rib.len()));
    let peer = peer_v4(TARGET);
    let mut old = private_receiver(&mut m, TARGET);
    assert!(m.late_release_join_pending(peer, FAMILY));
    tx.try_send(RibUpdate::PeerDown {
        peer,
        session_id: 2,
    })
    .unwrap();
    assert!(m.drain_ready_updates().await);
    assert!(!m.late_release_join_pending(peer, FAMILY));
    assert!(!m.release_peer_batch(None, 10).contains(&peer));
    assert!(!m.eor_pending(peer).contains(&FAMILY));
    let (out, mut new) = mpsc::channel(64);
    tx.try_send(super::lifecycle::test_peer_up(peer, 3, out))
        .unwrap();
    tx.try_send(RibUpdate::LateSessionEnd(Box::new(RibUpdate::PeerDown {
        peer,
        session_id: 2,
    })))
    .unwrap();
    let actor = tokio::spawn(m.run_actor());
    for rx in [&mut new, &mut witness] {
        let mut table = InitialTable::default();
        tokio::time::timeout(Duration::from_secs(10), async {
            while table.markers == 0 {
                let update = rx.recv().await.expect("receiver remains live");
                apply(&mut table.rows, &update);
                if !update.end_of_rib.is_empty() {
                    assert_eq!(update.end_of_rib, [FAMILY]);
                    table.markers += 1;
                }
            }
        })
        .await
        .expect("missing release marker");
        assert_eq!(table.rows, expected);
    }
    drop(tx);
    let m = actor.await.unwrap();
    assert!(old.try_recv().is_err() && new.is_empty() && witness.is_empty());
    assert_eq!(m.current_session_id(peer), Some(3));
    assert!(!m.owes(peer, FAMILY) && !m.eor_pending(peer).contains(&FAMILY));
    assert!(!m.unicast_release_runnable());
}

#[test]
fn live_joins_on_both_sides_of_enrollment_receive_the_full_released_family() {
    let (_tx, rx) = mpsc::channel(8);
    let source = peer_v4(SOURCE);
    let v6 = (Afi::Ipv6, Safi::Unicast);
    let v6_waiter = peer_v4(Ipv4Addr::new(203, 0, 113, 254));
    let mut manager = held_families(rx, &[(source, FAMILY), (v6_waiter, v6)]);
    manager.test_force_ungrouped = true;
    let _source = gr_session(&mut manager, source, 1, FAMILY);
    let mut v6_receiver = gr_session(&mut manager, v6_waiter, 1, v6);
    for n in 10..50 {
        register_test_peer(&mut manager, peer_v4(Ipv4Addr::new(10, 0, 0, n)), 1);
    }
    let expected = start_release(&mut manager);
    // The first peer page ends among 10.0.0.10..49, before any key is consumed.
    manager.advance_unicast_release();
    assert_eq!(manager.loc_rib.len(), 0);
    let mut receivers: Vec<_> = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(203, 0, 113, 1)]
        .map(|address| {
            (
                private_receiver(&mut manager, address),
                InitialTable::default(),
            )
        })
        .into();
    while manager.loc_rib.is_empty() || manager.release_delivery_pending() {
        assert!(manager.unicast_release_runnable());
        manager.advance_unicast_release();
    }
    assert!(manager.loc_rib.len() < expected.len());
    receivers.push((
        private_receiver(&mut manager, TARGET),
        InitialTable::default(),
    ));

    for _ in 0..ROUTES {
        if !manager.unicast_release_runnable() && !manager.resync_tick_pending() {
            break;
        }
        manager.advance_unicast_release();
        if !manager.release_delivery_pending() {
            manager.resync_dirty_peers_bounded();
        }
        for (receiver, table) in &mut receivers {
            table.receive(receiver);
        }
    }
    for (_, table) in receivers {
        assert_eq!(table.markers, 1);
        assert_eq!(table.rows, expected);
    }
    assert!(manager.selection_deferred(v6));
    assert_ne!(manager.release_peer_batch(None, 1), []);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: v6_waiter,
        session_id: 1,
        afi: v6.0,
        safi: v6.1,
    });
    drain_unicast_release(&mut manager);
    manager.resync_dirty_peers_bounded();
    assert_eq!(v6_receiver.try_recv().unwrap().end_of_rib, [v6]);
    assert!(!manager.unicast_release_runnable());
    assert_eq!(manager.release_peer_batch(None, 1), []);
    let later = peer_v4(Ipv4Addr::new(203, 0, 113, 2));
    register_test_peer(&mut manager, later, 7);
    assert_eq!(manager.current_session_id(later), Some(7));
    assert_eq!(manager.release_peer_batch(None, 1), []);
}

fn deny_local_pref_from(local_pref: u32) -> rustbgpd_policy::PolicyChain {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications};
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: Some(local_pref),
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }])
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one release transcript checks admission, refusal and corrective replay of per-client-best denials"
)]
fn a_pcb_release_tells_a_refused_client_of_its_denials() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = gated_source(rx);
    manager.test_force_ungrouped = false;
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let deny = deny_local_pref_from(200);
    let register = |manager: &mut RibManager, peer: PeerId| {
        let (tx, rx) = mpsc::channel(8);
        let mut registration = registering_peer_up(peer, 2);
        if let RibUpdate::PeerUp {
            outbound_tx,
            export_policy,
            sendable_families,
            per_client_best,
            ..
        } = &mut registration
        {
            *outbound_tx = tx;
            *export_policy = Some(deny.clone());
            *sendable_families = vec![FAMILY];
            *per_client_best = true;
        }
        manager.handle_update(registration);
        rx
    };
    let fast = peer_v4(TARGET);
    let slow = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    let mut fast_rx = register(&mut manager, fast);
    let mut slow_rx = register(&mut manager, slow);
    let gid = manager.grouped_member_of(fast).unwrap();
    assert_eq!(manager.grouped_member_of(slow), Some(gid));
    assert!(manager.group_ribs[&gid].per_client_best);
    let denied = 385;
    let mut routes: Vec<_> = (1..=denied)
        .map(|path_id| {
            let mut path = make_route_with_lp(prefix, SOURCE, 300);
            path.path_id = path_id;
            path
        })
        .collect();
    routes.push(make_route_with_lp(prefix, SOURCE, 100));
    manager.handle_update(update(routes, vec![]));
    drain_route_chunks(&mut manager);
    let sender = manager.outbound_peers[&slow].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}

    let totals = |manager: &RibManager| {
        [fast, slow].map(|peer| {
            manager
                .export_policy_counters
                .get(&peer)
                .map_or(0, |counters| {
                    counters.snapshot().export_policy_routes_denied
                })
        })
    };
    let before_release = totals(&manager);
    let mut events = manager.route_events_tx.subscribe();
    let captures = manager.adj_rib_out_commit_stats.group_table_captures;
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(SOURCE),
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    // The policy decides, not the writer: the slow client is told too.
    let mut told = HashSet::new();
    while manager.unicast_release_runnable() {
        let prior = totals(&manager);
        manager.advance_unicast_release();
        let current = totals(&manager);
        for i in 0..2 {
            assert!(current[i] - prior[i] <= 128, "unpaced policy counters");
        }
        let before = told.len();
        while let Ok(event) = events.try_recv() {
            if event.event_type == RouteEventType::PolicyFiltered {
                let target = event.target_peer.unwrap();
                assert!(told.insert((target, event.path_id)), "duplicate denial");
            }
        }
        assert!(
            told.len() - before <= crate::loc_rib::registration_page_rows(),
            "unpaced denial events"
        );
    }
    let expected = [fast, slow].map(|peer| (1..=denied).map(move |id| (peer.addr(), id)));
    assert_eq!(told, expected.into_iter().flatten().collect());
    assert_eq!(
        totals(&manager),
        before_release.map(|n| n + u64::from(denied)),
        "policy evaluations count even when the writer refuses the send"
    );
    assert_eq!(
        manager.adj_rib_out_commit_stats.group_table_captures,
        captures
    );
    assert!(manager.dirty_peers.contains(&slow));
    assert_eq!(denials(&manager, slow).len(), denied as usize);
    let mut rows = 0;
    let mut markers = 0;
    while let Ok(update) = fast_rx.try_recv() {
        rows += update.announce.len();
        if update.end_of_rib.contains(&FAMILY) {
            assert_eq!(rows, 1);
            markers += 1;
        }
    }
    assert_eq!((rows, markers), (1, 1));
    while let Ok(update) = slow_rx.try_recv() {
        assert!(update.announce.is_empty() && update.end_of_rib.is_empty());
    }
    manager.resync_dirty_peers_bounded();
    while let Ok(event) = events.try_recv() {
        assert_ne!(event.event_type, RouteEventType::PolicyFiltered, "repeated");
    }
    assert!(!manager.dirty_peers.contains(&slow));
    let mut rows = 0;
    let mut markers = 0;
    while let Ok(update) = slow_rx.try_recv() {
        rows += update.announce.len();
        if update.end_of_rib.contains(&FAMILY) {
            assert_eq!(rows, 1);
            markers += 1;
        }
    }
    assert_eq!((rows, markers), (1, 1));
}

// Work a startup release spends on one group of route-server clients that
// were Established during the hold. `per_client` selects RFC 7947 per-client
// best; the ordinary single-best group of the same shape is the control.

const PROBE_SOURCE: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

#[derive(Debug)]
struct ReleaseWork {
    polls: usize,
    longest_fenced_polls: usize,
    longest_fenced: Duration,
    elapsed: Duration,
    handoffs: usize,
}

fn client(n: usize) -> PeerId {
    let high = u8::try_from(n / 200).unwrap();
    let low = u8::try_from(n % 200).unwrap() + 1;
    peer_v4(Ipv4Addr::new(10, 200, high, low))
}

fn held_client_group(
    members: usize,
    rows: u32,
    per_client: bool,
) -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = gated_source(rx);
    manager.test_force_ungrouped = false;
    let receivers = (0..members)
        .map(|n| {
            let mut registration = registering_peer_up(client(n), 2);
            let RibUpdate::PeerUp {
                outbound_tx,
                sendable_families,
                per_client_best,
                ..
            } = &mut registration
            else {
                unreachable!()
            };
            // No send is refused, so every count below is the clean path.
            let (out, rx) = mpsc::channel(rows as usize + 64);
            *outbound_tx = out;
            *sendable_families = vec![FAMILY];
            *per_client_best = per_client;
            manager.handle_update(registration);
            rx
        })
        .collect();
    let gid = manager
        .grouped_member_of(client(0))
        .expect("grouped client");
    for n in 0..members {
        assert_eq!(manager.grouped_member_of(client(n)), Some(gid));
    }
    assert_eq!(manager.group_ribs[&gid].per_client_best, per_client);
    manager.handle_update(update(
        (0..rows).map(|n| make_indexed_route(n, SOURCE)).collect(),
        vec![],
    ));
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.len(), 0);
    assert!(manager.selection_deferred(FAMILY));
    (manager, tx, receivers)
}

#[test]
fn paged_release_counts_preexisting_refusals_as_slots_become_visible() {
    use super::exportability::MockExactExportEncoder;
    use crate::update::ExactExportKey;

    // A 16-member delivery page leaves the last client on a third page.
    let (mut manager, _tx, mut receivers) = held_client_group(33, 2, false);
    let prefix = make_indexed_route(0, SOURCE).prefix;
    let allowed = make_indexed_route(1, SOURCE).prefix;
    let refused = ExactExportKey::Unicast(prefix, 0);
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(1, [refused.clone()]);
    for n in 0..receivers.len() {
        let peer = client(n);
        manager.peer_export_encoders.insert(peer, encoder.clone());
        manager.set_exact_export_rejection(peer, refused.clone(), true);
    }
    let gid = manager.grouped_member_of(client(0)).unwrap();
    assert!(manager.group_ribs[&gid].table.get(&prefix, 0).is_none());

    drive_release(&mut manager);

    assert!(manager.group_ribs[&gid].table.get(&prefix, 0).is_some());
    for (n, receiver) in receivers.iter_mut().enumerate() {
        let peer = client(n);
        let mut wire = BTreeSet::new();
        while let Ok(update) = receiver.try_recv() {
            apply(&mut wire, &update);
        }
        assert_eq!(wire, BTreeSet::from([allowed]), "client {n}");
        assert!(manager.peer_unexportable[&peer].contains(&refused));
        assert!(manager.initial_group_admitted_counts(peer).is_none());
        assert_eq!(
            manager.grouped_advertised_count(peer),
            Some(1),
            "client {n}"
        );
        assert_eq!(manager.grouped_family_counts(peer), Some(vec![(FAMILY, 1)]));
    }
}

fn source_end_of_rib() -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(SOURCE),
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    }
}

#[test]
fn vrp_walk_keeps_even_a_small_release_behind_the_new_verdict() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let mut manager = gated_source(mpsc::channel(1).1);
    let mut outbound = private_receiver(&mut manager, TARGET);
    let key = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24);
    let row = make_route_with_as_path(key, SOURCE, vec![65001]);
    manager.handle_update(update(vec![row], vec![]));
    drain_route_chunks(&mut manager);
    manager.handle_rpki_cache_update(Arc::new(VrpTable::new(vec![])), None);
    let vrp = VrpEntry {
        prefix: key.addr.into(),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    };
    let mut delta = vec![
        VrpEntry {
            prefix: Ipv4Addr::LOCALHOST.into(),
            ..vrp.clone()
        };
        crate::loc_rib::REGISTRATION_PAGE_SIZE
    ];
    delta.push(vrp.clone());
    manager.start_vrp_walk(Arc::new(VrpTable::new(vec![vrp])), Some(delta), None);
    manager.handle_update(source_end_of_rib());
    assert!(manager.selection_deferred(FAMILY));
    assert!(outbound.try_recv().is_err());
    while manager.advance_validation_walk() {}
    assert!(manager.loc_rib.is_empty());
    drain_unicast_release(&mut manager);
    drain_resync_ticks(&mut manager);
    let first = outbound.try_recv().unwrap();
    assert_eq!(first.announce[0].validation_state, RpkiValidation::Valid);
    assert_eq!(
        manager
            .loc_rib
            .get(&Prefix::V4(key))
            .unwrap()
            .validation_state,
        RpkiValidation::Valid
    );
}

/// A due timer runs before the normal turn, so while a second validation
/// update keeps the head it must itself advance the release that both wait for.
#[tokio::test(start_paused = true)]
async fn a_due_timer_advances_the_release_that_a_validation_update_waits_for() {
    let (tx, rx) = mpsc::channel(4);
    let mut manager = gated_source(rx);
    let _outbound = private_receiver(&mut manager, TARGET);
    start_release(&mut manager);
    for _ in 0..2 {
        tx.try_send(RibUpdate::ValidationTables {
            update: rustbgpd_rpki::RpkiTableUpdate {
                table: Arc::new(rustbgpd_rpki::VrpTable::new(vec![])),
                delta: None,
            }
            .into(),
            admission: None,
        })
        .unwrap();
    }
    let now = tokio::time::Instant::now();
    let timer = ExpiryTimer::SelectionDeferral;
    let backlog = manager.primary_backlog();
    manager
        .expiry_cutoffs
        .observe(timer, Some(now), now, backlog);
    let mut turns = 0;
    while manager.release_owns_selection() {
        assert!(manager.drain_before_expiry(timer).await);
        turns += 1;
        assert!(turns <= ROUTES * 4, "the release ends");
    }
    assert!(turns > 1);
    assert_eq!(manager.expiry_cutoffs.remaining(timer), 1);
    assert!(manager.vrp_table.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_waiting_validation_permit_does_not_block_an_update_or_get_lost_at_eof() {
    let (tx, rx) = mpsc::channel(4);
    let mut m = gated_source(rx);
    start_release(&mut m);
    let gate = Arc::new(tokio::sync::Semaphore::new(1));
    tx.try_send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::ValidationTableUpdate {
            vrps: Some(rustbgpd_rpki::RpkiTableUpdate {
                table: Arc::new(rustbgpd_rpki::VrpTable::new(vec![])),
                delta: None,
            }),
            aspas: Some(rustbgpd_rpki::AspaTableUpdate {
                table: Arc::new(rustbgpd_rpki::AspaTable::new(vec![])),
                changed_customer_asns: None,
            }),
        },
        admission: Some(gate.clone().try_acquire_owned().unwrap()),
    })
    .unwrap();
    let extra = make_indexed_route(ROUTES + 1, SOURCE);
    let key = extra.prefix;
    tx.try_send(update(vec![extra], vec![])).unwrap();
    drop(tx);
    let now = tokio::time::Instant::now();
    let timer = ExpiryTimer::SelectionDeferral;
    m.expiry_cutoffs
        .observe(timer, Some(now), now, m.primary_backlog());
    for left in (0..2).rev() {
        assert!(m.drain_before_expiry(timer).await);
        assert_eq!(m.expiry_cutoffs.remaining(timer), left);
    }
    // The charged UPDATE's own route chunk must finish before expiry.
    assert!(m.drain_before_expiry(timer).await);
    assert!(!m.drain_before_expiry(timer).await);
    assert!(m.release_owns_selection());
    assert!(m.ribs[&peer_v4(SOURCE)].get(&key, 0).is_some());
    assert_eq!(gate.available_permits(), 0);
    assert!(m.vrp_table.is_none() && m.aspa_table.is_none());
    let m = Box::pin(m.run_actor()).await;
    assert!(m.vrp_table.is_some() && m.aspa_table.is_some());
    assert_eq!(gate.available_permits(), 1);
    assert!(m.loc_rib.get(&key).is_some());
}

#[test]
fn vrp_install_waits_for_older_release_selection_delivery_and_markers() {
    let manager = release_before_snapshot(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate {
            table: Arc::new(rustbgpd_rpki::VrpTable::new(vec![])),
            delta: None,
        }
        .into(),
        admission: None,
    });
    assert!(manager.vrp_table.is_some());
}

#[test]
fn aspa_install_waits_for_older_release_selection_delivery_and_markers() {
    let manager = release_before_snapshot(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate {
            table: Arc::new(rustbgpd_rpki::AspaTable::new(vec![])),
            changed_customer_asns: None,
        }
        .into(),
        admission: None,
    });
    assert!(manager.aspa_table.is_some());
}

fn release_before_snapshot(update: RibUpdate) -> RibManager {
    let (tx, rx) = mpsc::channel(4);
    let mut manager = gated_source(rx);
    let mut outbound = private_receiver(&mut manager, TARGET);
    let expected = start_release(&mut manager);
    tx.try_send(update).unwrap();
    let mut delivery = false;
    let mut rows = BTreeSet::new();
    let mut marker = false;
    while manager.release_owns_selection() {
        delivery |= manager.release_delivery_pending();
        assert!(manager.try_recv_primary().is_none());
        manager.advance_unicast_release();
        if !manager.release_delivery_pending() {
            manager.resync_dirty_peers_bounded();
        }
        while let Ok(u) = outbound.try_recv() {
            apply(&mut rows, &u);
            marker |= u.end_of_rib.contains(&FAMILY);
        }
    }
    assert!(delivery);
    assert_eq!(rows, expected);
    assert!(marker);
    assert!(manager.advance_validation_walk());
    while manager.advance_validation_walk() {}
    manager
}

fn drive_release(manager: &mut RibManager) -> ReleaseWork {
    let handoffs = EXECUTOR_HANDOFFS.with(|handoffs| handoffs.get().0);
    let start = Instant::now();
    manager.handle_update(source_end_of_rib());
    let mut work = ReleaseWork {
        polls: 0,
        longest_fenced_polls: 0,
        longest_fenced: Duration::ZERO,
        elapsed: Duration::ZERO,
        handoffs: 0,
    };
    let mut run = 0;
    let mut fence = None;
    // The actor loop admits primary input and timers only when this is false.
    while manager.unicast_release_runnable() {
        let opened = *fence.get_or_insert_with(Instant::now);
        manager.advance_unicast_release();
        work.polls += 1;
        if manager.release_delivery_pending() {
            run += 1;
            work.longest_fenced_polls = work.longest_fenced_polls.max(run);
        } else {
            if run > 0 {
                work.longest_fenced = work.longest_fenced.max(opened.elapsed());
            }
            run = 0;
            fence = None;
        }
    }
    work.elapsed = start.elapsed();
    work.handoffs = EXECUTOR_HANDOFFS.with(|handoffs| handoffs.get().0) - handoffs;
    work
}

/// Row-carrying envelopes for the busiest member, and the largest envelope.
fn tally(receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>], rows: u32) -> (usize, usize) {
    let (mut most, mut largest) = (0, 0);
    for receiver in receivers {
        let (mut envelopes, mut seen, mut markers) = (0, BTreeSet::new(), 0);
        while let Ok(update) = receiver.try_recv() {
            if !update.announce.is_empty() {
                envelopes += 1;
                largest = largest.max(update.announce.len());
                apply(&mut seen, &update);
            }
            markers += usize::from(update.end_of_rib.contains(&FAMILY));
        }
        assert_eq!((seen.len(), markers), (rows as usize, 1));
        most = most.max(envelopes);
    }
    (most, largest)
}

#[test]
fn a_per_client_best_release_batch_is_not_paged_by_prefix_times_member() {
    for (members, rows) in [(4_usize, 64_u32), (32, 64), (32, 256), (40, 1_024)] {
        let [ordinary, per_client] = [false, true].map(|per_client| {
            let (mut manager, _tx, mut receivers) = held_client_group(members, rows, per_client);
            let work = drive_release(&mut manager);
            let (envelopes, largest) = tally(&mut receivers, rows);
            eprintln!(
                "release-work per_client_best={per_client} members={members} rows={rows} \
                 fenced_polls={} total_polls={} handoffs={} envelopes_per_member={envelopes} \
                 max_rows_per_envelope={largest}",
                work.longest_fenced_polls, work.polls, work.handoffs
            );
            (work, envelopes, largest)
        });
        // One source and one candidate: four ranking units a prefix, 128 a poll.
        // Nothing else separates the two groups: no poll per prefix, none per
        // member, and in particular no denial poll for a member with no denials.
        let ranking = (rows as usize).div_ceil(32) + 2;
        assert!(
            per_client.0.longest_fenced_polls <= ordinary.0.longest_fenced_polls + ranking,
            "{members}x{rows}: {} fenced polls against {} for the ordinary group",
            per_client.0.longest_fenced_polls,
            ordinary.0.longest_fenced_polls
        );
        assert_eq!(per_client.0.handoffs, ordinary.0.handoffs);
        assert_eq!((per_client.1, per_client.2), (1, rows as usize));
        assert_eq!((ordinary.1, ordinary.2), (1, rows as usize));
    }
}

const TIMED_SHAPES: [(usize, u32); 2] = [(32, 16_384), (150, 16_384)];

#[test]
#[ignore = "indicative wall-clock probe; run by name in an optimized profile"]
fn timing_client_group_release_direct_drive() {
    for (members, rows) in TIMED_SHAPES {
        for per_client in [false, true] {
            let (mut manager, _tx, mut receivers) = held_client_group(members, rows, per_client);
            let work = drive_release(&mut manager);
            let (envelopes, largest) = tally(&mut receivers, rows);
            eprintln!(
                "release-direct per_client_best={per_client} members={members} rows={rows} \
                 wall_ms={:.1} longest_fenced_ms={:.1} fenced_polls={} total_polls={} \
                 ns_per_poll={} handoffs={} envelopes_per_member={envelopes} \
                 max_rows_per_envelope={largest}",
                work.elapsed.as_secs_f64() * 1e3,
                work.longest_fenced.as_secs_f64() * 1e3,
                work.longest_fenced_polls,
                work.polls,
                work.elapsed.as_nanos() / work.polls as u128,
                work.handoffs
            );
        }
    }
}

/// An unrelated peer's IPv6 UPDATE, timed from the primary queue to its receiver.
async fn primary_lane_probe(
    tx: &mpsc::Sender<RibUpdate>,
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    n: u32,
) -> Duration {
    let [high, low] = [n >> 16, n & 0xffff].map(|half| u16::try_from(half).unwrap());
    let prefix = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, high, low), 128);
    let mut probe = update(vec![make_v6_route(prefix, PROBE_SOURCE)], vec![]);
    if let RibUpdate::RoutesReceived { peer, .. } = &mut probe {
        *peer = PeerId::from_addr(IpAddr::V6(PROBE_SOURCE));
    }
    let sent = Instant::now();
    tx.send(probe).await.unwrap();
    loop {
        let update = tokio::time::timeout(Duration::from_mins(20), receiver.recv())
            .await
            .expect("probe delivered")
            .expect("actor alive");
        if update
            .announce
            .iter()
            .any(|row| row.prefix == Prefix::V6(prefix))
        {
            return sent.elapsed();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "indicative wall-clock probe; run by name in an optimized profile"]
async fn timing_client_group_release_through_the_actor_loop() {
    for (members, rows) in TIMED_SHAPES {
        for per_client in [false, true] {
            let (mut manager, tx, receivers) = held_client_group(members, rows, per_client);
            manager.handle_update(registering_peer_up(
                PeerId::from_addr(IpAddr::V6(PROBE_SOURCE)),
                1,
            ));
            let mut registration = registering_peer_up(peer_v4(Ipv4Addr::new(203, 0, 113, 9)), 1);
            let RibUpdate::PeerUp {
                outbound_tx,
                sendable_families,
                ..
            } = &mut registration
            else {
                unreachable!()
            };
            let (out, mut probe_rx) = mpsc::channel(64);
            *outbound_tx = out;
            *sendable_families = vec![V6];
            manager.handle_update(registration);
            let actor = tokio::spawn(manager.run());
            let idle = primary_lane_probe(&tx, &mut probe_rx, 0).await;

            let start = Instant::now();
            tx.send(source_end_of_rib()).await.unwrap();
            let clients: Vec<_> = receivers
                .into_iter()
                .map(|mut receiver| {
                    tokio::spawn(async move {
                        let (mut envelopes, mut seen, mut largest) = (0_usize, 0_usize, 0_usize);
                        loop {
                            let update = receiver.recv().await.expect("actor alive");
                            if !update.announce.is_empty() {
                                envelopes += 1;
                                seen += update.announce.len();
                                largest = largest.max(update.announce.len());
                            }
                            if update.end_of_rib.contains(&FAMILY) {
                                return (envelopes, seen, largest, Instant::now());
                            }
                        }
                    })
                })
                .collect();
            let all = tokio::spawn(async move {
                let mut results = Vec::new();
                for client in clients {
                    results.push(client.await.unwrap());
                }
                results
            });
            let (mut probes, mut worst, mut total) = (0_u32, Duration::ZERO, Duration::ZERO);
            while !all.is_finished() {
                probes += 1;
                let wait = primary_lane_probe(&tx, &mut probe_rx, probes).await;
                worst = worst.max(wait);
                total += wait;
            }
            let results = all.await.unwrap();
            let last_marker = results.iter().map(|r| r.3).max().unwrap();
            eprintln!(
                "release-actor per_client_best={per_client} members={members} rows={rows} \
                 wall_ms={:.1} probe_idle_us={} probe_worst_ms={:.1} probe_mean_ms={:.2} \
                 probes={probes} envelopes_per_member={}..{} rows_per_member={}..{} \
                 max_rows_per_envelope={}",
                (last_marker - start).as_secs_f64() * 1e3,
                idle.as_micros(),
                worst.as_secs_f64() * 1e3,
                total.as_secs_f64() * 1e3 / f64::from(probes.max(1)),
                results.iter().map(|r| r.0).min().unwrap(),
                results.iter().map(|r| r.0).max().unwrap(),
                results.iter().map(|r| r.1).min().unwrap(),
                results.iter().map(|r| r.1).max().unwrap(),
                results.iter().map(|r| r.2).max().unwrap(),
            );
            drop(tx);
            actor.await.unwrap();
        }
    }
}

// A route-server client group whose members also source routes, checked
// against a ranking computed here from the announced candidates.

const RS_AS: u32 = 65_000;
const OTHER_SOURCE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const DENIED_FROM: u32 = 200;

fn client_addr(n: usize) -> Ipv4Addr {
    let IpAddr::V4(address) = client(n).addr() else {
        unreachable!()
    };
    address
}

fn client_asn(n: usize) -> u32 {
    64_600 + u32::try_from(n).unwrap()
}

fn rs_client(
    manager: &mut RibManager,
    n: usize,
    rs_control: bool,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    if rs_control {
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer: client(n),
            session_id: 2,
            rs_control_asn: Some(RS_AS),
        });
    }
    let mut registration = registering_peer_up(client(n), 2);
    let RibUpdate::PeerUp {
        peer_asn,
        outbound_tx,
        export_policy,
        sendable_families,
        per_client_best,
        ..
    } = &mut registration
    else {
        unreachable!()
    };
    let (tx, rx) = mpsc::channel(capacity);
    *peer_asn = client_asn(n);
    *outbound_tx = tx;
    *export_policy = Some(deny_local_pref_from(DENIED_FROM));
    *sendable_families = vec![FAMILY];
    *per_client_best = true;
    manager.handle_update(registration);
    rx
}

fn candidate(n: u32, source: Ipv4Addr, local_pref: u32) -> Route {
    let Prefix::V4(prefix) = make_indexed_route(n, source).prefix else {
        unreachable!()
    };
    make_route_with_lp(prefix, source, local_pref)
}

/// Standard community `0:asn`: do not announce to that client.
fn hidden_from(mut route: Route, asn: u32) -> Route {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![asn]));
    });
    route
}

fn routes_from(
    peer: PeerId,
    session_id: u64,
    announced: Vec<Route>,
    withdrawn: Vec<Prefix>,
) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer,
        session_id,
        announced,
        withdrawn: withdrawn.into_iter().map(|prefix| (prefix, 0)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// Every announced candidate, as the test sent it.
#[derive(Default)]
struct Candidates(BTreeMap<Prefix, Vec<Route>>);

impl Candidates {
    fn send(&mut self, manager: &mut RibManager, session_id: u64, announced: Vec<Route>) {
        let peer = announced[0].peer;
        for route in &announced {
            let paths = self.0.entry(route.prefix).or_default();
            paths.retain(|old| (old.peer, old.path_id) != (route.peer, route.path_id));
            paths.push(route.clone());
        }
        manager.handle_update(routes_from(peer, session_id, announced, vec![]));
        drain_route_chunks(manager);
    }

    fn withdraw(
        &mut self,
        manager: &mut RibManager,
        peer: PeerId,
        session_id: u64,
        prefixes: Vec<Prefix>,
    ) {
        for prefix in &prefixes {
            let paths = self.0.get_mut(prefix).expect("announced prefix");
            paths.retain(|old| old.peer != peer);
            if paths.is_empty() {
                self.0.remove(prefix);
            }
        }
        manager.handle_update(routes_from(peer, session_id, vec![], prefixes));
        drain_route_chunks(manager);
    }

    /// The first candidate in best-path order that policy permits, the
    /// client did not source and no control community hides from it.
    fn table(
        &self,
        member: PeerId,
        rs_control_asn: Option<u32>,
    ) -> BTreeMap<Prefix, (PeerId, u32)> {
        let mut table = BTreeMap::new();
        for (prefix, paths) in &self.0 {
            let mut ranked: Vec<_> = paths.iter().collect();
            ranked.sort_by(|a, b| crate::best_path::best_path_cmp(a, b));
            if let Some(best) = ranked.into_iter().find(|route| {
                route.local_pref() < DENIED_FROM
                    && route.peer != member
                    && !rs_control_asn.is_some_and(|asn| route.communities().contains(&asn))
            }) {
                table.insert(*prefix, (best.peer, best.local_pref()));
            }
        }
        table
    }
}

#[derive(Default)]
struct ClientTable {
    rows: BTreeMap<Prefix, (PeerId, u32)>,
    envelopes: usize,
    largest: usize,
    markers: usize,
    // A corrective resync may repeat a row the client already holds.
    replayed: bool,
}

impl ClientTable {
    fn receive(&mut self, receiver: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(update) = receiver.try_recv() {
            let rows = !update.announce.is_empty() || update.unicast_withdrawals().next().is_some();
            assert!(!rows || self.markers == 0, "a row followed End-of-RIB");
            self.envelopes += usize::from(rows);
            self.largest = self.largest.max(update.announce.len());
            for &(prefix, _) in update.unicast_withdrawals() {
                assert!(
                    self.rows.remove(&prefix).is_some(),
                    "withdrew {prefix} twice"
                );
            }
            for route in update.announce.iter() {
                assert_eq!(route.path_id, 0);
                let row = (route.peer, route.local_pref());
                assert!(
                    self.rows.insert(route.prefix, row) != Some(row) || self.replayed,
                    "announced {} unchanged",
                    route.prefix
                );
            }
            self.markers += usize::from(update.end_of_rib.contains(&FAMILY));
        }
    }
}

fn denials(manager: &RibManager, peer: PeerId) -> BTreeSet<(Prefix, PeerId, u32)> {
    manager
        .recorded_denials(peer)
        .values()
        .flat_map(crate::manager::PolicyFilteredBucket::iter)
        .map(|key| {
            assert_eq!(key.target_peer, peer);
            (key.prefix, key.source_peer, key.path_id)
        })
        .collect()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one transcript populates the group, changes it under a hold and checks every client"
)]
fn per_client_best_release_matches_the_ranking_for_every_client() {
    const CLIENTS: usize = 20;
    const SLOW: usize = 7;
    const CROWDED: u32 = 900;
    let source = peer_v4(SOURCE);
    let other = peer_v4(OTHER_SOURCE);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = false;
    register_test_peer(&mut manager, source, 77);
    register_test_peer(&mut manager, other, 1);
    // Even clients enforce control communities, on both 16-member pages.
    let rs_control = |n: usize| n.is_multiple_of(2).then(|| client_asn(n));
    let mut receivers: Vec<_> = (0..CLIENTS)
        .map(|n| rs_client(&mut manager, n, rs_control(n).is_some(), 512))
        .collect();
    let gid = manager.grouped_member_of(client(0)).expect("grouped");
    for n in 0..CLIENTS {
        assert_eq!(manager.grouped_member_of(client(n)), Some(gid));
    }
    assert!(manager.group_ribs[&gid].per_client_best);
    for receiver in &mut receivers {
        while receiver.try_recv().is_ok() {}
    }

    // Populate: every prefix has two to four candidates of mixed preference,
    // some denied, some hidden from one control-enforcing client.
    let mut sent = Candidates::default();
    let mut tables: Vec<ClientTable> = (0..CLIENTS).map(|_| ClientTable::default()).collect();
    let lp = |n: u32, salt: u32| 100 + 10 * ((n * 7 + salt * 13) % 12);
    let from_source = |n: u32| {
        let route = candidate(n, SOURCE, lp(n, 1));
        match n % 11 {
            0 => hidden_from(route, client_asn(4)),
            5 => hidden_from(route, client_asn(18)),
            _ => route,
        }
    };
    sent.send(&mut manager, 77, (0..300).map(from_source).collect());
    sent.send(
        &mut manager,
        1,
        (0..300)
            .map(|n| candidate(n, OTHER_SOURCE, lp(n, 2)))
            .collect(),
    );
    for member in [0_usize, 1] {
        let salt = 3 + u32::try_from(member).unwrap();
        sent.send(
            &mut manager,
            2,
            (0..300)
                .filter(|n| n % 3 != salt % 3)
                .map(|n| candidate(n, client_addr(member), lp(n, salt)))
                .collect(),
        );
    }
    for (n, receiver) in receivers.iter_mut().enumerate() {
        tables[n].receive(receiver);
        assert_eq!(
            tables[n].rows,
            sent.table(client(n), rs_control(n)),
            "client {n} before the hold"
        );
        tables[n].envelopes = 0;
    }
    // Control communities change what a client is sent.
    assert_ne!(
        sent.table(client(4), rs_control(4)),
        sent.table(client(4), None)
    );

    // Hold the family with the tables populated, then change it underneath.
    manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: source.into(),
            families: vec![FAMILY],
        }],
    });
    arm_selection_waiter(&mut manager, source, &[FAMILY]);
    assert!(manager.selection_deferred(FAMILY));
    for n in 0..CLIENTS {
        manager.owe_eor(client(n), FAMILY);
    }
    let prefix_of = |n: u32| candidate(n, SOURCE, 0).prefix;
    // Whole prefixes disappear, a winner disappears, a client becomes the
    // source of the best path, a denied path takes the top rank, and new
    // prefixes arrive. One prefix has more denied paths than a denial page.
    for (peer, session) in [(source, 77), (other, 1), (client(0), 2), (client(1), 2)] {
        let gone: Vec<_> = (0..300)
            .filter(|n| n % 7 == 0)
            .map(prefix_of)
            .filter(|prefix| {
                sent.0
                    .get(prefix)
                    .is_some_and(|paths| paths.iter().any(|route| route.peer == peer))
            })
            .collect();
        sent.withdraw(&mut manager, peer, session, gone);
    }
    let winners_gone = (0..300).filter(|n| n % 7 == 1).map(prefix_of).collect();
    sent.withdraw(&mut manager, source, 77, winners_gone);
    sent.send(
        &mut manager,
        2,
        (0..360)
            .filter(|n| n % 7 == 2 || *n >= 300)
            .map(|n| candidate(n, client_addr(0), 190))
            .collect(),
    );
    let mut denied: Vec<_> = (0..360)
        .filter(|n| n % 7 == 3 || *n >= 330)
        .map(|n| candidate(n, OTHER_SOURCE, 300))
        .collect();
    denied.extend((1..=200).map(|path_id| {
        let mut path = candidate(CROWDED, OTHER_SOURCE, 300);
        path.path_id = path_id;
        path
    }));
    sent.send(&mut manager, 1, denied);
    sent.send(
        &mut manager,
        77,
        (300..360)
            .chain([CROWDED])
            .map(|n| candidate(n, SOURCE, 120))
            .collect(),
    );
    sent.send(
        &mut manager,
        2,
        vec![candidate(CROWDED, client_addr(1), 150)],
    );
    for (n, receiver) in receivers.iter_mut().enumerate() {
        tables[n].receive(receiver);
        assert_eq!(
            (tables[n].envelopes, tables[n].markers),
            (0, 0),
            "client {n} was sent a change under the hold"
        );
    }
    // One client's writer is full for the whole release.
    let slow = manager.outbound_peers[&client(SLOW)].clone();
    while slow.try_send(OutboundRouteUpdate::default()).is_ok() {}

    manager.handle_update(RibUpdate::EndOfRib {
        peer: source,
        session_id: 77,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    drain_unicast_release(&mut manager);
    assert!(manager.dirty_peers.contains(&client(SLOW)));
    crate::manager::tests::assert_paced_fallbacks(
        &manager.metrics,
        &[("release_fanout", "writer_unavailable", 1.0)],
    );
    let expected = |n: usize| sent.table(client(n), rs_control(n));
    for (n, receiver) in receivers.iter_mut().enumerate() {
        if n == SLOW {
            continue;
        }
        tables[n].receive(receiver);
        assert_eq!(tables[n].rows, expected(n), "client {n} after the release");
        assert_eq!(tables[n].markers, 1, "client {n} End-of-RIB");
        // One stage for the batch and one for the crowded prefix.
        assert_eq!(tables[n].envelopes, 2, "client {n} envelopes");
    }
    // The refused client recovers through its corrective resync.
    tables[SLOW].receive(&mut receivers[SLOW]);
    assert_eq!((tables[SLOW].envelopes, tables[SLOW].markers), (0, 0));
    drain_resync_ticks(&mut manager);
    assert!(!manager.dirty_peers.contains(&client(SLOW)));
    tables[SLOW].replayed = true;
    tables[SLOW].receive(&mut receivers[SLOW]);
    assert_eq!(tables[SLOW].rows, expected(SLOW), "refused client");
    assert_eq!(tables[SLOW].markers, 1, "refused client End-of-RIB");
    while manager.advance_denial_scans() {}

    // A client that sources the best path takes the next one.
    let taken_over = prefix_of(2);
    assert_eq!(expected(3)[&taken_over].0, client(0));
    assert_ne!(expected(0)[&taken_over].0, client(0));
    // Denials are the group's, minus the client's own paths.
    let group = &manager.group_ribs[&gid];
    let all: HashSet<Prefix> = sent.0.keys().copied().collect();
    let crowded = prefix_of(CROWDED);
    for (n, table) in tables.iter().enumerate() {
        let from_group: BTreeSet<_> = group
            .policy_filtered_for_member(client(n), &all)
            .into_iter()
            .map(|key| (key.prefix, key.source_peer, key.path_id))
            .collect();
        let recorded = denials(&manager, client(n));
        assert_eq!(recorded, from_group, "client {n} denials");
        assert_eq!(
            recorded.iter().filter(|key| key.0 == crowded).count(),
            200,
            "client {n} crowded prefix"
        );
        assert!(recorded.contains(&(prefix_of(3), other, 0)));
        assert!(recorded.iter().all(|key| sent.0.contains_key(&key.0)));
        assert_eq!(
            group.advertised_count_for(client(n)),
            table.rows.len(),
            "client {n} advertised count"
        );
    }

    // The synchronous ranking of every prefix finds nothing left to change.
    let before: Vec<_> = (0..CLIENTS).map(|n| denials(&manager, client(n))).collect();
    let mut events = manager.route_events_tx.subscribe();
    manager.distribute_changes(&all, &all);
    for (n, receiver) in receivers.iter_mut().enumerate() {
        assert!(receiver.try_recv().is_err(), "client {n} synchronous delta");
        assert_eq!(denials(&manager, client(n)), before[n]);
    }
    assert!(events.try_recv().is_err());
}

#[test]
fn a_denial_heavy_per_client_best_batch_is_staged_in_bounded_parts() {
    const PREFIXES: u32 = 3_000;
    const DENIED: u32 = 8;
    // Nine work units a prefix: the first stage to reach 2,048 holds 228.
    const STAGE: u32 = 228;
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = gated_source(rx);
    manager.test_force_ungrouped = false;
    let mut receivers: Vec<_> = (0..4)
        .map(|n| rs_client(&mut manager, n, false, 256))
        .collect();
    let mut routes = Vec::new();
    for n in 0..PREFIXES {
        routes.push(candidate(n, SOURCE, 100));
        routes.extend((1..=DENIED).map(|path_id| {
            let mut path = candidate(n, SOURCE, 300);
            path.path_id = path_id;
            path
        }));
    }
    manager.handle_update(update(routes, vec![]));
    drain_route_chunks(&mut manager);
    let denied = |manager: &RibManager| {
        manager
            .export_policy_counters
            .get(&client(0))
            .map_or(0, |counters| {
                counters.snapshot().export_policy_routes_denied
            })
    };
    let before_release = denied(&manager);
    manager.handle_update(source_end_of_rib());
    let mut largest = 0;
    while manager.unicast_release_runnable() {
        let before = denied(&manager);
        manager.advance_unicast_release();
        largest = largest.max(denied(&manager) - before);
    }
    // Each prefix is under a denial page, so none is staged alone. A full
    // batch of 1,024 prefixes carries 8,192 denials, more than one group
    // stage or member page may.
    assert_eq!(largest, u64::from(STAGE * DENIED), "denials in one poll");
    assert_eq!(
        denied(&manager) - before_release,
        u64::from(PREFIXES * DENIED)
    );
    while manager.advance_denial_scans() {}
    for (n, receiver) in receivers.iter_mut().enumerate() {
        let mut table = ClientTable::default();
        table.receive(receiver);
        assert_eq!((table.rows.len(), table.markers), (PREFIXES as usize, 1));
        assert_eq!(table.largest, STAGE as usize, "client {n}");
        assert_eq!(
            denials(&manager, client(n)).len(),
            (PREFIXES * DENIED) as usize
        );
    }
}

mod per_client_best_release;
mod retirement;

#[tokio::test(start_paused = true)]
async fn delivery_serves_independent_reads_but_not_a_partial_advertised_batch() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = gated_source(rx);
    let mut out = private_receiver(&mut manager, TARGET);
    let expected = start_release(&mut manager);
    while !manager.release_delivery_pending() {
        assert!(manager.unicast_release_runnable());
        manager.advance_unicast_release();
    }
    let (queries, rx) = mpsc::channel(4);
    manager.query_rx = rx;
    let (reply, mut count) = oneshot::channel();
    queries
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    let (reply, mut groups) = oneshot::channel();
    queries
        .try_send(RibUpdate::QueryPeerGroups { reply })
        .unwrap();
    let (reply, mut advertised) = oneshot::channel();
    queries
        .try_send(RibUpdate::QueryRoutesPage {
            accept_releasing: true,
            live: false,
            scope: RouteQueryScope::Advertised {
                peer: peer_v4(TARGET),
            },
            filter: None,
            after: None,
            expected_version: None,
            page_size: 1,
            reply,
        })
        .unwrap();
    assert!(!manager.offer_paced_service());
    assert_eq!(count.try_recv().unwrap(), 0, "last complete table");
    assert!(groups.try_recv().is_err(), "one read per opportunity");
    assert!(!manager.offer_paced_service());
    assert_eq!(groups.try_recv().unwrap(), manager.peer_group);
    assert!(!manager.offer_paced_service());
    assert!(matches!(
        advertised.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(manager.release_delivery_pending());
    while manager.release_delivery_pending() {
        manager.advance_unicast_release();
    }
    manager.offer_paced_service();
    assert_eq!(
        advertised.try_recv().unwrap().unwrap().releasing,
        [true, false]
    );
    drain_unicast_release(&mut manager);
    drain_resync_ticks(&mut manager);
    let mut table = InitialTable::default();
    table.receive(&mut out);
    assert_eq!((table.rows, table.markers), (expected, 1));
}

#[tokio::test(start_paused = true)]
async fn delivery_does_not_apply_or_pass_a_general_mutation() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = gated_source(rx);
    let _out = private_receiver(&mut manager, TARGET);
    start_release(&mut manager);
    while !manager.release_delivery_pending() {
        assert!(manager.unicast_release_runnable());
        manager.advance_unicast_release();
    }
    let (queries, rx) = mpsc::channel(2);
    manager.query_rx = rx;
    let (reply, mut mutation) = oneshot::channel();
    queries
        .try_send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: vec![],
            reply,
        })
        .unwrap();
    let (reply, mut groups) = oneshot::channel();
    queries
        .try_send(RibUpdate::QueryPeerGroups { reply })
        .unwrap();
    for _ in 0..2 {
        assert!(!manager.offer_paced_service());
        assert!(matches!(
            mutation.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(matches!(
            groups.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
    }
    while manager.release_delivery_pending() {
        manager.advance_unicast_release();
    }
    manager.drain_queries(2);
    assert!(mutation.try_recv().unwrap().is_ok());
    assert_eq!(groups.try_recv().unwrap(), manager.peer_group);
}

/// A staged release delivery owns the actor until its members have consumed
/// it: the overtake lane is closed and reads nothing ahead of the channel.
#[tokio::test(start_paused = true)]
async fn a_staged_release_delivery_keeps_the_overtake_lane_closed() {
    use crate::manager::Overtake;
    use rustbgpd_telemetry::metrics::RibInboundOvertakeSeam;
    let (tx, rx) = mpsc::channel(16);
    let mut manager = gated_source(rx);
    let _outbound = private_receiver(&mut manager, TARGET);
    let _expected = start_release(&mut manager);
    for _ in 0..ROUTES * 4 {
        if manager.release_delivery_pending() {
            break;
        }
        manager.advance_unicast_release();
    }
    assert!(manager.release_delivery_pending());
    let other = Ipv4Addr::new(198, 51, 100, 77);
    let small = Ipv4Addr::new(198, 51, 100, 78);
    let table = (0..600_u32)
        .map(|n| make_route(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32), other))
        .collect();
    tx.try_send(super::lifecycle::test_routes_received(
        peer_v4(other),
        table,
    ))
    .unwrap();
    tx.try_send(super::lifecycle::test_routes_received(
        peer_v4(small),
        vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32),
            small,
        )],
    ))
    .unwrap();
    assert!(matches!(
        manager.take_overtake(RibInboundOvertakeSeam::Drain),
        Overtake::Keep
    ));
    assert_eq!(manager.parked.len(), 0, "a closed lane reads nothing");
}

/// While a restart's selection deferral may still hold a family, a queued
/// `PeerUp` can arm the hold for every prefix of it, so nothing passes
/// queued session work: with the gate dormant, and with it armed.
#[tokio::test(start_paused = true)]
async fn a_selection_deferral_that_may_hold_keeps_the_overtake_lane_closed() {
    use crate::manager::Overtake;
    use rustbgpd_telemetry::metrics::RibInboundOvertakeSeam;
    for armed in [false, true] {
        let (tx, rx) = mpsc::channel(16);
        let mut manager = if armed {
            gated_source(rx)
        } else {
            held_families(rx, &[(peer_v4(SOURCE), FAMILY)])
        };
        let deferral = manager.selection_deferral.as_ref().unwrap();
        assert!(deferral.may_hold());
        assert_eq!(deferral.is_gated(FAMILY), armed);
        let other = Ipv4Addr::new(198, 51, 100, 77);
        let small = Ipv4Addr::new(198, 51, 100, 78);
        let table = (0..600_u32)
            .map(|n| make_route(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + n), 32), other))
            .collect();
        tx.try_send(super::lifecycle::test_routes_received(
            peer_v4(other),
            table,
        ))
        .unwrap();
        tx.try_send(super::lifecycle::test_routes_received(
            peer_v4(small),
            vec![make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32),
                small,
            )],
        ))
        .unwrap();
        assert!(
            matches!(
                manager.take_overtake(RibInboundOvertakeSeam::Drain),
                Overtake::Keep
            ),
            "armed={armed}"
        );
        assert_eq!(manager.parked.len(), 0, "armed={armed}: nothing is read");
        // The same queue passes once the deferral is gone.
        manager.selection_deferral = None;
        assert!(
            matches!(
                manager.take_overtake(RibInboundOvertakeSeam::Drain),
                Overtake::Admit(_)
            ),
            "armed={armed}"
        );
    }
}

async fn expect_release_rows(
    outbound: &mut mpsc::Receiver<OutboundRouteUpdate>,
    key: Prefix,
    local_pref: u32,
    other: Prefix,
) {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut rows = BTreeSet::new();
        loop {
            let update = outbound.recv().await.expect("live receiver");
            apply(&mut rows, &update);
            for row in update.announce.iter().filter(|row| row.prefix == key) {
                assert_eq!(row.local_pref(), local_pref);
            }
            if !update.end_of_rib.is_empty() {
                assert_eq!(update.end_of_rib, [FAMILY]);
                assert_eq!(rows, BTreeSet::from([key, other]));
                break;
            }
        }
    })
    .await
    .expect("release reaches its marker");
}

fn check_no_more_release_rows(outbound: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    while let Ok(update) = outbound.try_recv() {
        assert!(update.announce.is_empty() && update.end_of_rib.is_empty());
        assert_eq!(update.unicast_withdrawals().count(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn finite_mailbox_changes_before_release_deliver_current_winner_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static RELEASE_TURNS: AtomicUsize = AtomicUsize::new(0);
    for paths in [1_100, 2_200] {
        let (tx, rx) = mpsc::channel(16);
        let mut manager = gated_source(rx);
        let mut outbound = private_receiver(&mut manager, TARGET);
        let candidates: Vec<_> = (0..paths)
            .map(|id| {
                let mut route = candidate(0, SOURCE, 100 + id);
                route.path_id = id;
                route
            })
            .collect();
        let key = candidates[0].prefix;
        let cold = make_indexed_route(9, SOURCE);
        let cold_key = cold.prefix;
        manager.handle_update(update(candidates, vec![]));
        drain_route_chunks(&mut manager);
        assert!(manager.loc_rib.is_empty());
        RELEASE_TURNS.store(0, Ordering::Relaxed);
        manager.actor_turn_check = Some(|m| {
            if m.unicast_release_in_progress(FAMILY.0) {
                RELEASE_TURNS.fetch_add(1, Ordering::Relaxed);
            }
        });
        let task = tokio::spawn(manager.run_actor());
        tx.send(update(vec![cold], vec![(key, paths - 1)]))
            .await
            .unwrap();

        // A FIFO reply confirms the withdrawal was handled while the family was held.
        let (reply, received) = oneshot::channel();
        tx.send(RibUpdate::QueryPeerOutboundState {
            peer: peer_v4(SOURCE),
            reply,
        })
        .await
        .unwrap();
        assert!(received.await.unwrap().selection_deferral[0].active);
        assert!(outbound.try_recv().is_err());

        tx.send(source_end_of_rib()).await.unwrap();
        expect_release_rows(&mut outbound, key, 100 + paths - 2, cold_key).await;
        drop(tx);
        let manager = task.await.unwrap();
        let winner = manager.loc_rib.get(&key).unwrap();
        assert_eq!(
            (winner.path_id, winner.local_pref()),
            (paths - 2, 100 + paths - 2)
        );
        assert!(!manager.eor_pending(peer_v4(TARGET)).contains(&FAMILY));
        check_no_more_release_rows(&mut outbound);
        assert!(RELEASE_TURNS.load(Ordering::Relaxed) > 1);
    }
}

#[tokio::test(start_paused = true)]
async fn one_replacement_after_partial_selection_delivers_current_winner() {
    check_replacement_after_partial_selection(2_200, 1, 0).await;
}

#[tokio::test(start_paused = true)]
async fn release_finishes_one_key_after_the_eighth_discard() {
    use crate::manager::initial_member_replay::MAX_REARMS;
    for paths in [2_200, 3_300] {
        for receivers in [8, 32] {
            check_replacement_after_partial_selection(paths, receivers, MAX_REARMS - 1).await;
        }
    }
}

async fn check_replacement_after_partial_selection(paths: u32, receivers: u8, prior_discards: u16) {
    use crate::manager::selection_deferral::UnicastReleases;
    let (tx, rx) = mpsc::channel(16);
    let mut manager = gated_source(rx);
    let mut observers = vec![private_receiver(&mut manager, TARGET)];
    observers.extend(
        (1..receivers).map(|n| private_receiver(&mut manager, Ipv4Addr::new(198, 51, 100, n))),
    );
    let other = Ipv4Addr::new(192, 0, 2, 3);
    register_test_peer(&mut manager, peer_v4(other), 1);
    let candidates = (0..paths)
        .map(|id| {
            let mut row = candidate(0, SOURCE, if id == paths - 1 { 500 } else { 100 });
            row.path_id = id;
            row
        })
        .collect();
    manager.handle_update(update(candidates, vec![]));
    drain_route_chunks(&mut manager);
    manager.handle_update(source_end_of_rib());

    // Hand the actor a partially visited prefix, before its first publication.
    let replacement = candidate(0, SOURCE, 600);
    let key = replacement.prefix;
    UnicastReleases::start_step_capture();
    crate::adj_rib_in::AdjRibIn::take_path_visits();
    let mut visits = 0;
    for _ in 0..=2 {
        manager.advance_unicast_release();
        visits = crate::adj_rib_in::AdjRibIn::take_path_visits();
        if visits != 0 {
            break;
        }
    }
    assert_eq!(visits, 1_024, "first page of the live fold");
    manager
        .unicast_release
        .seed_walk_discards(FAMILY.0, prior_discards);
    assert!(manager.loc_rib.get(&key).is_none());
    assert!(manager.selection_convergence_held(FAMILY));
    assert!(!manager.release_delivery_pending());

    let mut events = manager.route_events_tx.subscribe();
    tx.try_send(update(vec![replacement], vec![])).unwrap();
    let unrelated = make_indexed_route(9, other);
    let other_key = unrelated.prefix;
    let mut input = update(vec![unrelated], vec![]);
    let RibUpdate::RoutesReceived { peer, .. } = &mut input else {
        unreachable!()
    };
    *peer = peer_v4(other);
    tx.try_send(input).unwrap();

    let task = tokio::spawn(manager.run_actor());
    for observer in &mut observers {
        expect_release_rows(observer, key, 600, other_key).await;
    }
    drop(tx);
    let manager = task.await.unwrap();
    let winner = manager.loc_rib.get(&key).unwrap();
    assert_eq!((winner.path_id, winner.local_pref()), (0, 600));
    assert!(!manager.eor_pending(peer_v4(TARGET)).contains(&FAMILY));
    for observer in &mut observers {
        check_no_more_release_rows(observer);
    }
    let mut publications = Vec::new();
    while let Ok(event) = events.try_recv() {
        if event.prefix == key
            && matches!(
                event.event_type,
                RouteEventType::Added | RouteEventType::BestChanged | RouteEventType::Withdrawn
            )
        {
            publications.push((event.event_type, event.path_id));
        }
    }
    assert_eq!(publications, [(RouteEventType::Added, 0)]);
    let steps = UnicastReleases::take_step_capture();
    let over_budget: Vec<_> = steps.iter().copied().filter(|&n| n > 1_024).collect();
    let fallbacks = counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "release_selection"), ("cause", "lag")],
    );
    if prior_discards == 0 {
        assert_eq!(over_budget, [] as [usize; 0], "{steps:?}");
        assert!(fallbacks.abs() < f64::EPSILON);
    } else {
        assert_eq!(
            over_budget,
            [paths as usize + 2],
            "one live source and the commit, receivers={receivers}: {steps:?}"
        );
        assert!((fallbacks - 1.0).abs() < f64::EPSILON);
    }
}

fn crowded_paths(count: u32) -> Vec<Route> {
    (0..count)
        .map(|id| {
            let mut row = candidate(0, SOURCE, 100);
            row.path_id = id;
            row
        })
        .collect()
}

/// A receiver's live rows as `(path_id, local_pref)`, across any marker.
#[derive(Default)]
struct LiveTable {
    rows: BTreeMap<Prefix, (u32, u32)>,
    markers: usize,
}

impl LiveTable {
    fn receive(&mut self, update: &OutboundRouteUpdate) {
        for &(prefix, _) in update.unicast_withdrawals() {
            assert!(
                self.rows.remove(&prefix).is_some(),
                "withdrew {prefix} twice"
            );
        }
        for route in update.announce.iter() {
            let row = (route.path_id, route.local_pref());
            assert_ne!(
                self.rows.insert(route.prefix, row),
                Some(row),
                "announced {} unchanged",
                route.prefix
            );
        }
        if !update.end_of_rib.is_empty() {
            assert_eq!(update.end_of_rib, [FAMILY]);
            self.markers += 1;
        }
    }
}

/// Queue one ordinary change before every physical actor poll, faster than
/// the walk lets the actor admit them. Each replaces a path of the crowded
/// prefix, apart from one independent row. The walk must reach its discard
/// limit and finish the prefix with changes still queued. The clock does not
/// advance during these polls, so End-of-RIB is checked after the changes stop.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one trace covers the discards, the forced finish and receiver settlement"
)]
async fn release_finishes_a_crowded_prefix_under_sustained_changes() {
    use crate::manager::initial_member_replay::MAX_REARMS;
    use crate::manager::selection_deferral::UnicastReleases;
    use std::future::{Future, poll_fn};

    // A fold takes six calls, more than the widest gap between changes.
    const PATHS: u32 = 6_000;
    const POLLS: u32 = 64;
    let (tx, rx) = mpsc::channel(128);
    let mut manager = gated_source(rx);
    // Settle each change alone, so no window depends on elapsed real time.
    manager.distribution_window_limits.messages = 1;
    let metrics = manager.metrics.clone();
    let mut receivers: Vec<_> = (0..8)
        .map(|n| {
            let outbound = private_receiver(&mut manager, Ipv4Addr::new(198, 51, 100, n));
            (outbound, LiveTable::default())
        })
        .collect();
    let other = Ipv4Addr::new(192, 0, 2, 3);
    register_test_peer(&mut manager, peer_v4(other), 1);
    let independent = make_indexed_route(9, other);
    let other_key = independent.prefix;
    let other_row = (independent.path_id, independent.local_pref());
    let mut independent = Some(routes_from(peer_v4(other), 1, vec![independent], vec![]));
    let candidates = crowded_paths(PATHS);
    let key = candidates[0].prefix;
    manager.handle_update(update(candidates, vec![]));
    drain_route_chunks(&mut manager);
    assert!(manager.loc_rib.is_empty());
    let mut events = manager.route_events_tx.subscribe();

    tx.try_send(source_end_of_rib()).unwrap();
    UnicastReleases::take_discards();
    UnicastReleases::start_step_capture();
    let mut actor = Box::pin(manager.run_actor());
    // Per poll: its release calls' steps, all discards so far and the
    // messages left in the mailbox.
    let mut trace = Vec::new();
    let mut discards = 0;
    let mut other_selected = None;
    let mut finished = None;
    for poll in 0..POLLS {
        let change = independent
            .take_if(|_| poll == 1)
            .unwrap_or_else(|| update(vec![candidate(0, SOURCE, 600 + poll)], vec![]));
        tx.try_send(change).unwrap();
        let pending = poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx).is_pending())).await;
        assert!(pending, "the actor stopped at poll {poll}");
        let steps = UnicastReleases::take_step_capture();
        UnicastReleases::start_step_capture();
        discards += UnicastReleases::take_discards();
        if finished.is_none() && steps.iter().any(|&n| n > 1_024) {
            finished = Some(trace.len());
            assert_paced_fallbacks(&metrics, &[("release_selection", "lag", 1.0)]);
        } else if finished.is_none() {
            assert_paced_fallbacks(&metrics, &[]);
        }
        trace.push((steps, discards, tx.max_capacity() - tx.capacity()));
        while let Ok(event) = events.try_recv() {
            if event.prefix == other_key && event.event_type == RouteEventType::Added {
                other_selected.get_or_insert(trace.len() - 1);
            }
        }
        for (outbound, table) in &mut receivers {
            while let Ok(message) = outbound.try_recv() {
                table.receive(&message);
            }
        }
        // Give each poll the cooperative budget of its own task poll.
        tokio::task::yield_now().await;
    }
    let limit = usize::from(MAX_REARMS);
    assert_eq!(discards, limit, "{trace:?}");
    let finished = finished.unwrap_or_else(|| panic!("never finished: {trace:?}"));
    let (_, discarded, queued) = trace[finished];
    assert_eq!(discarded, limit, "{trace:?}");
    assert!(queued > 0, "no change was queued at the finish: {trace:?}");
    assert!(
        other_selected.is_some_and(|poll| poll < finished),
        "independent row at {other_selected:?}: {trace:?}"
    );

    // Stop the changes, but keep the mailbox open while the receivers drain.
    let task = tokio::spawn(actor);
    let last = (0, 600 + POLLS - 1);
    let expected = BTreeMap::from([(key, last), (other_key, other_row)]);
    for (outbound, table) in &mut receivers {
        tokio::time::timeout(Duration::from_secs(10), async {
            while table.markers == 0 || table.rows != expected {
                table.receive(&outbound.recv().await.expect("live receiver"));
            }
        })
        .await
        .expect("receiver converges on the last replacement");
    }
    drop(tx);
    let manager = task.await.unwrap();
    let winner = manager.loc_rib.get(&key).unwrap();
    assert_eq!((winner.path_id, winner.local_pref()), last);
    assert!(!manager.selection_convergence_held(FAMILY));
    for (outbound, table) in &mut receivers {
        check_no_more_release_rows(outbound);
        assert_eq!(table.markers, 1);
    }
    assert_eq!(UnicastReleases::take_discards(), 0);
    let over_budget: Vec<_> = trace
        .iter()
        .flat_map(|(steps, ..)| steps.iter().copied())
        .chain(UnicastReleases::take_step_capture())
        .filter(|&steps| steps > 1_024)
        .collect();
    assert_eq!(
        over_budget,
        [PATHS as usize + 2],
        "one live source and the commit: {trace:?}"
    );
    assert_paced_fallbacks(&metrics, &[("release_selection", "lag", 1.0)]);
}

/// Reevaluating a live receiver's export policy changes no candidate, but
/// its notice still discards the partial selection of every current prefix.
#[test]
fn export_reevaluation_mid_selection_counts_as_the_eighth_discard() {
    use crate::manager::initial_member_replay::MAX_REARMS;
    use crate::manager::selection_deferral::UnicastReleases;

    let mut manager = gated_source(mpsc::channel(1).1);
    let mut outbound = private_receiver(&mut manager, TARGET);
    let candidates = crowded_paths(1_100);
    let key = candidates[0].prefix;
    manager.handle_update(update(candidates, vec![]));
    drain_route_chunks(&mut manager);
    manager.handle_update(source_end_of_rib());
    UnicastReleases::start_step_capture();
    manager.advance_unicast_release();
    manager
        .unicast_release
        .seed_walk_discards(FAMILY.0, MAX_REARMS - 1);

    UnicastReleases::take_discards();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![peer_v4(TARGET)],
        swaps: None,
        reply,
    });
    assert_eq!(response.try_recv(), Ok(Ok(())));
    assert_eq!(UnicastReleases::take_discards(), 1);
    assert!(manager.loc_rib.get(&key).is_none());
    assert_paced_fallbacks(&manager.metrics, &[]);

    drain_unicast_release(&mut manager);
    drain_resync_ticks(&mut manager);
    assert_eq!(UnicastReleases::take_step_capture(), [1_024, 1_102]);
    assert_paced_fallbacks(&manager.metrics, &[("release_selection", "lag", 1.0)]);
    let mut table = InitialTable::default();
    table.receive(&mut outbound);
    assert_eq!((table.rows, table.markers), (BTreeSet::from([key]), 1));
}

/// A staged release that a new waiter cancels ends without ending the
/// walk, so a second update of the open kind must not leave its slot yet.
#[test]
fn a_canceled_stage_keeps_a_second_cache_update_behind_the_open_one() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let survivor = peer_v4(Ipv4Addr::new(203, 0, 113, 10));
    let new_waiter = peer_v4(Ipv4Addr::new(203, 0, 113, 11));
    let (tx, rx) = mpsc::channel(8);
    let mut manager = held_families(rx, &[(survivor, FAMILY), (new_waiter, FAMILY)]);
    let _surviving_session = gr_session(&mut manager, survivor, 11, FAMILY);
    let _replacement = gr_session(&mut manager, survivor, 12, FAMILY);
    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    receive_held_rows(&mut manager, vec![]);
    let all = |asn| VrpEntry {
        prefix: Ipv4Addr::UNSPECIFIED.into(),
        prefix_len: 0,
        max_len: 32,
        origin_asn: asn,
    };
    let table = |entries| Arc::new(VrpTable::new(entries));
    let up = |table, delta| RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate { table, delta }.into(),
        admission: None,
    };
    let first = table(vec![all(65001)]);
    let second = table(vec![
        all(65001),
        VrpEntry {
            prefix_len: 32,
            ..all(7)
        },
    ]);
    manager.handle_update(up(first, None));
    assert!(manager.validation_walk.is_some());
    manager.handle_update(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    });
    assert!(manager.release_owns_selection() && manager.validation_walk.is_some());
    let later = up(
        Arc::clone(&second),
        Some(vec![VrpEntry {
            prefix_len: 32,
            ..all(7)
        }]),
    );
    tx.try_send(later).unwrap();
    assert!(manager.try_recv_primary().is_none());
    assert!(manager.waiting_validation.is_some());
    let _new = gr_session(&mut manager, new_waiter, 1, FAMILY);
    assert!(!manager.release_owns_selection(), "the stage is canceled");
    assert!(manager.validation_walk.is_some(), "the walk is still open");
    while manager.advance_validation_walk() {}
    assert!(manager.waiting_validation.is_none());
    assert!(Arc::ptr_eq(manager.vrp_table.as_ref().unwrap(), &second));
    for rib in manager.ribs.values() {
        for route in rib.iter() {
            assert_eq!(
                route.validation_state,
                crate::manager::helpers::validate_route_rpki(route, &second, None),
                "{}",
                route.prefix
            );
        }
    }
}

/// A collision stage waits behind a validation walk, then a new
/// waiter joins. Its routes are still due, so the family stays held.
fn stage_then_waiter(walk: bool) {
    use rustbgpd_rpki::{VrpEntry, VrpTable};
    let survivor = peer_v4(Ipv4Addr::new(203, 0, 113, 10));
    let new_waiter = peer_v4(Ipv4Addr::new(203, 0, 113, 11));
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = held_families(rx, &[(survivor, FAMILY), (new_waiter, FAMILY)]);
    let _surviving_session = gr_session(&mut manager, survivor, 11, FAMILY);
    let _replacement = gr_session(&mut manager, survivor, 12, FAMILY);
    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    receive_held_rows(&mut manager, vec![]);
    if walk {
        let table = Arc::new(VrpTable::new(vec![VrpEntry {
            prefix: Ipv4Addr::UNSPECIFIED.into(),
            prefix_len: 0,
            max_len: 32,
            origin_asn: 65001,
        }]));
        manager.handle_update(RibUpdate::ValidationTables {
            update: rustbgpd_rpki::RpkiTableUpdate { table, delta: None }.into(),
            admission: None,
        });
        assert!(manager.validation_walk.is_some());
    }
    manager.handle_update(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    });
    assert!(manager.release_owns_selection(), "staged");
    let _new = gr_session(&mut manager, new_waiter, 1, FAMILY);
    while manager.advance_validation_walk() {}
    for _ in 0..ROUTES * 4 {
        if !manager.unicast_release_runnable() {
            break;
        }
        manager.advance_unicast_release();
    }
    assert_eq!(
        (manager.selection_deferred(FAMILY), manager.loc_rib.len()),
        (true, 0),
        "selected before the new waiter sent its routes"
    );
}

#[test]
fn a_waiter_that_joins_a_staged_family_holds_it_again() {
    stage_then_waiter(false);
}
#[test]
fn a_waiter_that_joins_behind_a_validation_walk_holds_the_family_again() {
    stage_then_waiter(true);
}

/// With no admission permit, a newer update can arrive after the release
/// while the older one still waits for its turn.
#[test]
fn a_waiting_cache_update_keeps_its_place_before_a_newer_one() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = gated_source(rx);
    start_release(&mut manager);
    let aspa = |table| RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate {
            table,
            changed_customer_asns: None,
        }
        .into(),
        admission: None,
    };
    tx.try_send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate {
            table: Arc::new(rustbgpd_rpki::VrpTable::new(vec![])),
            delta: None,
        }
        .into(),
        admission: None,
    })
    .unwrap();
    assert!(manager.try_recv_primary().is_none());
    assert!(manager.waiting_validation.is_some());
    while manager.release_owns_selection() {
        manager.advance_unicast_release();
        while manager.process_next_route_chunk() {}
    }
    let newest = Arc::new(rustbgpd_rpki::AspaTable::new(vec![]));
    tx.try_send(aspa(Arc::clone(&newest))).unwrap();
    assert!(
        manager.try_recv_primary().is_none(),
        "it passed the waiting update"
    );
    while manager.advance_validation_walk() {}
    assert!(manager.vrp_table.is_some() && manager.aspa_table.is_none());
    let next = manager.try_recv_primary().expect("the newest table");
    manager.handle_update(next);
    while manager.advance_validation_walk() {}
    assert!(Arc::ptr_eq(manager.aspa_table.as_ref().unwrap(), &newest));
}

fn setup_rearmed_partial_stage(
    waiters_private: bool,
) -> (
    RibManager,
    mpsc::Receiver<crate::update::OutboundRouteUpdate>,
    usize,
    HashSet<Prefix>,
    Vec<mpsc::Receiver<crate::update::OutboundRouteUpdate>>,
) {
    use super::selection_deferral_dirty_rtbh::{connect, connect_session};
    use crate::outbound_credit::CHUNK_ROWS;

    let [w1, w2, w3] = [1, 2, 3].map(|n| Ipv4Addr::new(10, 0, 0, n));
    let recv_addr = Ipv4Addr::new(198, 51, 100, 1);
    let staged_route = make_indexed_route(20_000, SOURCE);
    let mut manager = held_families(
        mpsc::channel(1).1,
        &[w1, w2, w3].map(|ip| (peer_v4(ip), FAMILY)),
    );
    super::distribution_window::untimed_window(&mut manager);

    // W1 awaits EoR; W2's replacement teardown puts survivor 21 in
    // `AwaitingRefresh`; W3 stays dormant (`AwaitingSession`).
    let mut keep = vec![
        connect_session(&mut manager, w1, 11, 256, true, false, waiters_private),
        connect_session(&mut manager, w2, 21, 256, true, false, waiters_private),
        connect_session(&mut manager, w2, 22, 256, true, false, waiters_private),
    ];
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(w2),
        session_id: 22,
    });
    assert!(manager.selection_deferred(FAMILY));

    register_test_peer(&mut manager, peer_v4(SOURCE), 1);
    let initial_routes: Vec<Route> = (0..=u32::try_from(CHUNK_ROWS).unwrap())
        .map(|n| make_indexed_route(n, SOURCE))
        .collect();
    let expected: HashSet<Prefix> = initial_routes
        .iter()
        .map(|r| r.prefix)
        .chain(std::iter::once(staged_route.prefix))
        .collect();
    manager.handle_update(update(initial_routes, vec![]));
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.deferred_selection_storage_shape_for_test(FAMILY).0,
        CHUNK_ROWS + 1
    );

    // W1's EoR starts `Stage`. Advance until batch 1 (CHUNK_ROWS) retires while
    // batch 2 (1 key) stays open, then admit `staged_route` while staged.
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(w1),
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    for _ in 0..128 {
        if manager.deferred_selection_storage_shape_for_test(FAMILY).0 == 1 {
            break;
        }
        manager.advance_unicast_release();
    }
    assert_eq!(
        manager.deferred_selection_storage_shape_for_test(FAMILY).0,
        1
    );
    assert!(manager.unicast_release_in_progress(FAMILY.0));
    manager.handle_update(update(vec![staged_route], vec![]));
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.deferred_selection_storage_shape_for_test(FAMILY).0,
        1
    );

    // Dormant W3 cancels the partial `Stage` and re-arms deferral. A grouped
    // receiver joins during the hold (new group when `waiters_private`, else
    // existing group) and receives nothing before release.
    keep.push(connect_session(
        &mut manager,
        w3,
        31,
        256,
        true,
        false,
        waiters_private,
    ));
    assert!(manager.selection_deferred(FAMILY));
    let recv_rx = connect(&mut manager, recv_addr, 256, false, false);
    let gid = manager
        .grouped_member_of(peer_v4(recv_addr))
        .expect("receiver is grouped");
    if waiters_private {
        assert!(manager.group_ribs[&gid].table.is_empty());
    }
    assert!(!manager.deferred_selection_ledger_state_for_test(FAMILY).1);
    (manager, recv_rx, gid, expected, keep)
}

/// Re-arming after a partial `Stage` walk has already retired its first batch
/// from `deferred_selection_keys.unicast` (and admitted a new prefix while
/// `selection_staged == true`) must still stage and deliver those prefixes to
/// grouped receivers that found or join a group during the re-armed hold.
#[tokio::test]
async fn rearm_after_partial_stage_still_delivers_retired_and_staged_routes() {
    let w2 = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let w3 = peer_v4(Ipv4Addr::new(10, 0, 0, 3));
    let absorb = |msg: crate::update::OutboundRouteUpdate,
                  seen: &mut HashSet<Prefix>,
                  eors: &mut Vec<(Afi, Safi)>| {
        for (p, _) in msg.unicast_withdrawals() {
            seen.remove(p);
        }
        seen.extend(msg.announce.iter().map(|r| r.prefix));
        eors.extend(msg.end_of_rib);
    };

    for waiters_private in [true, false] {
        let (mut manager, mut recv_rx, gid, expected, _keep) =
            setup_rearmed_partial_stage(waiters_private);
        let (mut seen, mut eors) = (HashSet::new(), Vec::new());
        while let Ok(msg) = recv_rx.try_recv() {
            absorb(msg, &mut seen, &mut eors);
        }
        assert!(seen.is_empty());
        assert_eq!(eors, []);

        let (tx, rx) = mpsc::channel(8);
        manager.rx = rx;
        for msg in [
            RibUpdate::EndOfRib {
                peer: w3,
                session_id: 31,
                afi: FAMILY.0,
                safi: FAMILY.1,
            },
            RibUpdate::BeginRouteRefresh {
                peer: w2,
                session_id: 21,
                afi: FAMILY.0,
                safi: FAMILY.1,
            },
            RibUpdate::EndRouteRefresh {
                peer: w2,
                session_id: 21,
                afi: FAMILY.0,
                safi: FAMILY.1,
            },
        ] {
            tx.try_send(msg).unwrap();
        }
        let mut tx = Some(tx);
        let manager = tokio::time::timeout(Duration::from_secs(15), async {
            let mut actor = tokio::spawn(manager.run_actor());
            loop {
                tokio::select! {
                    biased;
                    Some(msg) = recv_rx.recv() => {
                        absorb(msg, &mut seen, &mut eors);
                        if tx.is_some() && eors.contains(&FAMILY) {
                            assert_eq!(
                                seen, expected,
                                "waiters_private={waiters_private}: End-of-RIB arrived before all retired and staged routes"
                            );
                            tx.take();
                        }
                    }
                    res = &mut actor => break res.unwrap(),
                }
            }
        })
        .await
        .expect("actor finishes release");
        while let Ok(msg) = recv_rx.try_recv() {
            absorb(msg, &mut seen, &mut eors);
        }

        assert_eq!(eors, vec![FAMILY]);
        assert_eq!(
            seen, expected,
            "waiters_private={waiters_private}: receiver must get retired batch-1 and staged routes"
        );
        assert_eq!(manager.group_ribs[&gid].table.len(), expected.len());
    }
}

#[derive(Clone, Copy, Debug)]
enum Client {
    SingleBest,
    PerClientBest,
    /// Also negotiates IPv6, which stays held throughout.
    HeldSibling,
    AddPath,
    AddPathHeldSibling,
}

/// Startup release to `groups` clients that each have their own export
/// policy, plus one writer that stops reading. A summary read is always
/// queued. Returns the reads answered before the last batch, the most actor
/// turns any read waited and the turns of the whole release.
#[expect(
    clippy::too_many_lines,
    reason = "one release with every kind of client"
)]
async fn summary_reads_during_release(
    batches: u32,
    groups: u8,
    client: Client,
) -> (usize, usize, usize) {
    let routes = batches * 1_024;
    let add_path = matches!(client, Client::AddPath | Client::AddPathHeldSibling);
    let (tx, rx) = mpsc::channel(16);
    let (summary_tx, summary_rx) = mpsc::channel(1);
    let families = match client {
        Client::HeldSibling | Client::AddPathHeldSibling => {
            vec![FAMILY, (Afi::Ipv6, Safi::Unicast)]
        }
        _ => vec![FAMILY],
    };
    // One source for each family; only the IPv4 one sends End-of-RIB.
    let waiters: Vec<_> = [SOURCE, Ipv4Addr::new(192, 0, 2, 3)]
        .map(peer_v4)
        .into_iter()
        .zip(families.iter().copied())
        .collect();
    let mut manager = held_families(rx, &waiters).with_summary_queries(summary_rx);
    for &(source, family) in &waiters {
        for update in receive_only_waiter(source, 1, &[family]) {
            manager.handle_update(update);
        }
    }
    let table: Vec<_> = (0..routes).map(|n| make_indexed_route(n, SOURCE)).collect();
    let mut clients: Vec<_> = (0..=groups)
        .map(|n| {
            let peer = peer_v4(Ipv4Addr::new(198, 51, 100, n + 1));
            let reads = n < groups;
            let (out, rows) = mpsc::channel(if reads { 64 } else { 1 });
            let mut registration = registration_with_sender(peer, 2, out);
            let RibUpdate::PeerUp {
                sendable_families,
                export_policy,
                per_client_best,
                add_path_send_families,
                ..
            } = &mut registration
            else {
                unreachable!()
            };
            sendable_families.clone_from(&families);
            *per_client_best = matches!(client, Client::PerClientBest);
            if add_path {
                *add_path_send_families = add_path_limits([FAMILY], 2);
            }
            // Each denied row also proves that the count leaves refusals out.
            *export_policy = Some(deny_prefixes_chain(&[table[usize::from(n)].prefix]));
            manager.handle_update(registration);
            assert_eq!(manager.grouped_member_of(peer).is_none(), add_path);
            (peer, reads, rows, BTreeSet::new())
        })
        .collect();
    manager.handle_update(update(table, vec![]));
    drain_route_chunks(&mut manager);
    tx.try_send(source_end_of_rib()).unwrap();

    let last = usize::try_from(routes - 1).unwrap();
    let peers: Vec<_> = clients.iter().map(|client| client.0).collect();
    let mut actor = std::pin::pin!(manager.run());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let (mut during, mut longest, mut total) = (0, 0, 0);
    loop {
        let (reply, mut answer) = oneshot::channel();
        summary_tx
            .try_send(crate::update::RibSummaryQuery::NeighborRibSnapshots {
                peers: peers.clone(),
                comparison: None,
                include_retained: crate::RetainedRows::None,
                reply,
            })
            .unwrap();
        let mut turns = 0;
        let (snapshots, before) = loop {
            let before: Vec<_> = clients.iter().map(|client| client.3.len()).collect();
            assert!(actor.as_mut().poll(&mut cx).is_pending());
            // Rows beside a held family arrive on resync ticks.
            tokio::time::advance(Duration::from_millis(1)).await;
            turns += 1;
            assert!(total + turns < 20_000, "{client:?}: the release never ends");
            for (_, reads, rows, held) in &mut clients {
                while *reads && let Ok(envelope) = rows.try_recv() {
                    apply(held, &envelope);
                }
            }
            if let Ok(answer) = answer.try_recv() {
                break (answer.snapshots, before);
            }
        };
        longest = longest.max(turns);
        total += turns;
        for ((row, (peer, reads, _, held)), before) in snapshots.iter().zip(&clients).zip(&before) {
            assert_eq!(row.peer, *peer);
            if *reads && add_path {
                // An ungrouped client gets rows later in the same poll that
                // answers the read.
                assert!(
                    (*before..=held.len()).contains(&row.advertised_count),
                    "{client:?} {peer}: {} of {before}..={}",
                    row.advertised_count,
                    held.len()
                );
                assert!(!row.outbound_resync.advertised_count_pending);
            } else if *reads {
                assert_eq!(
                    row.advertised_count,
                    held.len(),
                    "{peer} after {turns} turns"
                );
                assert!(!row.outbound_resync.advertised_count_pending);
            } else if during > 0 && row.advertised_count > 1_024 {
                // The full writer got one batch; the rest is owed and says so.
                assert!(row.outbound_resync.advertised_count_pending);
            }
        }
        if snapshots[0].advertised_count == last {
            return (during, longest, total);
        }
        during += usize::from(snapshots[0].advertised_count > 0);
    }
}

/// A client with a table of its own is sent several batches in one poll, so
/// only its counts are checked, not how soon they come.
#[tokio::test(start_paused = true)]
async fn add_path_clients_count_what_they_were_sent_between_release_batches() {
    for client in [Client::AddPath, Client::AddPathHeldSibling] {
        let (during, ..) = Box::pin(summary_reads_during_release(9, 4, client)).await;
        assert!(during >= 8, "{client:?}: {during}");
    }
}

#[tokio::test(start_paused = true)]
async fn neighbor_summaries_are_answered_between_release_batches() {
    for client in [
        Client::SingleBest,
        Client::PerClientBest,
        Client::HeldSibling,
    ] {
        let short = Box::pin(summary_reads_during_release(3, 4, client)).await;
        let long = Box::pin(summary_reads_during_release(9, 4, client)).await;
        assert!(
            short.0 >= 2 && long.0 >= 8,
            "{client:?}: {short:?} {long:?}"
        );
        // A read waits for at most one batch, not for the release.
        assert_eq!(short.1, long.1, "{client:?}");
        assert!(long.1 * 8 < long.2, "{client:?}: {long:?}");
    }
}
