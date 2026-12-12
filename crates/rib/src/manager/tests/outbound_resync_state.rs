//! Neighbor-snapshot projection of outbound resync and update-group recovery
//! fallback state.

use crate::PeerId;
use std::time::Duration;

use super::update_groups_recovery::peer_up;
use super::*;
use crate::update::OutboundResyncState;

fn prefix(octet: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, octet), 32)
}

fn source_update(manager: &mut RibManager, announce: &[u8]) {
    let source = Ipv4Addr::new(192, 0, 2, 1);

    register_test_peer(manager, peer_v4(source), 0);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: announce
            .iter()
            .map(|octet| make_route(prefix(*octet), source))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while manager.process_next_route_chunk() {}
}

/// A grouped member that missed delivery reports a pending resync, its age,
/// the fallback cause, and a pending advertised count; a successful resync
/// clears all four. Red proofs: dropping the grouped/dirty predicate, the
/// dirty-since write, or the fallback read fails the dirty-window assert.
#[tokio::test(start_paused = true)]
async fn dirty_grouped_member_reports_pending_resync_and_fallback_cause() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    source_update(&mut manager, &[1]);
    let member = PeerId::from_addr(Ipv4Addr::new(10, 220, 9, 1).into());
    let (outbound, mut receiver) = mpsc::channel(16);
    manager.handle_update(peer_up(member, outbound, None));
    while receiver.try_recv().is_ok() {}
    assert!(manager.grouped_member_of(member).is_some());

    let clean = manager.neighbor_rib_snapshot(member);
    assert_eq!(clean.outbound_resync, OutboundResyncState::default());
    assert_eq!(clean.advertised_count, 1);

    // Without its exact-export encoder the member cannot be sent this pass.
    let encoder = manager.peer_export_encoders.remove(&member).unwrap();
    source_update(&mut manager, &[2]);
    assert!(manager.dirty_peers.contains(&member));
    tokio::time::advance(Duration::from_secs(7)).await;

    let dirty = manager.neighbor_rib_snapshot(member);
    assert_eq!(
        dirty.outbound_resync,
        OutboundResyncState {
            pending: true,
            dirty_secs: Some(7),
            advertised_count_pending: true,
            recovery_fallback: Some("missing_proof"),
        }
    );
    // The count is still the group's desired view, hence the marker.
    assert_eq!(dirty.advertised_count, 2);

    manager.peer_export_encoders.insert(member, encoder);
    while manager.resync_dirty_peers_bounded() {}
    assert!(!manager.dirty_peers.contains(&member));
    assert_eq!(
        manager.neighbor_rib_snapshot(member).outbound_resync,
        OutboundResyncState::default()
    );
}

/// Each dirty episode restarts its clock: a member that resynced and goes
/// dirty again does not inherit the earlier episode's start time.
#[tokio::test(start_paused = true)]
async fn dirty_seconds_restart_with_each_episode() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    source_update(&mut manager, &[1]);
    let member = PeerId::from_addr(Ipv4Addr::new(10, 220, 9, 2).into());
    let (outbound, mut receiver) = mpsc::channel(16);
    manager.handle_update(peer_up(member, outbound, None));
    while receiver.try_recv().is_ok() {}

    let encoder = manager.peer_export_encoders.remove(&member).unwrap();
    source_update(&mut manager, &[2]);
    tokio::time::advance(Duration::from_secs(30)).await;
    manager.peer_export_encoders.insert(member, encoder);
    while manager.resync_dirty_peers_bounded() {}
    while receiver.try_recv().is_ok() {}
    assert!(!manager.dirty_peers.contains(&member));

    let encoder = manager.peer_export_encoders.remove(&member).unwrap();
    source_update(&mut manager, &[3]);
    assert!(manager.dirty_peers.contains(&member));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        manager
            .neighbor_rib_snapshot(member)
            .outbound_resync
            .dirty_secs,
        Some(2)
    );
    manager.peer_export_encoders.insert(member, encoder);
}

/// An unlimited client holds three unicast and ten VPN rows, misses a change
/// because its writer is full, and then leaves its group. Its private tables
/// are empty until the resync, which owes withdrawals for the held rows.
fn leaver_with_full_writer(
    refuse_proof: bool,
) -> (
    RibManager,
    PeerId,
    mpsc::Receiver<crate::update::OutboundRouteUpdate>,
) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    if refuse_proof {
        manager.pending_group_admitted.set_test_peer_limit(0);
    }
    let peer = peer_v4(Ipv4Addr::new(10, 220, 9, 3));
    let (writer, mut output) = mpsc::channel(16);
    let mut up = peer_up(peer, writer, None);
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        ..
    } = &mut up
    {
        sendable_families.push((Afi::Ipv4, Safi::MplsVpn));
        *is_ebgp = true;
    }
    manager.handle_update(up);
    source_update(&mut manager, &[1, 2, 3]);
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let rows = (0..10)
        .map(|n| make_vpn_rib_route(source, n, 100, 100))
        .collect();
    manager.handle_vpn_routes_received(peer_v4(source), rows, vec![]);
    let (mut unicast, mut vpn) = (0, 0);
    while let Ok(update) = output.try_recv().map(delivered) {
        unicast += update.announce.len();
        vpn += update.vpn_announce.len();
    }
    assert_eq!((unicast, vpn), (3, 10));

    let full = super::outbound_prefix_limits::fill_writer(&manager, peer);
    source_update(&mut manager, &[4]);
    assert!(manager.dirty_peers.contains(&peer));
    manager.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 0,
        slow: true,
    });
    assert!(manager.grouped_member_of(peer).is_none());
    drop(full);
    (manager, peer, output)
}

#[test]
fn leaver_with_full_writer_marks_its_advertised_count_pending() {
    for refuse_proof in [false, true] {
        let (mut manager, peer, _output) = leaver_with_full_writer(refuse_proof);
        let snapshot = manager.neighbor_rib_snapshot(peer);
        assert_eq!(snapshot.advertised_count, 0);
        assert!(
            snapshot.outbound_resync.advertised_count_pending,
            "refuse_proof={refuse_proof}"
        );
        drain_resync_ticks(&mut manager);
        let snapshot = manager.neighbor_rib_snapshot(peer);
        assert_eq!(snapshot.advertised_count, 4);
        assert_eq!(snapshot.outbound_resync, OutboundResyncState::default());
    }
}

#[test]
fn leaver_with_full_writer_refuses_its_vpn_list() {
    let listed = |manager: &RibManager, peer| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_query_vpn_routes_page(
            RouteQueryScope::Advertised { peer },
            None,
            None,
            None,
            16,
            reply,
        );
        response.try_recv().unwrap().map(|page| page.routes.len())
    };
    for refuse_proof in [false, true] {
        let (mut manager, peer, _output) = leaver_with_full_writer(refuse_proof);
        assert!(
            matches!(
                listed(&manager, peer),
                Err(crate::update::RoutePageError::ResyncInProgress)
            ),
            "refuse_proof={refuse_proof}"
        );
        drain_resync_ticks(&mut manager);
        assert!(matches!(listed(&manager, peer), Ok(10)));
    }
}
