//! FIB restart recovery observation: per-family waiting and prepared selection.

use super::*;
use crate::{
    FibRestartStatus, PeerEndpoint, SelectionDeferralConfig, SelectionDeferralWaiterConfig,
};
use std::net::IpAddr;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

fn peer(octet: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 0, 0, octet))
}

fn waiter(peer: EorGraceTarget, families: &[(Afi, Safi)]) -> SelectionDeferralWaiterConfig {
    SelectionDeferralWaiterConfig {
        peer,
        families: families.to_vec(),
    }
}

fn peer_up_with_families(
    peer: PeerId,
    session_id: u64,
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
    sendable_families: Vec<(Afi, Safi)>,
) -> RibUpdate {
    RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 254),
        outbound_tx,
        export_policy: None,
        sendable_families,
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    }
}

fn connect(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    gr_helper: bool,
    families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: gr_helper,
        peer_restart_time: 120,
        peer_gr_families: if gr_helper {
            preserved(families.clone())
        } else {
            Vec::new()
        },
        peer_enhanced_refresh: true,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(16);
    manager.handle_update(peer_up_with_families(
        peer,
        session_id,
        outbound_tx,
        families,
    ));
    outbound_rx
}

fn end_of_rib(manager: &mut RibManager, peer: PeerId, session_id: u64, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id,
        afi: family.0,
        safi: family.1,
    });
}

#[test]
fn fib_wait_tracks_each_family_until_every_source_current_session_sends_eor() {
    let a = peer(1);
    let b = peer(2);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let status = manager.observe_fib_restart(vec![
        waiter(a.into(), &[V4, V6]),
        waiter(b.into(), &[V4, V6]),
    ]);
    assert_eq!(
        *status.borrow(),
        FibRestartStatus {
            waiting: [true, true],
            selecting: [false, false],
        }
    );

    let _a_rx = connect(&mut manager, a, 11, true, vec![V4, V6]);
    let _b_rx = connect(&mut manager, b, 22, true, vec![V4, V6]);

    end_of_rib(&mut manager, a, 11, V4);
    assert_eq!(status.borrow().waiting, [true, true]);
    end_of_rib(&mut manager, b, 22, V4);
    assert_eq!(status.borrow().waiting, [false, true]);

    end_of_rib(&mut manager, a, 11, V6);
    assert_eq!(status.borrow().waiting, [false, true]);

    // Session loss while waiting clears A's End-of-RIB before its new session.
    manager.handle_update(RibUpdate::PeerDown {
        peer: a,
        session_id: 11,
    });
    assert_eq!(status.borrow().waiting, [false, true]);
    let _a_rx2 = connect(&mut manager, a, 12, true, vec![V4, V6]);
    // A marker stamped with the superseded session must not satisfy the wait.
    end_of_rib(&mut manager, a, 11, V6);
    assert_eq!(status.borrow().waiting, [false, true]);
    end_of_rib(&mut manager, a, 12, V6);
    assert_eq!(status.borrow().waiting, [false, true]);
    end_of_rib(&mut manager, b, 22, V6);
    assert_eq!(status.borrow().waiting, [false, false]);

    // Waiting is released once; later session loss cannot re-arm it.
    manager.handle_update(RibUpdate::PeerDown {
        peer: b,
        session_id: 22,
    });
    assert_eq!(status.borrow().waiting, [false, false]);
}

#[test]
fn fib_wait_accepts_an_interface_only_source_eor() {
    let only = PeerId::allocate_interface_only(PeerEndpoint::new(
        IpAddr::V6("fe80::1".parse().unwrap()),
        Some("swp1"),
        None,
    ));
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let status = manager.observe_fib_restart(vec![waiter(
        EorGraceTarget::Interface("swp1".into()),
        &[V4],
    )]);
    assert_eq!(status.borrow().waiting, [true, false]);
    let _only_rx = connect(&mut manager, only, 31, true, vec![V4]);
    assert_eq!(status.borrow().waiting, [true, false]);
    end_of_rib(&mut manager, only, 31, V4);
    assert_eq!(status.borrow().waiting, [false, false]);
}

#[test]
fn fib_wait_stays_set_for_a_non_gr_open_without_eor() {
    let a = peer(1);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let status = manager.observe_fib_restart(vec![waiter(a.into(), &[V4])]);
    assert_eq!(status.borrow().waiting, [true, false]);
    let _a_rx = connect(&mut manager, a, 11, false, vec![V4]);
    assert_eq!(status.borrow().waiting, [true, false]);
    assert_eq!(status.borrow().selecting, [false, false]);
    manager.handle_update(RibUpdate::PeerDown {
        peer: a,
        session_id: 11,
    });
    assert_eq!(status.borrow().waiting, [true, false]);
}

#[test]
fn fib_selecting_stays_set_through_the_paced_release_after_the_deadline() {
    let a = peer(1);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![waiter(a.into(), &[V4])],
        });
    let status = manager.observe_fib_restart(vec![waiter(a.into(), &[V4])]);
    assert_eq!(status.borrow().selecting, [false, false]);
    assert_eq!(status.borrow().waiting, [true, false]);

    for update in receive_only_waiter(a, 11, &[V4]) {
        manager.handle_update(update);
    }
    assert_eq!(status.borrow().selecting, [true, false]);
    assert_eq!(status.borrow().waiting, [true, false]);

    let routes: Vec<_> = (0..2_049)
        .map(|index| make_indexed_route(index, Ipv4Addr::new(10, 0, 0, 1)))
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: a,
        session_id: 11,
        announced: routes,
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    });
    drain_route_chunks(&mut manager);

    // The selection deadline starts the release without an End-of-RIB. The
    // external FIB deadline ignores waiting, but selecting must stay set
    // until the paced release really finishes.
    manager.expire_selection_deferral();
    assert_eq!(status.borrow().waiting, [true, false]);
    assert_eq!(status.borrow().selecting, [true, false]);
    manager.advance_unicast_release();
    assert_eq!(status.borrow().selecting, [true, false]);
    drain_unicast_release(&mut manager);
    assert_eq!(status.borrow().selecting, [false, false]);
    assert_eq!(status.borrow().waiting, [true, false]);
}
