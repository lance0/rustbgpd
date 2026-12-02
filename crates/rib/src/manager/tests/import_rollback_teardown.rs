//! Primary-FIFO import-rollback teardown confirmation.
//!
//! The read must count one leftover row in every Adj-RIB-In family (stale or
//! not), must not confirm while any original/replacement session is live,
//! deferred or staged, and must answer only at its own ordered position.

use super::lifecycle::test_session_routes_received;
use super::*;
use crate::update::ImportRollbackTeardown;

/// One leftover family per test, in the reply's family-table order.
const FAMILIES: [&str; 7] = [
    "unicast", "flowspec", "evpn", "bgpls", "vpn", "labeled", "rtc",
];

fn empty_slot() -> [usize; 7] {
    [0; 7]
}

fn peer_addr(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(198, 51, 100, u8::try_from(index + 1).unwrap())
}

fn confirm(manager: &mut RibManager, peer: PeerId, session_id: u64) -> ImportRollbackTeardown {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ConfirmImportRollbackTeardown {
        peer,
        session_id,
        reply,
    });
    response
        .try_recv()
        .expect("the confirmation replies in its own actor turn")
}

/// One route in `family`, sent on the real receive path for that family.
fn family_update(
    addr: Ipv4Addr,
    peer: PeerId,
    session_id: u64,
    family: usize,
    stale: bool,
) -> RibUpdate {
    let mut update = test_session_routes_received(peer, session_id, Vec::new());
    match family {
        0 => {
            let mut route = make_route(Ipv4Prefix::new(addr, 32), addr);
            route.is_stale = stale;
            update = test_session_routes_received(peer, session_id, vec![route]);
        }
        1 => {
            let mut route = make_flowspec_route(addr);
            route.is_stale = stale;
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = &mut update
            else {
                unreachable!()
            };
            flowspec_announced.push(route);
        }
        2 => {
            let mut route = make_evpn_imet(addr, 1);
            route.is_stale = stale;
            let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update else {
                unreachable!()
            };
            evpn_announced.push(route);
        }
        3 => {
            let mut route = make_bgpls_route(addr, 3, 100);
            route.is_stale = stale;
            update = RibUpdate::BgpLsRoutesReceived {
                peer,
                session_id,
                announced: vec![route],
                withdrawn: Vec::new(),
            };
        }
        4 => {
            let mut route = make_vpn_rib_route(addr, 4, 100, 100);
            route.is_stale = stale;
            update = RibUpdate::VpnRoutesReceived {
                peer,
                session_id,
                announced: vec![route],
                withdrawn: Vec::new(),
            };
        }
        5 => {
            let mut route = make_labeled_rib_route(addr, 5, 100, 100);
            route.is_stale = stale;
            update = RibUpdate::LabeledRoutesReceived {
                peer,
                session_id,
                announced: vec![route],
                withdrawn: Vec::new(),
            };
        }
        6 => {
            let mut route = make_rtc_rib_route(addr, 6, 100);
            route.is_stale = stale;
            update = RibUpdate::RtcRoutesReceived {
                peer,
                session_id,
                announced: vec![route],
                withdrawn: Vec::new(),
            };
        }
        _ => unreachable!("one case per family-table entry"),
    }
    update
}

fn manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

/// Every family's leftover row, retained or not, blocks confirmation with its
/// exact length. A zero-row peer with no session is the positive case.
#[test]
fn one_leftover_row_in_every_family_is_not_confirmed() {
    for (family, name) in FAMILIES.iter().enumerate() {
        for stale in [false, true] {
            let addr = peer_addr(family);
            let peer = peer_v4(addr);
            let mut manager = manager();
            register_test_peer(&mut manager, peer, 1);
            manager.handle_update(family_update(addr, peer, 1, family, stale));
            drain_route_chunks(&mut manager);
            let mut expected = empty_slot();
            expected[family] = 1;
            assert_eq!(
                manager.ribs[&peer].family_table_lengths(),
                expected,
                "{name} fixture did not store exactly its one row"
            );
            // The registration is gone while the row remains: the state a GR
            // retention (or a teardown between deregistration and row clear)
            // leaves behind. It must never read as confirmed.
            manager.outbound_session_ids.remove(&peer);
            manager.live_sessions.remove(&peer);
            assert_eq!(
                confirm(&mut manager, peer, 1),
                ImportRollbackTeardown::RowsRemain {
                    peer,
                    requested_session_id: 1,
                    families: expected,
                },
                "{name}: stale={stale} leftover row was treated as gone"
            );
        }
    }
}

/// The real GR retention path: a down session's rows in every family stay
/// stored (stale) and the read must report them, never confirm.
#[test]
fn gr_retained_rows_in_every_family_are_not_confirmed() {
    let addr = peer_addr(7);
    let peer = peer_v4(addr);
    let mut manager = manager();
    register_test_peer(&mut manager, peer, 1);
    for family in 0..FAMILIES.len() {
        manager.handle_update(family_update(addr, peer, 1, family, false));
    }
    drain_route_chunks(&mut manager);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 1,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::FlowSpec),
            (Afi::L2Vpn, Safi::Evpn),
            (Afi::BgpLs, Safi::BgpLs),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
            (Afi::Ipv4, Safi::RtConstrain),
        ],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: Vec::new(),
        llgr_stale_time: 0,
    });
    assert!(
        manager.current_session_id(peer).is_none(),
        "the down session owns no registration"
    );
    assert_eq!(
        confirm(&mut manager, peer, 1),
        ImportRollbackTeardown::RowsRemain {
            peer,
            requested_session_id: 1,
            families: [1; 7],
        }
    );
}

/// The positive case: no registration, no staged session, no row anywhere.
#[test]
fn missing_peer_with_no_rows_is_confirmed() {
    let peer = peer_v4(peer_addr(0));
    let mut manager = manager();
    assert_eq!(
        confirm(&mut manager, peer, 9),
        ImportRollbackTeardown::Confirmed {
            peer,
            session_id: 9,
        }
    );
}

/// A live registration is present even with zero rows: the original id and a
/// replacement both stay unconfirmed. The exact requested id is echoed, and a
/// replacement's own id is what the read observed.
#[test]
fn live_or_replacement_registration_with_zero_rows_is_not_confirmed() {
    let addr = peer_addr(1);
    let peer = peer_v4(addr);
    let mut manager = manager();
    register_test_peer(&mut manager, peer, 1);
    assert_eq!(
        confirm(&mut manager, peer, 1),
        ImportRollbackTeardown::SessionPresent {
            peer,
            requested_session_id: 1,
            session_id: 1,
            families: empty_slot(),
        },
        "the original session is still live"
    );
    // A replacement registered before the read resets the peer but leaves no
    // rows. The request is still bound to the original id, so it must not be
    // read as that id's routes being gone.
    manager.handle_update(registration_with_sender(peer, 2, mpsc::channel(8).0));
    drain_route_chunks(&mut manager);
    assert_eq!(
        confirm(&mut manager, peer, 1),
        ImportRollbackTeardown::SessionPresent {
            peer,
            requested_session_id: 1,
            session_id: 2,
            families: empty_slot(),
        },
        "a replacement with zero rows still owns the peer"
    );
}

/// A live session whose outbound registration is deferred still owns the
/// peer's inbound state; zero rows and no outbound registration must not read
/// as gone.
#[test]
fn deferred_registration_with_zero_rows_is_not_confirmed() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(peer_addr(5));
    register_deferred_test_peer(&mut manager, &tx, peer, 5);
    assert_eq!(
        confirm(&mut manager, peer, 1),
        ImportRollbackTeardown::SessionPresent {
            peer,
            requested_session_id: 1,
            session_id: 5,
            families: empty_slot(),
        }
    );
}

/// Per-peer staging work is independent of unrelated peers: the proof reads
/// at most one outer key per staging table and never another peer's staged
/// sessions.
#[test]
fn unrelated_staged_peers_do_not_enter_the_read() {
    let mut manager = manager();
    for n in 0..2048u32 {
        let other = peer_v4(Ipv4Addr::from(0xCB00_0000 + n));
        manager.handle_update(RibUpdate::SetPeerPolicyContext {
            peer: other,
            session_id: 1,
            peer_group: Some("other".into()),
        });
    }
    let target = peer_v4(peer_addr(8));
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer: target,
        session_id: 99,
        peer_group: Some("target".into()),
    });
    let _ = crate::manager::pending_session::take_contains_probes();
    assert_eq!(
        confirm(&mut manager, target, 1),
        ImportRollbackTeardown::StagingPresent {
            peer: target,
            requested_session_id: 1,
            families: empty_slot(),
        },
        "the answer itself fails if the staging probe is skipped"
    );
    let probes = crate::manager::pending_session::take_contains_probes();
    assert!(
        (1..=8).contains(&probes),
        "the proof is one outer probe per staging table, got {probes}"
    );

    let missing = peer_v4(peer_addr(9));
    let _ = crate::manager::pending_session::take_contains_probes();
    assert_eq!(
        confirm(&mut manager, missing, 1),
        ImportRollbackTeardown::Confirmed {
            peer: missing,
            session_id: 1,
        }
    );
    assert_eq!(
        crate::manager::pending_session::take_contains_probes(),
        8,
        "every staging table is probed once, independent of other peers"
    );
}

/// Arbitrarily many staged ids for the queried peer keep the proof constant:
/// presence is refused from one outer key, never by a walk or a representative
/// id. The keyed overflow keeps the writes linear as well.
#[test]
fn same_peer_staged_ids_keep_the_proof_constant() {
    let target = peer_v4(peer_addr(10));
    let mut manager = manager();
    for session_id in 1..=1024 {
        manager.handle_update(RibUpdate::SetPeerPolicyContext {
            peer: target,
            session_id,
            peer_group: Some("same-peer".into()),
        });
    }
    let _ = crate::manager::pending_session::take_contains_probes();
    assert_eq!(
        confirm(&mut manager, target, 1),
        ImportRollbackTeardown::StagingPresent {
            peer: target,
            requested_session_id: 1,
            families: empty_slot(),
        },
        "any staged id must still refuse the clean read"
    );
    let probes = crate::manager::pending_session::take_contains_probes();
    assert!(
        (1..=8).contains(&probes),
        "1024 same-peer staged ids must still cost at most one outer probe per table, got {probes}"
    );
}

/// Registration context staged before `PeerUp` owns the next state. Without
/// this check a replacement that has not yet registered would read as absent.
#[test]
fn staged_replacement_session_context_is_not_confirmed() {
    let addr = peer_addr(2);
    let peer = peer_v4(addr);
    let mut manager = manager();
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 7,
        peer_group: Some("replacement".into()),
    });
    assert_eq!(
        confirm(&mut manager, peer, 1),
        ImportRollbackTeardown::StagingPresent {
            peer,
            requested_session_id: 1,
            families: empty_slot(),
        }
    );
}

/// A row plus a live registration reports the presence, not a row-only
/// verdict: the registration check comes first.
#[test]
fn live_registration_with_a_leftover_row_stays_session_present() {
    let addr = peer_addr(3);
    let peer = peer_v4(addr);
    let mut manager = manager();
    register_test_peer(&mut manager, peer, 1);
    manager.handle_update(family_update(addr, peer, 1, 2, false));
    drain_route_chunks(&mut manager);
    let mut families = empty_slot();
    families[2] = 1;
    assert_eq!(
        confirm(&mut manager, peer, 1),
        ImportRollbackTeardown::SessionPresent {
            peer,
            requested_session_id: 1,
            session_id: 1,
            families,
        }
    );
}

/// A staged replacement present at the read's FIFO position stays a refusal
/// even though a later `PeerDown` removes it while the release is ending. The
/// bounded verdict is captured at admission and never re-read.
#[tokio::test(start_paused = true)]
async fn selection_release_captures_the_verdict_at_the_primary_position() {
    let (tx, rx) = mpsc::channel(4);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(peer_addr(6));
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer,
        session_id: 99,
        peer_group: Some("replacement".into()),
    });
    manager.release_readiness_count = Some(0);
    manager.set_owed_release_open((Afi::Ipv4, Safi::Unicast), true);
    let (reply, mut response) = oneshot::channel();
    tx.try_send(RibUpdate::ConfirmImportRollbackTeardown {
        peer,
        session_id: 1,
        reply,
    })
    .unwrap();
    let mut captured = None;
    for _ in 0..4 {
        manager.drain_ready_updates().await;
        if let Ok(verdict) = response.try_recv() {
            captured = Some(verdict);
            break;
        }
    }
    assert!(
        manager.release_primary_reads.is_empty(),
        "the position-sensitive read must be captured, not parked"
    );
    assert_eq!(
        captured,
        Some(ImportRollbackTeardown::StagingPresent {
            peer,
            requested_session_id: 1,
            families: empty_slot(),
        })
    );

    // Mutations are not fenced by the release: this later `PeerDown` passes
    // while the read would still be deferred, and removes the staged context.
    tx.try_send(RibUpdate::PeerDown {
        peer,
        session_id: 99,
    })
    .unwrap();
    assert!(manager.drain_ready_updates().await);
    assert!(
        manager.pending_peer_policy_context.is_empty(),
        "the later PeerDown must actually remove the staged context"
    );
    manager.release_readiness_count = None;
    manager.set_owed_release_open((Afi::Ipv4, Safi::Unicast), false);
    while manager.serve_released_read() {}
    assert!(
        response.try_recv().is_err(),
        "the captured verdict must not be replaced or re-sent"
    );
}

/// When earlier primary work is already parked for the release, the read is
/// not at an attestable position and fails closed instead of guessing.
#[tokio::test(start_paused = true)]
async fn selection_release_fails_closed_behind_held_primary_work() {
    let (tx, rx) = mpsc::channel(4);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.release_readiness_count = Some(0);
    manager.set_owed_release_open((Afi::Ipv4, Safi::Unicast), true);
    // A read the release actually fences, parked ahead of the confirmation.
    let (held_reply, _held_response) = oneshot::channel();
    tx.try_send(RibUpdate::QueryBmpLocRibStats { reply: held_reply })
        .unwrap();
    let peer = peer_v4(peer_addr(8));
    let (reply, mut response) = oneshot::channel();
    tx.try_send(RibUpdate::ConfirmImportRollbackTeardown {
        peer,
        session_id: 1,
        reply,
    })
    .unwrap();
    // Admission may first read the pair ahead into the parked window; drain
    // until the actor has admitted both in order.
    for _ in 0..4 {
        if !manager.drain_ready_updates().await {
            break;
        }
    }
    assert_eq!(manager.release_primary_reads.len(), 1);
    assert_eq!(
        response.try_recv().unwrap(),
        ImportRollbackTeardown::Unconfirmed {
            peer,
            requested_session_id: 1,
            families: empty_slot(),
        }
    );
}

/// A full legacy read buffer must not park the non-queueing confirmation at
/// the FIFO head and starve the lifecycle event behind it. The actor's real
/// bounded primary scheduling keeps the confirmation receivable, answers it
/// `Unconfirmed` because earlier reads are parked, then admits the `PeerDown`.
#[tokio::test(start_paused = true)]
async fn full_release_read_buffer_admits_confirmation_and_later_lifecycle() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(peer_addr(11));
    register_test_peer(&mut manager, peer, 1);
    manager.release_readiness_count = Some(0);
    manager.set_owed_release_open((Afi::Ipv4, Safi::Unicast), true);
    let capacity = manager.rx.max_capacity();
    let mut held = Vec::new();
    for _ in 0..capacity {
        let (reply, response) = oneshot::channel();
        held.push(response);
        tx.try_send(RibUpdate::QueryBmpLocRibStats { reply })
            .unwrap();
    }
    for _ in 0..capacity * 2 {
        if manager.release_primary_reads.len() == capacity {
            break;
        }
        manager.drain_ready_updates().await;
    }
    assert_eq!(manager.release_primary_reads.len(), capacity);
    assert!(!manager.release_primary_has_room());

    let (reply, mut response) = oneshot::channel();
    tx.try_send(RibUpdate::ConfirmImportRollbackTeardown {
        peer,
        session_id: 1,
        reply,
    })
    .unwrap();
    assert!(
        manager.can_receive_release_primary(),
        "a non-queueing read must stay receivable while the legacy buffer is full"
    );
    tx.try_send(RibUpdate::PeerDown {
        peer,
        session_id: 1,
    })
    .unwrap();
    let mut verdict = None;
    for _ in 0..8 {
        manager.drain_ready_updates().await;
        if let Ok(value) = response.try_recv() {
            verdict = Some(value);
        }
        if verdict.is_some() && manager.current_session_id(peer).is_none() {
            break;
        }
    }
    assert_eq!(
        verdict,
        Some(ImportRollbackTeardown::Unconfirmed {
            peer,
            requested_session_id: 1,
            families: empty_slot(),
        })
    );
    assert!(
        manager.current_session_id(peer).is_none(),
        "the lifecycle event behind the confirmation must still be admitted"
    );
    drop(held);
}

/// The general lane has no order against the peer's lifecycle/data stream, so
/// a confirmation delivered there is dropped rather than answered; the
/// caller's closed reply keeps its safety stop.
#[test]
fn general_lane_delivery_is_not_answered() {
    let peer = peer_v4(peer_addr(4));
    let mut manager = manager();
    let (reply, mut response) = oneshot::channel();
    manager.serve_general_query(RibUpdate::ConfirmImportRollbackTeardown {
        peer,
        session_id: 1,
        reply,
    });
    assert!(
        response.try_recv().is_err(),
        "an unordered general-lane delivery must not answer"
    );
}
