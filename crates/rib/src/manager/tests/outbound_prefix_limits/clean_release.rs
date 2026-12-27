//! A clear blocking latch only rules out a new replay on a settled member.

use super::*;
use crate::manager::outbound_owing::OwedKey;
use std::sync::Mutex;

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 113);

fn notices(events: &Mutex<Vec<CapturedFields>>, message: &str) -> usize {
    events
        .lock()
        .unwrap()
        .iter()
        .filter(|fields| {
            fields
                .0
                .get("message")
                .is_some_and(|value| value.contains(message))
        })
        .count()
}

fn manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn receiver(host: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 113, 0, host))
}

fn send(manager: &mut RibManager, octets: &[u8]) {
    announce(manager, peer_v4(SOURCE), source_routes(SOURCE, octets));
}

fn register_table(
    manager: &mut RibManager,
    peer: PeerId,
    id: u64,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, mut rx) = mpsc::channel(64);
    manager.handle_update(super::super::lifecycle::session_peer_up(
        peer,
        id,
        tx,
        ipv4_sendable(),
    ));
    let mut prefixes = HashSet::new();
    let mut markers = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        prefixes.extend(update.announce.iter().map(|r| r.prefix));
        markers.extend(update.end_of_rib);
    }
    assert_eq!(prefixes, HashSet::from([v4(1), v4(2), v4(3)]));
    assert_eq!(markers, ipv4_sendable());
    rx
}

fn clean_release(reconnect: bool, next: Option<u32>) {
    for k in [8, 32] {
        let mut m = manager();
        let peers: Vec<_> = (1..=k).map(receiver).collect();
        let config = |cap| {
            limit_config(
                &peers.iter().map(|&p| (p, cap, None)).collect::<Vec<_>>(),
                &[],
            )
        };
        install(&mut m, 1, config(Some(10)));
        send(&mut m, &[1, 2, 3]);
        let mut receivers: Vec<_> = peers
            .iter()
            .map(|&p| register_table(&mut m, p, 1))
            .collect();
        prepare(&mut m, 2, config(next)).unwrap();
        stage(&mut m, 2).unwrap();
        if reconnect {
            for (&peer, rx) in peers.iter().zip(&mut receivers) {
                m.handle_update(RibUpdate::PeerDown {
                    peer,
                    session_id: 1,
                });
                *rx = register_table(&mut m, peer, 2);
                assert_eq!(ipv4_row(&m, peer).limit, Some(10));
            }
        }
        apply(&mut m, 2, true).unwrap();
        while m.drain_outbound_limit_recovery() {}
        for (peer, rx) in peers.into_iter().zip(&mut receivers) {
            assert_eq!(ipv4_row(&m, peer).limit, next);
            assert!(
                matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
                "{peer}: extra table or marker, K={k}"
            );
        }
        assert!(!m.outbound_limit_recovery_pending());
        assert_eq!(outbound_limit_actor_samples(&m.metrics)["recovery"], 0);
    }
}

#[test]
fn clean_raise_sends_nothing() {
    clean_release(false, Some(20));
}

#[test]
fn clean_removal_sends_nothing() {
    clean_release(false, None);
}

#[test]
fn clean_raise_after_staged_reconnect_sends_nothing() {
    clean_release(true, Some(20));
}

#[test]
fn clean_removal_after_staged_reconnect_sends_nothing() {
    clean_release(true, None);
}

#[test]
fn at_capacity_without_a_denial_keeps_gauges_explain_and_recovery_notice() {
    for cap in [Some(4), None] {
        let mut m = manager();
        m.test_force_ungrouped = true;
        let peer = receiver(1);
        let mut rx = register_peer(&mut m, peer);
        let config = |n| limit_config(&[(peer, n, None)], &[]);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let _subscriber = CaptureSubscriber {
            level: tracing::Level::INFO,
            events: captured.clone(),
        }
        .scoped();
        install(&mut m, 1, config(Some(3)));
        send(&mut m, &[1, 2]);
        assert_eq!(wire_prefixes(&mut rx), HashSet::from([v4(1), v4(2)]));
        install(&mut m, 2, config(Some(2)));
        assert!(!m.outbound_limit_recovery_pending());
        assert_eq!(notices(&captured, "outbound prefix limit recovered"), 0);
        install(&mut m, 3, config(cap));
        while m.drain_outbound_limit_recovery() {}
        let gauge = |name| capacity_gauge(&m.metrics, name, peer, "ipv4_unicast");
        assert_eq!(gauge("bgp_outbound_prefix_usage"), Some(2.0));
        assert_eq!(gauge("bgp_outbound_prefix_blocking"), Some(0.0));
        assert_eq!(gauge("bgp_outbound_prefix_limit"), cap.map(f64::from));
        assert_eq!(
            gauge("bgp_outbound_prefix_headroom"),
            cap.map(|n| f64::from(n - 2))
        );
        let explanation = explain_export(&mut m, peer, v4(1));
        assert!(explanation.already_advertised);
        assert_eq!(
            explanation.decision,
            crate::update::ExplainDecision::Advertise
        );
        assert!(
            !explanation
                .gates
                .iter()
                .any(|g| g.code == crate::update::OUTBOUND_PREFIX_LIMIT_REACHED)
        );
        assert_eq!(notices(&captured, "outbound prefix limit recovered"), 1);
        assert_eq!(notices(&captured, "outbound prefix limit reached"), 0);
        assert!(rx.try_recv().is_err());
    }
}

#[test]
fn clear_latch_after_reinstall_does_not_preempt_owed_recovery() {
    let mut m = manager();
    let peer = receiver(1);
    let mut rx = register_peer(&mut m, peer);
    let config = |n| limit_config(&[(peer, n, None)], &[]);
    install(&mut m, 1, config(Some(2)));
    send(&mut m, &[1, 2, 3]);
    let mut wire = wire_prefixes(&mut rx);
    assert_eq!(wire.len(), 2);
    assert!(ipv4_row(&m, peer).blocking);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let _subscriber = CaptureSubscriber {
        level: tracing::Level::INFO,
        events: captured.clone(),
    }
    .scoped();
    install(&mut m, 2, config(None));
    install(&mut m, 3, config(Some(4)));
    assert!(!ipv4_row(&m, peer).blocking);
    install(&mut m, 4, config(Some(5)));
    assert_eq!(notices(&captured, "outbound prefix limit recovered"), 0);
    assert!(m.drain_outbound_limit_recovery());
    apply_to_wire(&mut rx, &mut wire);
    assert_eq!(wire, HashSet::from([v4(1), v4(2), v4(3)]));
    assert!(!m.drain_outbound_limit_recovery());
    assert_eq!(notices(&captured, "outbound prefix limit recovered"), 1);
}

#[test]
fn two_raises_recover_only_the_blocked_family() {
    for blocked in [Afi::Ipv4, Afi::Ipv6] {
        let mut m = manager();
        let peer = receiver(1);
        let mut rx = register_peer_with_families(&mut m, peer, &dual_stack_sendable());
        let config = |n| limit_config(&[(peer, Some(n), Some(n))], &[]);
        install(&mut m, 1, config(2));
        send(
            &mut m,
            if blocked == Afi::Ipv4 {
                &[1, 2, 3, 4]
            } else {
                &[1, 2]
            },
        );
        let source = Ipv6Addr::new(0x2001, 0xdb8, 0, 116, 0, 0, 0, 1);
        let segments: &[u16] = if blocked == Afi::Ipv6 {
            &[1, 2, 3, 4]
        } else {
            &[1, 2]
        };
        announce(
            &mut m,
            PeerId::from_addr(IpAddr::V6(source)),
            source_v6_routes(source, segments),
        );
        let mut sent = wire_prefixes(&mut rx);
        assert_eq!(sent.len(), 4);
        install(&mut m, 2, config(3));
        install(&mut m, 3, config(4));
        assert_eq!(m.outbound_limit_recovery_for(peer), [blocked]);
        assert!(m.drain_outbound_limit_recovery());
        assert!(!m.drain_outbound_limit_recovery());
        let expected: HashSet<_> = (1..=4)
            .map(|i| {
                if blocked == Afi::Ipv4 {
                    v4(i)
                } else {
                    v6(i.into())
                }
            })
            .collect();
        let recovered = wire_prefixes(&mut rx);
        assert_eq!(recovered.len(), 2);
        assert!(recovered.is_subset(&expected));
        sent.extend(recovered);
        assert!(sent.is_superset(&expected));
    }
}

#[test]
fn dirty_writer_and_private_handoff_recover_missing_rows_with_either_latch() {
    for leave in [false, true] {
        for (blocked, refused) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut m = manager();
            let peer = receiver(1);
            if refused {
                m.pending_group_admitted.set_test_daemon_limit(0);
            }
            let mut rx = register_peer(&mut m, peer);
            let config = |n| limit_config(&[(peer, Some(n), None)], &[]);
            install(&mut m, 1, config(2));
            send(&mut m, if blocked { &[1, 2, 3] } else { &[1, 2] });
            let mut wire = wire_prefixes(&mut rx);
            assert_eq!(wire.len(), 2);
            let held = fill_writer(&m, peer);
            send(&mut m, &[3, 4]);
            if leave {
                m.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: 0,
                    slow: true,
                });
            }
            assert_eq!(m.grouped_member_of(peer).is_none(), leave);
            assert!(m.dirty_peers.contains(&peer));
            assert_eq!(m.outbound_blocking(peer, Afi::Ipv4), blocked);
            install(&mut m, 2, config(5));
            assert!(!m.drain_outbound_limit_recovery());
            assert_eq!(m.outbound_limit_recovery_for(peer), [Afi::Ipv4]);
            drop(held);
            for _ in 0..16 {
                if !m.resync_dirty_peers_bounded() {
                    break;
                }
                apply_to_wire(&mut rx, &mut wire);
            }
            assert!(!m.dirty_peers.contains(&peer));
            apply_to_wire(&mut rx, &mut wire);
            assert_eq!(wire, HashSet::from([v4(1), v4(2), v4(3), v4(4)]));
            assert!(!m.outbound_blocking(peer, Afi::Ipv4));
        }
    }
}

#[test]
fn selection_hold_keeps_recovery_even_before_the_first_denial() {
    let waiter = receiver(2);
    let peer = receiver(1);
    let mut m = manager();
    m.test_force_ungrouped = true;
    let _rx = register_peer(&mut m, peer);
    install(&mut m, 1, limit_config(&[(peer, Some(2), None)], &[]));
    let mut m = m.with_selection_deferral(SelectionDeferralConfig {
        timeout: std::time::Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: ipv4_sendable(),
        }],
    });
    super::super::arm_selection_waiter(&mut m, waiter, &ipv4_sendable());
    install(&mut m, 2, limit_config(&[], &[]));
    assert_eq!(m.outbound_limit_recovery_for(peer), [Afi::Ipv4]);
    assert!(!m.drain_outbound_limit_recovery());
    m.expire_selection_deferral();
    assert!(m.drain_outbound_limit_recovery());
}

// This test sets these states directly, because each one normally occurs
// together with another condition that also keeps the replay.
#[test]
fn unfinished_admission_keeps_the_family_replay() {
    let peer = receiver(1);
    let family = (Afi::Ipv4, Safi::Unicast);
    for state in [
        "forced",
        "initial",
        "regroup",
        "withdrawal",
        "marker",
        "orf",
        "owed",
    ] {
        let mut m = manager();
        m.test_force_ungrouped = state == "owed";
        let mut rx = register_peer(&mut m, peer);
        install(&mut m, 1, limit_config(&[(peer, Some(2), None)], &[]));
        send(&mut m, &[1]);
        assert_eq!(wire_prefixes(&mut rx), HashSet::from([v4(1)]));
        match state {
            "forced" => {
                m.force_outbound_peers.insert(peer);
            }
            "initial" => {
                m.live_sessions
                    .get_mut(&peer)
                    .unwrap()
                    .last_mut()
                    .unwrap()
                    .selection_initial_pending = true;
            }
            "regroup" => {
                m.pending_regroup_baseline.entry(peer).or_default();
            }
            "withdrawal" => {
                m.pending_extra_withdraws
                    .entry(peer)
                    .or_default()
                    .unicast
                    .insert((v4(1), 0));
            }
            "marker" => m.owe_eor_behind_orf_table(peer, family),
            "orf" => {
                m.peer_orf_pending.entry(peer).or_default().insert(family);
            }
            "owed" => m.mark_owed(peer, [OwedKey::Unicast(v4(1))]),
            _ => unreachable!(),
        }
        install(&mut m, 2, limit_config(&[(peer, Some(3), None)], &[]));
        assert_eq!(m.outbound_limit_recovery_for(peer), [Afi::Ipv4], "{state}");
    }
}

/// A selection hold on IPv6 keeps a client dirty after its resync covered
/// IPv4. What a removed IPv4 limit withheld does not wait for that hold.
#[test]
fn a_removed_limit_recovers_behind_the_hold_of_the_other_family() {
    let waiter = receiver(2);
    let peer = receiver(1);
    let v6 = (Afi::Ipv6, Safi::Unicast);
    for private in [false, true] {
        let mut m = manager();
        m.test_force_ungrouped = private;
        let mut m = m.with_selection_deferral(SelectionDeferralConfig {
            timeout: std::time::Duration::from_mins(5),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![v6],
            }],
        });
        let mut rx = register_peer_with_families(&mut m, peer, &dual_stack_sendable());
        install(&mut m, 1, limit_config(&[(peer, Some(1), None)], &[]));
        send(&mut m, &[1]);
        send(&mut m, &[2]);
        m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: waiter,
            session_id: 0,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([v6]),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (tx, _waiter_rx) = mpsc::channel(16);
        m.handle_update(super::super::lifecycle::session_peer_up(
            waiter,
            0,
            tx,
            vec![v6],
        ));
        m.mark_outbound_dirty(peer);
        m.resync_dirty_peers_bounded();
        assert!(m.dirty_peers.contains(&peer) && m.selection_partial_caught_up(peer));
        assert_eq!(wire_prefixes(&mut rx), HashSet::from([v4(1)]));

        install(&mut m, 2, limit_config(&[], &[]));
        assert!(
            m.resync_tick_pending(),
            "private={private}: no tick is armed"
        );
        m.resync_dirty_peers_bounded();
        assert!(m.selection_convergence_held(v6));
        assert!(
            wire_prefixes(&mut rx).contains(&v4(2)),
            "private={private}: the withheld route waits for the IPv6 hold"
        );
    }
}

/// Two clients behind their writers wait for a resync when their maximum is
/// raised. A tick runs one recovery and then both resyncs, so the resync also
/// ends the second client's recovery. The blocking episode ends with it when the
/// resync withheld nothing, also if the table exactly fits the new maximum.
#[test]
fn a_resync_that_withholds_nothing_ends_the_blocking_episode() {
    for (private, table, cap) in [false, true]
        .into_iter()
        .flat_map(|private| [(2, 2), (2, 3), (3, 2)].map(|(table, cap)| (private, table, cap)))
    {
        let case = format!("private {private}, {table} routes, maximum {cap}");
        let metrics = BgpMetrics::new();
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
        manager.test_force_ungrouped = private;
        let peers = [1, 2].map(|host| peer_v4(Ipv4Addr::new(10, 113, 0, host)));
        let mut outbound = peers.map(|peer| register_peer(&mut manager, peer));
        let both = |cap| limit_config(&peers.map(|peer| (peer, Some(cap), None)), &[]);
        install(&mut manager, 1, both(1));
        let octets = &[11, 12, 13][..table];
        announce(
            &mut manager,
            peer_v4(FIRST_SOURCE),
            source_routes(FIRST_SOURCE, octets),
        );
        let mut wire = [HashSet::new(), HashSet::new()];
        for (receiver, wire) in outbound.iter_mut().zip(&mut wire) {
            apply_to_wire(receiver, wire);
            assert_eq!(wire.len(), 1, "{case}");
        }

        let full = peers.map(|peer| fill_writer(&manager, peer));
        for &octet in octets {
            send_route(&mut manager, FIRST_SOURCE, octet, 200);
        }
        install(&mut manager, 2, both(cap));
        for peer in peers {
            assert_eq!(manager.grouped_member_of(peer).is_none(), private, "{case}");
            if private {
                // On its own, a client behind its writer owes single routes.
                manager.mark_outbound_dirty(peer);
            }
            assert!(manager.dirty_peers.contains(&peer), "{case}");
            assert!(ipv4_row(&manager, peer).blocking, "{case}");
        }
        let captured = Arc::new(Mutex::new(Vec::new()));
        let _subscriber = CaptureSubscriber {
            level: tracing::Level::INFO,
            events: captured.clone(),
        }
        .scoped();
        drop(full);
        let mut sent = [0, 0];
        for _ in 0..8 {
            manager.resync_dirty_peers_bounded();
            for ((receiver, wire), sent) in outbound.iter_mut().zip(&mut wire).zip(&mut sent) {
                while let Ok(update) = receiver.try_recv().map(delivered) {
                    assert_eq!(update.unicast_withdrawals().count(), 0, "{case}");
                    *sent += update.announce.len();
                    wire.extend(update.announce.iter().map(|route| route.prefix));
                }
            }
        }
        assert!(!manager.resync_tick_pending(), "{case}");

        let usage = table.min(cap as usize);
        let blocking = table > usage;
        assert_eq!(sent[1], usage, "{case}: the resync sends the table once");
        assert_eq!(
            notices(&captured, "outbound prefix limit recovered"),
            if blocking { 0 } else { 2 },
            "{case}"
        );
        for (peer, wire) in peers.into_iter().zip(&wire) {
            assert_eq!(wire.len(), usage, "{case}");
            assert!(!manager.peer_has_outbound_limit_recovery(peer), "{case}");
            let row = ipv4_row(&manager, peer);
            assert_eq!(row.usage, usage as u64, "{case}");
            assert_eq!(row.blocking, blocking, "{case}, client {peer}");
            assert_eq!(
                capacity_gauge(
                    &metrics,
                    "bgp_outbound_prefix_blocking",
                    peer,
                    "ipv4_unicast"
                ),
                Some(f64::from(u8::from(blocking))),
                "{case}, client {peer}"
            );
        }
    }
}
