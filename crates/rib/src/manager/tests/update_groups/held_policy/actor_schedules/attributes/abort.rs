use super::*;
use crate::manager::tests::selection_deferral_dirty_rtbh::{
    inject_host, manager_with_dormant_waiter,
};

// A confirmed abort re-resolves the range. Even a single eligible export
// pair goes through the authoritative apply and any paced handback. This is
// not the Restore command that compensates a failed forward apply.
fn abort(m: &mut RibManager, peer: PeerId) {
    let old = policy(OLD, 0);
    m.handle_update(RibUpdate::SetPeerSessionExportPolicy {
        peer,
        session_id: 17,
        export_policy: Some(old.clone()),
    });
    let (reply, mut rx) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&[peer], &old),
        reply,
    });
    let back = rx.try_recv().unwrap().unwrap();
    if !back.is_empty() {
        assert_eq!(back, [peer]);
        let (reply, mut rx) = oneshot::channel();
        m.handle_update(RibUpdate::ApplyPacedExportPolicies {
            replacements: batch_replacements(&back, &old),
            cost: None,
            reply,
        });
        assert_eq!(rx.try_recv().unwrap().unwrap().applied, 1);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loss {
    Capture,
    Exempt,
    Release,
}

fn late_join(loss: Loss, refuse: bool) -> Wire {
    let mut m = manager_with_dormant_waiter();
    register_test_peer(&mut m, peer_v4(SOURCE), 0);
    m.handle_update(input(source_rows(), &[]));
    drain_route_chunks(&mut m);
    // No client in the range when NEW was committed. The new session
    // registers with NEW and admits a different set of keys than OLD.
    let peer = peer_v4(Ipv4Addr::new(10, 54, 0, 17));
    let (up, mut rx) = session(peer, 17, &[FAMILY, V6], Some(allow_except(pair(1)[0])));
    m.handle_update(up);
    let mut wire = Wire::new();
    let mut read = |wire: &mut Wire| {
        while let Ok(update) = rx.try_recv().map(delivered) {
            observe(wire, &update, |_, _, _| {});
        }
    };
    read(&mut wire);
    assert_eq!(wire.len(), 7);
    assert!(wire.values().all(|tags| tags == &[NEW]));
    assert!(m.grouped_member_of(peer).is_some());
    let (messages, _waiter) = waiter(FIRST, 11, &[FAMILY]);
    if refuse && loss == Loss::Capture {
        m.pending_group_admitted.fail_next_allocation_for_test();
    }
    for msg in messages {
        m.handle_update(msg);
    }
    assert!(m.selection_deferred(FAMILY));
    let host = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32);
    if loss == Loss::Exempt {
        if refuse {
            m.pending_group_admitted
                .set_test_daemon_limit(m.pending_group_admitted.bytes());
        }
        inject_host(&mut m, host);
    }
    assert_eq!(
        m.initial_group_admitted(peer).is_none(),
        refuse && loss != Loss::Release
    );
    abort(&mut m, peer);
    if refuse && loss == Loss::Release {
        m.pending_group_admitted.set_test_peer_limit(0);
    }
    m.handle_update(eor(FIRST, 11, FAMILY));
    for _ in 0..POLLS {
        if m.unicast_release_runnable() {
            m.advance_unicast_release();
        } else if m.next_late_release_join().is_some() {
            m.recover_late_release_join();
        } else if m.resync_tick_pending() {
            // The writer drains: a client without a record got the family that
            // is not held in the hold, and that table is still queued.
            read(&mut wire);
            m.resync_dirty_peers(true);
        } else {
            break;
        }
    }
    read(&mut wire);
    assert!(
        !m.selection_deferred_any() && m.dirty_peers.is_empty() && !m.unicast_release_runnable()
    );
    let expected: Wire = (1..4)
        .flat_map(pair)
        .chain((loss == Loss::Exempt).then_some(Prefix::V4(host)))
        .map(|p| ((p, 0), vec![OLD]))
        .collect();
    assert_eq!(wire, expected, "{loss:?} refuse={refuse}");
    let reason = match loss {
        Loss::Capture => "allocation_failure",
        Loss::Exempt => "daemon_limit",
        Loss::Release => "peer_limit",
    };
    for cause in [
        "allocation_failure",
        "daemon_limit",
        "peer_limit",
        "missing_proof",
    ] {
        let episodes = crate::manager::tests::counter_metric_value(
            &m.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", cause)],
        );
        assert!(
            (episodes - f64::from(refuse && cause == reason)).abs() < f64::EPSILON,
            "{loss:?}: {cause}={episodes}"
        );
    }
    wire
}

#[test]
fn abort_after_dynamic_join_matches_the_funded_writer() {
    for phase in [Loss::Capture, Loss::Exempt, Loss::Release] {
        assert_eq!(late_join(phase, false), late_join(phase, true));
    }
}
