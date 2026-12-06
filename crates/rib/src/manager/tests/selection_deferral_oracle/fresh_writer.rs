//! A fresh writer's admitted-count receipt.
//!
//! A reconnect behind a full writer after a peer-limit refusal used to
//! leave the new session with no receipt at all, so a new local host stayed
//! owed until hold release. A genuinely new channel (a `PeerUp` whose sender
//! no live record shares) has admitted nothing: under a live selection hold
//! its receipt is an exact zero, and a refused cold seed keeps it so the
//! witness can prove the host absent and announce it inside the hold. A
//! same-channel reannounce stays unknown, and the zero never replaces a
//! receipt a retained proof or a replay owns.

use super::*;

const FRESH_WRITER: Config = Config {
    grouped: true,
    add_path: false,
    per_client_best: false,
    orf: false,
    limit: false,
    late: false,
};

/// Run the setup ops and settle, as `run_required` does before arming the
/// hold.
fn setup(harness: &mut Harness, ops: &[Op]) {
    harness.observe().unwrap();
    for op in ops {
        if !op.in_segment() {
            harness.settle();
            harness.observe().unwrap();
        }
        harness.apply(op);
        harness.observe().unwrap();
    }
    harness.settle();
    harness.observe().unwrap();
    harness.drain().unwrap();
}

/// Arm the hold exactly as `run_required` does after the setup.
fn arm(harness: &mut Harness) {
    harness.blackholed = harness.exempt_rows();
    let wanted = harness.wanted_blackholes();
    harness.track_continuous_blackhole(&wanted);
    harness.waiter = Some(connect(&mut harness.manager, WAITER, 64, true, false));
    harness.held = true;
    harness.observe().unwrap();
}

/// A reconnect behind a full writer whose empty proof seed is refused with
/// the previous session's peer-limit failure. The new channel has sent
/// nothing, so a new local host must go out inside the hold, and the
/// receipt must advance with exactly that admission rather than staying
/// unknown.
#[test]
fn fresh_writer_after_a_refused_seed_admits_a_new_host() {
    let mut harness = Harness::new(FRESH_WRITER);
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    let observer = peer_v4(OBSERVER);
    setup(
        &mut harness,
        &[Op::Receive {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        }],
    );
    arm(&mut harness);
    harness.apply(&Op::Backpressure(true));
    harness.apply(&Op::Inject {
        prefix: 0,
        path: 0,
        preference: 0,
        blackhole: false,
    });
    harness.apply(&Op::RefuseProof {
        required: false,
        cause: RefusalCause::PeerLimit,
    });
    harness
        .manager
        .initial_group_admitted_counts(observer)
        .expect("the first session admitted the received host");
    // The old session ends; the new one registers behind a full writer, so
    // the new channel has sent nothing yet.
    harness.apply(&Op::Reconnect {
        notification: false,
        helper: false,
        gr_families: false,
        writer_full: true,
    });
    harness.observe().unwrap();
    assert_eq!(
        harness.manager.initial_group_admitted_counts(observer),
        Some([0; 8]),
        "a PeerUp channel that has sent nothing admits exactly zero rows"
    );
    // Free the writer and retry the refused proof. The local host must be
    // proved absent and admitted, while the refused family keeps the
    // ordinary received row owed.
    harness.apply(&Op::RefuseProof {
        required: false,
        cause: RefusalCause::Allocation,
    });
    harness.observe().unwrap();
    harness.apply(&Op::Drain);
    harness.drain().unwrap();
    harness.check_hold(true, None).unwrap();
    assert_eq!(
        harness.manager.initial_group_admitted_counts(observer),
        Some([1, 0, 0, 0, 1, 0, 1, 0]),
        "the receipt advanced with the admitted host and was not erased"
    );
    assert!(
        harness.wire.keys().any(|(p, _)| *p == prefix(0)),
        "the new local host reaches the wire inside the hold"
    );
    harness.release().unwrap();
    harness.check_converged().unwrap();
}

/// A reconnect toward a GR helper keeps the old session's rows stale. The
/// new channel has still sent nothing, so its receipt is an exact zero and
/// the stale row is not credited to it; release must then refresh the row
/// rather than erase it.
#[test]
fn helper_stale_rows_survive_the_fresh_writer_receipt() {
    let mut harness = Harness::new(FRESH_WRITER);
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    let observer = peer_v4(OBSERVER);
    setup(
        &mut harness,
        &[Op::Receive {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        }],
    );
    arm(&mut harness);
    let before = harness
        .manager
        .initial_group_admitted_counts(observer)
        .expect("the first session admitted the received host");
    assert_ne!(before, [0; 8], "the first session sent the received host");
    harness.apply(&Op::Reconnect {
        notification: false,
        helper: true,
        gr_families: true,
        writer_full: false,
    });
    harness.observe().unwrap();
    assert_eq!(
        harness.manager.initial_group_admitted_counts(observer),
        Some([0; 8]),
        "the new channel admits nothing; a helper-stale row is not its row"
    );
    assert!(
        harness.stale.contains(&(prefix(1), 0)),
        "the helper keeps the received row stale for the new session"
    );
    harness.release().unwrap();
    harness.check_converged().unwrap();
    assert!(
        harness.wire.keys().any(|(p, _)| *p == prefix(1)),
        "release refreshes the helper-stale row instead of erasing it"
    );
}

/// An ordinary session with no held admission publishes no receipt: the
/// advertised count falls back to the projected group count, which tracks
/// the rows on the wire as normal sends advance.
#[test]
fn ordinary_sends_keep_the_projected_count_not_a_zero_receipt() {
    let mut harness = Harness::new(FRESH_WRITER);
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    let observer = peer_v4(OBSERVER);
    setup(
        &mut harness,
        &[Op::Receive {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        }],
    );
    assert_eq!(
        harness.manager.initial_group_admitted_counts(observer),
        None,
        "an ordinary session publishes no admission receipt"
    );
    assert!(
        harness.wire.keys().any(|(p, _)| *p == prefix(1)),
        "the received host reached the wire"
    );
    assert_eq!(
        harness.manager.actual_unicast_advertised_count(observer),
        1,
        "with no active receipt the count is the projected group count"
    );
    arm(&mut harness);
    harness.apply(&Op::Inject {
        prefix: 0,
        path: 0,
        preference: 0,
        blackhole: false,
    });
    harness.apply(&Op::Drain);
    harness.drain().unwrap();
    assert!(
        harness.wire.keys().any(|(p, _)| *p == prefix(0)),
        "the ordinary exempt row reached the wire"
    );
    assert_eq!(
        harness.manager.initial_group_admitted_counts(observer),
        Some([2, 0, 0, 0, 2, 0, 2, 0]),
        "the ordinary exempt row advanced the receipt to the two sent rows"
    );
    assert_eq!(
        harness.manager.actual_unicast_advertised_count(observer),
        2,
        "the advertised count still tracks the two admitted rows"
    );
}

/// A same-channel `PeerUp` (legacy ID-0 reannounce, or a reused sender)
/// carries the rows the writer already sent. It must not reset the receipt
/// to a false zero; it stays unknown, as before.
#[test]
fn same_channel_peerup_does_not_publish_a_false_zero() {
    let mut harness = Harness::new(FRESH_WRITER);
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    let observer = peer_v4(OBSERVER);
    setup(
        &mut harness,
        &[Op::Receive {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        }],
    );
    arm(&mut harness);
    harness.apply(&Op::Backpressure(true));
    harness.apply(&Op::Inject {
        prefix: 0,
        path: 0,
        preference: 0,
        blackhole: false,
    });
    harness.apply(&Op::RefuseProof {
        required: false,
        cause: RefusalCause::PeerLimit,
    });
    harness.apply(&Op::Reconnect {
        notification: false,
        helper: false,
        gr_families: false,
        writer_full: true,
    });
    harness.apply(&Op::RefuseProof {
        required: false,
        cause: RefusalCause::Allocation,
    });
    harness.observe().unwrap();
    harness.apply(&Op::Drain);
    harness.drain().unwrap();
    let before = harness
        .manager
        .initial_group_admitted_counts(observer)
        .expect("the refused resync admitted the local host");
    assert_eq!(before, [1, 0, 0, 0, 1, 0, 1, 0]);
    // The same transport sender re-announces under a later session id.
    let mut up =
        super::super::lifecycle::test_peer_up(observer, harness.session + 1000, harness.tx.clone());
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY];
        *export_policy = harness.export_policy();
    }
    harness.manager.handle_update(up);
    harness.settle();
    harness.drain().unwrap();
    let after = harness.manager.initial_group_admitted_counts(observer);
    assert_ne!(
        after,
        Some([0; 8]),
        "a same-channel reannounce must not publish a false zero receipt"
    );
    assert!(
        after.is_none() || after == Some(before),
        "a same-channel reannounce keeps the receipt unknown or unchanged"
    );
}

/// A fresh session with writer room re-sends its exempt row during
/// registration. The refused cold seed keeps an exact-zero receipt, so that
/// send must advance it; otherwise a later local host looks unknown and
/// waits for release.
#[test]
fn fresh_writer_with_room_counts_its_initial_exempt_row() {
    let mut harness = Harness::new(FRESH_WRITER);
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    let observer = peer_v4(OBSERVER);
    setup(
        &mut harness,
        &[Op::Receive {
            prefix: 2,
            path: 0,
            preference: 0,
            blackhole: false,
        }],
    );
    arm(&mut harness);
    let hold = [
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::PeerLimit,
        },
        Op::Inject {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Reconnect {
            notification: false,
            helper: false,
            gr_families: false,
            writer_full: false,
        },
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::Allocation,
        },
        Op::Inject {
            prefix: 0,
            path: 0,
            preference: 0,
            blackhole: false,
        },
        Op::Drain,
    ];
    for (index, op) in hold.iter().enumerate() {
        harness.apply(op);
        harness.observe().unwrap();
        if index == 2 {
            // The new channel has room and re-sends its live exempt row.
            assert_eq!(
                harness.manager.initial_group_admitted_counts(observer),
                Some([1, 0, 0, 0, 1, 0, 1, 0]),
                "the initial exempt row advances the fresh writer's receipt"
            );
        }
        if matches!(op, Op::Drain) {
            harness.drain().unwrap();
            harness.check_hold(true, None).unwrap();
        }
    }
    assert!(
        harness.wire.keys().any(|(p, _)| *p == prefix(0)),
        "the later local host reaches the wire inside the hold"
    );
    assert!(
        failure(
            FRESH_WRITER,
            &[Op::Receive {
                prefix: 2,
                path: 0,
                preference: 0,
                blackhole: false
            }],
            &hold
        )
        .is_none(),
        "the released wire converges"
    );
}
