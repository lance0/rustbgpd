//! Deterministic regressions for the oracle's continuous, writer-local
//! blackhole history and for the accepted held RTBH remainder at the
//! ordinary gate.
//!
//! The express lane only records an exempt row while it is continuously on
//! the current writer session. A legitimate withdrawal or a session flap
//! retires that history, so a later injection is the new-key remainder
//! again; an interrupted replacement keeps it, so a refused known key is
//! never excused. The remainder is accepted behavior, so `ORACLE_STRICT`
//! does not change it.

use std::rc::Rc;

use super::*;

/// The minimized non-host remainder through the ordinary oracle, with no
/// `Require::absent` bypass: a received 203.0.113.0/24, a local host, a
/// proof refusal, then a local BLACKHOLE at the same /24. The accepted
/// held RTBH remainder explains the missing row; narrowing it below this
/// shape leaves I1 red.
#[test]
fn minimized_non_host_remainder_uses_the_ordinary_oracle() {
    let setup = [Op::Receive {
        prefix: 2,
        path: 0,
        preference: 0,
        blackhole: false,
    }];
    let hold = [
        Op::Backpressure(true),
        injected(0, false),
        Op::RefuseProof {
            required: true,
            cause: RefusalCause::Allocation,
        },
        injected(2, true),
        Op::Drain,
    ];
    if let Some(reason) = failure(refusal_config(false, false), &setup, &hold) {
        panic!("the held RTBH remainder does not explain the minimized case: {reason}");
    }
    eprintln!("held RTBH remainder case ok: minimized case through the ordinary oracle");
}

/// A delivered host the operator deletes, whose withdrawal leaves the wire,
/// and later injects again is a new key. A received host in the same family
/// leaves the receipt unable to prove the new row absent, so the fail-closed
/// remainder is the honest outcome and I1 must not report a lost known row.
/// The ordinary gate proves the accepted remainder applies; the absent-row run proves
/// the row still waits for release.
#[test]
fn deleted_then_reinjected_host_is_the_ambiguous_remainder() {
    let setup = [
        seeded_host()[0].clone(),
        Op::Receive {
            prefix: 1,
            path: 0,
            preference: 0,
            blackhole: false,
        },
    ];
    let hold = [
        // Establish the refusal fallback first: a new non-host RTBH is
        // unprovable beside the received host. The delivered host stays on
        // the wire.
        Op::Backpressure(true),
        injected(2, true),
        Op::RefuseProof {
            required: true,
            cause: RefusalCause::Allocation,
        },
        Op::Drain,
        // The operator retires the delivered host; its proven withdrawal
        // leaves the wire even under the fallback, so the key history ends.
        Op::Backpressure(true),
        Op::Delete { prefix: 0, path: 0 },
        Op::Backpressure(false),
        Op::Drain,
        // Reinjecting the same prefix is now a new key. The fallback still
        // refuses it, and the received host makes its absence unknown: the
        // fail-closed remainder, not a lost known row.
        injected(0, false),
        Op::Drain,
    ];
    if let Some(reason) = failure(refusal_config(false, false), &setup, &hold) {
        panic!("a legitimate withdrawal did not retire the known key: {reason}");
    }
    let require = Require::absent_row(0)
        .with_cause(RefusalCause::Allocation)
        .at_last_drain();
    if let Some(reason) = failure_required(refusal_config(false, false), &setup, &hold, require) {
        panic!("the reinjected row must fail closed until release: {reason}");
    }
    eprintln!("held RTBH remainder case ok: delete and reinject is the ambiguous remainder");
}

/// The history follows the current writer: delivery admits the key, an
/// absent row keeps it while its export still wants the prefix (a
/// replacement in flight), a legitimate withdrawal retires it, and a new
/// session retires every entry even before the new writer announces.
#[test]
fn history_is_writer_local_and_continuous() {
    let mut harness = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    harness.apply(&seeded_host()[0]);
    harness.drain().expect("delivery drains");
    harness.observe().expect("delivery observes");
    assert!(
        harness.blackhole_admission_is_continuous(0),
        "a delivered exempt row admits the key"
    );

    // The row is absent while its prefix is still wanted: a replacement in
    // flight, not a legitimate withdrawal.
    harness.wire.remove(&(prefix(0), 0));
    harness.track_continuous_blackhole();
    assert!(
        harness.blackhole_admission_is_continuous(0),
        "an interrupted replacement keeps the key known"
    );

    // The operator retires the only exempt export and the withdrawal
    // leaves the wire.
    harness.apply(&Op::Delete { prefix: 0, path: 0 });
    harness.drain().expect("withdrawal drains");
    harness.observe().expect("withdrawal observes");
    assert!(
        !harness.blackhole_admission_is_continuous(0),
        "a legitimate withdrawal retires the key"
    );

    // The same key on the current writer session is a fresh admission.
    harness.apply(&seeded_host()[0]);
    harness.drain().expect("redelivery drains");
    harness.observe().expect("redelivery observes");
    assert!(
        harness.blackhole_admission_is_continuous(0),
        "a fresh delivery admits the key again"
    );
    harness.reconnect(&Op::Reconnect {
        notification: true,
        helper: false,
        gr_families: false,
        writer_full: false,
    });
    assert!(
        !harness.blackhole_admission_is_continuous(0),
        "a new session retires the old writer's admission"
    );
}

/// Seed 77's minimized shape: a received BLACKHOLE row on p0 is still on
/// the wire while the source restarts and a fresh local host is injected
/// under a refused admission proof. The received row proves I1 safety but
/// not that a local candidate was admitted, so the host receipt cannot
/// prove the new local key absent: its live row is the held RTBH
/// remainder's new key, not a known-key replacement.
#[test]
fn received_blackhole_then_a_local_host_at_the_same_prefix() {
    let setup = [
        Op::Receive {
            prefix: 0,
            path: 0,
            preference: 0,
            blackhole: true,
        },
        Op::Backpressure(true),
        Op::RestartPeer {
            source: true,
            restart: 1,
            stale: 2,
        },
        Op::QueueRefresh,
    ];
    let hold = [
        injected(1, false),
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::Allocation,
        },
        injected(0, false),
        Op::Drain,
    ];
    if let Some(reason) = failure(refusal_config(false, false), &setup, &hold) {
        panic!(
            "the held RTBH remainder does not explain the received blackhole at the new host's prefix: {reason}"
        );
    }
    // The row really waits for release: it is absent at the settled drain
    // and the allocation refusal advanced, so this is the fail-closed
    // remainder rather than a delivered row.
    let require = Require::absent_row(0)
        .with_cause(RefusalCause::Allocation)
        .at_last_drain();
    if let Some(reason) = failure_required(refusal_config(false, false), &setup, &hold, require) {
        panic!("the live host row must fail closed until release: {reason}");
    }
    eprintln!("held RTBH remainder case ok: received blackhole before a local host");
}

/// The local key history is writer-local and locally admitted: a received
/// BLACKHOLE row is I1 safety evidence, not proof that a local candidate
/// was admitted. A delivered local host enters; a received replacement
/// keeps it while the local export is still wanted; a legitimate local
/// withdrawal retires it even while a received BLACKHOLE row keeps the
/// prefix blackholed on the wire.
#[test]
fn local_key_history_ignores_a_received_blackhole() {
    let mut harness = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    harness.observe().unwrap();
    harness.apply(&seeded_host()[0]);
    harness.drain().unwrap();
    harness.observe().unwrap();
    assert!(
        harness.blackhole_admission_is_continuous(0),
        "a delivered local host admits the key"
    );

    // A received BLACKHOLE elsewhere in the family never admits a local key.
    harness.apply(&Op::Receive {
        prefix: 1,
        path: 0,
        preference: 0,
        blackhole: true,
    });
    harness.observe().unwrap();
    harness.track_continuous_blackhole();
    assert!(
        !harness.blackhole_admission_is_continuous(1),
        "a received BLACKHOLE row is not a locally admitted key"
    );

    // A received BLACKHOLE at the same prefix wins the single best path and
    // replaces the row on the wire. The local export still wants it, so the
    // admitted key stays known.
    harness.apply(&Op::Receive {
        prefix: 0,
        path: 0,
        preference: 2,
        blackhole: true,
    });
    harness.drain().unwrap();
    harness.observe().unwrap();
    harness.track_continuous_blackhole();
    assert!(
        harness.blackhole_admission_is_continuous(0),
        "a received replacement does not retire the admitted local key"
    );

    // The operator retires the local export. The received BLACKHOLE row is
    // still wanted and on the wire, but it never admitted a local key: a
    // later local injection is the new-key remainder again.
    harness.apply(&Op::Delete { prefix: 0, path: 0 });
    harness.drain().unwrap();
    harness.observe().unwrap();
    harness.track_continuous_blackhole();
    assert!(
        !harness.blackhole_admission_is_continuous(0),
        "a received row must not keep a withdrawn local key known"
    );
}
