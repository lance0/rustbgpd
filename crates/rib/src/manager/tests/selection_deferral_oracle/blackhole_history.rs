//! Deterministic regressions for the oracle's continuous, writer-local
//! blackhole history and for LAN-3706's allowance at the ordinary gate.
//!
//! The express lane only records an exempt row while it is continuously on
//! the current writer session. A legitimate withdrawal or a session flap
//! retires that history, so a later injection is the new-key remainder
//! again; an interrupted replacement keeps it, so a refused known key is
//! never excused. `ORACLE_STRICT=LAN-3706` disables the remainder's
//! allowance; `ORACLE_STRICT=LAN-3692` leaves it enabled.

use std::collections::BTreeSet;
use std::rc::Rc;

use super::*;

/// The minimized LAN-3706 case through the ordinary oracle, with no
/// `Require::absent` bypass: a received 203.0.113.0/24, a local host, a
/// proof refusal, then a local BLACKHOLE at the same /24. The allowance
/// explains the missing row under `ORACLE_STRICT=LAN-3692`; disabling it
/// with `ORACLE_STRICT=LAN-3706` leaves I1 red.
#[test]
fn lan3706_minimized_case_uses_the_ordinary_oracle() {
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
        panic!("LAN-3706's allowance does not explain the minimized case: {reason}");
    }
    eprintln!("LAN-3706 fixed case ok: minimized case through the ordinary oracle");
}

/// A delivered host the operator deletes, whose withdrawal leaves the wire,
/// and later injects again is a new key. A received host in the same family
/// leaves the receipt unable to prove the new row absent, so the fail-closed
/// remainder is the honest outcome and I1 must not report a lost known row.
/// The ordinary gate proves the allowance applies; the absent-row run proves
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
    eprintln!("LAN-3706 fixed case ok: delete and reinject is the ambiguous remainder");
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
    let wanted: BTreeSet<usize> = [0].into_iter().collect();
    harness.track_continuous_blackhole(&wanted);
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
