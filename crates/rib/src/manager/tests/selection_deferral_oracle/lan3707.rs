//! LAN-3707's exact release shortfall: a grouped single-best receiver whose
//! admission budget stayed armed and matched the successor's refusal at the
//! Slow move to its private path. Only received rows are missing at release.
//!
//! `ORACLE_STRICT=LAN-3707` disables only this allowance. The fixture is
//! driven through the ordinary oracle (`failure`/`run`), never a
//! `Require::absent` bypass, so strict mode shows I2 fail.

use std::collections::BTreeMap;
use std::rc::Rc;

use super::*;
use crate::manager::update_groups::RecoveryFallbackCause;

/// The minimized generated cases: receive 203.0.113.0/24, arm the peer
/// limit, reconnect on either observed OPEN pair, then move to the private
/// path through Slow isolation. The released wire drops the received row.
#[test]
fn lan3707_minimized_release_uses_the_ordinary_oracle() {
    use RefusalCause::{DaemonLimit, PeerLimit};
    let setup = [Op::Receive {
        prefix: 2,
        path: 0,
        preference: 2,
        blackhole: false,
    }];
    for (cause, notification, helper) in [
        (PeerLimit, false, false),
        (PeerLimit, false, true),
        (PeerLimit, true, false),
        (PeerLimit, true, true),
        (DaemonLimit, false, false),
    ] {
        let hold = [
            Op::RefuseProof {
                required: false,
                cause,
            },
            Op::Reconnect {
                notification,
                helper,
                gr_families: helper,
                writer_full: false,
            },
            Op::Regroup {
                kind: RegroupKind::Slow,
                on: true,
            },
            Op::RefuseProof {
                required: false,
                cause: RefusalCause::Allocation,
            },
            Op::RestoreAdmissionLimits,
        ];
        for end in 3..=hold.len() {
            run(refusal_config(false, false), &setup, &hold[..end]).unwrap_or_else(|reason| {
                panic!(
                    "{cause:?}, notification={notification}, helper={helper}, steps={end}: {reason}"
                )
            });
        }
    }
}

/// The minimized sequence on a bare harness: arm the peer limit, reconnect
/// without GR, seed the successor's `PeerLimit`, then take the Slow move.
fn with_exact_state<R>(f: impl FnOnce(&mut Harness) -> R) -> R {
    let mut harness = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    for op in [
        Op::Receive {
            prefix: 2,
            path: 0,
            preference: 2,
            blackhole: false,
        },
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::PeerLimit,
        },
        Op::Reconnect {
            notification: false,
            helper: false,
            gr_families: false,
            writer_full: false,
        },
    ] {
        harness.apply(&op);
        harness.observe().expect("the op observes");
    }
    // A bare harness has no held group OLD to refuse, so seed the successor
    // state the real hold records at its reconnect.
    harness
        .manager
        .set_group_recovery_fallback(peer_v4(OBSERVER), RecoveryFallbackCause::PeerLimit);
    harness.apply(&Op::Regroup {
        kind: RegroupKind::Slow,
        on: true,
    });
    harness.observe().expect("the Slow move observes");
    f(&mut harness)
}

#[test]
fn release_exception_does_not_hide_another_loss() {
    with_exact_state(|h| {
        let received = 0; // The setup's received /24 predates the move.
        let local = h.new_injection(0, 100, true, false);
        h.injections[local].local = true;
        let expected = BTreeMap::from([((prefix(2), 0), received)]);
        let empty = BTreeMap::new();
        assert!(h.lan3707_release_shortfall(&expected, &empty).is_some());
        let steps = h.lan3707_steps;
        h.lan3707_steps[0] = Some(Lan3707Step::RefuseProof(RefusalCause::DaemonLimit));
        assert!(h.lan3707_release_shortfall(&expected, &empty).is_none());
        h.lan3707_steps = steps;
        h.lan3707_steps[2] = None;
        h.apply(&Op::RestoreAdmissionLimits);
        assert!(h.lan3707_release_shortfall(&expected, &empty).is_none());
        assert_eq!(h.lan3707_steps, [None; 3]);
        h.lan3707_steps = steps;
        h.apply(&Op::RestoreAdmissionLimits);
        assert!(h.lan3707_release_shortfall(&expected, &empty).is_some());
        h.lan3707_steps = steps;
        if let Some(Lan3707Step::Reconnect { helper, .. }) = &mut h.lan3707_steps[1] {
            *helper = true;
        }
        assert!(h.lan3707_release_shortfall(&expected, &empty).is_none());
        h.lan3707_steps = steps;
        h.lan3707_steps[2] = None;
        assert!(h.lan3707_release_shortfall(&expected, &empty).is_none());
        h.lan3707_steps = steps;
        let local_missing = BTreeMap::from([((prefix(0), 0), local)]);
        let changed = BTreeMap::from([((prefix(2), 0), local)]);
        assert!(
            h.lan3707_release_shortfall(&local_missing, &empty)
                .is_none()
        );
        assert!(h.lan3707_release_shortfall(&expected, &changed).is_none());
        assert!(
            h.lan3707_release_shortfall(&expected, &local_missing)
                .is_none()
        );
        h.manager.dirty_peers.insert(peer_v4(OBSERVER));
        assert!(h.lan3707_release_shortfall(&expected, &empty).is_none());
    });
}
