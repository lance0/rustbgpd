//! Released routes must match the ordinary fresh-session model, including
//! when a successor with a refused admission proof changes groups.

use super::*;

/// The minimized generated cases: receive 203.0.113.0/24, arm the peer
/// limit, reconnect on either observed OPEN pair, then move to the private
/// path through Slow isolation. Release must announce the received row.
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
