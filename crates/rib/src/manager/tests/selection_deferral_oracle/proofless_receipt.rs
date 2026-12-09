//! A writer whose admission proof was refused keeps an honest receipt: a
//! proofless send either moves the admitted counts exactly or leaves them
//! unknown, never stale in either direction.

use super::*;

fn reconnect(notification: bool) -> Op {
    Op::Reconnect {
        notification,
        helper: false,
        gr_families: false,
        writer_full: false,
    }
}

fn received(prefix: usize) -> Op {
    Op::Receive {
        prefix,
        path: 0,
        preference: 0,
        blackhole: false,
    }
}

fn inject_path(prefix: usize, path: usize) -> Op {
    Op::Inject {
        prefix,
        path,
        preference: 0,
        blackhole: false,
    }
}

/// The generated case: a limit refusal, a local host sent on the successor
/// session and then deleted, a Slow move to the private path, and a new
/// local host at the same prefix. The deletion must leave the receipt
/// exact, so the witness proves the new host absent inside the hold. A
/// received host or aggregate, kept GR-stale or dropped by a NOTIFICATION
/// reset, takes no part in the successor's receipt.
#[test]
fn proofless_withdrawal_lets_a_new_exempt_host_through_the_hold() {
    use RefusalCause::{DaemonLimit, PeerLimit};
    for cause in [PeerLimit, DaemonLimit] {
        for (received_prefix, notification) in [(1, false), (1, true), (3, false)] {
            let hold = [
                Op::RefuseProof {
                    required: false,
                    cause,
                },
                inject_path(0, 1),
                reconnect(notification),
                Op::Delete { prefix: 0, path: 1 },
                Op::Regroup {
                    kind: RegroupKind::Slow,
                    on: true,
                },
                inject_path(0, 0),
                Op::Drain,
            ];
            run(
                refusal_config(false, false),
                &[received(received_prefix)],
                &hold,
            )
            .unwrap_or_else(|reason| {
                panic!(
                    "{cause:?}, received {}, notification={notification}: {reason}",
                    prefix(received_prefix)
                )
            });
        }
    }
}

/// The receipt after `hold`, with the current session's IPv4 rows and host
/// rows on the wire. GR-stale rows belong to the ended session.
fn receipt_after(setup: &[Op], hold: &[Op]) -> (Option<[usize; 8]>, usize, usize) {
    let mut harness = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    start_hold(&mut harness, setup).unwrap();
    for op in hold {
        harness.apply(op);
        harness.observe().unwrap();
        if matches!(op, Op::Drain) {
            harness.drain().unwrap();
        }
    }
    assert!(harness.occupied.is_empty(), "the writer drained");
    assert!(
        harness
            .manager
            .group_recovery_fallback(peer_v4(OBSERVER))
            .is_some(),
        "the successor kept the refused-proof fallback"
    );
    let current: Vec<_> = harness
        .wire
        .keys()
        .filter(|key| !harness.stale.contains(*key))
        .collect();
    let hosts = current
        .iter()
        .filter(|key| crate::adj_rib_out::is_unicast_host(&key.0))
        .count();
    (
        harness
            .manager
            .initial_group_admitted_counts(peer_v4(OBSERVER)),
        current.len(),
        hosts,
    )
}

/// Both directions of the proofless receipt on a grouped successor: a
/// withdrawal of a counted local host, and a new local row announced on a
/// nonzero receipt. Each must leave the receipt equal to the current
/// session's wire or unknown.
#[test]
fn proofless_sends_keep_the_successor_receipt_honest() {
    let setup = [received(1)];
    let start = [
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::PeerLimit,
        },
        inject_path(0, 1),
        reconnect(true),
        Op::Drain,
    ];
    let withdrawn = [&start[..], &[Op::Delete { prefix: 0, path: 1 }, Op::Drain]].concat();
    let host = [&start[..], &[injected(1, false), Op::Drain]].concat();
    let aggregate = [&start[..], &[injected(2, true), Op::Drain]].concat();
    let stale: Vec<_> = [
        ("withdrawal", withdrawn),
        ("host announcement", host),
        ("BLACKHOLE aggregate announcement", aggregate),
    ]
    .into_iter()
    .filter_map(|(name, hold)| {
        let (receipt, rows, hosts) = receipt_after(&setup, &hold);
        receipt
            .filter(|receipt| (receipt[0], receipt[6]) != (rows, hosts))
            .map(|receipt| format!("{name}: receipt {receipt:?}, wire {rows} rows, {hosts} hosts"))
    })
    .collect();
    assert!(stale.is_empty(), "stale proofless receipts: {stale:?}");
}

/// Only a withdrawal the writer's local provenance proves moves the
/// receipt. The successor carries one counted local host; the ended
/// session's received host is GR-stale at the helper and was never on this
/// session's receipt. No ordinary send withdraws such a key through this
/// branch today, so the plan is pinned directly.
#[test]
fn proofless_withdrawal_needs_local_provenance() {
    let mut harness = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&harness.rt);
    let _clock = rt.enter();
    start_hold(&mut harness, &[received(1)]).unwrap();
    for op in [
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::PeerLimit,
        },
        inject_path(0, 1),
        reconnect(false),
        Op::Drain,
    ] {
        harness.apply(&op);
        harness.observe().unwrap();
        if matches!(op, Op::Drain) {
            harness.drain().unwrap();
        }
    }
    let observer = peer_v4(OBSERVER);
    let receipt = harness
        .manager
        .initial_group_admitted_counts(observer)
        .expect("the successor counted its first send");
    assert_eq!(receipt, [1, 0, 0, 0, 1, 0, 1, 0]);
    assert!(harness.stale.contains(&(prefix(1), 0)));
    let plan = |withdraw: &[(Prefix, u32)]| {
        harness
            .manager
            .proofless_admitted_counts(observer, receipt, &[], withdraw, None, true)
    };
    let local = (prefix(0), 0);
    let stale = (prefix(1), 0);
    assert_eq!(plan(&[local]), Some([0, 0, 0, 0, 0, 0, 0, 0]));
    assert_eq!(plan(&[stale]), None, "an unproven withdrawal");
    assert_eq!(plan(&[local, stale]), None, "one unproven key in the page");
    assert_eq!(plan(&[]), Some(receipt), "a marker moves nothing");
}

/// The policy batch writes a shared delta directly, rather than using the
/// ordinary admission ladder. Its receipt must still describe this writer.
#[test]
fn proofless_cohort_move_keeps_the_successor_receipt_honest() {
    let mut h = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&h.rt);
    let _clock = rt.enter();
    let sibling = Ipv4Addr::new(192, 0, 2, 94);
    let _sibling_writer = connect(&mut h.manager, sibling, 64, false, false);
    start_hold(&mut h, &[received(1)]).unwrap();
    for op in [
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::PeerLimit,
        },
        inject_path(0, 1),
        reconnect(true),
        Op::Drain,
    ] {
        h.apply(&op);
        h.observe().unwrap();
        if matches!(op, Op::Drain) {
            h.drain().unwrap();
        }
    }
    let peer = peer_v4(OBSERVER);
    let m = &mut h.manager;
    assert!(m.selection_deferred(FAMILY));
    assert_eq!(
        m.group_recovery_fallback(peer),
        Some(crate::manager::update_groups::RecoveryFallbackCause::PeerLimit)
    );
    assert!(!m.dirty_peers.contains(&peer));
    assert!(m.grouped_member_of(peer).is_some());
    assert_eq!(
        m.grouped_member_of(peer),
        m.grouped_member_of(peer_v4(sibling))
    );
    let mut wire: HashSet<_> = h.wire.keys().copied().collect();
    assert_eq!(wire, HashSet::from([(prefix(0), 0)]));
    assert_eq!(
        m.initial_group_admitted_counts(peer),
        Some([1, 0, 0, 0, 1, 0, 1, 0])
    );
    let policy = deny_prefixes_chain(&[prefix(0)]);
    let cohort = [peer, peer_v4(sibling)].map(|peer| crate::update::PeerExportPolicyReplacement {
        peer,
        original_registration: None,
        export_policy: Some(policy.clone()),
    });
    m.apply_export_policy_replacements_synchronously(cohort.into())
        .unwrap();
    let batch = m
        .authoritative_transition_receipts
        .last()
        .expect("shared cohort");
    assert_eq!(
        batch.membership_moves, 2,
        "both members moved as one cohort"
    );
    for retry in [false, true] {
        if retry {
            m.distribute_scoped_resync([peer], HashMap::new(), false);
        }
        let mut unknown_withdrawals = Vec::new();
        while let Ok(update) = h.rx.try_recv().map(delivered) {
            for key in update.unicast_withdrawals() {
                if !wire.remove(key) {
                    unknown_withdrawals.push(*key);
                }
            }
            for (index, row) in update.announce.iter().enumerate() {
                if update.announces(index) {
                    wire.insert((row.prefix, row.path_id));
                }
            }
        }
        if let Some(receipt) = m.initial_group_admitted_counts(peer) {
            let hosts = wire.len(); // Only IPv4 hosts, one path per prefix.
            assert_eq!(
                receipt,
                [hosts, 0, 0, 0, hosts, 0, hosts, 0],
                "a retained receipt must match the cohort writer"
            );
        }
        assert!(
            unknown_withdrawals.is_empty(),
            "withdrew unadmitted identities: {unknown_withdrawals:?}"
        );
    }
    assert!(
        !wire.contains(&(prefix(0), 0)),
        "the new policy withdrew the host"
    );
}
