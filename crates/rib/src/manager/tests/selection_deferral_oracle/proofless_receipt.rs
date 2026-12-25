//! A writer whose admission proof was refused keeps an honest receipt: a
//! proofless send either moves the admitted counts exactly or leaves them
//! unknown, never stale in either direction.

use super::*;
use crate::update::OutboundRouteUpdate;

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

#[test]
fn replay_missed_host_replacement_before_the_refusal() {
    let hold = [
        inject_path(1, 1),
        Op::Backpressure(true),
        injected(2, true),
        inject_path(1, 1),
        Op::RefuseProof {
            required: true,
            cause: RefusalCause::Allocation,
        },
        Op::Drain,
    ];
    for per_client_best in [false, true] {
        assert_eq!(
            failure(refusal_config(per_client_best, false), &[], &hold),
            None
        );
    }
}

/// The writer can miss the replacement before the hold starts, or on the
/// private path before it joins a group. Neither pass records the key, so the
/// hold start or the regroup baseline must owe it, once.
#[test]
fn replay_host_replacement_missed_before_the_hold_or_a_join() {
    let miss = [Op::Backpressure(true), injected(2, true), inject_path(1, 1)];
    let slow = |on| Op::Regroup {
        kind: RegroupKind::Slow,
        on,
    };
    let refused = [
        Op::RefuseProof {
            required: true,
            cause: RefusalCause::Allocation,
        },
        Op::Drain,
    ];
    let mut before_hold = vec![inject_path(1, 1)];
    before_hold.extend(miss.clone());
    let mut before_join = vec![inject_path(1, 1), slow(true)];
    before_join.extend(miss);
    before_join.push(slow(false));
    before_join.extend(refused.clone());
    for per_client_best in [false, true] {
        for (setup, hold) in [(&before_hold[..], &refused[..]), (&[], &before_join)] {
            let mut harness = Harness::new(refusal_config(per_client_best, false));
            let rt = Rc::clone(&harness.rt);
            let _clock = rt.enter();
            start_hold(&mut harness, setup).unwrap();
            for op in hold {
                harness.apply(op);
                harness.observe().unwrap();
            }
            harness.drain().unwrap();
            harness.check_hold(true).unwrap();
            let sent = harness.observed_body_envelopes;
            harness.manager.mark_outbound_dirty(peer_v4(OBSERVER));
            harness.manager.distribute_resync_request();
            harness.drain().unwrap();
            assert_eq!(harness.observed_body_envelopes, sent, "replayed twice");
            harness.release().unwrap();
            harness.check_converged().unwrap();
        }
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
    let (rows, hosts) = harness.current_rows();
    (
        harness
            .manager
            .initial_group_admitted_counts(peer_v4(OBSERVER)),
        rows,
        hosts,
    )
}

fn per_peer_policy(on: bool) -> Op {
    Op::Regroup {
        kind: RegroupKind::PeerPolicy,
        on,
    }
}

/// The generated case: a session that registers private inside the hold has
/// no receipt, then joins a group whose capture is refused. The wire holds
/// only the ended session's GR-stale aggregate, so a new local host is
/// provably absent and must not wait for the release.
#[test]
fn private_successor_joining_a_group_lets_a_new_exempt_host_through_the_hold() {
    use RefusalCause::{DaemonLimit, PeerLimit};
    for cause in [PeerLimit, DaemonLimit] {
        for per_client_best in [false, true] {
            let hold = [
                per_peer_policy(true),
                reconnect(false),
                Op::RefuseProof {
                    required: false,
                    cause,
                },
                per_peer_policy(false),
                injected(0, false),
                Op::Drain,
            ];
            run(
                refusal_config(per_client_best, false),
                &[injected(2, false)],
                &hold,
            )
            .unwrap_or_else(|reason| {
                panic!("{cause:?}, per-client-best={per_client_best}: {reason}")
            });
        }
    }
}

/// The join succeeds. Only the next resync or send runs out of proof space.
#[test]
fn refusal_after_private_rejoin_still_delivers_a_new_host_during_the_hold() {
    for cause in [RefusalCause::PeerLimit, RefusalCause::DaemonLimit] {
        let hold = [
            per_peer_policy(true),
            reconnect(false),
            per_peer_policy(false),
            Op::RefuseProof {
                required: false,
                cause,
            },
            injected(0, false),
            Op::Drain,
        ];
        run_required(
            refusal_config(false, false),
            &[received(1)],
            &hold,
            Require::exempt_row(0).with_grouped(true).with_cause(cause),
        )
        .unwrap();
    }
}

/// The receipt taken into the group counts what the private session sent,
/// not zero: a host sent before the join is in it, and the host sent after
/// the join moves it. An undercount could prove a row the peer holds absent.
#[test]
fn private_successor_takes_its_sent_rows_into_the_group_receipt() {
    let join = [
        per_peer_policy(true),
        reconnect(true),
        injected(1, false),
        Op::RefuseProof {
            required: false,
            cause: RefusalCause::PeerLimit,
        },
        per_peer_policy(false),
        Op::Drain,
    ];
    let setup = [injected(2, false)];
    assert_eq!(
        receipt_after(&setup, &join),
        (Some([1, 0, 0, 0, 1, 0, 1, 0]), 1, 1)
    );
    let added = [&join[..], &[injected(0, false), Op::Drain]].concat();
    assert_eq!(
        receipt_after(&setup, &added),
        (Some([2, 0, 0, 0, 2, 0, 2, 0]), 2, 2)
    );
}

/// Both directions of the proofless receipt on a grouped successor: a
/// withdrawal of a counted local host, and new local rows announced on a
/// nonzero receipt. The receipt settles each key, so it must stay equal to
/// the current session's wire.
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
    let replaced = [&start[..], &[inject_path(0, 1), Op::Drain]].concat();
    let aggregate = [&start[..], &[injected(2, true), Op::Drain]].concat();
    let stale: Vec<_> = [
        ("withdrawal", withdrawn),
        ("host announcement", host),
        ("host replacement", replaced),
        ("BLACKHOLE aggregate announcement", aggregate),
    ]
    .into_iter()
    .filter_map(|(name, hold)| {
        let (receipt, rows, hosts) = receipt_after(&setup, &hold);
        (receipt != Some([rows, 0, 0, 0, rows, 0, hosts, 0]))
            .then(|| format!("{name}: receipt {receipt:?}, wire {rows} rows, {hosts} hosts"))
    })
    .collect();
    assert!(stale.is_empty(), "stale proofless receipts: {stale:?}");
}

/// An ordinary send between the refusal and a missed one must not cost the
/// receipt: every row on this session's wire is local, so the blackhole its
/// full writer missed is provably absent once the writer drains.
#[test]
fn proofless_announcement_lets_a_missed_blackhole_through_the_hold() {
    for (first, missed) in [
        (injected(1, false), injected(2, true)),
        (injected(2, true), injected(1, false)),
    ] {
        let hold = [
            Op::RefuseProof {
                required: false,
                cause: RefusalCause::PeerLimit,
            },
            inject_path(0, 1),
            reconnect(true),
            first,
            Op::Backpressure(true),
            missed.clone(),
            Op::Backpressure(false),
            Op::Drain,
        ];
        run(refusal_config(false, false), &[received(3)], &hold)
            .unwrap_or_else(|reason| panic!("missed {missed:?}: {reason}"));
    }
}

/// Only a key the writer's receipt and local provenance settle moves the
/// receipt. The successor carries one counted local host; the ended
/// session's received host is GR-stale at the helper and was never on this
/// session's receipt. No ordinary send withdraws such a key through this
/// branch today, so the plan is pinned directly.
#[test]
fn proofless_receipt_needs_local_provenance() {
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
        harness.manager.proofless_admitted_counts(
            observer,
            receipt,
            [false; 2],
            &[],
            withdraw,
            None,
        )
    };
    let local = (prefix(0), 0);
    let stale = (prefix(1), 0);
    assert_eq!(plan(&[local]), Some([0, 0, 0, 0, 0, 0, 0, 0]));
    assert_eq!(plan(&[stale]), None, "an unproven withdrawal");
    assert_eq!(plan(&[local, stale]), None, "one unproven key in the page");
    assert_eq!(plan(&[]), Some(receipt), "a marker moves nothing");

    // A counted host without provenance could be the announced key.
    let mut unproven = receipt;
    for slot in [0, 4, 6] {
        unproven[slot] += 1;
    }
    let Prefix::V4(target) = prefix(1) else {
        unreachable!()
    };
    let announce = [make_route_with_lp(target, SOURCE, 100)];
    let announced = |receipt| {
        harness.manager.proofless_admitted_counts(
            observer,
            receipt,
            [false; 2],
            &announce,
            &[],
            None,
        )
    };
    assert_eq!(announced(receipt), Some(unproven), "provably new");
    assert_eq!(announced(unproven), None, "an unproven announcement");
}

fn drain_successor(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut HashSet<(Prefix, u32)>,
    released: bool,
) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        for key in update.unicast_withdrawals() {
            // Release without proof can repeat the withdrawal of the host
            // this session received. No other absent identity qualifies.
            assert!(
                wire.remove(key) || (released && *key == (prefix(0), 0)),
                "withdrew unadmitted identity {key:?}"
            );
        }
        for (i, row) in update.announce.iter().enumerate() {
            if update.announces(i) {
                wire.insert((row.prefix, row.path_id));
            }
        }
    }
}

/// A reconnect retains only its local host during the hold. Moving it must
/// not debit a frozen group row the new session never received.
#[test]
fn proofless_cohort_move_keeps_the_successor_receipt_honest() {
    use super::super::update_groups::{batch_replacements, finish_paced_replacements};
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
    assert!(h.manager.selection_deferred(FAMILY));
    assert_eq!(
        h.manager.group_recovery_fallback(peer),
        Some(crate::manager::update_groups::RecoveryFallbackCause::PeerLimit)
    );
    assert!(!h.manager.dirty_peers.contains(&peer));
    assert!(h.manager.grouped_member_of(peer).is_some());
    assert_eq!(
        h.manager.grouped_member_of(peer),
        h.manager.grouped_member_of(peer_v4(sibling))
    );
    let mut wire: HashSet<_> = h.wire.keys().copied().collect();
    assert_eq!(wire, HashSet::from([(prefix(0), 0)]));
    assert_eq!(
        h.manager.initial_group_admitted_counts(peer),
        Some([1, 0, 0, 0, 1, 0, 1, 0])
    );
    let policy = deny_prefixes_chain(&[prefix(0)]);
    let cohort = [peer, peer_v4(sibling)];
    let deferred = h
        .manager
        .apply_export_policy_replacements_deferring_residual(batch_replacements(&cohort, &policy))
        .unwrap();
    assert_eq!(deferred, cohort);
    drain_successor(&mut h.rx, &mut wire, false);
    assert_eq!(wire, HashSet::from([(prefix(0), 0)]));
    finish_paced_replacements(&mut h.manager, deferred, &policy);
    drain_successor(&mut h.rx, &mut wire, false);
    assert!(wire.is_empty(), "the paced command must withdraw the host");
    if let Some(receipt) = h.manager.initial_group_admitted_counts(peer) {
        assert_eq!(
            receipt, [0; 8],
            "a retained receipt must match the empty wire"
        );
    }
    h.manager
        .distribute_scoped_resync([peer], HashMap::new(), false);
    drain_successor(&mut h.rx, &mut wire, false);
    assert!(wire.is_empty());
    h.manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: WAITER_SESSION,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    for _ in 0..16 {
        drain_successor(&mut h.rx, &mut wire, true);
        let release = h.manager.unicast_release_runnable();
        let tick = h.manager.resync_tick_pending();
        if !release && !tick {
            break;
        }
        if release {
            h.manager.advance_unicast_release();
        }
        if tick {
            h.manager.resync_dirty_peers_bounded();
        }
    }
    drain_successor(&mut h.rx, &mut wire, true);
    assert_eq!(
        wire,
        HashSet::from([(prefix(1), 0)]),
        "release delivered the received row the successor never had"
    );
    if let Some(receipt) = h.manager.initial_group_admitted_counts(peer) {
        assert_eq!(
            receipt,
            [1, 0, 0, 0, 1, 0, 1, 0],
            "a retained receipt must match the released wire"
        );
    }
}
