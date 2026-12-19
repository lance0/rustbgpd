//! The receiver can stop polling, but the RIB still commits to the bounded
//! channel. Keep the envelopes there: taking them into a side queue would
//! give the RIB credit it does not have. Only observations of intent wait
//! here, one per operation which increased the queue length.

use super::*;

/// Independent draws rarely delete the very path the helper received and
/// then disconnect before it reads the withdrawal. Pair those operations at
/// a random point without replacing any of the ordinary hold operations.
pub(super) fn hold_sequence() -> impl Strategy<Value = Vec<Op>> {
    let ops = proptest::collection::vec(hold_strategy(), 1..40);
    let burst = prop::option::of((
        0..2usize,
        0..PATH_IDS.len(),
        any::<bool>(),
        any::<prop::sample::Index>(),
    ));
    (ops, burst).prop_map(|(mut ops, burst)| {
        if let Some((prefix, path, blackhole, position)) = burst {
            let at = position.index(ops.len() + 1);
            ops.splice(
                at..at,
                [
                    Op::Inject {
                        prefix,
                        path,
                        preference: 0,
                        blackhole,
                    },
                    Op::Lag(true),
                    Op::Delete { prefix, path },
                    Op::Reconnect {
                        notification: false,
                        helper: true,
                        gr_families: true,
                        writer_full: false,
                    },
                    Op::Drain,
                ],
            );
        }
        ops
    })
}

pub(super) struct Batch {
    /// Cumulative envelope count from the start of this unread run.
    pub(super) end: usize,
    pub(super) expected: BTreeSet<Prefix>,
    pub(super) wanted: BTreeSet<usize>,
    pub(super) local_exempt: BTreeSet<usize>,
    pub(super) live: BTreeSet<usize>,
    pub(super) receipt: Option<[usize; 8]>,
}

impl Harness {
    pub(super) fn record_unread(&mut self) -> Checked {
        let end = self.rx.len();
        let receipt = stored_receipt(&self.manager, peer_v4(OBSERVER));
        if end == 0 {
            return self.check_receipt(receipt);
        }
        if let Some(last) = self.unread.back_mut().filter(|last| last.end == end) {
            // No new envelope: any valid receipt still counts the same rows.
            if let Some(next) = receipt {
                if let Some(prev) = last.receipt {
                    prop_assert_eq!(prev[0], next[0], "I8: row count changed without an UPDATE");
                    if prev[6] != usize::MAX && next[6] != usize::MAX {
                        prop_assert_eq!(
                            prev[6],
                            next[6],
                            "I8: host count changed without an UPDATE"
                        );
                    }
                }
                if last.receipt.is_none() || next[6] != usize::MAX {
                    last.receipt = receipt;
                }
            }
            return Ok(());
        }
        self.unread.push_back(Batch {
            end,
            expected: self.expected().into_keys().map(|key| key.0).collect(),
            wanted: self.wanted_blackholes(),
            local_exempt: (0..LOCAL_PREFIXES)
                .filter(|&index| self.wants_local(index))
                .collect(),
            live: self
                .local
                .values()
                .chain(self.received.values())
                .copied()
                .collect(),
            receipt,
        });
        Ok(())
    }

    pub(super) fn wants_local(&self, index: usize) -> bool {
        !(self.config.orf && self.deny & (1 << index) != 0)
            && self
                .local
                .range((index, 0)..(index + 1, 0))
                .any(|(_, &id)| {
                    let row = &self.injections[id];
                    row.live && (row.exempt || self.tags.contains(&(index, row.preference)))
                })
    }
}

#[test]
fn a_flap_discards_the_unread_withdrawal_and_the_new_writer_reads_normally() {
    for grouped in [false, true] {
        let mut h = Harness::new(Config {
            grouped,
            ..refusal_config(false, false)
        });
        let rt = Rc::clone(&h.rt);
        let _clock = rt.enter();
        start_hold(&mut h, &seeded_host()).unwrap();
        h.apply(&Op::Lag(true));
        h.apply(&Op::Delete { prefix: 0, path: 0 });
        h.observe().unwrap();
        assert!(!h.rx.is_empty());
        h.apply(&Op::Reconnect {
            notification: false,
            helper: true,
            gr_families: true,
            writer_full: false,
        });
        let key = (prefix(0), 0);
        assert!(h.stale.contains(&key));
        assert_eq!(h.wire.get(&key), Some(&0));
        h.drain().unwrap();
        h.check_hold(true).unwrap();
        assert!(!h.wire.contains_key(&key), "withdraw before End-of-RIB");
        h.apply(&injected(1, false));
        h.observe().unwrap();
        assert_eq!(h.wire.get(&(prefix(1), 0)), Some(&1));
        h.release().unwrap();
        h.check_converged().unwrap();
    }
}

/// A broken flush withdraws a still-wanted row. Deleting it before the
/// receiver reads would hide the fault if the check used drain-time intent.
#[test]
fn late_withdrawals_cannot_hide_behind_a_subsequent_delete() {
    for (index, rule) in [(0, "I1: "), (2, "I6: ")] {
        let mut h = Harness::new(refusal_config(false, false));
        let rt = Rc::clone(&h.rt);
        let _clock = rt.enter();
        start_hold(&mut h, &[injected(index, false)]).unwrap();
        let key = (prefix(index), 0);
        if index == 2 {
            h.apply(&Op::Reconnect {
                notification: false,
                helper: true,
                gr_families: true,
                writer_full: false,
            });
            h.observe().unwrap();
            assert!(h.stale.contains(&key));
        }
        h.apply(&Op::Lag(true));
        h.tx.try_send(OutboundRouteUpdate {
            withdraw: vec![key],
            ..OutboundRouteUpdate::default()
        })
        .unwrap();
        h.observe().unwrap();
        h.apply(&Op::Delete {
            prefix: index,
            path: 0,
        });
        h.observe().unwrap();
        let error = h.drain().expect_err("the first withdrawal was premature");
        assert!(error.to_string().contains(rule), "{error}");
    }
}

#[test]
fn resuming_rejects_a_row_already_dead_when_queued() {
    let mut h = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&h.rt);
    let _clock = rt.enter();
    start_hold(&mut h, &seeded_host()).unwrap();
    h.apply(&Op::Delete { prefix: 0, path: 0 });
    h.drain().unwrap();
    h.apply(&Op::Lag(true));
    let Prefix::V4(host) = prefix(0) else {
        unreachable!()
    };
    let mut route = make_route_with_lp(host, SOURCE, 100);
    route.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![IDENTITY_ASN << 16])]);
    h.tx.try_send(OutboundRouteUpdate {
        announce: Arc::new(vec![route]),
        ..OutboundRouteUpdate::default()
    })
    .unwrap();
    h.observe().unwrap();
    h.apply(&Op::Lag(false));
    let error = h
        .observe()
        .expect_err("a late read must still reject resurrection");
    assert!(error.to_string().contains("I4: "), "{error}");
}

#[test]
fn an_announcement_live_when_queued_can_be_deleted_before_the_drain() {
    let mut h = Harness::new(refusal_config(false, false));
    let rt = Rc::clone(&h.rt);
    let _clock = rt.enter();
    start_hold(&mut h, &[]).unwrap();
    for op in [
        Op::Lag(true),
        injected(0, false),
        Op::Delete { prefix: 0, path: 0 },
    ] {
        h.apply(&op);
        h.observe().unwrap();
    }
    assert_eq!(h.rx.len(), 2);
    h.drain().unwrap();
    assert_eq!(h.observed_body_envelopes, 2);
    assert!(!h.wire.contains_key(&(prefix(0), 0)));
    h.check_hold(true).unwrap();
}
