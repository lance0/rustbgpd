//! Owed BGP-LS changes: one shared log per SAFI, one charged page per step.
use super::*;
use crate::outbound_credit::OutboundCharge;

type Family = (Afi, Safi);
const FAMILIES: [Family; 2] = [(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)];
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);
type Table = HashMap<BgpLsRouteKey, u32>;

pub(super) fn object(family: Family, index: u32, variant: u32) -> BgpLsRibRoute {
    let mut route = make_bgpls_route(SOURCE, 0, 100 + variant);
    route.family = BgpLsFamily::from_afi_safi(family.0, family.1).unwrap();
    // Adjacent VPN keys differ only in the RD.
    let payload = if family.1 == Safi::BgpLsVpn {
        route.nlri.route_distinguisher = Some(u64::from(index % 2).to_be_bytes());
        index / 2
    } else {
        index
    };
    route.nlri.payload = payload.to_be_bytes().to_vec().into();
    route
}

fn table(family: Family, rows: u32) -> Table {
    (0..rows)
        .map(|i| (object(family, i, 0).key(), 100))
        .collect()
}

pub(super) fn send(
    m: &mut RibManager,
    announced: Vec<BgpLsRibRoute>,
    withdrawn: Vec<BgpLsRouteKey>,
) {
    m.handle_update(RibUpdate::BgpLsRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced,
        withdrawn,
    });
    drain_route_chunks(m);
}

struct Receiver {
    peer: PeerId,
    family: Family,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    table: Table,
    announces: usize,
    withdrawals: usize,
    markers: usize,
    after_marker: usize,
    pages: Vec<usize>,
    charged: usize,
}

impl Receiver {
    fn connect(m: &mut RibManager, family: Family, session: u64, host: u8) -> Self {
        let peer = peer_v4(Ipv4Addr::new(10, 0, 60, host));
        let rx = up_session(m, peer, session, vec![family], 128);
        Self {
            peer,
            family,
            rx,
            table: Table::new(),
            announces: 0,
            withdrawals: 0,
            markers: 0,
            after_marker: 0,
            pages: vec![],
            charged: 0,
        }
    }

    fn apply(&mut self, u: &OutboundRouteUpdate) {
        let n = u.bgpls_announce.len() + u.bgpls_withdraw.len();
        if n != 0 {
            self.pages.push(n);
            if self.markers != 0 {
                self.after_marker += n;
            }
            if let Some(charge) = &u.credit {
                assert_eq!(charge.rows(), n);
                assert!(u.latch.is_none());
                self.charged += 1;
            }
        }
        for key in &u.bgpls_withdraw {
            assert!(
                self.table.remove(key).is_some(),
                "unsent withdrawal {key:?}"
            );
            self.withdrawals += 1;
        }
        for row in &u.bgpls_announce {
            self.table.insert(row.key(), row.local_pref_attr().unwrap());
            self.announces += 1;
        }
        self.markers += u
            .end_of_rib
            .iter()
            .filter(|&&pair| pair == self.family)
            .count();
    }

    fn read(&mut self) {
        while let Ok(u) = self.rx.try_recv() {
            self.apply(&u);
        }
    }

    fn tick(&mut self, m: &mut RibManager) {
        m.resync_dirty_peers_bounded();
        self.read();
    }

    fn drain(&mut self, m: &mut RibManager) {
        self.read();
        for _ in 0..64 {
            if !m.owes(self.peer, self.family) && !m.resync_tick_pending() {
                return;
            }
            self.tick(m);
        }
        panic!("{:?}: debt did not settle", self.family);
    }

    fn settled(&self, m: &RibManager, expected: &Table) {
        assert_eq!(&self.table, expected, "{:?}", self.family);
        assert_eq!((self.markers, self.after_marker), (1, 0));
        assert!(!m.owes(self.peer, self.family));
        assert!(m.owing(self.peer).is_none());
        assert!(!m.dirty_peers.contains(&self.peer));
        assert!(m.eor_pending(self.peer).is_empty());
        assert_eq!(m.outbound_credit_rows(self.peer), 0);
    }

    fn charged_pages(&self, budget: usize) {
        assert_eq!(self.charged, self.pages.len());
        assert!(
            self.pages
                .iter()
                .all(|&rows| rows <= budget.min(CHUNK_ROWS))
        );
    }
}

fn start(family: Family, rows: u32, credit: usize) -> (RibManager, Receiver) {
    let mut m = deferral_manager(vec![family], credit);
    m.flush_poll_budget = Duration::ZERO;
    register_test_peer(&mut m, peer_v4(SOURCE), 0);
    let mut r = Receiver::connect(&mut m, family, 0, 1);
    send_all(&mut r.rx);
    let hold = OutboundCharge::new(&m.outbound_credit_handle(r.peer), credit);
    send(
        &mut m,
        (0..rows).map(|i| object(family, i, 0)).collect(),
        vec![],
    );
    assert!(r.rx.is_empty());
    assert!(m.owes(r.peer, family));
    m.owe_eor(r.peer, family);
    drop(hold);
    (m, r)
}

#[test]
fn bgpls_cursor_drains_in_charged_pages_before_one_marker() {
    for family in FAMILIES {
        for n in [CHUNK_ROWS, CHUNK_ROWS + 1, 2 * CHUNK_ROWS + 2] {
            let rows = u32::try_from(n).unwrap();
            let (mut m, mut r) = start(family, rows, CHUNK_ROWS);
            r.drain(&mut m);
            let stats = &m.adj_rib_out_commit_stats;
            assert_eq!(
                stats.owed_drain_steps,
                n.div_ceil(CHUNK_ROWS),
                "{family:?}, {n} keys"
            );
            assert_eq!(stats.owed_drain_rows_read, n);
            assert_eq!(stats.owed_drain_step_rows_max, CHUNK_ROWS);
            assert_eq!(r.pages.len(), n.div_ceil(CHUNK_ROWS));
            assert_eq!(r.announces, n);
            r.charged_pages(CHUNK_ROWS);
            r.settled(&m, &table(family, rows));
        }
    }
}

#[test]
fn changes_and_withdrawals_on_both_sides_use_current_state() {
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        r.tick(&mut m);
        assert_eq!(r.table.len(), 8);
        let (behind, ahead): (Vec<_>, Vec<_>) =
            (0..32).partition(|&i| r.table.contains_key(&object(family, i, 0).key()));
        let key = |i| object(family, i, 0).key();
        let mut expected = table(family, 32);
        // A second refusal must not reset the cursor. Restore a delivered
        // key unchanged before credit returns: the receiver sees neither edit.
        let hold = OutboundCharge::new(&m.outbound_credit_handle(r.peer), 8);
        send(
            &mut m,
            vec![object(family, behind[0], 1), object(family, ahead[0], 1)],
            vec![key(behind[1]), key(ahead[1]), key(behind[2])],
        );
        send(
            &mut m,
            vec![
                object(family, behind[0], 2),
                object(family, ahead[0], 2),
                object(family, behind[2], 0),
                object(family, 32, 3),
            ],
            vec![],
        );
        r.tick(&mut m);
        assert_eq!((r.announces, r.withdrawals, r.markers), (8, 0, 0));
        drop(hold);
        for side in [behind, ahead] {
            expected.insert(key(side[0]), 102);
            expected.remove(&key(side[1]));
        }
        expected.insert(key(32), 103);
        r.drain(&mut m);
        assert_eq!((r.announces, r.withdrawals), (33, 1));
        r.charged_pages(8);
        r.settled(&m, &expected);
    }
}

#[test]
fn advertised_read_sees_only_admitted_rows_and_does_not_advance() {
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        r.tick(&mut m);
        assert_eq!(r.table.len(), 8);
        for (scope, expected) in [
            (
                RouteQueryScope::Advertised { peer: r.peer },
                r.table.clone(),
            ),
            (RouteQueryScope::Best, table(family, 32)),
        ] {
            let (reply, mut page) = oneshot::channel();
            m.handle_update(RibUpdate::QueryBgpLsRoutesPage {
                scope,
                filter: None,
                after: None,
                expected_version: None,
                page_size: 64,
                reply,
            });
            let page = page.try_recv().unwrap().unwrap();
            let rows: Table = page
                .routes
                .iter()
                .map(|row| (row.key(), row.local_pref_attr().unwrap()))
                .collect();
            assert_eq!(rows, expected);
            assert!(r.rx.is_empty());
        }
        r.drain(&mut m);
        assert_eq!(r.pages, [8; 4]);
        r.charged_pages(8);
        r.settled(&m, &table(family, 32));
    }
}

#[test]
fn source_end_withdraws_only_admitted_rows() {
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        r.tick(&mut m);
        m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 0,
        });
        drain_route_chunks(&mut m);
        r.drain(&mut m);
        assert_eq!((r.announces, r.withdrawals), (8, 8));
        r.charged_pages(8);
        r.settled(&m, &Table::new());
    }
}

#[test]
fn reconnect_starts_a_new_table_and_marker() {
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        r.tick(&mut m);
        assert_eq!(r.table.len(), 8);
        assert_eq!(r.markers, 0);
        let peer = r.peer;
        drop(r);
        m.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 0,
        });
        assert!(!m.owes(peer, family));
        assert!(m.eor_pending(peer).is_empty());
        assert!(m.owed_bgpls_rows.iter().all(|list| list.len() == 0));
        let mut fresh = Receiver::connect(&mut m, family, 1, 1);
        fresh.drain(&mut m);
        assert_eq!(fresh.announces, 32);
        fresh.settled(&m, &table(family, 32));
    }
}

#[test]
fn policy_deny_reconciles_only_admitted_rows() {
    use rustbgpd_policy::{Policy, PolicyAction, PolicyChain};
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        r.tick(&mut m);
        let (reply, mut result) = oneshot::channel();
        m.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: r.peer,
            expected_registration: None,
            export_policy: Some(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }])),
            reply,
        });
        result.try_recv().unwrap().unwrap();
        r.drain(&mut m);
        assert_eq!((r.announces, r.withdrawals), (8, 8));
        r.settled(&m, &Table::new());
    }
}

#[test]
fn refresh_absorbs_the_suffix_before_its_own_markers() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        r.tick(&mut m);
        assert_eq!(r.table.len(), 8);
        m.handle_update(RibUpdate::RouteRefreshRequest {
            peer: r.peer,
            session_id: 0,
            afi: family.0,
            safi: family.1,
            queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        });
        let mut sent = held(&mut r.rx);
        let answer = sent.pop().expect("refresh response");
        for u in sent {
            assert_eq!(u.refresh_markers, []);
            r.apply(&u);
        }
        let expected = table(family, 32);
        assert_eq!(r.announces, 32);
        r.settled(&m, &expected);
        assert_eq!(
            answer.refresh_markers,
            [(family.0, family.1, BoRR), (family.0, family.1, EoRR)]
        );
        assert_eq!(answer.end_of_rib, [family]);
        let replay: Table = answer
            .bgpls_announce
            .iter()
            .map(|row| (row.key(), row.local_pref_attr().unwrap()))
            .collect();
        assert_eq!(replay, expected);
        assert_eq!(answer.bgpls_announce.len(), 32);
        assert_eq!(answer.bgpls_withdraw, []);
        drop(answer);
        r.drain(&mut m);
        r.settled(&m, &expected);
    }
}

#[test]
fn restart_hold_pauses_the_walk_and_releases_unchanged_winners() {
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        r.tick(&mut m);
        let _waiter = connect_families(&mut m, WAITER, vec![family], true);
        assert!(m.selection_deferred(family));
        let mut late = Receiver::connect(&mut m, family, 0, 2);
        r.tick(&mut m);
        late.read();
        assert_eq!((r.announces, r.markers), (8, 0));
        assert_eq!((late.announces, late.markers), (0, 0));
        m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: 83,
            afi: family.0,
            safi: family.1,
        });
        assert!(!m.selection_deferred(family));
        for _ in 0..32 {
            r.tick(&mut m);
            late.read();
            if !m.resync_tick_pending() {
                break;
            }
        }
        for receiver in [&r, &late] {
            assert_eq!(receiver.announces, 32);
            receiver.charged_pages(8);
            receiver.settled(&m, &table(family, 32));
        }
    }
}

#[test]
fn marker_progresses_under_continuous_rewrites() {
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        for list in m.owed_bgpls_rows.as_mut() {
            list.sort_starting_log();
        }
        let rows =
            super::super::churn_until_marker((0..32).map(|i| (i, 0)).collect(), 8, 32, |batch| {
                if !batch.is_empty() {
                    send(
                        &mut m,
                        batch.iter().map(|&(i, v)| object(family, i, v)).collect(),
                        vec![],
                    );
                }
                r.tick(&mut m);
                (r.markers, r.table.len(), r.after_marker)
            });
        r.drain(&mut m);
        let expected: Table = rows
            .into_iter()
            .map(|(i, v)| (object(family, i, v).key(), 100 + v))
            .collect();
        assert_eq!(r.table, expected);
        assert_eq!(r.markers, 1);
        assert!(!m.owes(r.peer, family));
        r.charged_pages(8);
    }
}

/// Hold `family` and connect its waiter.
fn hold(m: &mut RibManager, family: Family) -> mpsc::Receiver<OutboundRouteUpdate> {
    let rx = connect_families(m, WAITER, vec![family], true);
    assert!(m.selection_deferred(family));
    rx
}

fn release(m: &mut RibManager, family: Family) {
    m.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: family.0,
        safi: family.1,
    });
    assert!(!m.selection_deferred(family));
}

/// Every session reads between ticks until none is due.
fn settle(
    m: &mut RibManager,
    waiter: &mut mpsc::Receiver<OutboundRouteUpdate>,
    receivers: &mut [&mut Receiver],
) {
    for _ in 0..64 {
        send_all(waiter);
        for r in receivers.iter_mut() {
            r.read();
        }
        if !m.resync_tick_pending() {
            return;
        }
        m.resync_dirty_peers_bounded();
    }
    panic!("ticks did not settle");
}

/// A release that changes one winner still owes a receiver that joined in the
/// hold every unchanged winner. Red when a release logs only changed keys.
#[test]
fn a_release_that_changes_one_winner_still_sends_the_unchanged_ones() {
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 8);
        r.drain(&mut m);
        let mut waiter = hold(&mut m, family);
        let mut late = Receiver::connect(&mut m, family, 0, 2);
        send(&mut m, vec![object(family, 0, 1)], vec![]);
        release(&mut m, family);
        settle(&mut m, &mut waiter, &mut [&mut r, &mut late]);
        let mut expected = table(family, 32);
        expected.insert(object(family, 0, 0).key(), 101);
        assert_eq!(r.table, expected);
        late.settled(&m, &expected);
        assert_eq!((r.announces, late.announces), (33, 32));
    }
}

/// A receiver's debt is dropped with a withdrawal in it, as a refused send
/// leaves it, and its resync runs inside the hold, which skips the held
/// family. The release inventory does not name that key, so the receiver
/// owes a rebuild. Red when the skipped family is not recorded.
#[test]
fn a_dirty_resync_inside_a_hold_loses_no_withdrawal() {
    for family in FAMILIES {
        let (mut m, mut r) = start(family, 32, 64);
        r.drain(&mut m);
        let charge = OutboundCharge::new(&m.outbound_credit_handle(r.peer), 64);
        let gone = object(family, 5, 0).key();
        send(&mut m, vec![], vec![gone.clone()]);
        assert!(m.owes(r.peer, family));
        assert!(r.rx.is_empty());
        let mut waiter = hold(&mut m, family);
        m.drop_peer_owing(r.peer);
        m.mark_outbound_dirty(r.peer);
        drop(charge);
        settle(&mut m, &mut waiter, &mut [&mut r]);
        assert_eq!(r.withdrawals, 0, "{family:?} is still held");
        release(&mut m, family);
        settle(&mut m, &mut waiter, &mut [&mut r]);
        let mut expected = table(family, 32);
        expected.remove(&gone);
        assert_eq!(r.table, expected);
        assert!(!m.owes(r.peer, family) && !m.dirty_peers.contains(&r.peer));
        assert_eq!((r.announces, r.withdrawals), (32, 1));
    }
}
