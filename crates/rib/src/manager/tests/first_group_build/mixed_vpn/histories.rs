//! A single-best group, two sources and three staggered writers, with the
//! same input sent to a manager that registers each client in one step.
use super::*;
use crate::manager::tests::lifecycle::test_session_routes_received;
use crate::manager::tests::update_groups::deny_statement;
use rustbgpd_policy::{Policy, PolicyAction};

const ROWS: u16 = 4_300;

fn policy() -> PolicyChain {
    let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny.prefix = None;
    deny.match_local_pref_ge = Some(150);
    PolicyChain::new(vec![Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    }])
}

struct Writer {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    got: Delivered,
}
struct Side {
    m: RibManager,
    _tx: mpsc::Sender<RibUpdate>,
    writers: BTreeMap<u8, Writer>,
}

impl Side {
    fn new(paged: bool) -> Self {
        let (mut m, tx, _) = fixture(0);
        m.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
        if paged {
            m.initial_member_replays.min_routes = Some(1);
        } else {
            m.first_group_build_min_routes = usize::MAX;
        }
        let rows = (0..ROWS)
            .map(|i| route(prefixes(i)[0], SOURCE, if i == 0 { 160 } else { 100 }))
            .collect();
        m.handle_update(test_routes_received(peer_v4(SOURCE), rows));
        drain_route_chunks(&mut m);
        m.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: (0..16)
                .map(|key| make_vpn_rib_route(SOURCE, key, 100, if key == 0 { 160 } else { 100 }))
                .collect(),
            withdrawn: vec![],
        });
        Self {
            m,
            _tx: tx,
            writers: BTreeMap::new(),
        }
    }
    fn join(&mut self, n: u8) {
        let rx = peer_up_mixed(&mut self.m, receiver(n), 7, 128, Some(policy()));
        self.writers.insert(
            n,
            Writer {
                rx,
                got: Delivered::default(),
            },
        );
        self.read();
    }
    fn read(&mut self) {
        for (&n, writer) in &mut self.writers {
            let peer = receiver(n);
            writer.got.read(&mut writer.rx);
            let got = &writer.got;
            if self.m.grouped_member_of(peer).is_none() {
                assert!(got.pages.is_empty());
                continue;
            }
            assert_eq!(
                self.m.grouped_vpn_advertised_lens(peer),
                Some([got.vpn.len(), 0]),
                "VPN admission for {n}"
            );
            assert_eq!(
                self.m.grouped_advertised_unicast_lens(peer),
                Some([got.unicast.len(), 0]),
                "unicast admission for {n}"
            );
        }
    }
    fn turn(&mut self) {
        advance_turn(&mut self.m);
        self.read();
    }
    fn until(&mut self, done: impl Fn(&Self) -> bool) {
        for _ in 0..256 {
            if done(self) {
                return;
            }
            self.turn();
        }
        panic!(
            "replay did not reach its next cut: dirty {:?}",
            self.m.dirty_peers
        );
    }
    fn change(&mut self, source: Ipv4Addr, key: u8, pref: Option<u32>, label: u32) {
        let session = if source == SOURCE || source == OTHER {
            0
        } else {
            7
        };
        let p = prefixes(u16::from(key))[0];
        let mut u = test_session_routes_received(
            peer_v4(source),
            session,
            pref.map(|lp| route(p, source, lp)).into_iter().collect(),
        );
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut u
            && pref.is_none()
        {
            withdrawn.push((p, 0));
        }
        self.m.handle_update(u);
        drain_route_chunks(&mut self.m);
        let row = make_vpn_rib_route(source, key, label, pref.unwrap_or_default());
        let key = row.key();
        self.m.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: session,
            announced: pref.map(|_| row).into_iter().collect(),
            withdrawn: pref.is_none().then_some(key).into_iter().collect(),
        });
        self.read();
    }
    fn down(&mut self, source: Ipv4Addr, session: u64) {
        self.m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(source),
            session_id: session,
        });
        drain_source_departure(&mut self.m);
        self.read();
    }
    fn finish(&mut self) {
        self.until(|s| {
            s.writers
                .keys()
                .all(|&n| !s.m.is_initial_member_replay(receiver(n)))
        });
        while self.m.advance_denial_scans() {}
        self.read();
        assert_paced_fallbacks_where(&self.m.metrics, |job| job != "source_departure", &[]);
    }
}

fn compare(paged: &Side, sync: &Side, seed: u32) {
    for (&n, w) in &paged.writers {
        let peer = receiver(n);
        let expected = &sync.writers[&n].got;
        let got = &w.got;
        got.assert_settled(&expected.unicast, &expected.vpn);
        assert_eq!(got.eor_counts, expected.eor_counts, "{seed}/{n}");
        let vpn = got
            .pages
            .iter()
            .position(|p| p.eor.contains(&VPN4))
            .unwrap();
        let first = got
            .pages
            .iter()
            .position(|p| !p.unicast_announce.is_empty())
            .unwrap();
        assert!(vpn < first, "{seed}/{n}: VPN marker waited for unicast");
        assert!(
            got.unicast
                .values()
                .chain(got.vpn.values())
                .all(|row| row.peer != peer && row.local_pref < 150)
        );
        assert_eq!(
            retained_policy_rejection_keys(&paged.m, peer),
            retained_policy_rejection_keys(&sync.m, peer),
            "{seed}/{n}: denials"
        );
        let stats = |s: &Side| {
            let c = s.m.neighbor_rib_snapshot(peer).policy_stats;
            (
                c.export_policy_routes_permitted,
                c.export_policy_routes_denied,
            )
        };
        assert_eq!(stats(paged), stats(sync), "{seed}/{n}: policy counters");
    }
}

#[test]
fn mixed_vpn_random_histories_match_one_step() {
    for seed in 1..=24_u32 {
        let (mut paged, mut sync) = (Side::new(true), Side::new(false));
        paged.join(1);
        assert!(paged.m.first_group_build.is_some());
        paged.turn();
        for side in [&mut paged, &mut sync] {
            side.change(OTHER, 10, Some(125), 222);
        }
        paged.until(|s| s.m.is_initial_member_replay(receiver(1)));
        sync.join(1);
        assert!(paged.writers[&1].got.pages.is_empty());
        // Lose a staged winner before the first writer takes its snapshot.
        for side in [&mut paged, &mut sync] {
            side.change(SOURCE, 1, None, 100);
        }
        paged.until(|s| s.writers[&1].got.eor(VPN4) == 1);
        assert_eq!(
            paged.writers[&1].got.vpn, sync.writers[&1].got.vpn,
            "stale VPN row before writer turn"
        );
        for side in [&mut paged, &mut sync] {
            side.change(SOURCE, 2, None, 100);
            assert_eq!(
                side.writers[&1].got.vpn_withdrawals.last(),
                Some(&make_vpn_rib_route(SOURCE, 2, 100, 100).inner_prefix())
            );
            side.join(2);
            side.change(MEMBER(2), 3, Some(140), 333);
        }
        paged.until(|s| !s.writers[&1].got.unicast.is_empty());
        for side in [&mut paged, &mut sync] {
            side.join(3);
        }
        let mut rng = seed;
        for i in 0..12 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let key = 4 + u8::try_from((rng >> 16) % 6).unwrap();
            let lp = [Some(110), Some(140), Some(170), None][(rng >> 30) as usize];
            for side in [&mut paged, &mut sync] {
                side.change(if rng & 1 == 0 { SOURCE } else { OTHER }, key, lp, 400 + i);
                if i == 3 && seed % 2 == 0 {
                    side.writers.remove(&1);
                    side.down(MEMBER(1), 7);
                }
                if i == 5 {
                    side.down(OTHER, 0);
                    register_test_peer(&mut side.m, peer_v4(OTHER), 0);
                }
            }
            paged.turn();
        }
        paged.finish();
        sync.finish();
        compare(&paged, &sync, seed);
    }
}
