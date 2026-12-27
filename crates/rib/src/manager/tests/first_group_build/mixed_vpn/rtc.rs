//! RT-Constrain first tables and later interest deltas for mixed VPN clients.
use super::*;
use crate::attr_set::AttrSet;
use crate::manager::tests::orr_and_held_first_table::PageSizeGuard;
use crate::manager::tests::update_groups::deny_statement;
use crate::route::{RtcRibRoute, VpnRibRoute};
use rustbgpd_policy::{Policy, PolicyAction};
use rustbgpd_wire::{ExtendedCommunity, PathAttribute, RtcNlri};
use std::ops::Deref;

const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const FAMS: [(Afi, Safi); 3] = [V4, VPN4, RTC];
const TAGS: [u16; 4] = [100, 101, 102, 103];
const KEY_TAGS: [&[u16]; 6] = [&[100], &[101], &[102], &[103], &[100, 101], &[102, 103]];
const SESSION: u64 = 7;

fn vpn_route(source: Ipv4Addr, key: u8, label: u32, lp: u32) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(source, key, label, lp);
    let tags: Vec<ExtendedCommunity> = KEY_TAGS[usize::from(key - 1)]
        .iter()
        .copied()
        .map(rt)
        .collect();
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::ExtendedCommunities(tags));
    });
    route
}

fn rtc_row(row: &RtcRibRoute) -> RowValue {
    RowValue {
        labels: vec![],
        peer: row.peer,
        local_pref: row.local_pref_attr().unwrap_or(0),
        communities: row.communities().to_vec(),
    }
}

fn peer_up_rtc(
    manager: &mut RibManager,
    peer: PeerId,
    session: u64,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out, rx) = mpsc::channel(capacity);
    let mut up = test_peer_up(peer, session, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    *sendable_families = FAMS.to_vec();
    manager.handle_update(up);
    rx
}

/// The parent oracle's unicast and VPN accounting plus the RTC table.
#[derive(Debug, Default)]
struct Output {
    inner: Delivered,
    rtc: BTreeMap<RtcNlri, RowValue>,
    rtc_announces: usize,
    last_rtc_page: Option<usize>,
    rtc_marker_page: Option<usize>,
    rtc_eor: usize,
}

impl Deref for Output {
    type Target = Delivered;
    fn deref(&self) -> &Delivered {
        &self.inner
    }
}

impl Output {
    fn read(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(mut update) = rx.try_recv() {
            self.apply(&mut update);
        }
    }

    fn apply(&mut self, update: &mut OutboundRouteUpdate) {
        let page = self.inner.pages.len();
        let rtc_announce = std::mem::take(&mut update.rtc_announce);
        let rtc_withdraw = std::mem::take(&mut update.rtc_withdraw);
        let mut rtc_eor = 0;
        update.end_of_rib.retain(|&family| {
            rtc_eor += usize::from(family == RTC);
            family != RTC
        });
        self.inner.apply(update);
        assert!(rtc_withdraw.is_empty(), "unexpected RTC withdrawal");
        for row in rtc_announce {
            self.rtc.insert(row.nlri, rtc_row(&row));
            self.rtc_announces += 1;
            self.last_rtc_page = Some(page);
        }
        if rtc_eor > 0 {
            self.rtc_eor += rtc_eor;
            self.rtc_marker_page.get_or_insert(page);
        }
    }

    fn eor(&self, family: (Afi, Safi)) -> usize {
        if family == RTC {
            self.rtc_eor
        } else {
            self.inner.eor(family)
        }
    }

    fn marker(&self, family: (Afi, Safi)) -> usize {
        if family == RTC {
            self.rtc_marker_page.expect("RTC marker")
        } else {
            self.inner
                .pages
                .iter()
                .position(|p| p.eor.contains(&family))
                .expect("family marker")
        }
    }

    fn assert_one_each(&self, label: &str) {
        for family in FAMS {
            assert_eq!(self.eor(family), 1, "{label}: EOR {family:?}");
        }
    }
}

struct Client {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    got: Output,
}

struct Side {
    m: RibManager,
    _tx: mpsc::Sender<RibUpdate>,
    clients: BTreeMap<u8, Client>,
    interest: BTreeMap<u8, BTreeSet<u16>>,
}

impl Side {
    fn new(paged: bool, hold: Option<(Afi, Safi)>) -> Self {
        let (mut m, tx, _) = fixture(0);
        m.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
        let unicast = (0..UNICAST_ROWS).map(|i| route(prefixes(i)[0], SOURCE, 100));
        let vpn: Vec<_> = (1..=6)
            .map(|key| vpn_route(SOURCE, key, 120, 100))
            .collect();
        let rtc: Vec<_> = TAGS
            .iter()
            .map(|&admin| make_rtc_rib_route(SOURCE, admin, 200))
            .collect();
        m.handle_update(test_routes_received(peer_v4(SOURCE), unicast.collect()));
        m.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: vpn,
            withdrawn: vec![],
        });
        m.handle_update(RibUpdate::RtcRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: rtc,
            withdrawn: vec![],
        });
        drain_route_chunks(&mut m);
        if paged {
            m.initial_member_replays.min_routes = Some(1);
        } else {
            m.first_group_build_min_routes = usize::MAX;
            m.initial_member_replays.min_routes = Some(usize::MAX);
        }
        let m = match hold {
            Some(family) => hold_waiter(m, family),
            None => m,
        };
        Self {
            m,
            _tx: tx,
            clients: BTreeMap::new(),
            interest: BTreeMap::new(),
        }
    }

    fn join(&mut self, n: u8) {
        let rx = peer_up_rtc(&mut self.m, receiver(n), SESSION, 256);
        self.clients.insert(
            n,
            Client {
                rx,
                got: Output::default(),
            },
        );
        self.interest.insert(n, BTreeSet::new());
        self.read();
    }

    fn read(&mut self) {
        for client in self.clients.values_mut() {
            client.got.read(&mut client.rx);
        }
    }

    fn turn(&mut self) {
        advance_turn(&mut self.m);
        self.read();
    }

    fn set_interest(&mut self, n: u8, admins: &[u16]) {
        let old = self.interest.remove(&n).unwrap_or_default();
        let new: BTreeSet<u16> = admins.iter().copied().collect();
        let route = |admin| make_rtc_rib_route(MEMBER(n), admin, 100);
        let announced = new.difference(&old).map(|&a| route(a)).collect();
        let withdrawn = old.difference(&new).map(|&a| route(a).key()).collect();
        self.interest.insert(n, new);
        self.m.handle_update(RibUpdate::RtcRoutesReceived {
            peer: receiver(n),
            session_id: SESSION,
            announced,
            withdrawn,
        });
        drain_route_chunks(&mut self.m);
        self.read();
    }

    fn inbound_eor(&mut self, n: u8, family: (Afi, Safi)) {
        self.m.handle_update(RibUpdate::EndOfRib {
            peer: receiver(n),
            session_id: SESSION,
            afi: family.0,
            safi: family.1,
        });
        self.read();
    }

    fn vpn_change(&mut self, source: Ipv4Addr, key: u8, announce: Option<(u32, u32)>) {
        let (announced, withdrawn) = if let Some((label, lp)) = announce {
            (vec![vpn_route(source, key, label, lp)], vec![])
        } else {
            (
                vec![],
                vec![make_vpn_rib_route(source, key, 100, 100).key()],
            )
        };
        self.m.handle_update(RibUpdate::VpnRoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced,
            withdrawn,
        });
        drain_route_chunks(&mut self.m);
        self.read();
    }

    fn finish(&mut self) {
        self.pump(|s| {
            s.clients
                .keys()
                .all(|&n| !s.m.is_initial_member_replay(receiver(n)))
        });
        while self.m.advance_denial_scans() {}
        self.read();
        assert_paced_fallbacks_where(&self.m.metrics, |job| job != "source_departure", &[]);
    }

    fn pump(&mut self, mut done: impl FnMut(&Self) -> bool) {
        for turn in 0..512 {
            self.read();
            if done(self) {
                return;
            }
            advance_turn(&mut self.m);
            if turn % 3 != 0 {
                self.m.resync_dirty_peers_bounded();
            }
            if turn % 3 == 2 {
                while self.m.drain_outbound_limit_recovery() {}
                drain_unicast_release(&mut self.m);
                drain_source_departure(&mut self.m);
            }
        }
        panic!("side did not reach its cut");
    }
}

fn last_page(got: &Output, family: (Afi, Safi)) -> Option<usize> {
    if family == RTC {
        return got.last_rtc_page;
    }
    let hit = |p: &Page| {
        if family == V4 {
            !p.unicast_announce.is_empty()
        } else {
            !p.vpn_announce.is_empty()
        }
    };
    got.pages.iter().rposition(hit)
}

fn assert_last_before_marker(got: &Output, family: (Afi, Safi)) {
    let last = last_page(got, family);
    assert!(last.is_none_or(|p| p <= got.marker(family)), "{family:?}");
}

fn wait_rtc_first(paged: &mut Side, sync: &Side, n: u8) {
    for _ in 0..16 {
        if paged.clients[&n].got.eor(RTC) == 1 {
            break;
        }
        paged.turn();
    }
    let got = &paged.clients[&n].got;
    assert_eq!(got.eor(RTC), 1, "{n}: RTC first");
    assert_eq!(got.rtc, sync.clients[&n].got.rtc, "{n}: RTC table");
    assert!(got.rtc.keys().any(RtcNlri::is_default), "{n}");
    assert_eq!((got.eor(VPN4), got.eor(V4)), (0, 0), "{n}");
    assert!(got.vpn.is_empty(), "{n}");
    assert!(paged.m.preparing_initial_replay(receiver(n)), "{n}");
    assert_last_before_marker(got, RTC);
}

fn assert_vpn_turn(paged: &Side, sync: &Side, n: u8, label: &str) {
    let got = &paged.clients[&n].got;
    assert_eq!(got.vpn, sync.clients[&n].got.vpn, "{label}/{n}");
    assert_eq!((got.eor(RTC), got.eor(VPN4), got.eor(V4)), (1, 1, 0));
    assert!(got.unicast.is_empty() && got.vpn_withdrawals.is_empty());
    assert!(got.marker(RTC) < got.marker(VPN4), "{label}/{n}");
    assert_last_before_marker(got, VPN4);
}

fn before_turn_step(paged: &mut Side, sync: &mut Side, n: u8, admins: &[u16]) {
    let start = paged.clients[&n].got.pages.len();
    let eor = (
        paged.clients[&n].got.eor(RTC),
        paged.clients[&n].got.eor(VPN4),
        paged.clients[&n].got.eor(V4),
    );
    let withdrawals = paged.clients[&n].got.vpn_withdrawals.len();
    paged.set_interest(n, admins);
    sync.set_interest(n, admins);
    let got = &paged.clients[&n].got;
    assert_eq!((got.eor(RTC), got.eor(VPN4), got.eor(V4)), eor);
    assert_eq!(got.vpn_withdrawals.len(), withdrawals);
    assert!(
        got.pages[start..]
            .iter()
            .all(|p| p.vpn_announce.is_empty() && !p.eor.contains(&VPN4))
    );
    assert!(got.vpn.is_empty());
}

fn interest_step(paged: &mut Side, sync: &mut Side, n: u8, admins: &[u16], label: &str) {
    let before = paged.clients[&n].got.vpn.clone();
    let start = paged.clients[&n].got.pages.len();
    let withdrawals = paged.clients[&n].got.vpn_withdrawals.len();
    let eor = (
        paged.clients[&n].got.eor(RTC),
        paged.clients[&n].got.eor(VPN4),
        paged.clients[&n].got.eor(V4),
    );
    paged.set_interest(n, admins);
    sync.set_interest(n, admins);
    let got = &paged.clients[&n].got;
    assert_eq!(got.vpn, sync.clients[&n].got.vpn, "{label}");
    let added: BTreeSet<_> = got
        .vpn
        .keys()
        .filter(|p| !before.contains_key(*p))
        .collect();
    let removed: BTreeSet<_> = before
        .keys()
        .filter(|p| !got.vpn.contains_key(*p))
        .collect();
    let announced: BTreeSet<_> = got.pages[start..]
        .iter()
        .flat_map(|p| p.vpn_announce.iter())
        .collect();
    let withdrawn: BTreeSet<_> = got.vpn_withdrawals[withdrawals..].iter().collect();
    assert_eq!((announced, withdrawn), (added, removed), "{label}");
    assert_eq!((got.eor(RTC), got.eor(VPN4), got.eor(V4)), eor, "{label}");
}

fn compare_clients(paged: &Side, sync: &Side, label: &str, strict: bool) {
    for (&n, client) in &paged.clients {
        let (got, expected) = (&client.got, &sync.clients[&n].got);
        let l = format!("{label}/{n}");
        assert_eq!(got.unicast, expected.unicast, "{l}");
        assert_eq!(got.vpn, expected.vpn, "{l}");
        assert_eq!(got.rtc, expected.rtc, "{l}");
        assert_eq!(got.eor_counts, expected.eor_counts, "{l}");
        got.assert_one_each(&l);
        expected.assert_one_each(&l);
        assert!(got.rtc.keys().any(RtcNlri::is_default), "{l}");
        assert!(got.unicast_withdrawals.is_empty(), "{l}");
        assert_eq!(got.rtc_announces, got.rtc.len(), "{l}");
        // A held sibling's release can repeat the live table. Every
        // unicast key must already have appeared at the first marker.
        let at_end: BTreeSet<_> = got.pages[..=got.marker(V4)]
            .iter()
            .flat_map(|p| p.unicast_announce.iter())
            .collect();
        assert_eq!(at_end, expected.unicast.keys().collect(), "{l}");
        assert_last_before_marker(got, RTC);
        if strict {
            assert_last_before_marker(got, V4);
            assert!(got.marker(RTC) < got.marker(VPN4), "{l}");
            assert!(got.marker(VPN4) < got.marker(V4), "{l}");
        }
        for (m, g) in [(&paged.m, got), (&sync.m, expected)] {
            let peer = receiver(n);
            if m.grouped_member_of(peer).is_some() {
                assert_eq!(m.grouped_vpn_advertised_lens(peer), Some([g.vpn.len(), 0]));
                assert_eq!(
                    m.grouped_advertised_unicast_lens(peer),
                    Some([g.unicast.len(), 0])
                );
            }
        }
    }
}

#[test]
fn rtc_histories_cover_interest_before_during_and_after_vpn() {
    for (turn_interest, label) in [(&[102, 103][..], "nonempty"), (&[][..], "empty")] {
        let (mut paged, mut sync) = (Side::new(true, None), Side::new(false, None));
        paged.join(1);
        sync.join(1);
        wait_rtc_first(&mut paged, &sync, 1);
        for admins in [&[100, 101][..], &[101], &[], turn_interest] {
            before_turn_step(&mut paged, &mut sync, 1, admins);
        }
        assert!(paged.m.preparing_initial_replay(receiver(1)));
        for side in [&mut paged, &mut sync] {
            side.inbound_eor(1, RTC);
        }
        assert_eq!(sync.clients[&1].got.eor(VPN4), 1);
        assert_eq!(paged.clients[&1].got.eor(VPN4), 0);
        paged.pump(|s| s.clients[&1].got.eor(VPN4) == 1);
        assert_vpn_turn(&paged, &sync, 1, label);
        paged.pump(|s| !s.clients[&1].got.unicast.is_empty() && s.clients[&1].got.eor(V4) == 0);
        for admins in [&[100, 101, 102, 103][..], &[101, 103], &[], &[102, 103]] {
            interest_step(&mut paged, &mut sync, 1, admins, label);
            assert_eq!(paged.clients[&1].got.eor(V4), 0);
            assert!(paged.m.is_initial_member_replay(receiver(1)));
        }
        paged.finish();
        sync.finish();
        compare_clients(&paged, &sync, label, true);

        interest_step(&mut paged, &mut sync, 1, &[100, 101, 102, 103], "widen");
        let key2 = vpn_route(SOURCE, 2, 120, 100).inner_prefix();
        for (announce, expected) in [
            (Some((333, 200)), vpn_row(&vpn_route(OTHER, 2, 333, 200))),
            (Some((334, 200)), vpn_row(&vpn_route(OTHER, 2, 334, 200))),
            (None, vpn_row(&vpn_route(SOURCE, 2, 120, 100))),
        ] {
            paged.vpn_change(OTHER, 2, announce);
            sync.vpn_change(OTHER, 2, announce);
            assert_eq!(paged.clients[&1].got.vpn[&key2], expected);
            assert_eq!(paged.clients[&1].got.vpn, sync.clients[&1].got.vpn);
        }
        interest_step(&mut paged, &mut sync, 1, &[], "empty");
        interest_step(&mut paged, &mut sync, 1, &[100, 101, 102, 103], "return");
        compare_clients(&paged, &sync, &format!("{label}/after"), true);
    }
}

fn admins_for(bits: u32) -> Vec<u16> {
    TAGS.iter()
        .enumerate()
        .filter(|(i, _)| bits & (1 << i) != 0)
        .map(|(_, &a)| a)
        .collect()
}

#[test]
fn rtc_random_histories_match_one_step() {
    for seed in 1..=24_u32 {
        let (mut paged, mut sync) = (Side::new(true, None), Side::new(false, None));
        let mut rng = seed;
        for n in [1, 2] {
            paged.join(n);
            sync.join(n);
        }
        for n in [1, 2] {
            wait_rtc_first(&mut paged, &sync, n);
        }
        for (shift, n) in [(0, 1), (4, 2)] {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            before_turn_step(&mut paged, &mut sync, n, &admins_for(rng >> shift));
        }
        for n in [1, 2] {
            paged.inbound_eor(n, RTC);
            sync.inbound_eor(n, RTC);
        }
        paged.pump(|s| [1, 2].iter().all(|n| s.clients[n].got.eor(VPN4) == 1));
        for n in [1, 2] {
            let got = &paged.clients[&n].got;
            assert_eq!(got.vpn, sync.clients[&n].got.vpn);
            assert_last_before_marker(got, VPN4);
        }
        for i in 0..14_u32 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n = if rng & 8 == 0 { 2 } else { 1 };
            if rng.trailing_zeros() >= 2 {
                let admins = admins_for(rng >> 8);
                interest_step(
                    &mut paged,
                    &mut sync,
                    n,
                    &admins,
                    &format!("seed-{seed}/{i}"),
                );
            } else {
                let key = u8::try_from((rng >> 12) % 6 + 1).unwrap();
                let label = 300 + (rng >> 16) % 20;
                let lp = if rng & 0x100 != 0 { 200 } else { 100 };
                let source = if rng & 0x200 != 0 { OTHER } else { SOURCE };
                paged.vpn_change(source, key, Some((label, lp)));
                sync.vpn_change(source, key, Some((label, lp)));
            }
            if matches!(i, 3 | 7 | 11) {
                paged.turn();
            }
        }
        paged.finish();
        sync.finish();
        compare_clients(&paged, &sync, &format!("seed-{seed}"), true);
    }
}

fn clean(side: &Side) -> bool {
    side.clients.keys().all(|&n| {
        let peer = receiver(n);
        !side.m.is_initial_member_replay(peer)
            && !side.m.dirty_peers.contains(&peer)
            && !side.m.force_outbound_peers.contains(&peer)
            && !side.m.one_turn_resync_owed(peer)
            && side.m.pending_group_admitted.get(&peer).is_none()
            && side.m.owing(peer).is_none()
            && side.m.eor_pending(peer).is_empty()
            && FAMS.iter().all(|&f| side.clients[&n].got.eor(f) == 1)
    })
}

#[test]
fn rtc_restart_selection_hold_never_emits_held_family_early() {
    let all = [100, 101, 102, 103];
    for held in [VPN4, V4] {
        let label = format!("hold-{held:?}");
        let live = if held == VPN4 { V4 } else { VPN4 };
        let (mut paged, mut sync) = (Side::new(true, Some(held)), Side::new(false, None));
        paged.join(1);
        sync.join(1);
        paged.set_interest(1, &all);
        sync.set_interest(1, &all);
        paged.inbound_eor(1, RTC);
        sync.inbound_eor(1, RTC);
        paged.pump(|s| {
            let g = &s.clients[&1].got;
            g.eor(RTC) == 1 && g.eor(live) == 1 && g.eor(held) == 0
        });
        let expected = &sync.clients[&1].got;
        let got = &paged.clients[&1].got;
        assert!(paged.m.selection_deferred(held), "{label}");
        assert_eq!(got.eor(held), 0, "{label}");
        if held == VPN4 {
            assert!(got.vpn.is_empty() && got.vpn_withdrawals.is_empty());
            assert_eq!(got.unicast, expected.unicast, "{label}");
            assert!(!expected.vpn.is_empty(), "{label}");
        } else {
            assert!(got.unicast.is_empty() && got.unicast_withdrawals.is_empty());
            assert_eq!(got.vpn, expected.vpn, "{label}");
            assert!(!expected.unicast.is_empty(), "{label}");
        }
        assert_last_before_marker(got, live);
        let mut seed = 7_u32;
        for mask in [15, 5, 0, 10].into_iter().chain((0..8).map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed >> 16
        })) {
            let wanted = admins_for(mask);
            paged.set_interest(1, &wanted);
            sync.set_interest(1, &wanted);
            let out = &paged.clients[&1].got;
            assert_eq!(out.eor(held), 0);
            if held == VPN4 {
                assert!(out.vpn.is_empty() && out.vpn_withdrawals.is_empty());
            } else {
                assert!(out.unicast.is_empty() && out.unicast_withdrawals.is_empty());
                assert_eq!(out.vpn, sync.clients[&1].got.vpn);
            }
        }
        release_hold(&mut paged.m, held);
        paged.pump(clean);
        assert!(!paged.m.selection_deferred(held), "{label}");
        compare_clients(&paged, &sync, &label, false);
        let got = &paged.clients[&1].got;
        assert_last_before_marker(got, held);
        assert!(got.marker(held) > got.marker(live), "{label}");
    }
}

#[test]
fn rtc_one_slot_orders_the_private_snapshot_and_uses_live_vpn_winners() {
    let Side { mut m, _tx, .. } = Side::new(true, None);
    let peer = receiver(1);
    let mut rx = peer_up_rtc(&mut m, peer, SESSION, 1);
    finish(&mut m);
    assert!(m.preparing_initial_replay(peer));
    let extra = make_rtc_rib_route(SOURCE, 555, 200);
    for (address, session_id, row) in [
        (SOURCE, 0, extra.clone()),
        (MEMBER(1), SESSION, make_rtc_rib_route(MEMBER(1), 100, 100)),
    ] {
        m.handle_update(RibUpdate::RtcRoutesReceived {
            peer: peer_v4(address),
            session_id,
            announced: vec![row],
            withdrawn: vec![],
        });
    }
    m.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: SESSION,
        afi: RTC.0,
        safi: RTC.1,
    });
    assert!(rx.try_recv().is_err(), "sent ahead of the private snapshot");
    advance_turn(&mut m);
    assert_eq!(rx.len(), 1);
    // Remove a wanted winner and add another while the RTC marker cannot fit.
    let new = make_vpn_rib_route_with_rts(SOURCE, 9, vec![rt(100)]);
    m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![new.clone()],
        withdrawn: vec![
            vpn_route(SOURCE, 1, 120, 100).key(),
            vpn_route(SOURCE, 5, 120, 100).key(),
        ],
    });
    drain_route_chunks(&mut m);
    advance_turn(&mut m);
    assert_eq!(m.grouped_vpn_advertised_count(peer), Some(0));
    let rtc = delivered(rx.try_recv().unwrap());
    assert!(rtc.rtc_announce.iter().any(|r| r.nlri == extra.nlri));
    assert!(rtc.rtc_announce.iter().any(|r| r.nlri.is_default()));
    assert!(rtc.end_of_rib.is_empty() && rtc.vpn_announce.is_empty());
    advance_turn(&mut m);
    assert_eq!(rx.try_recv().unwrap().end_of_rib, [RTC]);
    let mut got = Delivered::default();
    for _ in 0..64 {
        if m.eor_retry_pending(peer) {
            m.retry_eor_markers(peer, true);
        } else {
            advance_turn(&mut m);
        }
        while let Ok(u) = rx.try_recv() {
            assert!(u.rtc_announce.is_empty());
            if !u.announce.is_empty() {
                assert_eq!(got.eor(VPN4), 1);
            }
            got.apply(&u);
        }
        if !m.is_initial_member_replay(peer) && !m.eor_retry_pending(peer) {
            break;
        }
    }
    assert!(!m.is_initial_member_replay(peer));
    assert_eq!(got.vpn, Table::from([(new.inner_prefix(), vpn_row(&new))]));
    assert_eq!(got.vpn_withdrawals, []);
    assert_eq!(got.eor_counts, [1, 1]);
    assert_eq!(m.grouped_vpn_advertised_count(peer), Some(1));
}

/// The VPN turn is the intended path, however large its table is.
#[test]
fn rtc_interest_before_the_vpn_turn_counts_no_fallback() {
    let mut side = Side::new(true, None);
    side.join(1);
    let peer = receiver(1);
    while !side.m.preparing_initial_replay(peer) {
        side.turn();
    }
    // Few enough rows a turn that the VPN table counts as large.
    let rows = PageSizeGuard::set(4, crate::loc_rib::PAGE_CANDIDATE_BUDGET);
    assert!(side.m.loc_rib.vpn_len() >= side.m.initial_member_replay_min_routes());
    side.set_interest(1, &[100]);
    drop(rows);
    assert!(side.m.preparing_initial_replay(peer));
    side.inbound_eor(1, RTC);
    side.finish();
    let got = &side.clients[&1].got;
    assert_eq!(got.vpn.len(), 2);
    got.assert_one_each("interest before the VPN turn");
}

fn join_with(side: &mut Side, session: u64, policy: &PolicyChain) {
    let (out, rx) = mpsc::channel(256);
    let mut up = test_peer_up(receiver(1), session, out);
    let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        sendable_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *is_ebgp = false;
    *route_reflector_client = true;
    *sendable_families = FAMS.to_vec();
    *export_policy = Some(policy.clone());
    side.m.handle_update(up);
    let got = Output::default();
    side.clients.insert(1, Client { rx, got });
}

#[test]
fn rtc_first_tables_count_policy_answers_as_one_step() {
    let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    deny.prefix = None;
    deny.match_local_pref_ge = Some(150);
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    }]);
    let mut sides = [true, false].map(|paged| Box::new(Side::new(paged, None)));
    let export = |side: &Side| {
        let stats = side.m.neighbor_rib_snapshot(receiver(1)).policy_stats;
        (
            stats.export_policy_routes_permitted,
            stats.export_policy_routes_denied,
        )
    };
    let mut before = [(0, 0); 2];
    for (side, before) in sides.iter_mut().zip(&mut before) {
        // Two denied routes: the kept interest matches the first only.
        side.vpn_change(SOURCE, 1, Some((120, 200)));
        side.vpn_change(SOURCE, 4, Some((120, 200)));
        join_with(side, SESSION - 1, &policy);
        side.finish();
        side.m.handle_update(RibUpdate::RtcRoutesReceived {
            peer: receiver(1),
            session_id: SESSION - 1,
            announced: vec![make_rtc_rib_route(MEMBER(1), 100, 100)],
            withdrawn: vec![],
        });
        side.finish();
        side.m.handle_update(RibUpdate::PeerGracefulRestart {
            peer: receiver(1),
            session_id: SESSION - 1,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: FAMS.to_vec(),
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        while side.m.optional_destination_retirement.is_some() {
            side.m.advance_optional_destination_retirement();
        }
        *before = export(side);
        side.interest.insert(1, BTreeSet::from([100]));
        join_with(side, SESSION, &policy);
        side.read();
    }
    let [paged, sync] = &mut sides;
    wait_rtc_first(paged, sync, 1);
    let since = |side: &Side, before: (u64, u64)| {
        let now = export(side);
        (now.0 - before.0, now.1 - before.1)
    };
    let same = |paged: &Side, sync: &Side, at: &str| {
        assert_eq!(since(paged, before[0]), since(sync, before[1]), "{at}");
    };
    same(paged, sync, "kept interest");
    let denied = 1 + u64::try_from(TAGS.len()).unwrap();
    assert_eq!(
        since(paged, before[0]).1,
        denied,
        "one VPN route and the route targets"
    );
    for wanted in [&[100, 101][..], &[101], &[], &[101, 103]] {
        before_turn_step(paged, sync, 1, wanted);
        same(paged, sync, &format!("{wanted:?} before the VPN turn"));
    }
    for (key, pref) in [(2, 200), (2, 100), (4, 100), (3, 200)] {
        for side in [&mut *paged, &mut *sync] {
            side.vpn_change(SOURCE, key, Some((130, pref)));
        }
        same(paged, sync, &format!("route {key} before the VPN turn"));
    }
    for side in [&mut *paged, &mut *sync] {
        side.inbound_eor(1, RTC);
    }
    paged.pump(|s| s.clients[&1].got.eor(VPN4) == 1);
    assert_vpn_turn(paged, sync, 1, "counted");
    same(paged, sync, "VPN turn");
    interest_step(paged, sync, 1, &[100, 101, 102, 103], "counted");
    same(paged, sync, "after the VPN turn");
    paged.finish();
    sync.finish();
    same(paged, sync, "end");
    compare_clients(paged, sync, "counted", true);
}

/// A limit removed between the pages ends the paging of a client with VPN.
/// Resent in pages, its RT-Constrain table would count as not yet sent, and
/// a change to it would not reach the client.
#[test]
fn rtc_change_after_a_removed_limit_reaches_the_client() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    let mut paged = Side::new(true, None);
    let peer = receiver(1);
    paged.join(1);
    paged.set_interest(1, &[100]);
    paged.inbound_eor(1, RTC);
    paged.pump(|s| !s.clients[&1].got.unicast.is_empty());
    let limit = u32::try_from(paged.clients[&1].got.unicast.len() + 64).unwrap();
    let limits = limit_config(&[(peer, Some(limit), None)], &[]);
    prepare(&mut paged.m, 1, limits).unwrap();
    apply(&mut paged.m, 1, true).unwrap();
    paged.pump(|s| s.m.outbound_blocking(peer, Afi::Ipv4));
    assert!(paged.m.is_initial_member_replay(peer));
    prepare(&mut paged.m, 2, limit_config(&[], &[])).unwrap();
    apply(&mut paged.m, 2, true).unwrap();
    let extra = make_rtc_rib_route(SOURCE, 555, 200);
    paged.m.handle_update(RibUpdate::RtcRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![extra.clone()],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut paged.m);
    paged.set_interest(1, &[101]);
    paged.pump(clean);
    let got = &paged.clients[&1].got;
    assert_eq!(got.unicast.len(), usize::from(UNICAST_ROWS));
    assert!(got.rtc.contains_key(&extra.nlri), "the new route target");
    let wanted: BTreeSet<_> = [2, 5]
        .map(|key| vpn_route(SOURCE, key, 120, 100).inner_prefix())
        .into();
    assert_eq!(got.vpn.keys().copied().collect::<BTreeSet<_>>(), wanted);
}
