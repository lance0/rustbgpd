//! Compare what the writer received, not the manager's advertised view.
use super::lifecycle::test_routes_received;
use super::*;
use crate::loc_rib::{REGISTRATION_PAGE_SIZE, REGISTRATION_VISITS, TEST_PAGE_ROWS};

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);

fn manager(min: usize) -> RibManager {
    let (_, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.initial_member_replays.min_routes = Some(min);
    manager
}

fn connect(
    m: &mut RibManager,
    peer: PeerId,
    families: Vec<(Afi, Safi)>,
    slots: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(slots);
    let policy = families
        .contains(&VPN)
        .then(super::update_groups::peer_context_chain);
    let mut up = super::update_groups_recovery::peer_up(peer, tx, policy);
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        ..
    } = &mut up
    {
        *sendable_families = families;
        *is_ebgp = true;
    }
    m.handle_update(up);
    rx
}

fn vpn_row(i: u32) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(SOURCE, 1, 100, 100);
    route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0b00_0000 + i), 32).unwrap();
    route
}

fn seed_table(m: &mut RibManager, family: (Afi, Safi), rows: u32) {
    for i in 0..rows {
        if family == VPN {
            m.loc_rib.insert_vpn(vpn_row(i));
        } else {
            let route = make_evpn_imet(SOURCE, i);
            m.loc_rib
                .recompute_evpn(route.key(), std::iter::once(&route));
        }
    }
}

#[tokio::test]
async fn private_tables_read_one_bucket_page_per_step() {
    let full = std::env::var_os("VPN_WORK_FULL").is_some();
    for family in [VPN, EVPN] {
        for (rows, clients) in if full {
            vec![(16_000, 8), (16_000, 32), (64_000, 8), (64_000, 32)]
        } else {
            vec![(2500, 2)]
        } {
            let mut m = manager(1);
            seed_table(&mut m, family, rows);
            let mut readers: Vec<_> = (1..=clients)
                .map(|n| {
                    let peer = peer_v4(Ipv4Addr::new(10, 1, 0, n));
                    let rx = connect(&mut m, peer, vec![family], 2);
                    assert!(
                        m.owes(peer, family),
                        "{family:?}: synchronous initial table"
                    );
                    (peer, rx)
                })
                .collect();
            let mut peak = 0;
            for (peer, rx) in &mut readers {
                let (mut received, mut markers) = (0, 0);
                for _ in 0..1024 {
                    REGISTRATION_VISITS.set((0, 0));
                    assert!(m.owing_peer_step(*peer));
                    peak = peak.max(REGISTRATION_VISITS.get().0);
                    while let Ok(update) = rx.try_recv() {
                        let update = delivered(update);
                        assert_eq!(markers, 0);
                        received += update.vpn_announce.len() + update.evpn_announce.len();
                        markers += usize::from(update.end_of_rib.contains(&family));
                    }
                    if !m.owes(*peer, family) {
                        break;
                    }
                }
                assert_eq!((received, markers), (rows as usize, 1));
            }
            eprintln!("{family:?} rows={rows} clients={clients} peak={peak}");
            assert_eq!(peak, REGISTRATION_PAGE_SIZE);
            assert_paced_fallbacks(&m.metrics, &[]);
        }
    }
}

fn change(m: &mut RibManager, n: u8, value: Option<u32>) {
    let mut route = make_vpn_rib_route_with_rts(SOURCE, n, vec![rt(1 + u16::from(n % 2))]);
    let mut evpn = make_evpn_imet(SOURCE, u32::from(n));
    let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
    if let RibUpdate::RoutesReceived {
        evpn_announced,
        evpn_withdrawn,
        ..
    } = &mut update
    {
        if let Some(label) = value {
            route.nlri.labels[0] = MplsLabelEntry::try_new(label, 0, true).unwrap();
            evpn.attributes = route.attributes.clone();
            evpn.next_hop = IpAddr::V4(Ipv4Addr::from(0xc000_0200 + label));
            evpn_announced.push(evpn);
            m.handle_vpn_routes_received(peer_v4(SOURCE), vec![route], vec![]);
        } else {
            evpn_withdrawn.push(evpn.key());
            m.handle_vpn_routes_received(peer_v4(SOURCE), vec![], vec![route.key()]);
        }
    }
    m.handle_update(update);
    drain_route_chunks(m);
}

#[derive(Default, Debug, PartialEq)]
struct Wire {
    vpn: HashMap<crate::route::VpnRibRouteKey, (VpnNlri, IpAddr, Arc<AttrSet>)>,
    evpn: HashMap<rustbgpd_wire::EvpnRouteKey, (EvpnRoute, IpAddr, Arc<AttrSet>)>,
}

fn history(mut seed: u64, paged: bool) -> Wire {
    let mut m = manager(if paged { 1 } else { usize::MAX });
    let peer = peer_v4(CLIENT);
    register_test_peer(&mut m, peer_v4(SOURCE), 0);
    for n in 0..20 {
        change(&mut m, n, Some(100));
    }
    let mut rx = connect(&mut m, peer, vec![VPN, EVPN, RTC], 128);
    let mut sent = Vec::new();
    let mut read = || sent.extend(std::iter::from_fn(|| rx.try_recv().ok().map(delivered)));
    read();
    let interest = |n| make_rtc_rib_route(CLIENT, n, 100);
    m.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![interest(1)],
        withdrawn: vec![],
    });
    assert_eq!(m.owes(peer, VPN) && m.owes(peer, EVPN), paged);
    for step in 0..12 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        read();
        if paged && step < 9 {
            assert!(m.owing_peer_step(peer));
        }
        read();
        if step == 9 && seed & 1 == 0 {
            m.handle_update(RibUpdate::RtcRoutesReceived {
                session_id: 0,
                peer,
                announced: vec![interest(2)],
                withdrawn: vec![interest(1).key()],
            });
        } else {
            change(
                &mut m,
                u8::try_from(seed % 32).unwrap(),
                (seed & 64 == 0).then(|| 101 + u32::try_from(seed % 100).unwrap()),
            );
        }
    }
    read();
    m.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 0,
        afi: RTC.0,
        safi: RTC.1,
    });
    for _ in 0..256 {
        read();
        if !m.resync_tick_pending() {
            break;
        }
        m.resync_dirty_peers_bounded();
    }
    let mut wire = Wire::default();
    let mut done = HashSet::new();
    for u in sent {
        if done.contains(&VPN) {
            assert!(u.vpn_announce.is_empty() && u.vpn_withdraw.is_empty());
        }
        if done.contains(&EVPN) {
            assert!(u.evpn_announce.is_empty() && u.evpn_withdraw.is_empty());
        }
        for key in &u.vpn_withdraw {
            assert!(wire.vpn.remove(key).is_some());
        }
        for key in &u.evpn_withdraw {
            assert!(wire.evpn.remove(key).is_some());
        }
        for r in u.vpn_announce.iter() {
            wire.vpn
                .insert(r.key(), (r.nlri.clone(), r.next_hop, r.attributes.clone()));
        }
        for r in u.evpn_announce.iter() {
            wire.evpn
                .insert(r.key(), (r.route.clone(), r.next_hop, r.attributes.clone()));
        }
        for &family in &u.end_of_rib {
            assert!(done.insert(family));
        }
    }
    assert_eq!(done, HashSet::from([RTC, VPN, EVPN]));
    assert!(!wire.vpn.is_empty() && !wire.evpn.is_empty());
    wire
}

#[tokio::test]
async fn full_writer_then_refresh_waits_for_private_table() {
    let mut m = manager(1);
    let peer = peer_v4(CLIENT);
    seed_table(&mut m, VPN, 2500);
    let mut rx = connect(&mut m, peer, vec![VPN], 1);
    assert!(m.owing_peer_step(peer));
    assert_eq!(rx.capacity(), 0);
    assert!(!m.owing_peer_step(peer));
    m.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 0,
        afi: VPN.0,
        safi: VPN.1,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    let mut rows = 0;
    let mut ended = false;
    for _ in 0..64 {
        while let Ok(update) = rx.try_recv() {
            let u = delivered(update);
            if !u.refresh_markers.is_empty() {
                assert!(ended);
                return;
            }
            rows += u.vpn_announce.len();
            if u.end_of_rib.contains(&VPN) {
                assert_eq!(rows, 2500);
                ended = true;
            }
        }
        m.resync_dirty_peers_bounded();
    }
    panic!("missing refresh after the initial table");
}

#[tokio::test]
async fn grouped_vpn_first_interest_counts_the_one_turn() {
    let mut m = manager(1);
    let peer = peer_v4(CLIENT);
    seed_table(&mut m, VPN, 1500);
    let (tx, mut rx) = mpsc::channel(8);
    let mut up = super::update_groups_recovery::peer_up(peer, tx, None);
    if let RibUpdate::PeerUp {
        sendable_families,
        is_ebgp,
        ..
    } = &mut up
    {
        *sendable_families = vec![VPN, RTC];
        *is_ebgp = true;
    }
    m.handle_update(up);
    while let Ok(update) = rx.try_recv() {
        assert!(update.vpn_announce.is_empty());
    }
    assert_paced_fallbacks(&m.metrics, &[]);
    let mut default = make_rtc_rib_route(CLIENT, 1, 100);
    default.nlri = rustbgpd_wire::RtcNlri::DEFAULT;
    m.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![default],
        withdrawn: vec![],
    });
    assert_eq!(drain_final_vpn(&mut rx).len(), 1500);
    assert_paced_fallbacks(&m.metrics, &[("initial_replay", "ineligible_shape", 1.0)]);
}

#[tokio::test]
async fn private_first_tables_match_one_turn_with_churn_and_rtc() {
    let runs =
        std::env::var("RUSTBGPD_VPN_FIRST_HISTORIES").map_or(16, |s| s.parse::<u64>().unwrap());
    let prior = TEST_PAGE_ROWS.replace(2);
    for seed in 1..=runs {
        assert_eq!(history(seed, true), history(seed, false), "seed {seed}");
    }
    TEST_PAGE_ROWS.set(prior);
    eprintln!("{runs} private table histories");
}

/// New rows make the table rehash while a client reads it. Rows ahead of the
/// client's position can then lie behind it.
#[tokio::test]
async fn a_table_that_grows_while_it_is_read_loses_no_row() {
    // The single table grows, it splits into shards, and a shard grows.
    for (rows, grown) in [(3_000, 4_000), (16_000, 17_000), (56_000, 60_000)] {
        for family in [VPN, EVPN] {
            let mut m = manager(1);
            seed_table(&mut m, family, rows);
            let mut rx = connect(&mut m, peer_v4(CLIENT), vec![family], 4096);
            for _ in 0..3 {
                assert!(m.owing_peer_step(peer_v4(CLIENT)));
            }
            // The same rows again, and new ones.
            seed_table(&mut m, family, grown);
            let keys: HashSet<_> = (rows..grown)
                .map(|n| vpn_row(n).nlri.key())
                .filter(|_| family == VPN)
                .collect();
            m.log_owed_vpn_rows(&keys);
            let keys: HashSet<_> = (rows..grown)
                .map(|n| make_evpn_imet(SOURCE, n).key())
                .filter(|_| family == EVPN)
                .collect();
            m.log_owed_evpn_rows(&keys);
            while m.owes(peer_v4(CLIENT), family) {
                assert!(m.owing_peer_step(peer_v4(CLIENT)));
            }
            let (mut received, mut ended) = (0, false);
            while let Ok(update) = rx.try_recv() {
                assert!(!ended, "a row after End-of-RIB");
                received += update.vpn_announce.len() + update.evpn_announce.len();
                ended = update.end_of_rib.contains(&family);
            }
            assert!(ended);
            assert_eq!(received, grown as usize, "{family:?} from {rows} rows");
        }
    }
}
