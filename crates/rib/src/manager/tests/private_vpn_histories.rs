//! Compare what the writer received, not the manager's advertised view.
use super::lifecycle::test_routes_received;
use super::*;
use crate::loc_rib::{REGISTRATION_PAGE_SIZE, REGISTRATION_VISITS, TEST_PAGE_ROWS};

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const VPN6: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
const L4: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);
const L6: (Afi, Safi) = (Afi::Ipv6, Safi::LabeledUnicast);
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

fn labeled_row(family: (Afi, Safi), i: u32) -> crate::route::LabeledRibRoute {
    let mut route = make_labeled_rib_route(SOURCE, 0, 100, 100);
    route.nlri.prefix = if family == L6 {
        route.next_hop = IpAddr::V6("2001:db8::1".parse().unwrap());
        Prefix::V6(Ipv6Prefix::new(
            ((0x2001_0db8_u128 << 96) | u128::from(i)).into(),
            128,
        ))
    } else {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + i), 32))
    };
    route
}

fn seed_table(m: &mut RibManager, family: (Afi, Safi), rows: u32) {
    for i in 0..rows {
        if family == VPN {
            m.loc_rib.insert_vpn(vpn_row(i));
        } else if family.1 == Safi::LabeledUnicast {
            m.loc_rib.insert_labeled(labeled_row(family, i));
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
    for family in [VPN, EVPN, L4, L6] {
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
                        received += update.vpn_announce.len()
                            + update.evpn_announce.len()
                            + update.labeled_announce.len();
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
    let mut vpn6 =
        make_vpn6_rib_route_with_rts(SOURCE, u16::from(n), vec![rt(1 + u16::from(n % 2))]);
    vpn6.next_hop = IpAddr::V6("2001:db8::1".parse().unwrap());
    let mut labeled = [L4, L6].map(|family| labeled_row(family, u32::from(n)));
    if let Some(label) = value {
        vpn6.nlri.labels[0] = MplsLabelEntry::try_new(label, 0, true).unwrap();
        for row in &mut labeled {
            row.nlri.labels[0] = vpn6.nlri.labels[0];
        }
        m.handle_labeled_routes_received(peer_v4(SOURCE), labeled.into(), vec![]);
        m.handle_vpn_routes_received(peer_v4(SOURCE), vec![vpn6], vec![]);
    } else {
        m.handle_labeled_routes_received(
            peer_v4(SOURCE),
            vec![],
            labeled.map(|row| row.key()).into(),
        );
        m.handle_vpn_routes_received(peer_v4(SOURCE), vec![], vec![vpn6.key()]);
    }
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
    labeled: HashMap<
        crate::route::LabeledRibRouteKey,
        (rustbgpd_wire::LabeledNlri, IpAddr, Arc<AttrSet>),
    >,
    vpn: HashMap<crate::route::VpnRibRouteKey, (VpnNlri, IpAddr, Arc<AttrSet>)>,
    evpn: HashMap<rustbgpd_wire::EvpnRouteKey, (EvpnRoute, IpAddr, Arc<AttrSet>)>,
}

fn history(mut seed: u64, paged: bool, mixed: bool) -> Wire {
    let mut m = manager(if paged { 1 } else { usize::MAX });
    let peer = peer_v4(CLIENT);
    register_test_peer(&mut m, peer_v4(SOURCE), 0);
    for n in 0..20 {
        change(&mut m, n, Some(100));
    }
    let mut families = vec![VPN, EVPN, RTC];
    if mixed {
        families.extend([VPN6, L4, L6]);
    }
    let mut rx = connect(&mut m, peer, families.clone(), 128);
    let mut sent = Vec::new();
    let mut read = || sent.extend(std::iter::from_fn(|| rx.try_recv().ok().map(delivered)));
    read();
    if mixed && paged {
        // Strict-empty interest suppresses VPN, never labeled unicast.
        assert!(!m.owes(peer, VPN) && !m.owes(peer, VPN6));
        assert!(m.owes(peer, L4) && m.owes(peer, L6));
        assert!(m.owing_peer_step(peer));
        read();
    }
    let interest = |n| make_rtc_rib_route(CLIENT, n, 100);
    m.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: 0,
        peer,
        announced: vec![interest(1)],
        withdrawn: vec![],
    });
    assert_eq!(m.owes(peer, VPN) && m.owes(peer, EVPN), paged);
    if mixed && paged {
        assert!(
            [VPN6, L4, L6]
                .into_iter()
                .all(|family| m.owes(peer, family))
        );
    }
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
    if mixed && paged {
        assert_paced_fallbacks(&m.metrics, &[]);
    }
    drain_history(sent, families, paged, mixed)
}

fn drain_history(
    sent: Vec<OutboundRouteUpdate>,
    families: Vec<(Afi, Safi)>,
    paged: bool,
    mixed: bool,
) -> Wire {
    let mut wire = Wire::default();
    let mut done = HashSet::new();
    for u in sent {
        for r in u.vpn_announce.iter() {
            assert!(!done.contains(&r.afi_safi()));
        }
        for key in &u.labeled_withdraw {
            if paged {
                assert!(!done.contains(&key.afi_safi()));
            }
            assert!(wire.labeled.remove(key).is_some());
        }
        for r in &u.labeled_announce {
            if paged {
                assert!(!done.contains(&r.afi_safi()));
            }
            wire.labeled
                .insert(r.key(), (r.nlri.clone(), r.next_hop, r.attributes.clone()));
        }
        if done.contains(&EVPN) {
            assert!(u.evpn_announce.is_empty() && u.evpn_withdraw.is_empty());
        }
        for key in &u.vpn_withdraw {
            assert!(!done.contains(&key.afi_safi()));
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
    assert_eq!(done, families.into_iter().collect());
    assert_eq!(!wire.labeled.is_empty(), mixed);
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
        for mixed in [false, true] {
            assert_eq!(
                history(seed, true, mixed),
                history(seed, false, mixed),
                "seed {seed}, mixed {mixed}"
            );
        }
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
        for family in [VPN, EVPN, L4, L6] {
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
            if family.1 == Safi::LabeledUnicast {
                m.log_owed_labeled_rows(
                    &(rows..grown)
                        .map(|n| labeled_row(family, n).nlri.prefix)
                        .collect(),
                );
            }
            while m.owes(peer_v4(CLIENT), family) {
                assert!(m.owing_peer_step(peer_v4(CLIENT)));
            }
            let (mut received, mut ended) = (0, false);
            while let Ok(update) = rx.try_recv() {
                assert!(!ended, "a row after End-of-RIB");
                received += update.vpn_announce.len()
                    + update.evpn_announce.len()
                    + update.labeled_announce.len();
                ended = update.end_of_rib.contains(&family);
            }
            assert!(ended);
            assert_eq!(received, grown as usize, "{family:?} from {rows} rows");
        }
    }
}

/// At the split threshold even a replacement moves both AFIs. Change only
/// an IPv4 winner, after both scans have already admitted a page.
#[tokio::test]
async fn replacing_a_labeled_winner_at_split_preserves_both_initial_tables() {
    let half = u32::try_from(crate::fast_hash::SHARD_SPLIT_AT / 2).unwrap();
    for via in ["insert", "recompute", "challenge"] {
        let mut m = manager(1);
        for family in [L4, L6] {
            seed_table(&mut m, family, half);
        }
        let peer = peer_v4(CLIENT);
        let mut rx = connect(&mut m, peer, vec![L4, L6], 128);
        for _ in 0..2 {
            assert!(m.owing_peer_step(peer));
        }
        let mut winner = labeled_row(L4, 0);
        winner.attributes = AttrSet::new(vec![PathAttribute::LocalPref(200)]);
        winner.nlri.labels[0] = MplsLabelEntry::try_new(333, 0, true).unwrap();
        let key = winner.nlri.prefix;
        match via {
            "insert" => m.loc_rib.insert_labeled(winner),
            "recompute" => assert!(m.loc_rib.recompute_labeled(key, [&winner].into_iter())),
            _ => assert!(m.loc_rib.challenge_labeled(key, [&winner].into_iter())),
        }
        m.log_owed_labeled_rows(&HashSet::from([key]));
        let mut seen = HashMap::new();
        let mut ended = HashSet::new();
        for _ in 0..256 {
            while let Ok(update) = rx.try_recv() {
                for r in &update.labeled_announce {
                    assert!(!ended.contains(&r.afi_safi()));
                    seen.insert(r.nlri.prefix, r.nlri.labels[0].label);
                }
                for family in update.end_of_rib {
                    assert!(ended.insert(family));
                }
            }
            if !m.owing_peer_step(peer) {
                break;
            }
        }
        assert_eq!(ended, HashSet::from([L4, L6]), "{via}");
        assert_eq!(seen.len(), crate::fast_hash::SHARD_SPLIT_AT, "{via}");
        assert_eq!(seen[&key], 333, "{via}");
        assert_paced_fallbacks(&m.metrics, &[]);
    }
}

/// Two clients read the same VPN table beside a labeled one. One of them
/// changes what it asks for. The other reads nothing twice, and the change
/// itself walks no table. With too many changes the client takes the resync.
#[tokio::test]
async fn changed_interest_restarts_only_the_clients_own_vpn_pages() {
    const ROWS: u32 = 512;
    let prior = TEST_PAGE_ROWS.replace(2);
    let clients = [CLIENT, Ipv4Addr::new(192, 0, 2, 3)];
    let peers = clients.map(peer_v4);
    let ask = |m: &mut RibManager, client: usize, add: u16, gone: u16| {
        m.handle_update(RibUpdate::RtcRoutesReceived {
            session_id: 0,
            peer: peers[client],
            announced: vec![make_rtc_rib_route(clients[client], add, 100)],
            withdrawn: vec![make_rtc_rib_route(clients[client], gone, 100).key()],
        });
    };
    let read = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>, table: &mut HashSet<VpnPrefix>| {
        while let Ok(update) = rx.try_recv() {
            for key in &update.vpn_withdraw {
                assert!(table.remove(&key.nlri_key.prefix));
            }
            table.extend(update.vpn_announce.iter().map(|row| row.nlri.prefix));
        }
    };
    let mut reads = Vec::new();
    for changes in [0, 1, 4, 100] {
        let mut m = manager(1);
        seed_table(&mut m, L4, ROWS);
        for i in 0..ROWS {
            let target = 1 + u16::from(i % 2 == 1);
            let mut row = make_vpn_rib_route_with_rts(SOURCE, 1, vec![rt(target)]);
            row.nlri.prefix = vpn_row(i).nlri.prefix;
            m.loc_rib.insert_vpn(row);
        }
        let mut outputs = [0, 1].map(|client| {
            let rx = connect(&mut m, peers[client], vec![VPN, L4, RTC], 4096);
            ask(&mut m, client, 1, 2);
            (rx, HashSet::new())
        });
        for peer in peers {
            assert!(m.owes(peer, VPN) && m.owes(peer, L4));
            for _ in 0..40 {
                assert!(m.owing_peer_step(peer));
            }
        }
        let before = m.adj_rib_out_commit_stats.owed_drain_rows_read;
        let mut target = 1;
        for _ in 0..changes {
            let gone = target;
            target = 3 - target;
            ask(&mut m, 0, target, gone);
            if changes == 100 {
                m.owing_peer_step(peers[0]);
                m.owing_peer_step(peers[0]);
                read(&mut outputs[0].0, &mut outputs[0].1);
            }
        }
        if changes < 100 {
            assert_eq!(m.adj_rib_out_commit_stats.owed_vpn_logs, 0);
            assert_eq!(m.adj_rib_out_commit_stats.owed_drain_rows_read, before);
            while m.owing_peer_step(peers[1]) {}
            reads.push(m.adj_rib_out_commit_stats.owed_drain_rows_read - before);
        }
        for _ in 0..4 {
            drain_resync_ticks(&mut m);
            for (rx, table) in &mut outputs {
                read(rx, table);
            }
        }
        for ((_, table), target) in outputs.iter().zip([target, 1]) {
            let rows: HashSet<_> = (0..ROWS)
                .filter(|i| i % 2 == u32::from(target - 1))
                .map(|i| vpn_row(i).nlri.prefix)
                .collect();
            assert!(*table == rows, "{changes} changes: {}", table.len());
        }
        let causes = paced_fallbacks(&m.metrics);
        assert_eq!(
            (causes.iter()).any(|(job, cause, _)| job == "initial_replay" && cause == "lag"),
            changes == 100,
            "{causes:?}"
        );
    }
    TEST_PAGE_ROWS.set(prior);
    assert!(reads[0] > 0 && reads == [reads[0]; 3], "{reads:?}");
}

/// A full writer refuses the End-of-RIB once all of the first VPN table is
/// sent. New interest then starts the pages over, so the marker has to wait
/// for them again.
#[tokio::test]
async fn changed_interest_takes_back_a_refused_end_of_rib() {
    const ROWS: u32 = 16;
    let prior = TEST_PAGE_ROWS.replace(2);
    let mut m = manager(1);
    m.outbound_row_credit_override = Some(2);
    register_test_peer(&mut m, peer_v4(SOURCE), 0);
    seed_table(&mut m, L4, 512);
    let row = |i: u32, label| {
        let target = 1 + u16::from(i % 2 == 1);
        let mut row = make_vpn_rib_route_with_rts(SOURCE, 1, vec![rt(target)]);
        row.nlri.prefix = vpn_row(i).nlri.prefix;
        row.nlri.labels[0] = MplsLabelEntry::try_new(label, 0, true).unwrap();
        row
    };
    m.handle_vpn_routes_received(
        peer_v4(SOURCE),
        (0..ROWS).map(|i| row(i, 100)).collect(),
        vec![],
    );
    let peer = peer_v4(CLIENT);
    let mut rx = connect(&mut m, peer, vec![VPN, L4, RTC], 64);
    let ask = |m: &mut RibManager, target, gone| {
        m.handle_update(RibUpdate::RtcRoutesReceived {
            session_id: 0,
            peer,
            announced: vec![make_rtc_rib_route(CLIENT, target, 100)],
            withdrawn: vec![make_rtc_rib_route(CLIENT, gone, 100).key()],
        });
    };
    ask(&mut m, 1, 2);
    m.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 0,
        afi: RTC.0,
        safi: RTC.1,
    });
    let (mut table, mut ended) = (HashSet::new(), false);
    let mut read = |ended: &mut bool| {
        while let Ok(update) = rx.try_recv() {
            for key in &update.vpn_withdraw {
                assert!(!*ended && table.remove(&key.nlri_key.prefix));
            }
            for row in update.vpn_announce.iter() {
                assert!(!*ended, "a row of the first table after End-of-RIB");
                table.insert(row.nlri.prefix);
            }
            *ended |= update.end_of_rib.contains(&VPN);
        }
        table.clone()
    };
    // Changes during the pages keep the family owed behind its first table.
    let refused = |m: &RibManager| m.owes(peer, VPN) && !m.owes_before_marker(peer, VPN);
    for step in 0..400 {
        read(&mut ended);
        // The page takes the last slot.
        let writer = m.outbound_peers[&peer].clone();
        let mut full = Vec::new();
        while writer.capacity() > 1 {
            full.push(writer.try_reserve().unwrap());
        }
        assert!(!ended && m.owing_peer_step(peer), "step {step}");
        m.settle_eor_after_pass();
        if refused(&m) {
            ask(&mut m, 2, 1);
            break;
        }
        let changed = [2 * step % ROWS, (2 * step + 6) % ROWS].map(|i| row(i, 101 + step));
        m.handle_vpn_routes_received(peer_v4(SOURCE), changed.into(), vec![]);
    }
    assert!(
        m.loc_rib.vpn_scan_rewinds(peer, VPN).is_some(),
        "the pages start over"
    );
    assert!(m.eor_pending(peer).contains(&VPN) && m.owes(peer, L4));
    assert!(m.owes_before_marker(peer, VPN));
    for _ in 0..1000 {
        read(&mut ended);
        if ended {
            break;
        }
        m.resync_dirty_peers_bounded();
    }
    let rows = (0..ROWS).filter(|i| i % 2 == 1);
    assert_eq!(
        read(&mut ended),
        rows.map(|i| vpn_row(i).nlri.prefix).collect()
    );
    assert!(ended);
    assert_paced_fallbacks(&m.metrics, &[]);
    TEST_PAGE_ROWS.set(prior);
}
