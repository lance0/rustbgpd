//! The VPN routes of a departed source leave in pages, between its unicast
//! and its EVPN routes.

use super::super::evpn::make_evpn_macip;
use super::super::timer_cutoffs::restart;
use super::*;
use crate::orr::fixtures::{A, B, X, Y};
use crate::route::{VpnRibRoute, VpnRibRouteKey};
use std::sync::atomic::{AtomicUsize, Ordering};

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::MplsVpn);
/// Receiver-rows of a page that only update groups read.
const QUIET_PAGE: usize = 65_536;

/// Route `index` of `source`: its next hop is a node of the square topology.
fn vpn(source: Ipv4Addr, index: u32, local_pref: u32) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(source, 0, 100, local_pref);
    let [_, a, b, c] = index.to_be_bytes();
    route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::new(10 + a, b, c, 0), 24).unwrap();
    let hop = if source == SOURCE { (A, X) } else { (B, Y) };
    route.next_hop = IpAddr::V4(Ipv4Addr::new(10, 0, hop.0, hop.1));
    route
}

fn update(source: Ipv4Addr, announced: Vec<VpnRibRoute>, gone: Vec<VpnRibRouteKey>) -> RibUpdate {
    RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced,
        withdrawn: gone,
    }
}

fn feed(manager: &mut RibManager, source: Ipv4Addr, rows: u32, local_pref: u32) {
    let rows: Vec<_> = (0..rows).map(|row| vpn(source, row, local_pref)).collect();
    for batch in rows.chunks(ROUTES_RECEIVED_CHUNK_SIZE) {
        manager.handle_update(update(source, batch.to_vec(), vec![]));
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Grouped,
    /// A group of one, because no other client has its export policy.
    OwnPolicy,
    AddPath,
    /// Add-Path without a limit.
    AllPaths,
    Vantage,
}

fn vpn_join(
    manager: &mut RibManager,
    index: u8,
    kind: Kind,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, receiver) = mpsc::channel(4_096);
    let mut up = test_peer_up(peer_v4(Ipv4Addr::new(10, 1, 0, index + 1)), 1, tx);
    let RibUpdate::PeerUp {
        sendable_families,
        add_path_send_families,
        orr_vantage,
        export_policy,
        route_reflector_client,
        is_ebgp,
        peer_asn,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vpn_sendable();
    match kind {
        Kind::Grouped => {}
        Kind::OwnPolicy => {
            let prefix = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0);
            let mut entry = super::super::update_groups::deny_statement(prefix);
            entry.prefix = None;
            entry.action = rustbgpd_policy::PolicyAction::Permit;
            entry.modifications.set_med = Some(index.into());
            *export_policy = Some(rustbgpd_policy::PolicyChain::new(vec![
                rustbgpd_policy::Policy {
                    entries: vec![entry],
                    default_action: rustbgpd_policy::PolicyAction::Permit,
                },
            ]));
        }
        Kind::AddPath => *add_path_send_families = vec![(V4, 2)],
        Kind::AllPaths => *add_path_send_families = vec![(V4, u32::MAX)],
        Kind::Vantage => {
            *orr_vantage = Some(IpAddr::V4(Ipv4Addr::new(10, 0, B, X)));
            (*route_reflector_client, *is_ebgp, *peer_asn) = (true, false, 65000);
        }
    }
    manager.handle_update(up);
    receiver
}

/// A manager with the square topology, both sources and `clients`.
fn setup(
    clients: &[Kind],
) -> (
    mpsc::Sender<RibUpdate>,
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (tx, rx) = mpsc::channel(16);
    let id = Some(Ipv4Addr::new(10, 255, 0, 1));
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, id, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    let feed = Ipv4Addr::new(10, 9, 9, 9);
    for source in [SOURCE, OTHER, feed] {
        register_test_peer(&mut manager, peer_v4(source), 0);
    }
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(feed),
        announced: crate::orr::fixtures::square_topology(feed),
        withdrawn: vec![],
    });
    let receivers = (0..)
        .zip(clients)
        .map(|(index, &kind)| vpn_join(&mut manager, index, kind))
        .collect();
    (tx, manager, receivers)
}

/// Each path a client has: key and source.
type Wire = BTreeMap<String, PeerId>;

fn read(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Wire) -> usize {
    let mut rows = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        rows += update.vpn_withdraw.len() + update.vpn_announce.len();
        for key in &update.vpn_withdraw {
            wire.remove(&format!("{key:?}"));
        }
        for route in update.vpn_announce.iter() {
            wire.insert(format!("{:?}", route.key()), route.peer);
        }
    }
    rows
}

fn read_all(receivers: &mut [mpsc::Receiver<OutboundRouteUpdate>], wires: &mut [Wire]) -> usize {
    (receivers.iter_mut().zip(wires))
        .map(|(receiver, wire)| read(receiver, wire))
        .sum()
}

thread_local! {
    static SLOTS: Cell<usize> = const { Cell::new(0) };
}

/// The most table steps (buckets or slots) and client rows of one poll.
fn peaks(kind: Kind, clients: usize, rows: u32) -> [usize; 2] {
    let (_tx, mut manager, mut receivers) = setup(&vec![kind; clients]);
    feed(&mut manager, SOURCE, rows, 200);
    let mut wires = vec![Wire::new(); clients];
    read_all(&mut receivers, &mut wires);
    assert!(wires.iter().all(|wire| wire.len() == rows as usize));
    manager.replacement_readiness_test_hook = Some(Arc::new(|stage| {
        if stage == "peer_down_collect_vpn" {
            SLOTS.set(SLOTS.get() + 1);
        }
    }));
    SLOTS.set(0);
    manager.handle_update(down(SOURCE));
    let mut peak = [0; 2];
    loop {
        let sent = read_all(&mut receivers, &mut wires);
        peak = [peak[0].max(SLOTS.replace(0)), peak[1].max(sent)];
        if manager.source_departure.is_none() {
            break;
        }
        manager.poll_source_departure_turn();
    }
    assert!(wires.iter().all(Wire::is_empty));
    assert_eq!(manager.loc_rib.vpn_len(), 0);
    assert_paced_fallbacks(&manager.metrics, &[]);
    peak
}

#[tokio::test(start_paused = true)]
async fn vpn_departure_work_per_poll_does_not_grow_with_the_table() {
    for (kind, bound) in [
        (Kind::Grouped, QUIET_PAGE),
        (Kind::OwnPolicy, QUIET_PAGE / 8),
        (Kind::AddPath, QUIET_PAGE / 8),
    ] {
        for clients in [8, 32] {
            let small = peaks(kind, clients, 8_192);
            let large = peaks(kind, clients, 16_384);
            println!("{kind:?}, {clients} clients: steps and client rows {small:?}, {large:?}");
            assert_eq!(small, large);
            assert!(large[0] <= 8_192 && large[1] <= bound);
        }
    }
}

/// The bucket pages take each path once, with the other paths of its prefix,
/// from a table with holes, whatever path IDs the source sent.
#[test]
fn vpn_pages_take_every_path_with_its_siblings() {
    for (ids, rows) in [
        (vec![0], 0),
        (vec![0], 20_000),
        (vec![7], 20_000),
        (vec![0, 4, 7], 6_000),
    ] {
        let mut rib = AdjRibIn::new(peer_v4(SOURCE));
        let mut paths: BTreeMap<_, HashSet<_>> = BTreeMap::new();
        for row in 0..rows {
            // Some prefixes have only path zero, some only other paths.
            for &id in ids
                .iter()
                .filter(|&&id| ids.len() == 1 || row % 3 != id % 3)
            {
                let mut route = vpn(SOURCE, row, 100);
                route.path_id = id;
                let key = route.key();
                rib.insert_vpn(route);
                if row % 5 == 0 {
                    assert!(rib.withdraw_vpn(&key));
                } else {
                    let prefix = format!("{:?}", key.nlri_key);
                    assert!(paths.entry(prefix).or_default().insert(key));
                }
            }
        }
        let (mut next, mut turns) = ((0, 0), 0);
        loop {
            let mut visited = 0;
            let page = rib.take_vpn_departure_page(&mut next, 512, 64, || visited += 1);
            assert!(visited <= 512, "{visited} buckets in one page");
            let Some(page) = page else {
                break;
            };
            turns += 1;
            assert!(
                page.len() < 64 + ids.len(),
                "{} keys in one page",
                page.len()
            );
            let mut left = page.len();
            for prefix in page.iter().map(|key| format!("{:?}", key.nlri_key)) {
                if let Some(whole) = paths.remove(&prefix) {
                    left -= whole.len();
                    assert!(whole.is_subset(&page), "{prefix} spans two pages");
                }
            }
            assert_eq!(left, 0, "a path left twice");
        }
        assert!(turns > 0 && paths.is_empty() && rib.vpn_len() == 0);
        while rib.vpn_slot_count() != 0 {
            let before = rib.vpn_slot_count();
            rib.free_departure_slots(true, 512, || ());
            assert_eq!(before - rib.vpn_slot_count(), before.min(512));
        }
    }
}

/// An UPDATE for a key whose page is still to come. The departed route is
/// the stored best and would win, but every kind of client must follow the
/// sources that are left, at once and at the end.
#[tokio::test(start_paused = true)]
async fn vpn_input_between_two_pages_never_loses_to_a_departed_route() {
    const KINDS: [Kind; 4] = [Kind::Grouped, Kind::Grouped, Kind::AddPath, Kind::Vantage];
    let rows = 40;
    let other = peer_v4(OTHER);
    for withdrawn in [false, true] {
        let (_tx, mut manager, mut receivers) = setup(&KINDS);
        manager.retention_page_rows = 4;
        feed(&mut manager, SOURCE, rows, 200);
        if withdrawn {
            feed(&mut manager, OTHER, rows, 100);
        }
        let mut wires = vec![Wire::new(); KINDS.len()];
        read_all(&mut receivers, &mut wires);
        manager.handle_update(down(SOURCE));
        manager.poll_source_departure_turn();
        manager.poll_source_departure_turn();
        let first = |best: Option<PeerId>| {
            let row = (0..rows).find(|&row| {
                let key = vpn(SOURCE, row, 200).key().nlri_key;
                manager.loc_rib.get_vpn(&key).map(|route| route.peer) == best
            });
            (row.expect("a page is out and one is to come"), best)
        };
        let to_come = first(Some(peer_v4(SOURCE)));
        let out = first(withdrawn.then_some(other));
        for (row, before) in [to_come, out] {
            let route = vpn(OTHER, row, 100);
            let key = route.key();
            let best = |manager: &RibManager| {
                (manager.loc_rib.get_vpn(&key.nlri_key)).map(|best| best.peer)
            };
            assert_eq!(best(&manager), before);
            manager.handle_update(if withdrawn {
                update(OTHER, vec![], vec![key.clone()])
            } else {
                update(OTHER, vec![route], vec![])
            });
            assert!(manager.source_departure.is_some());
            let left = (!withdrawn).then_some(other);
            assert_eq!(best(&manager), left, "row {row}");
            read_all(&mut receivers, &mut wires);
            let prefix = format!("{:?}", key.nlri_key);
            for (wire, kind) in wires.iter().zip(KINDS) {
                let has: Vec<_> = (wire.iter())
                    .filter(|(path, _)| path.contains(&prefix))
                    .map(|(_, &peer)| peer)
                    .collect();
                assert_eq!(has, Vec::from_iter(left), "{kind:?} row {row}");
            }
        }
        drain_source_departure(&mut manager);
        read_all(&mut receivers, &mut wires);
        let expected = if withdrawn { rows as usize - 2 } else { 2 };
        for (wire, kind) in wires.iter().zip(KINDS) {
            assert_eq!(wire.len(), expected, "{kind:?}");
            assert!(wire.values().all(|&peer| peer == other), "{kind:?}");
        }
        assert_paced_fallbacks(&manager.metrics, &[]);
    }
}

/// A neighbor with unicast, VPN and EVPN routes leaves in one job.
#[tokio::test(start_paused = true)]
async fn vpn_and_evpn_routes_follow_the_unicast_routes_in_one_job() {
    let (_tx, mut manager, mut receivers) = setup(&[Kind::Grouped]);
    seed(&mut manager, Shape::Grouped, ROWS + 1);
    feed(&mut manager, SOURCE, 5_000, 200);
    let mut evpn = test_session_routes_received(peer_v4(SOURCE), 0, vec![]);
    if let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut evpn {
        let mac = |row: u16| {
            let [a, b] = row.to_be_bytes();
            make_evpn_macip(SOURCE, [2, 0, 0, 0, a, b], None, false)
        };
        *evpn_announced = (0..600).map(mac).collect();
    }
    manager.handle_update(evpn);
    drain_route_chunks(&mut manager);
    let mut wire = Wire::new();
    read(&mut receivers[0], &mut wire);
    assert_eq!(wire.len(), 5_000);
    manager.handle_update(down(SOURCE));
    let mut order = Vec::new();
    while let Some(work) = &manager.source_departure {
        for family in [V4, V6, (Afi::L2Vpn, Safi::Evpn)] {
            assert!(work.holds_family(family));
        }
        let gone = [
            manager.loc_rib.is_empty(),
            manager.loc_rib.vpn_len() == 0,
            manager.loc_rib.evpn_len() == 0,
        ];
        if order.last() != Some(&gone) {
            order.push(gone);
        }
        manager.poll_source_departure_turn();
    }
    let expected = [
        [false, false, false],
        [true, false, false],
        [true, true, false],
        [true, true, true],
    ];
    assert_eq!(order, expected);
    read(&mut receivers[0], &mut wire);
    assert!(wire.is_empty());
    assert_paced_fallbacks(&manager.metrics, &[]);
}

/// An Add-Path client that was refused every path gets no withdrawal, and its
/// refusals of each path ID end with the pages.
#[tokio::test(start_paused = true)]
async fn vpn_departure_ends_the_refusals_of_every_path_with_their_page() {
    let (_tx, mut manager, mut receivers) = setup(&[Kind::Grouped]);
    let refused = peer_v4(Ipv4Addr::new(10, 1, 0, 9));
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: refused,
        session_id: 1,
        encoder: ReusableExactExportEncoder::with_limits(1, 1, 5_000, 4_096),
    });
    receivers.push(vpn_join(&mut manager, 8, Kind::AddPath));
    let rows = 2_000;
    feed(&mut manager, SOURCE, rows, 200);
    feed(&mut manager, OTHER, 100, 100);
    let marks = |manager: &RibManager| manager.peer_unexportable[&refused].len();
    // Two path IDs for the prefixes that both sources have.
    assert_eq!(marks(&manager), rows as usize + 100);
    manager.handle_update(down(SOURCE));
    let mut last = marks(&manager);
    let mut turns = 0;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        let left = marks(&manager);
        assert!(last - left <= 2 * 256, "{last} -> {left}");
        assert!(left >= manager.loc_rib.vpn_len());
        turns += usize::from(left < last);
        last = left;
    }
    assert!(turns > 4);
    // One path is left of each prefix that both sources had.
    assert_eq!(last, 100);
    for key in &manager.peer_unexportable[&refused] {
        let crate::update::ExactExportKey::Vpn(key) = key else {
            unreachable!()
        };
        assert!(manager.loc_rib.get_vpn(&key.nlri_key).is_some());
    }
    let mut wire = Wire::new();
    assert_eq!(read(&mut receivers[1], &mut wire), 0);
    assert_paced_fallbacks(&manager.metrics, &[]);
}

/// The restart timer ends. Pages take the table only if all of it goes, so
/// not if one route is fresh or in a family that the restart did not keep.
#[tokio::test(start_paused = true)]
async fn vpn_routes_that_all_expire_leave_in_pages() {
    for (families, fresh) in [
        (vec![V4, V6], false),
        (vec![V4, V6], true),
        (vec![V4], false),
    ] {
        let (_tx, mut manager, mut receivers) = setup(&[Kind::Grouped]);
        let rows = 3_000;
        feed(&mut manager, SOURCE, rows, 200);
        let mut end = restart(SOURCE, 0, 2, 60);
        let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end else {
            unreachable!()
        };
        gr_families.clone_from(&families);
        manager.handle_update(end);
        let mut extra = vpn(SOURCE, rows, 200);
        if families.len() == 1 {
            extra.nlri.prefix = VpnPrefix::v6("2001:db8::".parse().unwrap(), 64).unwrap();
        }
        let whole = families.len() == 2 && !fresh;
        if !whole {
            let rib = manager.ribs.get_mut(&peer_v4(SOURCE)).unwrap();
            assert!(!rib.insert_vpn(extra));
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        manager.sweep_gr_stale(peer_v4(SOURCE));
        assert_eq!(manager.source_departure.is_some(), whole);
        drain_source_departure(&mut manager);
        assert_eq!(manager.loc_rib.vpn_len(), 0);
        let mut wire = Wire::new();
        read(&mut receivers[0], &mut wire);
        assert!(wire.is_empty());
    }
}

/// A group member that was refused every route gets no withdrawal, and one
/// page looks up at most `QUIET_PAGE` refusals, also if an UPDATE between two
/// pages raises the highest refused path ID.
#[tokio::test(start_paused = true)]
async fn vpn_departure_refusal_lookups_follow_the_highest_path_id() {
    let (_tx, mut manager, mut receivers) = setup(&[Kind::Grouped]);
    let refused = peer_v4(Ipv4Addr::new(10, 1, 0, 9));
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: refused,
        session_id: 1,
        encoder: ReusableExactExportEncoder::with_limits(1, 1, 5_000, 4_096),
    });
    receivers.push(vpn_join(&mut manager, 8, Kind::Grouped));
    assert!(manager.vpn_grouped_member_of(refused).is_some());
    let rows = 8_000;
    feed(&mut manager, SOURCE, rows, 200);
    let marks = |manager: &RibManager| {
        manager
            .peer_unexportable
            .get(&refused)
            .map_or(0, HashSet::len)
    };
    assert_eq!(marks(&manager), rows as usize);
    manager.handle_update(down(SOURCE));
    manager.poll_source_departure_turn();
    // What an UPDATE that leaves path ID 255 refused does.
    manager.refused_labeled_path_id_max = 255;
    let mut last = marks(&manager);
    let mut most = 0;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        let left = marks(&manager);
        most = most.max((last - left) * 256);
        last = left;
    }
    assert_eq!(last, 0);
    let mut wire = Wire::new();
    assert_eq!(
        read(&mut receivers[1], &mut wire),
        0,
        "a withdrawal of a refused route"
    );
    assert!(most <= QUIET_PAGE, "one page looked up {most} refusals");
}

/// Too many refused path IDs of VPN routes keep the pages from looking up
/// refusals. Each large client is then read after the last page.
#[tokio::test(start_paused = true)]
async fn vpn_departure_reads_whole_refusal_sets_above_the_path_id_limit() {
    for (path_id_max, over) in [(4_095, false), (4_096, true)] {
        let (_tx, mut manager, _receivers) = setup(&[Kind::Grouped]);
        let refused = peer_v4(Ipv4Addr::new(10, 1, 0, 9));
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: refused,
            session_id: 1,
            encoder: ReusableExactExportEncoder::with_limits(1, 1, 5_000, 4_096),
        });
        let _receiver = vpn_join(&mut manager, 8, Kind::Grouped);
        feed(&mut manager, SOURCE, 2_000, 200);
        assert_eq!(manager.peer_unexportable[&refused].len(), 2_000);
        manager.refused_labeled_path_id_max = path_id_max;
        manager.handle_update(down(SOURCE));
        let work = manager.source_departure.as_ref().unwrap();
        assert_eq!(work.refusals.looked_up.is_empty(), over);
        drain_source_departure(&mut manager);
        assert!(manager.peer_unexportable.is_empty());
        let fallback = [("source_departure", "ineligible_shape", 1.0)];
        assert_paced_fallbacks(&manager.metrics, if over { &fallback } else { &[] });
    }
}

/// All paths of a prefix leave in one page, which looks the prefix up once and
/// not once for each path.
#[tokio::test(start_paused = true)]
async fn vpn_departure_looks_up_a_prefix_with_many_paths_once() {
    let (_tx, mut manager, mut receivers) = setup(&[Kind::Grouped]);
    let refused = peer_v4(Ipv4Addr::new(10, 1, 0, 9));
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: refused,
        session_id: 1,
        encoder: ReusableExactExportEncoder::with_limits(1, 1, 5_000, 4_096),
    });
    receivers.push(vpn_join(&mut manager, 8, Kind::AllPaths));
    feed(&mut manager, SOURCE, 2_000, 200);
    let paths = (1..=1_000).map(|path_id| {
        let mut route = vpn(SOURCE, 5_000, 200);
        route.path_id = path_id;
        route
    });
    manager.handle_update(update(SOURCE, paths.collect(), vec![]));
    assert_eq!(manager.peer_unexportable[&refused].len(), 3_000);
    assert_eq!(manager.refused_labeled_path_id_max, 1_000);
    let reads = count_refusal_reads(&mut manager);
    manager.handle_update(down(SOURCE));
    let mut most = 0;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        most = most.max(reads.swap(0, Ordering::Relaxed));
    }
    assert!(most <= QUIET_PAGE + 1_024, "one page read {most} refusals");
    assert!(manager.peer_unexportable.is_empty());
    let mut wire = Wire::new();
    assert_eq!(read(&mut receivers[1], &mut wire), 0);
    assert_paced_fallbacks(&manager.metrics, &[]);
}

/// An UPDATE between two pages can raise the highest refused path ID so far
/// that a page cannot look up even one prefix. The large clients are then read
/// after the last page.
#[tokio::test(start_paused = true)]
async fn vpn_departure_stops_lookups_that_a_later_path_id_makes_too_dear() {
    for (path_id, over) in [(1_000, false), (70_000, true)] {
        let (_tx, mut manager, _receivers) = setup(&[Kind::Grouped]);
        let refused = peer_v4(Ipv4Addr::new(10, 1, 0, 9));
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: refused,
            session_id: 1,
            encoder: ReusableExactExportEncoder::with_limits(1, 1, 5_000, 4_096),
        });
        let _receiver = vpn_join(&mut manager, 8, Kind::Grouped);
        feed(&mut manager, SOURCE, 2_000, 200);
        feed(&mut manager, OTHER, 1, 100);
        let reads = count_refusal_reads(&mut manager);
        manager.handle_update(down(SOURCE));
        assert_eq!(
            (manager.source_departure.as_ref().unwrap().refusals)
                .looked_up
                .len(),
            1
        );
        let mut late = vpn(OTHER, 0, 100).key();
        late.path_id = path_id;
        let late = crate::update::ExactExportKey::Vpn(late);
        manager.set_exact_export_rejection(refused, late, true);
        while manager.source_departure.is_some() {
            manager.poll_source_departure_turn();
            let turn = reads.swap(0, Ordering::Relaxed);
            assert!(turn <= QUIET_PAGE + 1_024, "one page read {turn} refusals");
        }
        // The prefix that the other source still has.
        assert_eq!(manager.peer_unexportable[&refused].len(), 2);
        let fallback = [("source_departure", "ineligible_shape", 1.0)];
        assert_paced_fallbacks(&manager.metrics, if over { &fallback } else { &[] });
    }
}

/// The first VPN page width follows grouped VPN receivers, not the narrow
/// EVPN width of an ungrouped VPN receiver.
#[test]
fn vpn_departure_page_width_tracks_vpn_group_membership() {
    let first_page = |kind: Kind| {
        let (_tx, mut manager, mut receivers) = setup(&[kind]);
        feed(&mut manager, SOURCE, 1_500, 200);
        let mut wire = Wire::new();
        read(&mut receivers[0], &mut wire);
        assert_eq!(wire.len(), 1_500);
        manager.handle_update(down(SOURCE));
        assert!(manager.source_departure.is_some());
        manager.poll_source_departure_turn();
        read(&mut receivers[0], &mut wire)
    };
    let grouped = first_page(Kind::Grouped);
    assert!(
        grouped > crate::manager::source_departure::WIDE_KEYS_PER_PAGE,
        "grouped VPN page was {grouped}"
    );
    let private = first_page(Kind::AddPath);
    assert!(
        private > 0 && private <= crate::manager::source_departure::WIDE_KEYS_PER_PAGE,
        "private VPN page was {private}"
    );
}

/// A detached VPN departure stops per-page refusal lookups when the highest
/// refused VPN path ID makes each looked-up key cost more than a page allows.
#[test]
fn detached_vpn_departure_bounds_refusal_lookups_by_path_id_limit() {
    for (path_id_max, over) in [(4_095_u32, false), (4_096, true)] {
        let (_tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let refused = peer_v4(Ipv4Addr::new(192, 0, 2, 51));
        let keys: HashSet<_> = (0..=1_024_u32)
            .map(|id| crate::update::ExactExportKey::Unicast(Prefix::V4(prefix(0)), id))
            .collect();
        manager.peer_unexportable.insert(refused, keys);
        manager.refused_labeled_path_id_max = path_id_max;
        let source = peer_v4(SOURCE);
        let mut rib = AdjRibIn::new(source);
        rib.insert_vpn(make_vpn_rib_route(SOURCE, 0, 100, 100));
        manager.start_detached_source_departure(source, rib);
        let work = manager
            .source_departure
            .as_ref()
            .expect("detached VPN departure");
        assert_eq!(
            work.refusals.looked_up.is_empty(),
            over,
            "path_id_max {path_id_max}"
        );
    }
}

/// A queued independent UPDATE passes between two VPN departure pages.
#[test]
fn independent_update_passes_between_vpn_departure_pages() {
    let (tx, mut manager, mut receivers) = setup(&[Kind::Grouped]);
    manager.retention_page_rows = 4;
    feed(&mut manager, SOURCE, 16, 200);
    let mut wire = Wire::new();
    read(&mut receivers[0], &mut wire);
    manager.handle_update(down(SOURCE));
    assert!(manager.source_departure.is_some());
    manager.poll_source_departure_turn();
    read(&mut receivers[0], &mut wire);
    assert!(manager.source_departure.is_some());

    let probe_prefix = prefix(9000);
    tx.try_send(test_routes_received(
        peer_v4(OTHER),
        vec![make_route(probe_prefix, OTHER)],
    ))
    .unwrap();
    let mut passed_between_pages = false;
    for _ in 0..16 {
        if manager.source_departure.is_none() {
            break;
        }
        manager.poll_source_departure_turn();
        drain_route_chunks(&mut manager);
        if manager.loc_rib.get(&Prefix::V4(probe_prefix)).is_some() {
            passed_between_pages =
                manager.source_departure.is_some() && manager.loc_rib.vpn_len() > 0;
            break;
        }
        read(&mut receivers[0], &mut wire);
    }
    assert!(
        passed_between_pages,
        "independent UPDATE did not pass between VPN pages"
    );
}

/// Counts the keys that a departure checks for a route or looks up.
fn count_refusal_reads(manager: &mut RibManager) -> Arc<AtomicUsize> {
    let reads = Arc::new(AtomicUsize::new(0));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let reads = Arc::clone(&reads);
        move |stage| {
            let read = usize::from(stage == "exact_rejection_retirement");
            reads.fetch_add(read, Ordering::Relaxed);
        }
    }));
    reads
}
