//! `FlowSpec`, labeled and RT-Constrain routes have no pages. A source with
//! few of them removes them in the first turn of its departure.

use super::super::timer_cutoffs::restart;
use super::*;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const VPN_ROWS: u32 = 3_000;

/// VPN routes with target 100.
fn vpn_rows(source: Ipv4Addr, rows: std::ops::Range<u32>) -> RibUpdate {
    RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: rows
            .map(|index| {
                let mut route = make_vpn_rib_route(source, 0, 100, 100);
                let [_, a, b, c] = index.to_be_bytes();
                route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::new(10 + a, b, c, 0), 24).unwrap();
                route.attributes = AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::LocalPref(100),
                    PathAttribute::ExtendedCommunities(vec![rt(100)]),
                ]);
                route
            })
            .collect(),
        withdrawn: vec![],
    }
}

fn targets(source: Ipv4Addr, session_id: u64, rows: std::ops::Range<u16>) -> RibUpdate {
    RibUpdate::RtcRoutesReceived {
        peer: peer_v4(source),
        session_id,
        announced: rows
            .map(|row| make_rtc_rib_route(source, row, 100))
            .collect(),
        withdrawn: vec![],
    }
}

fn labeled(source: Ipv4Addr, rows: u8) -> RibUpdate {
    RibUpdate::LabeledRoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: (0..rows)
            .map(|row| make_labeled_rib_route(source, row, 100, 100))
            .collect(),
        withdrawn: vec![],
    }
}

fn rule(source: Ipv4Addr) -> RibUpdate {
    let mut update = test_routes_received(peer_v4(source), vec![]);
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut update
    else {
        unreachable!()
    };
    flowspec_announced.push(make_flowspec_route(source));
    update
}

type Wire = BTreeMap<String, PeerId>;

/// Apply what the client got but the local default target, and return the
/// number of VPN rows.
fn read(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Wire) -> usize {
    let mut rows = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        rows += update.vpn_withdraw.len() + update.vpn_announce.len();
        let gone = (update.vpn_withdraw.iter().map(|key| format!("{key:?}")))
            .chain(update.rtc_withdraw.iter().map(|key| format!("{key:?}")))
            .chain((update.labeled_withdraw.iter()).map(|key| format!("{key:?}")))
            .chain((update.flowspec_withdraw.iter()).map(|key| format!("{key:?}")));
        for key in gone {
            assert!(wire.remove(&key).is_some(), "{key} was not there");
        }
        wire.extend(
            (update
                .vpn_announce
                .iter()
                .map(|r| (format!("{:?}", r.key()), r.peer)))
            .chain((update.rtc_announce.iter()).map(|r| (format!("{:?}", r.key()), r.peer)))
            .chain((update.labeled_announce.iter()).map(|r| (format!("{:?}", r.key()), r.peer)))
            .chain(
                (update.flowspec_announce.iter())
                    .map(|r| (format!("{:?}", r.selection_key()), r.peer)),
            ),
        );
    }
    wire.retain(|_, peer| *peer != LOCAL_PEER);
    rows
}

/// Two sources and one client that asks for target 100. It can be refused
/// every route.
fn setup(
    refused: bool,
) -> (
    mpsc::Sender<RibUpdate>,
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (tx, rx) = mpsc::channel(16);
    let id = Some(Ipv4Addr::new(10, 255, 0, 1));
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, id, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    for source in [SOURCE, OTHER] {
        register_test_peer(&mut manager, peer_v4(source), 0);
    }
    let client = Ipv4Addr::new(10, 1, 0, 1);
    if refused {
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: peer_v4(client),
            session_id: 1,
            encoder: ReusableExactExportEncoder::with_limits(1, 1, 5_000, 4_096),
        });
    }
    let (out, receiver) = mpsc::channel(4_096);
    let mut up = test_peer_up(peer_v4(client), 1, out);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![
        V4,
        RTC,
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv4, Safi::FlowSpec),
    ];
    manager.handle_update(up);
    manager.handle_update(targets(client, 1, 100..101));
    (tx, manager, receiver)
}

/// 1,024 routes of these families leave in the first turn, and the client
/// keeps its own RT-Constrain filter. One more keeps the whole departure in
/// one turn.
#[tokio::test(start_paused = true)]
async fn few_routes_without_pages_leave_in_the_first_turn() {
    for over in [false, true] {
        let (_tx, mut manager, mut receiver) = setup(false);
        manager.handle_update(vpn_rows(OTHER, 0..10));
        manager.handle_update(targets(OTHER, 0, 99..102));
        manager.handle_update(labeled(OTHER, 1));
        let mut wire = Wire::new();
        read(&mut receiver, &mut wire);
        let left = wire.clone();
        // The client has the best route for target 100 itself.
        assert_eq!(left.len(), 10 + 2 + 1);

        for start in (10..VPN_ROWS).step_by(ROUTES_RECEIVED_CHUNK_SIZE) {
            let end = VPN_ROWS.min(start + 1_024);
            manager.handle_update(vpn_rows(SOURCE, start..end));
        }
        manager.handle_update(rule(SOURCE));
        drain_route_chunks(&mut manager);
        assert_eq!(manager.loc_rib.flowspec_len(), 1);
        manager.handle_update(labeled(SOURCE, 23));
        // 1,000 targets, of which the other source has three.
        manager.handle_update(targets(SOURCE, 0, 0..1_000 + u16::from(over)));
        read(&mut receiver, &mut wire);
        assert!(wire.len() > left.len() + VPN_ROWS as usize - 10);

        manager.handle_update(down(SOURCE));
        assert_eq!(manager.source_departure.is_some(), !over);
        assert_eq!(manager.loc_rib.flowspec_len(), 0);
        assert_eq!(manager.loc_rib.labeled_len(), 1);
        // Three of the other source, one of them also the client's, and the
        // local default.
        assert_eq!(manager.loc_rib.iter_rtc().count(), 4);
        if !over {
            assert_eq!(manager.loc_rib.vpn_len(), VPN_ROWS as usize);
            assert_eq!(
                read(&mut receiver, &mut wire),
                0,
                "VPN rows in the first turn"
            );
            assert_eq!(wire.len(), left.len() + VPN_ROWS as usize - 10);
        }
        drain_source_departure(&mut manager);
        read(&mut receiver, &mut wire);
        assert_eq!(wire, left);
        let fallback = [("source_departure", "ineligible_shape", 1.0)];
        assert_paced_fallbacks(&manager.metrics, if over { &fallback } else { &[] });
    }
}

/// Without a table that needs pages, few routes of these families are a
/// small departure.
#[tokio::test(start_paused = true)]
async fn a_small_departure_with_targets_counts_as_small() {
    let (_tx, mut manager, mut receiver) = setup(false);
    manager.handle_update(vpn_rows(SOURCE, 0..10));
    manager.handle_update(targets(SOURCE, 0, 100..110));
    manager.handle_update(down(SOURCE));
    assert!(manager.source_departure.is_none());
    let mut wire = Wire::new();
    read(&mut receiver, &mut wire);
    assert_eq!(wire, Wire::new());
    assert_paced_fallbacks(
        &manager.metrics,
        &[("source_departure", "small_departure", 1.0)],
    );
}

/// The restart timer ends a table with VPN routes and targets. The pages take
/// it if both families were kept, so that no route stays.
#[tokio::test(start_paused = true)]
async fn vpn_routes_and_targets_that_all_expire_leave_in_pages() {
    for whole in [true, false] {
        let (_tx, mut manager, mut receiver) = setup(false);
        manager.handle_update(vpn_rows(SOURCE, 0..1_024));
        manager.handle_update(vpn_rows(SOURCE, 1_024..VPN_ROWS));
        manager.handle_update(targets(SOURCE, 0, 100..110));
        let mut end = restart(SOURCE, 0, 2, 60);
        let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end else {
            unreachable!()
        };
        *gr_families = vec![V4, RTC];
        manager.handle_update(end);
        if !whole {
            let rib = manager.ribs.get_mut(&peer_v4(SOURCE)).unwrap();
            rib.insert_rtc(make_rtc_rib_route(SOURCE, 500, 100));
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        manager.sweep_gr_stale(peer_v4(SOURCE));
        assert_eq!(manager.source_departure.is_some(), whole);
        drain_source_departure(&mut manager);
        assert_eq!(manager.loc_rib.vpn_len(), 0);
        let mut wire = Wire::new();
        read(&mut receiver, &mut wire);
        assert_eq!(wire, Wire::new());
    }
}

/// No page looks up the refusals of the first turn's routes, so a client with
/// many refusals is read as a whole after the last page.
#[tokio::test(start_paused = true)]
async fn refusals_of_routes_without_pages_end_with_the_departure() {
    let (_tx, mut manager, mut receiver) = setup(true);
    let client = peer_v4(Ipv4Addr::new(10, 1, 0, 1));
    manager.handle_update(vpn_rows(SOURCE, 0..1_024));
    manager.handle_update(vpn_rows(SOURCE, 1_024..VPN_ROWS));
    manager.handle_update(targets(SOURCE, 0, 200..210));
    manager.handle_update(labeled(SOURCE, 10));
    manager.handle_update(labeled(OTHER, 1));
    manager.handle_update(rule(SOURCE));
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.flowspec_len(), 1);
    let refused = |manager: &RibManager, key: &ExactExportKey| {
        (manager.peer_unexportable.get(&client)).is_some_and(|keys| keys.contains(key))
    };
    let keys = [0, 1]
        .map(|row| ExactExportKey::Labeled(make_labeled_rib_route(SOURCE, row, 100, 100).key()));
    let target = ExactExportKey::Rtc(make_rtc_rib_route(SOURCE, 200, 100).key());
    assert!(manager.peer_unexportable[&client].len() > VPN_ROWS as usize + 20);
    assert!(refused(&manager, &keys[1]) && refused(&manager, &target));
    manager.handle_update(down(SOURCE));
    assert!(manager.source_departure.is_some());
    drain_source_departure(&mut manager);
    // The other source still has one of the labeled routes.
    assert!(refused(&manager, &keys[0]));
    assert!(!refused(&manager, &keys[1]) && !refused(&manager, &target));
    assert!(manager.peer_unexportable[&client].len() <= 2);
    let mut wire = Wire::new();
    read(&mut receiver, &mut wire);
    assert_eq!(wire, Wire::new());
    assert_paced_fallbacks(
        &manager.metrics,
        &[("source_departure", "ineligible_shape", 1.0)],
    );
}
