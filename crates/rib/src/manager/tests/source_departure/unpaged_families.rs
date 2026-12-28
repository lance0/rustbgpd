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
            // The rule's withdrawal leaves with the first page.
            assert_eq!(wire.len(), left.len() + 1 + VPN_ROWS as usize - 10);
        }
        drain_source_departure(&mut manager);
        read(&mut receiver, &mut wire);
        assert_eq!(wire, left);
        let fallback = [("source_departure", "ineligible_shape", 1.0)];
        assert_paced_fallbacks(&manager.metrics, if over { &fallback } else { &[] });
    }
}

/// 1,024 `FlowSpec` rules can have many clients. They get the withdrawals in
/// the first pages, ahead of those of the VPN routes.
#[tokio::test(start_paused = true)]
async fn flowspec_withdrawals_leave_in_the_first_pages() {
    let (_tx, mut manager, mut receiver) = setup(false);
    manager.handle_update(vpn_rows(SOURCE, 0..1_024));
    manager.handle_update(vpn_rows(SOURCE, 1_024..VPN_ROWS));
    let mut rules = rule(SOURCE);
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut rules
    else {
        unreachable!()
    };
    *flowspec_announced = (0..1_024_u16)
        .map(|row| {
            let [a, b] = row.to_be_bytes();
            let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, a, b, 0), 24);
            let mut route = make_flowspec_route(SOURCE);
            route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V4(prefix),
            )];
            route
        })
        .collect();
    manager.handle_update(rules);
    drain_route_chunks(&mut manager);
    let gone = |receiver: &mut mpsc::Receiver<OutboundRouteUpdate>| {
        let mut rows = [0; 2];
        while let Ok(update) = receiver.try_recv().map(delivered) {
            rows[0] += update.flowspec_withdraw.len();
            rows[1] += update.vpn_withdraw.len();
        }
        rows
    };
    gone(&mut receiver);
    manager.handle_update(down(SOURCE));
    assert_eq!(manager.loc_rib.flowspec_len(), 0);
    let mut total = [0; 2];
    loop {
        let rows = gone(&mut receiver);
        assert!(
            rows[0] <= WIDE_KEYS_PER_PAGE,
            "{} rules in one turn",
            rows[0]
        );
        assert!(rows[1] == 0 || total[0] == 1_024, "VPN routes went first");
        total = [total[0] + rows[0], total[1] + rows[1]];
        if manager.source_departure.is_none() {
            break;
        }
        manager.advance_source_departure();
    }
    assert_eq!(total, [1_024, VPN_ROWS as usize]);
    assert_paced_fallbacks(&manager.metrics, &[]);
}

/// A client that is owed End-of-RIB while the source leaves gets each marker
/// once, behind the last withdrawal of that family.
#[tokio::test(start_paused = true)]
async fn owed_markers_follow_the_last_withdrawal_of_their_family() {
    let (_tx, mut manager, mut receiver) = setup(false);
    let client = peer_v4(Ipv4Addr::new(10, 1, 0, 1));
    manager.handle_update(vpn_rows(SOURCE, 0..1_024));
    manager.handle_update(vpn_rows(SOURCE, 1_024..VPN_ROWS));
    manager.handle_update(targets(SOURCE, 0, 200..210));
    manager.handle_update(rule(SOURCE));
    drain_route_chunks(&mut manager);
    // The VPN marker also waits for the client's RT-Constrain End-of-RIB.
    manager.handle_update(RibUpdate::EndOfRib {
        peer: client,
        session_id: 1,
        afi: RTC.0,
        safi: RTC.1,
    });
    while receiver.try_recv().map(delivered).is_ok() {}
    manager.handle_update(down(SOURCE));
    let families = [V4, (Afi::Ipv4, Safi::FlowSpec)];
    for family in families {
        manager.owe_eor(client, family);
    }
    let (mut ends, mut gone) = (Vec::new(), [0; 2]);
    loop {
        // The retry tick can come between two pages.
        manager.retry_eor_markers(client, true);
        while let Ok(update) = receiver.try_recv().map(delivered) {
            let rows = [update.vpn_withdraw.len(), update.flowspec_withdraw.len()];
            for (index, family) in families.iter().enumerate() {
                gone[index] += rows[index];
                assert!(rows[index] == 0 || !ends.contains(family), "{family:?}");
            }
            ends.extend(update.end_of_rib.iter().copied());
        }
        if manager.source_departure.is_none() {
            break;
        }
        manager.advance_source_departure();
    }
    assert_eq!(gone, [VPN_ROWS as usize, 1]);
    assert_eq!(ends.len(), 2);
    assert!(families.iter().all(|family| ends.contains(family)));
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

/// `FlowSpec` rules share the limit of 1,024 routes with the other families
/// that have no pages.
#[tokio::test(start_paused = true)]
async fn a_rule_counts_toward_the_limit_of_a_small_departure() {
    for (rows, cause) in [(1_023, "small_departure"), (1_024, "ineligible_shape")] {
        let (_tx, mut manager, mut receiver) = setup(false);
        manager.handle_update(targets(SOURCE, 0, 0..rows));
        manager.handle_update(rule(SOURCE));
        drain_route_chunks(&mut manager);
        manager.handle_update(down(SOURCE));
        assert!(manager.source_departure.is_none());
        let mut wire = Wire::new();
        read(&mut receiver, &mut wire);
        assert_eq!(wire, Wire::new());
        let counted = [("source_departure", cause, 1.0)];
        assert_paced_fallbacks(&manager.metrics, &counted);
    }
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

/// An End-of-RIB page holds the swept family's own unicast count, not the
/// other family's. Fresh detached departures hold only nonempty families.
#[test]
fn paged_end_of_rib_holds_only_the_swept_family() {
    let unicast_v4 = (Afi::Ipv4, Safi::Unicast);
    let unicast_v6 = (Afi::Ipv6, Safi::Unicast);
    for (family, expected, other) in [
        (unicast_v4, 2usize, unicast_v6),
        (unicast_v6, 5usize, unicast_v4),
    ] {
        let (_tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let source = peer_v4(SOURCE);
        register_test_peer(&mut manager, source, 0);
        let v4_routes: Vec<Route> = (0..2).map(|i| make_route(prefix(i), SOURCE)).collect();
        let v6_routes: Vec<Route> = (0..5u32)
            .map(|i| {
                let address = Ipv6Addr::from((0x2001_0db8_u128 << 96) + (0x100 + u128::from(i)));
                let prefix = Ipv6Prefix::new(address, 128);
                let mut route = crate::test_support::make_v6_route(prefix, Ipv6Addr::from(1u128));
                crate::test_support::set_peer(&mut route, source);
                route
            })
            .collect();
        manager.handle_update(test_routes_received(source, v4_routes));
        drain_route_chunks(&mut manager);
        manager.handle_update(test_routes_received(source, v6_routes));
        drain_route_chunks(&mut manager);
        assert_eq!(manager.ribs[&source].unicast_lens(), [2, 5]);

        manager.start_paged_end_of_rib(
            source,
            crate::manager::graceful_restart::EndOfRibSweep {
                family,
                gr: true,
                llgr: false,
                expiry: false,
            },
        );
        let work = manager
            .source_departure
            .as_ref()
            .expect("paged end-of-rib departure");
        assert_eq!(work.family_keys(family), expected);
        assert!(!work.holds_family(other));
    }
}
