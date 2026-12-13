//! Count the reason for each large source handed back to synchronous input
//! selection, including families with winners outside the unicast index.
use super::super::outbound_prefix_limits::{apply, limit_config, prepare};
use super::*;
use crate::update::ExactExportKey;

fn non_unicast_wire(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
) -> (Vec<ExactExportKey>, Vec<ExactExportKey>) {
    let mut announcements = Vec::new();
    let mut withdrawals = Vec::new();
    while let Ok(update) = receiver.try_recv().map(delivered) {
        assert!(update.announce.is_empty() && update.unicast_withdrawals().next().is_none());
        announcements.extend(
            update
                .flowspec_announce
                .iter()
                .map(|r| ExactExportKey::FlowSpec(r.selection_key())),
        );
        announcements.extend(
            update
                .evpn_announce
                .iter()
                .map(|r| ExactExportKey::Evpn(r.key())),
        );
        announcements.extend(
            update
                .vpn_announce
                .iter()
                .map(|r| ExactExportKey::Vpn(r.key())),
        );
        withdrawals.extend(
            update
                .flowspec_withdraw
                .into_iter()
                .map(ExactExportKey::FlowSpec),
        );
        withdrawals.extend(update.evpn_withdraw.into_iter().map(ExactExportKey::Evpn));
        withdrawals.extend(update.vpn_withdraw.into_iter().map(ExactExportKey::Vpn));
    }
    (announcements, withdrawals)
}

#[tokio::test]
async fn synchronous_source_departure_counts_work_once_at_the_receiver_key_boundary() {
    for (rows, deleted, expected) in [
        (0, false, None),
        (256, false, Some("small_departure")),
        (257, false, None),
        (257, true, Some("ineligible_shape")),
    ] {
        let (tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut receiver = join(&mut manager, 0, Shape::Grouped);
        register_deferred_test_peer(&mut manager, &tx, peer_v4(SOURCE), 0);
        seed(&mut manager, Shape::Grouped, rows);
        assert_initial(&mut receiver, Shape::Grouped, rows);
        assert_eq!(manager.outbound_peers.len(), 1, "one registered receiver");

        if deleted {
            manager.handle_update(RibUpdate::PeerDeleted {
                peer: peer_v4(SOURCE),
                label: None,
                keep_series: false,
            });
        } else {
            manager.handle_update(down(SOURCE));
        }
        assert_eq!(manager.source_departure.is_some(), rows == 257 && !deleted);
        while manager.source_departure.is_some() {
            manager.poll_source_departure_turn();
        }
        let mut missing = expected_rows(rows);
        while let Ok(update) = receiver.try_recv().map(delivered) {
            for &(prefix, id) in update.unicast_withdrawals() {
                assert_eq!(id, 0);
                assert!(missing.remove(&prefix), "unexpected withdrawal of {prefix}");
            }
        }
        assert!(missing.is_empty());
        // A repeated teardown has no second source table to retire.
        manager.handle_update(down(SOURCE));
        if let Some(cause) = expected {
            assert_paced_fallbacks(&manager.metrics, &[("source_departure", cause, 1.0)]);
        } else {
            assert_paced_fallbacks(&manager.metrics, &[]);
        }
    }
}

fn large_source() -> RibManager {
    let (_, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    seed(&mut manager, Shape::Grouped, ROWS + 1);
    assert_eq!(manager.loc_rib.len(), usize::try_from(ROWS + 1).unwrap());
    manager
}

fn paged(manager: &mut RibManager) {
    manager.handle_update(down(SOURCE));
    assert!(
        manager.source_departure.is_some(),
        "the departure must be paced"
    );
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
    }
    assert!(manager.loc_rib.get(&Prefix::V4(prefix(0))).is_none());
    assert_paced_fallbacks(&manager.metrics, &[]);
}

fn synchronous(manager: &mut RibManager, cause: &str) {
    manager.handle_update(down(SOURCE));
    // An ineligible source can still use the existing receiver-delivery
    // cursor. Its input selection and retirement have already run in full.
    assert!(manager.loc_rib.get(&Prefix::V4(prefix(0))).is_none());
    assert_paced_fallbacks(&manager.metrics, &[("source_departure", cause, 1.0)]);
}

#[tokio::test(start_paused = true)]
async fn source_departure_counts_selection_hold() {
    let mut held = large_source().with_selection_deferral(crate::SelectionDeferralConfig {
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(OTHER).into(),
            families: ipv4_sendable(),
        }],
        timeout: Duration::from_secs(30),
    });
    synchronous(&mut held, "selection_release");
}

#[tokio::test(start_paused = true)]
async fn source_departure_counts_outbound_prefix_limit() {
    let mut limited = large_source();
    prepare(
        &mut limited,
        1,
        limit_config(&[(peer_v4(OTHER), Some(3), None)], &[]),
    )
    .unwrap();
    apply(&mut limited, 1, true).unwrap();
    paged(&mut limited);
}

#[tokio::test(start_paused = true)]
async fn source_departure_counts_flowspec_validation() {
    let mut validation = large_source().with_flowspec_validation(65_000);
    paged(&mut validation);
}

#[tokio::test(start_paused = true)]
async fn source_departure_counts_defined_conditional_advertisement() {
    let mut conditional =
        large_source().with_conditional_advertisements(crate::ConditionalAdvertisementSet {
            definitions: vec![super::super::conditional_advertisement::absent_if(
                Duration::from_secs(1),
            )],
            attachments: BTreeMap::new(),
        });
    paged(&mut conditional);
}

#[tokio::test(start_paused = true)]
async fn source_departure_counts_the_occupied_slot_without_replacing_its_owner() {
    let mut manager = large_source();
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        (0..=ROWS)
            .map(|row| make_route(prefix(10000 + row), OTHER))
            .collect(),
    ));
    drain_route_chunks(&mut manager);
    manager.handle_update(down(OTHER));
    assert_eq!(
        manager.source_departure.as_ref().unwrap().source,
        peer_v4(OTHER)
    );
    // The production FIFO normally fences this dispatch. Exercise the
    // defensive slot check directly while the other source owns its cursor.
    synchronous(&mut manager, "slot_busy");
    assert_eq!(
        manager.source_departure.as_ref().unwrap().source,
        peer_v4(OTHER)
    );
}

fn check_mixed_source(
    families: Vec<(Afi, Safi)>,
    update: RibUpdate,
    expected: ExactExportKey,
    winner: impl Fn(&RibManager) -> Option<PeerId>,
) {
    let mut manager = large_source();
    let (sender, mut receiver) = mpsc::channel(16);
    let mut up = test_peer_up(peer_v4(OTHER), 1, sender);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = families;
    manager.handle_update(up);
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    assert_eq!(winner(&manager), Some(peer_v4(SOURCE)));
    assert_eq!(
        non_unicast_wire(&mut receiver),
        (vec![expected.clone()], vec![])
    );
    manager.handle_update(down(SOURCE));
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
    }
    assert_eq!(winner(&manager), None, "stale winner for {expected:?}");
    assert_paced_fallbacks(
        &manager.metrics,
        &[("source_departure", "ineligible_shape", 1.0)],
    );
    assert_eq!(non_unicast_wire(&mut receiver), (vec![], vec![expected]));
}

#[tokio::test(start_paused = true)]
async fn source_departure_with_flowspec_removes_the_selected_rule() {
    let route = make_flowspec_route(SOURCE);
    let key = route.selection_key();
    let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived {
        flowspec_announced, ..
    } = &mut update
    else {
        unreachable!()
    };
    flowspec_announced.push(route);
    check_mixed_source(
        ipv4_flowspec_sendable(),
        update,
        ExactExportKey::FlowSpec(key.clone()),
        |m| m.loc_rib.get_flowspec(&key).map(|r| r.peer),
    );
}

#[tokio::test(start_paused = true)]
async fn source_departure_with_evpn_removes_the_selected_imet() {
    let route = make_evpn_imet(SOURCE, 7);
    let key = route.key();
    let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
    let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update else {
        unreachable!()
    };
    evpn_announced.push(route);
    check_mixed_source(evpn_sendable(), update, ExactExportKey::Evpn(key), |m| {
        m.loc_rib.get_evpn(&key).map(|r| r.peer)
    });
}

#[tokio::test(start_paused = true)]
async fn source_departure_with_vpn_removes_the_selected_vpn_nlri() {
    let route = make_vpn_rib_route(SOURCE, 31, 100, 100);
    let key = route.nlri.key();
    let expected = ExactExportKey::Vpn(route.key());
    let update = RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: peer_v4(SOURCE),
        announced: vec![route],
        withdrawn: vec![],
    };
    check_mixed_source(vpn_sendable(), update, expected, |m| {
        m.loc_rib.get_vpn(&key).map(|r| r.peer)
    });
}

#[derive(Clone, Copy, Debug)]
enum Setting {
    Control,
    Limit,
    Conditional,
    NonUnicast,
    FlowSpecValidation,
}

fn alternate(manager: &mut RibManager, rows: u32) {
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        (0..rows)
            .map(|index| make_route(prefix(index), OTHER))
            .collect(),
    ));
    drain_route_chunks(manager);
}

fn apply_setting(manager: RibManager, setting: Setting) -> RibManager {
    match setting {
        Setting::Control | Setting::NonUnicast => manager,
        Setting::Limit => {
            let mut manager = manager;
            let client = peer_v4(Ipv4Addr::from(0xc000_0202));
            prepare(
                &mut manager,
                1,
                limit_config(&[(client, Some(3), None)], &[]),
            )
            .unwrap();
            apply(&mut manager, 1, true).unwrap();
            manager
        }
        Setting::Conditional => {
            manager.with_conditional_advertisements(crate::ConditionalAdvertisementSet {
                definitions: vec![super::super::conditional_advertisement::absent_if(
                    Duration::from_secs(1),
                )],
                attachments: BTreeMap::new(),
            })
        }
        Setting::FlowSpecValidation => manager.with_flowspec_validation(65_000),
    }
}

fn one_case(rows: u32, setting: Setting) -> (usize, BTreeSet<Prefix>, BTreeSet<Prefix>) {
    let (_, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let mut client = join(&mut manager, 0, Shape::Grouped);
    seed(&mut manager, Shape::Grouped, rows);
    alternate(&mut manager, rows);
    if matches!(setting, Setting::NonUnicast) {
        let mut update = test_routes_received(peer_v4(SOURCE), vec![]);
        if let RibUpdate::RoutesReceived {
            flowspec_announced, ..
        } = &mut update
        {
            flowspec_announced.push(make_flowspec_route(SOURCE));
        }
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
    }
    let mut manager = apply_setting(manager, setting);
    let mut table = BTreeMap::new();
    while let Ok(update) = client.try_recv().map(delivered) {
        for row in update.announce.iter() {
            table.insert(row.prefix, row.peer);
        }
        for (prefix, _) in update.unicast_withdrawals() {
            table.remove(prefix);
        }
    }
    let before = table.keys().copied().collect();
    super::reset_selection_work();
    manager.handle_update(down(SOURCE));
    let mut most = super::max_selection_work();
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        most = most.max(super::max_selection_work());
        while let Ok(update) = client.try_recv().map(delivered) {
            for row in update.announce.iter() {
                table.insert(row.prefix, row.peer);
            }
            for (prefix, _) in update.unicast_withdrawals() {
                table.remove(prefix);
            }
        }
    }
    while let Ok(update) = client.try_recv().map(delivered) {
        for row in update.announce.iter() {
            table.insert(row.prefix, row.peer);
        }
        for (prefix, _) in update.unicast_withdrawals() {
            table.remove(prefix);
        }
    }
    assert_eq!(manager.loc_rib.len(), usize::try_from(rows).unwrap());
    let final_keys = table.keys().copied().collect();
    (most, before, final_keys)
}

#[tokio::test(start_paused = true)]
async fn departure_reselection_turn_counts_one_client_limit() {
    for rows in [8_192_u32, 32_768] {
        let control = one_case(rows, Setting::Control);
        eprintln!("control rows={rows} max={} total={}", control.0, rows);
        for setting in [
            Setting::Limit,
            Setting::Conditional,
            Setting::NonUnicast,
            Setting::FlowSpecValidation,
        ] {
            let case = one_case(rows, setting);
            eprintln!("{setting:?} rows={rows} max={} total={}", case.0, rows);
            if matches!(setting, Setting::NonUnicast) {
                assert_eq!(
                    case.0,
                    usize::try_from(rows).unwrap(),
                    "{setting:?} must stay synchronous"
                );
            } else {
                assert!(
                    case.0 <= 1_024,
                    "{setting:?} selected {} in one turn",
                    case.0
                );
            }
            assert_eq!(case.1, control.1, "{setting:?} before");
            assert_eq!(case.2, control.2, "{setting:?} final routes");
        }
    }
}

fn limited_setup(
    rows: u32,
    cap: u32,
) -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (_, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    register_test_peer(&mut manager, peer_v4(OTHER), 0);
    let limited = join(&mut manager, 0, Shape::Grouped);
    let unlimited = join(&mut manager, 1, Shape::Grouped);
    let client = peer_v4(Ipv4Addr::from(0xc000_0201));
    prepare(
        &mut manager,
        1,
        limit_config(&[(client, Some(cap), None)], &[]),
    )
    .unwrap();
    apply(&mut manager, 1, true).unwrap();
    seed(&mut manager, Shape::Grouped, rows);
    manager.handle_update(test_routes_received(
        peer_v4(OTHER),
        (0..rows / 2)
            .map(|i| make_route(prefix(i), OTHER))
            .collect(),
    ));
    drain_route_chunks(&mut manager);
    (manager, limited, unlimited)
}

fn read_into(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, table: &mut BTreeMap<Prefix, PeerId>) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        for row in update.announce.iter() {
            table.insert(row.prefix, row.peer);
        }
        for (prefix, _) in update.unicast_withdrawals() {
            table.remove(prefix);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn limited_client_slots_survive_a_paged_departure() {
    for (rows, cap) in [(8_192_u32, 100_u32), (8_192, 5_000)] {
        let (mut paged, mut limited, mut unlimited) = limited_setup(rows, cap);
        let client = peer_v4(Ipv4Addr::from(0xc000_0201));
        let mut paged_limited = BTreeMap::new();
        let mut paged_unlimited = BTreeMap::new();
        paged.handle_update(down(SOURCE));
        while paged.source_departure.is_some() {
            paged.poll_source_departure_turn();
            read_into(&mut limited, &mut paged_limited);
            read_into(&mut unlimited, &mut paged_unlimited);
            assert!(
                paged_limited.len() <= usize::try_from(cap).unwrap(),
                "cap exceeded mid-page"
            );
        }
        for _ in 0..40 {
            read_into(&mut limited, &mut paged_limited);
            read_into(&mut unlimited, &mut paged_unlimited);
            paged.drain_outbound_limit_recovery();
            paged.resync_dirty_peers_bounded();
        }
        assert!(!paged.peer_has_outbound_limit_recovery(client));
        assert!(!paged.dirty_peers.contains(&client));

        let (mut reference, mut ref_limited, mut ref_unlimited) = limited_setup(rows, cap);
        let mut ref_limited_table = BTreeMap::new();
        let mut ref_unlimited_table = BTreeMap::new();
        for chunk in (0..rows).collect::<Vec<_>>().chunks(1_024) {
            let mut update = test_routes_received(peer_v4(SOURCE), Vec::new());
            if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
                withdrawn.extend(chunk.iter().map(|&i| (Prefix::V4(prefix(i)), 0)));
            }
            reference.handle_update(update);
            drain_route_chunks(&mut reference);
            for _ in 0..8 {
                read_into(&mut ref_limited, &mut ref_limited_table);
                read_into(&mut ref_unlimited, &mut ref_unlimited_table);
                reference.drain_outbound_limit_recovery();
                reference.resync_dirty_peers_bounded();
            }
        }
        reference.handle_update(down(SOURCE));
        while reference.source_departure.is_some() {
            reference.poll_source_departure_turn();
        }
        for _ in 0..40 {
            read_into(&mut ref_limited, &mut ref_limited_table);
            read_into(&mut ref_unlimited, &mut ref_unlimited_table);
            reference.drain_outbound_limit_recovery();
            reference.resync_dirty_peers_bounded();
        }
        assert!(!reference.peer_has_outbound_limit_recovery(client));
        assert!(!reference.dirty_peers.contains(&client));
        let (ref_limited, ref_unlimited) = (ref_limited_table, ref_unlimited_table);

        assert_eq!(
            paged_limited.len(),
            usize::try_from(cap.min(rows / 2))
                .unwrap_or(0)
                .min(rows as usize)
        );
        assert_eq!(
            paged_limited.len(),
            ref_limited.len(),
            "limited count rows={rows} cap={cap}"
        );
        assert!(
            paged_limited.values().all(|peer| *peer == peer_v4(OTHER)),
            "departed source leaked rows={rows}"
        );
        assert_eq!(
            paged_unlimited, ref_unlimited,
            "unlimited clients differ rows={rows}"
        );
    }
}
