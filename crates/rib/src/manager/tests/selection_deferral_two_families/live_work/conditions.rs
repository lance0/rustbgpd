use super::*;

const V6_SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

fn two_v6_waiters_manager(rx: mpsc::Receiver<RibUpdate>) -> RibManager {
    let waiter = |address, family| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![family],
    };
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![
                waiter(SOURCE, V4),
                waiter(V6_WAITER, V6),
                waiter(V6_SECOND, V6),
            ],
        });
    for update in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
        manager.handle_update(update);
    }
    manager
}

/// The sibling family is live, but the held Loc-RIB has an exempt route of
/// its own. Source loss cannot page beside that held route.
#[tokio::test(start_paused = true)]
async fn an_exempt_held_route_keeps_source_loss_on_selection_release() {
    let (mut m, _tx, mut outputs) = setup(CLIENTS, ROWS);
    let mut tables = initial(&mut outputs);
    m.handle_update(RibUpdate::InjectRoute {
        route: v6_blackhole(),
        reply: oneshot::channel().0,
    });
    let metrics = m.metrics.clone();
    m.handle_update(down(SOURCE));
    assert_paced_fallbacks_where(
        &metrics,
        |job| job == "source_departure",
        &[("source_departure", "selection_release", 1.0)],
    );
    for (table, rx) in tables.iter_mut().zip(&mut outputs) {
        table.read(rx, false);
    }
}

/// A second IPv6 waiter keeps the hold alive when the first one leaves with its
/// held routes. They go in pages, which send nothing, and the release after
/// them has none of these routes.
#[tokio::test(start_paused = true)]
async fn a_departing_waiters_held_routes_leave_in_pages_beside_the_hold() {
    let (tx, rx) = mpsc::channel(64);
    let mut m = two_v6_waiters_manager(rx);
    for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(update);
    }
    for update in receive_only_waiter(peer_v4(V6_SECOND), 1, &[V6]) {
        m.handle_update(update);
    }
    let mut outputs: Vec<_> = (0..CLIENTS)
        .map(|i| join(&mut m, client(i), None))
        .collect();
    m.handle_update(update(SOURCE, v4_rows(ROWS)));
    drain_route_chunks(&mut m);
    m.handle_update(update(
        V6_WAITER,
        v6_rows(u16::try_from(ROWS).expect("test row count fits u16")),
    ));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    assert!(m.selection_deferred(V6));
    let mut tables = initial(&mut outputs);
    let metrics = m.metrics.clone();
    m.handle_update(down(V6_WAITER));
    assert!(m.paging_source_input() && m.selection_deferred(V6));
    drain_source_departure(&mut m);
    assert_paced_fallbacks_where(&metrics, |job| job == "source_departure", &[]);
    assert!(m.selection_deferred(V6) && !m.ribs.contains_key(&peer_v4(V6_WAITER)));
    assert!(outputs.iter().all(Output::is_empty));
    m.handle_update(end_of_rib(V6_SECOND, V6));
    drain_unicast_release(&mut m);
    let want = fresh(ROWS, None, false);
    for (table, rx) in tables.iter_mut().zip(&mut outputs) {
        table.read(rx, false);
        assert_eq!(table.rows, want.rows);
        assert_eq!(table.markers, [V4, V6]);
    }
    drop(tx);
}

/// A source that restarts keeps its routes as stale. Its pages only set that
/// flag, which selects no path of either family, so they may run beside the
/// hold. Clients keep the routes.
#[tokio::test(start_paused = true)]
async fn a_restarting_source_is_marked_in_pages_beside_the_hold() {
    let (mut m, _tx, mut outputs) = setup(CLIENTS, ROWS);
    let mut tables = initial(&mut outputs);
    m.handle_update(RibUpdate::PeerGracefulRestart {
        peer: peer_v4(SOURCE),
        session_id: 1,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![V4],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    assert!(m.paging_retention());
    drain_source_departure(&mut m);
    assert!(m.loc_rib.iter().all(|best| best.is_stale));
    assert_paced_fallbacks_where(&m.metrics, |job| job == "source_departure", &[]);
    for (table, rx) in tables.iter_mut().zip(&mut outputs) {
        assert!(rx.is_empty());
        table.read(rx, true);
        assert_eq!(table.rows.len(), ROWS as usize);
    }
}

/// A dormant IPv6 gate is not a selection hold yet. A joining client beside
/// the live IPv4 table gets that table at once.
#[test]
fn dormant_second_family_does_not_page_a_joining_client() {
    let (tx, rx) = mpsc::channel(64);
    let mut m = manager(rx);
    for msg in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
        m.handle_update(msg);
    }
    m.handle_update(update(SOURCE, v4_rows(ROWS)));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    assert!(!m.selection_deferred(V4));
    let state = m.selection_deferral.as_ref().unwrap();
    assert!(state.may_hold_family(V6) && !state.selection_deferred(V6));
    m.initial_member_replays.min_routes = Some(1);
    let mut out = join(&mut m, client(0), None);
    let mut table = Table::default();
    table.read(&mut out, false);
    assert!(!m.is_initial_member_replay(peer_v4(client(0))));
    assert_eq!(table.rows.len(), ROWS as usize);
    assert_eq!(table.markers, [V4, V6]);
    drop(tx);
}

/// Two armed gates are both holds. A joining client gets what may pass them,
/// here injected routes, at once.
#[test]
fn second_armed_family_keeps_a_joining_client_on_the_synchronous_table() {
    let (tx, rx) = mpsc::channel(64);
    let mut m = manager(rx);
    for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(msg);
    }
    assert!(m.selection_deferred(V4) && m.selection_deferred(V6));
    for i in 0..ROWS {
        let mut route = v6_blackhole();
        route.prefix = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::from(u128::from(i) + 1), 128));
        m.handle_update(RibUpdate::InjectRoute {
            route,
            reply: oneshot::channel().0,
        });
    }
    m.initial_member_replays.min_routes = Some(1);
    let mut out = join(&mut m, client(0), None);
    assert!(!m.is_initial_member_replay(peer_v4(client(0))));
    let mut table = Table::default();
    table.read(&mut out, false);
    assert_eq!(table.rows.len(), ROWS as usize);
    assert_eq!(table.markers, [] as [(Afi, Safi); 0]);
    drop(tx);
}

/// A client that cannot send IPv4 cannot borrow the live IPv4 table to page
/// beside its held IPv6 table.
#[test]
fn single_family_client_does_not_page_beside_the_live_other_family() {
    let (mut m, _tx, _outputs) = setup(CLIENTS, ROWS);
    m.initial_member_replays.min_routes = Some(1);
    let peer = Ipv4Addr::new(192, 0, 2, 77);
    m.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: peer_v4(peer),
        session_id: 1,
        encoder: ReusableExactExportEncoder::new(u64::from(u32::from(peer)), 1),
    });
    let (up, mut out) = client_up(peer, &[V6]);
    m.handle_update(up);
    let mut table = Table::default();
    table.read(&mut out, true);
    assert!(!m.is_initial_member_replay(peer_v4(peer)));
    assert!(table.rows.is_empty());
}

/// IPv4 is released, but IPv6 and `FlowSpec` both wait. A hold on a family
/// other than unicast keeps the loss of the IPv4 source in one step.
#[test]
fn a_flow_spec_hold_keeps_a_lost_source_in_one_step() {
    let (tx, rx) = mpsc::channel(64);
    let flow = Ipv4Addr::new(192, 0, 2, 4);
    let waiter = |address, family| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![family],
    };
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![
                waiter(SOURCE, V4),
                waiter(V6_WAITER, V6),
                waiter(flow, (Afi::Ipv4, Safi::FlowSpec)),
            ],
        });
    for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(msg);
    }
    for msg in receive_only_waiter(peer_v4(flow), 1, &[(Afi::Ipv4, Safi::FlowSpec)]) {
        m.handle_update(msg);
    }
    for msg in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
        m.handle_update(msg);
    }
    m.handle_update(update(SOURCE, v4_rows(ROWS)));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    let state = m.selection_deferral.as_ref().unwrap();
    assert!(!state.may_hold_family(V4));
    assert!(state.selection_deferred(V6));
    assert!(state.selection_deferred((Afi::Ipv4, Safi::FlowSpec)));
    assert!(
        state
            .unreleased_families()
            .any(|family| family.1 == Safi::FlowSpec)
    );
    m.handle_update(down(SOURCE));
    assert_paced_fallbacks_where(
        &m.metrics,
        |job| job == "source_departure",
        &[("source_departure", "selection_release", 1.0)],
    );
    drop(tx);
}

/// The hold is over, but an open validation walk delays the first selection of
/// the family. Until then a source leaves in pages, as beside a hold.
#[test]
fn a_source_leaves_in_pages_while_a_walk_delays_the_other_familys_release() {
    let (tx, rx) = mpsc::channel(64);
    let mut m = manager(rx);
    for msg in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
        m.handle_update(msg);
    }
    for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(msg);
    }
    m.handle_update(update(SOURCE, v4_rows(ROWS)));
    drain_route_chunks(&mut m);
    m.handle_update(update(V6_WAITER, v6_rows(7)));
    drain_route_chunks(&mut m);
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    assert!(m.selection_deferred(V6));
    let entries = vec![rustbgpd_rpki::VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    }];
    m.handle_update(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate {
            table: Arc::new(rustbgpd_rpki::VrpTable::new(entries)),
            delta: None,
        }
        .into(),
        admission: None,
    });
    assert!(m.validation_walk.is_some(), "validation walk must be open");
    m.expire_selection_deferral();
    assert!(m.selection_deferred(V6), "release waits for the walk");
    m.handle_update(down(SOURCE));
    assert!(m.paging_source_input());
    while m.source_departure.is_some() {
        assert!(m.selection_deferred(V6));
        m.advance_source_departure();
    }
    assert_paced_fallbacks_where(&m.metrics, |job| job == "source_departure", &[]);
    assert!(m.loc_rib.is_empty());
    while m.advance_validation_walk() {}
    assert!(m.validation_walk.is_none());
    drain_unicast_release(&mut m);
    assert_eq!(m.loc_rib.len(), 7);
    drop(tx);
}

/// A chain-only policy move cannot use the paged live-group path for a
/// single-family client whose other family is the live sibling.
#[test]
fn single_family_policy_move_does_not_borrow_the_live_sibling() {
    let (mut m, _tx, _outputs) = setup(CLIENTS, ROWS);
    let peer = Ipv4Addr::new(192, 0, 2, 90);
    m.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: peer_v4(peer),
        session_id: 1,
        encoder: ReusableExactExportEncoder::new(u64::from(u32::from(peer)), 1),
    });
    let (up, _out) = client_up(peer, &[V6]);
    m.handle_update(up);
    assert!(m.grouped_member_of(peer_v4(peer)).is_some());
    let replacement = PeerExportPolicyReplacement {
        peer: peer_v4(peer),
        export_policy: Some(community_chain(TAG)),
        original_registration: None,
    };
    assert!(m.reload_build_pair(&[replacement], false).is_none());
}
