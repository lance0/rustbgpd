//! An accepted reload beside a selection hold whose release overflows the
//! build's repair log.
use super::*;

const TEST_PAGE: usize = 128;

struct PageRows(usize);

impl PageRows {
    fn set(rows: usize) -> Self {
        Self(crate::loc_rib::TEST_PAGE_ROWS.replace(rows))
    }
}

impl Drop for PageRows {
    fn drop(&mut self) {
        crate::loc_rib::TEST_PAGE_ROWS.set(self.0);
    }
}

fn build_work() -> usize {
    let (discovery, repairs) = crate::loc_rib::REGISTRATION_VISITS.get();
    let sync = crate::manager::slice_timing::checkpoints()
        .get(crate::manager::GROUP_TABLE_BUILD_ROW)
        .copied()
        .unwrap_or(0);
    discovery + repairs + sync
}

fn reload_scan_fallbacks(metrics: &rustbgpd_telemetry::BgpMetrics) -> f64 {
    let families = metrics.registry().gather();
    let mut total = 0.0;
    for family in families
        .iter()
        .filter(|family| family.name() == "bgp_rib_paced_fallback_total")
    {
        for metric in family.get_metric() {
            let label = |name: &str| {
                metric
                    .get_label()
                    .iter()
                    .find(|label| label.name() == name)
                    .map(|label| label.value().to_owned())
            };
            if label("job").as_deref() == Some("reload_build")
                && label("cause").as_deref() == Some("scan_repair_limit")
            {
                total += metric.get_counter().get_value();
            }
        }
    }
    total
}

fn fresh_with_v6(rows: u32, tag: Option<u32>, v6_count: u16) -> Table {
    let (_tx, rx) = mpsc::channel(8);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    for (peer, family, routes) in [
        (SOURCE, V4, v4_rows(rows)),
        (V6_WAITER, V6, v6_rows(v6_count)),
    ] {
        for msg in receive_only_waiter(peer_v4(peer), 1, &[family]) {
            m.handle_update(msg);
        }
        m.handle_update(update(peer, routes));
        drain_route_chunks(&mut m);
    }
    let mut rx = join(&mut m, client(200), tag);
    let mut table = Table::default();
    table.read(&mut rx, false);
    assert_eq!(table.rows.len(), rows as usize + usize::from(v6_count));
    table
}

#[tokio::test(start_paused = true)]
async fn release_repair_overflow_restarts_reload_in_pages() {
    let _page = PageRows::set(TEST_PAGE);
    for v6_count in [7u16, 4097] {
        let (mut m, tx, mut outputs) = setup(CLIENTS, ROWS);
        let (mut tables, mut response, metrics) =
            start_release_reload(&mut m, &mut outputs, v6_count).await;
        let want = fresh_with_v6(ROWS, Some(TAG), v6_count);
        let mut actor = std::pin::pin!(m.run_actor());
        let mut peak = 0usize;
        let (mut replied, mut done) = (false, false);
        for _ in 0..100_000 {
            let before = build_work();
            step(actor.as_mut());
            peak = peak.max(build_work() - before);
            for (table, rx) in tables.iter_mut().zip(&mut outputs) {
                table.read(rx, false);
            }
            if !replied && let Ok(result) = response.try_recv() {
                assert_eq!(result.unwrap(), Vec::<PeerId>::new(), "v6={v6_count}");
                replied = true;
            }
            if replied
                && tables
                    .iter()
                    .all(|table| table.markers.contains(&V6) && table.rows == want.rows)
            {
                done = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(done, "v6={v6_count}: reload did not finish");
        for (i, table) in tables.iter().enumerate() {
            assert_eq!(table.markers, [V4, V6], "v6={v6_count} client {i}");
            assert!(
                table.rows == want.rows,
                "v6={v6_count} client {i}: {} vs {} rows",
                table.rows.len(),
                want.rows.len()
            );
        }
        assert!(
            peak <= TEST_PAGE,
            "v6={v6_count}: peak {peak} evaluated rows > {TEST_PAGE}; \
             reload_build/scan_repair_limit={}",
            reload_scan_fallbacks(&metrics)
        );
        drop(tx);
    }
}

type ReloadReply = oneshot::Receiver<Result<Vec<PeerId>, crate::RibCommandError>>;

async fn start_release_reload(
    m: &mut RibManager,
    outputs: &mut [Output],
    v6_count: u16,
) -> (Vec<Table>, ReloadReply, rustbgpd_telemetry::BgpMetrics) {
    let mut tables = initial(outputs);
    if v6_count != 7 {
        m.handle_update(update(V6_WAITER, v6_rows(v6_count)));
        drain_route_chunks(m);
    }
    approach_deadline(m, Event::Deadline).await;
    m.first_group_build_min_routes = 1;
    let (reply, response) = oneshot::channel::<Result<Vec<PeerId>, crate::RibCommandError>>();
    m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: replacements(CLIENTS, TAG),
        reply,
    });
    assert!(m.accepted_reload_build());
    m.advance_first_group_build();
    for (table, rx) in tables.iter_mut().zip(outputs.iter_mut()) {
        table.read(rx, true);
    }
    let metrics = m.metrics.clone();
    tokio::time::advance(Duration::from_millis(1)).await;
    (tables, response, metrics)
}

fn session_up(peer: Ipv4Addr, session_id: u64, tag: Option<u32>) -> (RibUpdate, Output) {
    let (tx, rx) = mpsc::channel(8192);
    let mut up = registration_with_sender(peer_v4(peer), session_id, tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        ..
    } = &mut up
    {
        *sendable_families = vec![V4, V6];
        *export_policy = tag.map(community_chain);
    }
    (up, rx)
}

#[tokio::test(start_paused = true)]
async fn release_restart_serves_a_second_reload() {
    let _page = PageRows::set(TEST_PAGE);
    let (mut m, tx, mut outputs) = setup(CLIENTS, ROWS);
    let (mut tables, mut first, metrics) = start_release_reload(&mut m, &mut outputs, 4097).await;
    let want = fresh_with_v6(ROWS, Some(TAG + 1), 4097);
    let (reply2, mut second) = oneshot::channel::<Result<Vec<PeerId>, crate::RibCommandError>>();
    let mut reply2 = Some(reply2);
    let mut actor = std::pin::pin!(m.run_actor());
    let (mut sent, mut first_done, mut second_done, mut done) = (false, false, false, false);
    let mut peak = 0usize;
    for _ in 0..100_000 {
        let before = build_work();
        step(actor.as_mut());
        peak = peak.max(build_work() - before);
        for (table, rx) in tables.iter_mut().zip(&mut outputs) {
            table.read(rx, false);
        }
        if !sent && tables.iter().all(|table| table.markers.contains(&V6)) {
            tx.try_send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replacements(CLIENTS, TAG + 1),
                reply: reply2.take().expect("one second reload"),
            })
            .unwrap();
            sent = true;
        }
        if !first_done && let Ok(result) = first.try_recv() {
            assert_eq!(result.unwrap(), Vec::<PeerId>::new());
            first_done = true;
        }
        if !second_done && let Ok(result) = second.try_recv() {
            assert_eq!(result.unwrap(), Vec::<PeerId>::new());
            second_done = true;
        }
        if first_done
            && second_done
            && tables
                .iter()
                .all(|table| table.markers == [V4, V6] && table.rows == want.rows)
        {
            done = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(done, "sent={sent} first={first_done} second={second_done}");
    assert!(
        peak <= TEST_PAGE,
        "second reload peak {peak}; scan_repair_limit={}",
        reload_scan_fallbacks(&metrics)
    );
    drop(tx);
}

#[tokio::test(start_paused = true)]
async fn release_restart_survives_a_client_flap() {
    let _page = PageRows::set(TEST_PAGE);
    let (mut m, tx, mut outputs) = setup(CLIENTS, ROWS);
    let (mut tables, mut response, metrics) =
        start_release_reload(&mut m, &mut outputs, 4097).await;
    let (up2, mut rx2) = session_up(client(0), 2, None);
    m.handle_update(up2);
    while rx2.try_recv().is_ok() {}
    m.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(client(0)),
        session_id: 2,
    });
    let want = fresh_with_v6(ROWS, Some(TAG), 4097);
    let mut actor = std::pin::pin!(m.run_actor());
    let (mut replied, mut done) = (false, false);
    let mut peak = 0usize;
    for _ in 0..100_000 {
        let before = build_work();
        step(actor.as_mut());
        peak = peak.max(build_work() - before);
        for (table, rx) in tables.iter_mut().zip(&mut outputs) {
            table.read(rx, false);
        }
        if !replied && let Ok(result) = response.try_recv() {
            assert_eq!(result.unwrap(), Vec::<PeerId>::new());
            replied = true;
        }
        if replied
            && tables
                .iter()
                .all(|table| table.markers.contains(&V6) && table.rows == want.rows)
        {
            done = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        done,
        "replied={replied} tables={:?} want={}",
        tables
            .iter()
            .map(|table| (table.markers.clone(), table.rows.len()))
            .collect::<Vec<_>>(),
        want.rows.len()
    );
    assert!(
        tables.iter().all(|table| table.markers.last() == Some(&V6)),
        "failover markers: {:?}",
        tables
            .iter()
            .map(|table| &table.markers)
            .collect::<Vec<_>>()
    );
    assert!(
        tables[1..].iter().all(|table| table.markers == [V4, V6]),
        "failover markers: {:?}",
        tables
            .iter()
            .map(|table| &table.markers)
            .collect::<Vec<_>>()
    );
    assert!(
        peak <= TEST_PAGE,
        "flap peak {peak}; scan_repair_limit={}",
        reload_scan_fallbacks(&metrics)
    );
    drop(tx);
}

fn manager_with_flow(rx: mpsc::Receiver<RibUpdate>, flow: Ipv4Addr) -> RibManager {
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
                waiter(flow, (Afi::Ipv4, Safi::FlowSpec)),
            ],
        });
    for msg in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
        manager.handle_update(msg);
    }
    manager
}

fn setup_with_flow() -> (RibManager, mpsc::Sender<RibUpdate>, Vec<Output>, Ipv4Addr) {
    let flow = Ipv4Addr::new(192, 0, 2, 5);
    let (tx, rx) = mpsc::channel(64);
    let mut m = manager_with_flow(rx, flow);
    for msg in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        m.handle_update(msg);
    }
    let outputs = (0..CLIENTS)
        .map(|i| join(&mut m, client(i), None))
        .collect();
    m.handle_update(update(SOURCE, v4_rows(ROWS)));
    drain_route_chunks(&mut m);
    m.handle_update(update(V6_WAITER, v6_rows(7)));
    m.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut m);
    assert!(!m.selection_convergence_held(V4) && m.selection_deferred(V6));
    m.flush_poll_budget = Duration::ZERO;
    (m, tx, outputs, flow)
}

#[tokio::test(start_paused = true)]
async fn release_restart_survives_a_second_hold() {
    let _page = PageRows::set(TEST_PAGE);
    let (mut m, tx, mut outputs, flow) = setup_with_flow();
    let (mut tables, mut response, metrics) =
        start_release_reload(&mut m, &mut outputs, 4097).await;
    let want = fresh_with_v6(ROWS, Some(TAG), 4097);
    let flow_family = (Afi::Ipv4, Safi::FlowSpec);
    let mut actor = std::pin::pin!(m.run_actor());
    let (mut armed_at, mut released, mut replied, mut done) = (None::<usize>, false, false, false);
    let mut peak = 0usize;
    for turn in 0..100_000usize {
        let before = build_work();
        step(actor.as_mut());
        peak = peak.max(build_work() - before);
        for (table, rx) in tables.iter_mut().zip(&mut outputs) {
            table.read(rx, false);
        }
        if armed_at.is_none() && tables.iter().all(|table| table.markers.contains(&V6)) {
            for msg in receive_only_waiter(peer_v4(flow), 1, &[flow_family]) {
                tx.try_send(msg).unwrap();
            }
            armed_at = Some(turn);
        } else if let Some(at) = armed_at
            && !released
            && turn > at + 2
        {
            tx.try_send(end_of_rib(flow, flow_family)).unwrap();
            released = true;
        }
        if !replied && let Ok(result) = response.try_recv() {
            assert_eq!(result.unwrap(), Vec::<PeerId>::new());
            replied = true;
        }
        if replied
            && tables
                .iter()
                .all(|table| table.markers == [V4, V6] && table.rows == want.rows)
        {
            done = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        done && armed_at.is_some() && released,
        "armed={armed_at:?} released={released} replied={replied}"
    );
    assert!(
        peak <= TEST_PAGE,
        "second hold peak {peak}; scan_repair_limit={}",
        reload_scan_fallbacks(&metrics)
    );
    drop(tx);
}
