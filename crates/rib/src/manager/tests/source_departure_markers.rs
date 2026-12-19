use super::exportability::ReusableExactExportEncoder;
use super::lifecycle::{test_peer_up, test_routes_received};
use super::*;
use crate::manager::eor_hold::EorHold;
use crate::{EorGraceConfig, EorGracePeerConfig};
use rustbgpd_wire::RouteRefreshSubtype;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const SURVIVOR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
fn kept_prefix() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32)
}

fn target(index: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(192, 0, 2, index + 1))
}

fn lost(rows: u32) -> BTreeSet<Prefix> {
    (0..rows)
        .map(|row| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + row), 32)))
        .collect()
}

fn register(manager: &mut RibManager, peer: PeerId) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: ReusableExactExportEncoder::new(1, 1),
    });
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![FAMILY],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (sender, receiver) = mpsc::channel(256);
    let mut up = test_peer_up(peer, 1, sender);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = Some(super::update_groups::peer_context_chain());
    manager.handle_update(up);
    receiver
}

fn seed(manager: &mut RibManager, rows: &BTreeSet<Prefix>) {
    for address in [SOURCE, SURVIVOR] {
        register_test_peer(manager, peer_v4(address), 0);
    }
    manager.handle_update(test_routes_received(
        peer_v4(SOURCE),
        rows.iter()
            .map(|prefix| {
                let Prefix::V4(prefix) = prefix else {
                    unreachable!()
                };
                make_route(*prefix, SOURCE)
            })
            .collect(),
    ));
    manager.handle_update(test_routes_received(
        peer_v4(SURVIVOR),
        vec![make_route(kept_prefix(), SURVIVOR)],
    ));
    drain_route_chunks(manager);
}

fn assert_initial(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rows: &BTreeSet<Prefix>,
    marker: bool,
) {
    let mut expected = rows.clone();
    expected.insert(Prefix::V4(kept_prefix()));
    let mut eor = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        for route in update.announce.iter() {
            assert!(expected.remove(&route.prefix));
        }
        eor += update
            .end_of_rib
            .iter()
            .filter(|&&family| family == FAMILY)
            .count();
    }
    assert!(expected.is_empty());
    assert_eq!(eor, usize::from(marker));
}

fn down() -> RibUpdate {
    RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 0,
    }
}

#[test]
fn service_deadline_uses_the_configured_flush_budget() {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let now = tokio::time::Instant::now();
    manager.flush_poll_budget = Duration::from_millis(7);
    assert_eq!(
        manager.next_service_deadline(now),
        now.checked_add(Duration::from_millis(7))
    );
    manager.flush_poll_budget = Duration::MAX;
    assert_eq!(manager.next_service_deadline(now), None);
}

#[tokio::test(start_paused = true)]
async fn source_departure_initial_eor_follows_every_withdrawal_and_releases_in_pages() {
    const TARGETS: u8 = 12;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(EorGraceConfig {
            peers: (0..TARGETS)
                .map(|i| EorGracePeerConfig {
                    peer: target(i).into(),
                    deadline,
                    families: vec![FAMILY],
                })
                .collect(),
            replay_owners: vec![],
        });
    manager.outbound_row_credit_override = None;
    super::distribution_window::untimed_window(&mut manager);
    let rows = lost(64);
    let mut outs: Vec<_> = (0..TARGETS)
        .map(|i| register(&mut manager, target(i)))
        .collect();
    seed(&mut manager, &rows);
    for output in &mut outs {
        assert_initial(output, &rows, false);
    }

    manager.handle_update(down());
    assert!(manager.source_departure.is_some());
    manager.expire_eor_grace(deadline);
    for i in 0..TARGETS {
        let peer = target(i);
        assert!(
            manager
                .eor_holds(peer, FAMILY)
                .contains(EorHold::SourceDeparture)
        );
        assert!(!manager.eor_holds(peer, FAMILY).contains(EorHold::Grace));
        // Embedded dirty-resync markers and standalone offers use different hold masks.
        assert!(!manager.eor_resync_ready(peer).contains(&FAMILY));
        manager.settle_eor_now(peer);
    }
    manager.retry_eor_markers_bounded();
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
    }

    let pending = (0..TARGETS)
        .filter(|&i| manager.eor.owes(target(i), FAMILY))
        .count();
    assert!(usize::from(TARGETS) - pending <= RESYNC_PEERS_PER_TICK);
    assert!(manager.marker_release_pending());
    manager.assert_eor_settled();
    for _ in 0..TARGETS {
        if !manager.marker_release_pending() {
            break;
        }
        manager.service_marker_release_backlog(RESYNC_PEERS_PER_TICK);
    }
    assert!(!manager.marker_release_pending());
    for output in &mut outs {
        let mut pending = rows.clone();
        let mut seen = false;
        while let Ok(update) = output.try_recv().map(delivered) {
            for &(prefix, id) in update.unicast_withdrawals() {
                assert!(!seen && id == 0 && pending.remove(&prefix));
            }
            if update.end_of_rib.contains(&FAMILY) {
                assert!(pending.is_empty(), "marker overtook departure withdrawals");
                assert!(!seen);
                seen = true;
            }
        }
        assert!(seen && pending.is_empty());
    }
}

/// Drain `output`: every departed row is withdrawn before any marker. Returns
/// the number of End-of-RIB markers for the family.
fn markers_after_withdrawals(
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rows: &BTreeSet<Prefix>,
) -> usize {
    let mut pending = rows.clone();
    let mut seen = 0;
    while let Ok(update) = output.try_recv().map(delivered) {
        for &(prefix, id) in update.unicast_withdrawals() {
            assert!(seen == 0 && id == 0 && pending.remove(&prefix));
        }
        if update.end_of_rib.contains(&FAMILY) {
            assert!(pending.is_empty(), "marker overtook departure withdrawals");
            seen += 1;
        }
    }
    assert!(pending.is_empty());
    seen
}

/// More waiters than one finish releases, held across two back-to-back
/// private-only jobs. Each job's end releases one page; the release timer
/// releases the rest. Every waiter gets exactly one End-of-RIB, after its
/// withdrawals.
#[tokio::test(start_paused = true)]
async fn departure_waiters_across_back_to_back_private_only_jobs_get_one_marker_each() {
    const TARGETS: u8 = 28;
    const DEPARTERS: [u8; 2] = [40, 41];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(EorGraceConfig {
            peers: (0..TARGETS)
                .map(|i| EorGracePeerConfig {
                    peer: target(i).into(),
                    deadline,
                    families: vec![FAMILY],
                })
                .collect(),
            replay_owners: vec![],
        });
    manager.outbound_row_credit_override = None;
    super::distribution_window::untimed_window(&mut manager);
    let rows = lost(64);
    let mut outs: Vec<_> = (0..TARGETS)
        .map(|i| register(&mut manager, target(i)))
        .collect();
    let _departers: Vec<_> = DEPARTERS
        .map(|i| register(&mut manager, target(i)))
        .into_iter()
        .collect();
    seed(&mut manager, &rows);
    for output in &mut outs {
        assert_initial(output, &rows, false);
    }
    // Each departer's private table outlasts one inline page.
    for i in DEPARTERS {
        let table = manager.adj_ribs_out.get_mut(&target(i)).unwrap();
        for row in 0..4_096 {
            let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + row), 32);
            table.insert(make_route(prefix, SURVIVOR));
        }
    }
    let owed = |manager: &RibManager| {
        (0..TARGETS)
            .filter(|&i| manager.eor.owes(target(i), FAMILY))
            .count()
    };

    manager.handle_update(down());
    assert!(manager.source_departure.is_some());
    manager.expire_eor_grace(deadline);
    for i in 0..TARGETS {
        assert!(
            manager
                .eor_holds(target(i), FAMILY)
                .contains(EorHold::SourceDeparture)
        );
        manager.settle_eor_now(target(i));
    }
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
    }
    let mut released = usize::from(TARGETS) - owed(&manager);
    assert_eq!(released, RESYNC_PEERS_PER_TICK);
    for i in DEPARTERS {
        manager.handle_update(RibUpdate::PeerDown {
            peer: target(i),
            session_id: 1,
        });
        assert!(
            manager
                .source_departure
                .as_ref()
                .is_some_and(|job| job.private_only),
            "departer {i} did not start a private-only job"
        );
        while manager.source_departure.is_some() {
            // A due release tick inside the job releases nothing.
            manager.service_marker_release_backlog(RESYNC_PEERS_PER_TICK);
            assert_eq!(usize::from(TARGETS) - owed(&manager), released);
            manager.advance_source_departure();
        }
        let now = usize::from(TARGETS) - owed(&manager);
        assert_eq!(now - released, RESYNC_PEERS_PER_TICK);
        released = now;
    }
    assert!(
        released < usize::from(TARGETS),
        "the timer must have waiters"
    );
    assert!(manager.marker_release_pending());
    manager.assert_eor_settled();

    // The release timer, on the controlled clock, releases the rest.
    let mut actor = Box::pin(manager.run_actor());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    for _ in 0..usize::from(TARGETS) {
        assert!(actor.as_mut().poll(&mut context).is_pending());
        tokio::time::advance(crate::manager::DIRTY_RESYNC_BACKLOG_INTERVAL).await;
    }
    assert!(actor.as_mut().poll(&mut context).is_pending());
    let seen: Vec<_> = outs
        .iter_mut()
        .map(|output| markers_after_withdrawals(output, &rows))
        .collect();
    assert_eq!(seen, vec![1; usize::from(TARGETS)]);
    drop(tx);
    let manager = actor.await;
    assert_eq!(owed(&manager), 0);
    assert!(!manager.marker_release_pending());
}

#[tokio::test]
async fn source_departure_queued_refresh_brackets_only_the_surviving_table_after_withdrawals() {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    super::distribution_window::untimed_window(&mut manager);
    let peer = target(0);
    let mut output = register(&mut manager, peer);
    let rows = lost(320);
    seed(&mut manager, &rows);
    assert_initial(&mut output, &rows, true);
    tx.try_send(down()).unwrap();
    tx.try_send(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
        queued: Arc::default(),
    })
    .unwrap();
    drop(tx);
    let end = Box::pin(manager.run_actor()).await;
    assert!(end.source_departure.is_none());

    let mut pending = rows;
    let mut refresh_seen = false;
    while let Ok(update) = output.try_recv().map(delivered) {
        for &(prefix, id) in update.unicast_withdrawals() {
            assert!(!refresh_seen && id == 0 && pending.remove(&prefix));
        }
        if update.refresh_markers.is_empty() {
            assert!(update.announce.is_empty() && update.end_of_rib.is_empty());
            continue;
        }
        assert!(
            pending.is_empty(),
            "refresh began before all departure withdrawals"
        );
        assert!(!refresh_seen);
        assert_eq!(
            update.refresh_markers,
            [
                (FAMILY.0, FAMILY.1, RouteRefreshSubtype::BoRR),
                (FAMILY.0, FAMILY.1, RouteRefreshSubtype::EoRR),
            ]
        );
        // Transport emits the EoR for a plain refresh and brackets the same
        // replay with BoRR/EoRR on an enhanced-refresh session.
        assert_eq!(update.end_of_rib, [FAMILY]);
        assert_eq!(update.announce.len(), 1);
        assert_eq!(
            (update.announce[0].prefix, update.announce[0].peer),
            (Prefix::V4(kept_prefix()), peer_v4(SURVIVOR))
        );
        refresh_seen = true;
    }
    assert!(pending.is_empty() && refresh_seen);
}

/// A real waiting read and a real helper grace deadline at the first unpinned
/// seam. Both must progress while the withdrawal is still owned by departure.
#[tokio::test(start_paused = true)]
async fn due_service_replies_and_expires_grace_at_the_first_departure_seam() {
    use std::task::{Context, Waker};
    let mut missed = Vec::new();
    for members in [8, 32] {
        let (_tx, rx) = mpsc::channel(16);
        let (queries, qr) = mpsc::channel(8);
        let metrics = BgpMetrics::new();
        let deadline = tokio::time::Instant::now() + super::super::FLUSH_POLL_BUDGET;
        let mut manager =
            RibManager::new(rx, qr, None, None, metrics.clone()).with_eor_grace(EorGraceConfig {
                peers: vec![EorGracePeerConfig {
                    peer: target(0).into(),
                    deadline,
                    families: vec![FAMILY],
                }],
                replay_owners: vec![],
            });
        manager.flush_poll_budget = Duration::ZERO;
        manager.outbound_row_credit_override = None;
        let rows = lost(257);
        let mut outputs: Vec<_> = (0..members)
            .map(|i| register(&mut manager, target(i)))
            .collect();
        seed(&mut manager, &rows);
        for (i, output) in outputs.iter_mut().enumerate() {
            assert_initial(output, &rows, i != 0);
        }
        manager.handle_update(down());
        assert!(manager.source_departure.is_some());
        let mut actor = Box::pin(manager.run());
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let (reply, mut received) = oneshot::channel();
        queries
            .try_send(RibUpdate::QueryInstalledExportChain {
                peer: target(0),
                reply,
            })
            .unwrap();
        tokio::time::advance(super::super::FLUSH_POLL_BUDGET).await;
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        missed.push(usize::from(received.try_recv().ok().flatten().is_none()));
        let released = counter_metric_value(
            &metrics,
            "bgp_gr_eor_grace_released_total",
            &[("peer", &target(0).to_string()), ("reason", "deadline")],
        );
        let output = outputs.last_mut().unwrap();
        let mut outstanding = rows.clone();
        while let Ok(update) = output.try_recv().map(delivered) {
            for (key, _) in update.unicast_withdrawals() {
                outstanding.remove(key);
            }
        }
        assert!(
            !outstanding.is_empty(),
            "the last member is still owed withdrawals"
        );
        missed.push(usize::from(released.total_cmp(&1.0).is_ne()));
    }
    assert_eq!(
        missed,
        [0, 0, 0, 0],
        "missed eligible reads and deadlines at K=8 and K=32"
    );
}

#[tokio::test(start_paused = true)]
async fn a_departure_inherits_the_elapsed_opportunity_from_a_clean_transition() {
    use std::cell::Cell;
    use std::task::{Context, Waker};

    thread_local! {
        static AT_DEPARTURE: Cell<bool> = const { Cell::new(false) };
    }
    let (tx, rx) = mpsc::channel(8);
    let (read, qr) = mpsc::channel(8);
    let (mut manager, peers, _receivers) =
        super::update_groups::direct_clean_transition_manager(17, 32, None);
    manager.rx = rx;
    manager.query_rx = qr;
    let donor = peer_v4(Ipv4Addr::new(192, 0, 2, 42));
    assert_eq!(manager.current_session_id(donor), Some(0));
    assert!(manager.departure_fanout_refusal(32, true).is_none());
    let mut committed = super::update_groups::start_clean_transition(
        &mut manager,
        &peers,
        &super::update_groups::community_chain(0xFDE8_6400),
    );
    manager.actor_turn_check = Some(|manager| AT_DEPARTURE.set(manager.source_departure.is_some()));
    AT_DEPARTURE.set(false);
    let mut actor = Box::pin(manager.run());
    let mut poll = || {
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    };
    poll();
    assert!(matches!(
        committed.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    tokio::time::advance(Duration::from_millis(20)).await;
    tx.try_send(RibUpdate::PeerDown {
        peer: donor,
        session_id: 0,
    })
    .unwrap();
    for _ in 0..4096 {
        tokio::task::yield_now().await;
        poll();
        if AT_DEPARTURE.get() {
            break;
        }
    }
    assert_eq!(
        committed.try_recv(),
        Ok(Ok(crate::update::ExportPolicyCohortOutcome::Committed))
    );
    assert!(
        AT_DEPARTURE.get(),
        "a live departure must own the next poll"
    );
    let (reply, mut chain) = oneshot::channel();
    read.try_send(RibUpdate::QueryInstalledExportChain {
        peer: peers[0],
        reply,
    })
    .unwrap();
    tokio::time::advance(Duration::from_millis(5)).await;
    poll();
    assert!(chain.try_recv().unwrap().is_some());
    assert!(
        AT_DEPARTURE.get(),
        "the read preceded the terminal departure"
    );
}

#[tokio::test(start_paused = true)]
async fn a_general_mutation_waits_for_departure_without_blocking_independent_primary_input() {
    let (tx, rx) = mpsc::channel(4);
    let (general, qr) = mpsc::channel(2);
    let mut manager = RibManager::new(rx, qr, None, None, BgpMetrics::new());
    let _outputs: Vec<_> = (0..8).map(|i| register(&mut manager, target(i))).collect();
    seed(&mut manager, &lost(257));
    manager.handle_update(down());
    assert!(manager.source_departure.is_some());
    let (reply, mut mutation) = oneshot::channel();
    general
        .try_send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: vec![],
            reply,
        })
        .unwrap();
    let (reply, mut younger) = oneshot::channel();
    general
        .try_send(RibUpdate::QueryInstalledExportChain {
            peer: target(0),
            reply,
        })
        .unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 40), 32);
    tx.try_send(test_routes_received(
        peer_v4(SURVIVOR),
        vec![make_route(prefix, SURVIVOR)],
    ))
    .unwrap();
    for _ in 0..2048 {
        assert!(
            manager.source_departure.is_some(),
            "independent UPDATE must pass a live departure"
        );
        if !manager.departure_page_open() {
            assert!(!manager.offer_paced_service());
        }
        manager.poll_source_departure_turn();
        if manager.loc_rib.get(&Prefix::V4(prefix)).is_some() {
            break;
        }
    }
    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(prefix)).unwrap().peer,
        peer_v4(SURVIVOR)
    );
    assert!(matches!(
        mutation.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        younger.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
    }
    manager.drain_queries(1);
    assert!(mutation.try_recv().is_ok());
    assert!(matches!(
        younger.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    manager.drain_queries(1);
    assert!(younger.try_recv().unwrap().is_some());
}

#[tokio::test(start_paused = true)]
async fn an_overdue_maintenance_drain_leaves_departure_admission_to_a_terminal_seam() {
    let (_tx, rx) = mpsc::channel(4);
    let (general, qr) = mpsc::channel(4);
    let mut manager = RibManager::new(rx, qr, None, None, BgpMetrics::new());
    let _outputs: Vec<_> = (0..8).map(|i| register(&mut manager, target(i))).collect();
    seed(&mut manager, &lost(257));
    manager.service_deadline = Some(tokio::time::Instant::now());
    general.try_send(down()).unwrap();
    assert!(!manager.offer_paced_service());
    let (reply, mut count) = oneshot::channel();
    manager
        .release_primary_reads
        .push_back(RibUpdate::QueryLocRibCount { reply });
    assert!(manager.serve_released_read());
    manager.drain_queries(1);
    assert!(count.try_recv().unwrap() > 0);
    assert!(manager.source_departure.is_none());
    assert!(matches!(
        manager.parked_general.as_deref(),
        Some(RibUpdate::PeerDown { .. })
    ));
    manager.drain_query_budget(1, true);
    assert!(manager.source_departure.is_some());
    assert!(manager.parked_general.is_none());
}

fn queue_register(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
) -> (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    tx.try_send(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id,
        encoder: ReusableExactExportEncoder::new(1, 1),
    })
    .unwrap();
    tx.try_send(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![FAMILY],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    })
    .unwrap();
    let (out_tx, out_rx) = mpsc::channel(256);
    let mut up = test_peer_up(peer, session_id, out_tx.clone());
    if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
        *export_policy = Some(super::update_groups::peer_context_chain());
    }
    tx.try_send(up).unwrap();
    (out_tx, out_rx)
}

fn poll_actor(
    actor: &mut std::pin::Pin<Box<dyn std::future::Future<Output = RibManager>>>,
    cx: &mut std::task::Context<'_>,
) {
    for _ in 0..4096 {
        assert!(actor.as_mut().poll(cx).is_pending());
    }
}

fn fill_channel(
    tx: &mpsc::Sender<OutboundRouteUpdate>,
) -> Vec<mpsc::OwnedPermit<OutboundRouteUpdate>> {
    std::iter::from_fn(|| tx.clone().try_reserve_owned().ok()).collect()
}

fn count_eors(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> usize {
    let mut n = 0;
    while let Ok(u) = rx.try_recv().map(delivered) {
        n += u.end_of_rib.iter().filter(|&&f| f == FAMILY).count();
    }
    n
}

fn drain_channels(
    ch: &mut [(
        mpsc::Sender<OutboundRouteUpdate>,
        mpsc::Receiver<OutboundRouteUpdate>,
    )],
) {
    for (_, r) in ch {
        let _ = count_eors(r);
    }
}

fn seed_rotation_sources(tx: &mpsc::Sender<RibUpdate>, rounds: u8) {
    for k in 0..=rounds {
        let ip = Ipv4Addr::new(198, 51, 100, k + 1);
        let (s_tx, _s_rx) = mpsc::channel(8);
        tx.try_send(test_peer_up(peer_v4(ip), 0, s_tx)).unwrap();
        let routes = (1..=24_u8)
            .map(|i| make_route(Ipv4Prefix::new(Ipv4Addr::new(10, k, 0, i), 32), ip))
            .collect();
        tx.try_send(test_routes_received(peer_v4(ip), routes))
            .unwrap();
    }
}

fn grace_peer(peer: PeerId, deadline: tokio::time::Instant) -> EorGracePeerConfig {
    EorGracePeerConfig {
        peer: peer.into(),
        deadline,
        families: vec![FAMILY],
    }
}

fn send_down(tx: &mpsc::Sender<RibUpdate>, peer: PeerId, session_id: u64) {
    tx.try_send(RibUpdate::PeerDown { peer, session_id })
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn departure_waiter_rotation_prevents_starvation_and_handles_cursor_removal() {
    const ROUNDS: u8 = 20;
    let victim = peer_v4(Ipv4Addr::new(192, 0, 2, 250));
    let low = |j: u8| peer_v4(Ipv4Addr::new(192, 0, 2, j + 1));
    let mid = |j: u8| peer_v4(Ipv4Addr::new(192, 0, 2, j + 10));
    let src = |k: u8| peer_v4(Ipv4Addr::new(198, 51, 100, k + 1));
    let short = tokio::time::Instant::now() + Duration::from_millis(5);
    let long = tokio::time::Instant::now() + Duration::from_secs(60);
    let (tx, rx) = mpsc::channel(4096);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(EorGraceConfig {
            peers: (0..8_u8)
                .map(|j| grace_peer(low(j), long))
                .chain((0..4_u8).map(|j| grace_peer(mid(j), short)))
                .chain([grace_peer(victim, short)])
                .collect(),
            replay_owners: vec![],
        });
    manager.outbound_row_credit_override = None;
    super::distribution_window::untimed_window(&mut manager);
    let mut actor: std::pin::Pin<Box<dyn std::future::Future<Output = RibManager>>> =
        Box::pin(manager.run_actor());
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());

    seed_rotation_sources(&tx, ROUNDS);
    let mut low_ch: Vec<_> = (0..8_u8).map(|j| queue_register(&tx, low(j), 1)).collect();
    let mut mid_ch: Vec<_> = (0..4_u8).map(|j| queue_register(&tx, mid(j), 1)).collect();
    let (v_tx, mut v_rx) = queue_register(&tx, victim, 1);
    poll_actor(&mut actor, &mut cx);
    let _ = count_eors(&mut v_rx);
    drain_channels(&mut mid_ch);

    let mut low_permits: Vec<_> = low_ch.iter().flat_map(|(t, _)| fill_channel(t)).collect();
    let hold: Vec<_> = mid_ch
        .iter()
        .flat_map(|(t, _)| fill_channel(t))
        .chain(fill_channel(&v_tx))
        .collect();
    let extra = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 200), 32),
        Ipv4Addr::new(198, 51, 100, 1),
    );
    tx.try_send(test_routes_received(src(0), vec![extra]))
        .unwrap();
    poll_actor(&mut actor, &mut cx);
    drop(hold);
    let _ = count_eors(&mut v_rx);
    drain_channels(&mut mid_ch);

    tokio::time::advance(Duration::from_millis(5)).await;
    poll_actor(&mut actor, &mut cx);
    send_down(&tx, src(0), 0);
    poll_actor(&mut actor, &mut cx);
    tokio::time::advance(Duration::from_millis(10)).await;
    poll_actor(&mut actor, &mut cx);
    let mut s0_withdrawals = 0;
    while let Ok(u) = v_rx.try_recv().map(delivered) {
        assert!(!u.end_of_rib.contains(&FAMILY));
        s0_withdrawals += u.unicast_withdrawals().count();
    }
    assert_eq!(s0_withdrawals, 24, "D0 withdrawals precede victim EoR");
    // Remove the remembered cursor peer (mid 3) before rotating across departures.
    send_down(&tx, mid(3), 1);
    poll_actor(&mut actor, &mut cx);

    let (mut victim_eors, mut victim_round, mut low_eors) = (0usize, None, 0usize);
    for k in 1..=ROUNDS {
        drop((low_permits, low_ch));
        low_ch = (0..8_u8)
            .map(|j| {
                send_down(&tx, low(j), u64::from(k));
                queue_register(&tx, low(j), u64::from(k) + 1)
            })
            .collect();
        poll_actor(&mut actor, &mut cx);
        low_permits = low_ch
            .iter_mut()
            .flat_map(|(t, r)| {
                low_eors += count_eors(r);
                fill_channel(t)
            })
            .collect();
        send_down(&tx, src(k), 0);
        poll_actor(&mut actor, &mut cx);
        let n = count_eors(&mut v_rx);
        victim_eors += n;
        if n > 0 {
            victim_round.get_or_insert(k);
        }
        drain_channels(&mut mid_ch);
    }
    drop((low_permits, low_ch, tx));
    let manager = actor.await;
    assert_eq!((victim_eors, low_eors), (1, 0));
    assert!(
        victim_round.unwrap() <= 2,
        "bound ceil(12/8)=2, got {victim_round:?}"
    );
    assert!(!manager.eor.owes(victim, FAMILY));
}

#[tokio::test(start_paused = true)]
async fn departure_waiter_bounds_across_cohort_sizes() {
    for count in [1_u8, 8, 9, 40] {
        let bound = usize::from(count).div_ceil(RESYNC_PEERS_PER_TICK);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let (_tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_eor_grace(EorGraceConfig {
                peers: (0..count)
                    .map(|i| EorGracePeerConfig {
                        peer: target(i).into(),
                        deadline,
                        families: vec![FAMILY],
                    })
                    .collect(),
                replay_owners: vec![],
            });
        manager.outbound_row_credit_override = None;
        super::distribution_window::untimed_window(&mut manager);
        let mut outs: Vec<_> = (0..count)
            .map(|i| register(&mut manager, target(i)))
            .collect();
        let src = |k: usize| Ipv4Addr::new(198, 51, 100, u8::try_from(k + 1).unwrap());
        let rows_per_src = (257 / usize::from(count)) + 1;
        for k in 0..bound {
            register_test_peer(&mut manager, peer_v4(src(k)), 0);
            let routes = (0..rows_per_src)
                .map(|r| {
                    let p = Ipv4Prefix::new(
                        Ipv4Addr::from(0x0a00_0000 + u32::try_from(k * 1024 + r).unwrap()),
                        32,
                    );
                    make_route(p, src(k))
                })
                .collect();
            manager.handle_update(test_routes_received(peer_v4(src(k)), routes));
        }
        drain_route_chunks(&mut manager);
        for out in &mut outs {
            while let Ok(u) = out.try_recv().map(delivered) {
                assert!(!u.end_of_rib.contains(&FAMILY));
            }
        }
        for k in 0..bound {
            manager.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(src(k)),
                session_id: 0,
            });
            assert!(manager.source_departure.is_some(), "count={count} k={k}");
            if k == 0 {
                manager.expire_eor_grace(deadline);
                for i in 0..count {
                    manager.settle_eor_now(target(i));
                }
            }
            while manager.source_departure.is_some() {
                manager.advance_source_departure();
            }
            assert_eq!(
                manager.marker_release_pending(),
                k + 1 < bound,
                "count={count} k={k}"
            );
        }
        for (i, out) in outs.iter_mut().enumerate() {
            let (mut eors, mut withdrawals_before) = (0usize, 0usize);
            while let Ok(u) = out.try_recv().map(delivered) {
                if eors == 0 {
                    withdrawals_before += u.unicast_withdrawals().count();
                }
                eors += u.end_of_rib.iter().filter(|&&f| f == FAMILY).count();
            }
            assert_eq!(eors, 1, "count={count} peer={i}");
            assert!(withdrawals_before >= rows_per_src, "count={count} peer={i}");
            assert!(!manager.eor.owes(target(u8::try_from(i).unwrap()), FAMILY));
        }
    }
}
