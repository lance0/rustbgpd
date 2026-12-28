//! Large single events during a cold first-group build. Work counts only.

use super::*;
use crate::loc_rib::RegistrationScanStatus;

const BASE_PER_FAMILY: u16 = 10_000;
const FLAP_ROUTES: u32 = 5_000;

fn flap_prefix(index: u32) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0xac10_0000 + index), 32))
}

fn flap_routes() -> Vec<Route> {
    (0..FLAP_ROUTES)
        .map(|i| route(flap_prefix(i), OTHER, 100))
        .collect()
}

fn populate() -> (RibManager, mpsc::Sender<RibUpdate>, Inventory, Vec<Route>) {
    let (mut manager, primary, base) = fixture(BASE_PER_FAMILY);
    let flap = flap_routes();
    manager.handle_update(test_routes_received(peer_v4(OTHER), flap.clone()));
    drain_route_chunks(&mut manager);
    let mut inventory = base;
    for entry in &flap {
        inventory.insert(entry.prefix, (entry.peer, entry.local_pref()));
    }
    assert_eq!(manager.loc_rib.len(), inventory.len());
    (manager, primary, inventory, flap)
}

fn paced_fallbacks(manager: &RibManager, label: &str, value: &str) -> f64 {
    manager
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_rib_paced_fallback_total")
        .expect("the paced fallback counter is registered")
        .get_metric()
        .iter()
        .filter(|metric| {
            metric
                .get_label()
                .iter()
                .any(|pair| pair.name() == label && pair.value() == value)
        })
        .map(|metric| metric.get_counter().get_value())
        .sum()
}

fn first_group_work() -> (usize, usize) {
    let work = crate::manager::slice_timing::group_work();
    (
        work.get("first_group_discovery").copied().unwrap_or(0),
        work.get("first_group_repairs").copied().unwrap_or(0),
    )
}

/// Count every build attempt and the real discovery/repair work in it. A
/// discarded attempt records the work its repair log lost to overflow.
#[derive(Debug)]
struct BuildAttempts {
    attempts: usize,
    attempt_discovery: usize,
    attempt_repairs: usize,
    discovery_work: usize,
    repair_work: usize,
    last_work: (usize, usize),
    overflows: usize,
    discarded_work: Vec<(usize, usize)>,
    completed: bool,
}

impl BuildAttempts {
    fn new(manager: &RibManager) -> Self {
        let work = first_group_work();
        Self {
            attempts: usize::from(manager.first_group_build.is_some()),
            attempt_discovery: 0,
            attempt_repairs: 0,
            discovery_work: 0,
            repair_work: 0,
            last_work: work,
            overflows: 0,
            discarded_work: Vec::new(),
            completed: false,
        }
    }

    fn work_delta(&mut self) -> (usize, usize) {
        let work = first_group_work();
        let delta = (
            work.0.saturating_sub(self.last_work.0),
            work.1.saturating_sub(self.last_work.1),
        );
        self.last_work = work;
        self.discovery_work += delta.0;
        self.repair_work += delta.1;
        delta
    }

    fn record(
        &mut self,
        manager: &RibManager,
        founder: PeerId,
        had_build: bool,
        was_scanning: bool,
    ) {
        let (discovery, repairs) = self.work_delta();
        let now_build = manager.first_group_build.is_some();
        let now_retiring = manager.first_group_retiring_slots().is_some();
        let now_scanning = now_build && !now_retiring;
        if was_scanning && now_retiring {
            self.overflows += 1;
            self.discarded_work.push((
                self.attempt_discovery + discovery,
                self.attempt_repairs + repairs,
            ));
            self.attempt_discovery = 0;
            self.attempt_repairs = 0;
        } else if was_scanning && now_scanning {
            self.attempt_discovery += discovery;
            self.attempt_repairs += repairs;
        } else if was_scanning && !now_build {
            if manager.grouped_member_of(founder).is_some() {
                self.attempt_discovery += discovery;
                self.attempt_repairs += repairs;
                self.completed = true;
            } else {
                self.overflows += 1;
                self.discarded_work.push((
                    self.attempt_discovery + discovery,
                    self.attempt_repairs + repairs,
                ));
                self.attempt_discovery = 0;
                self.attempt_repairs = 0;
            }
        } else if !had_build && now_scanning {
            self.attempts += 1;
            self.attempt_discovery = discovery;
            self.attempt_repairs = repairs;
        }
    }

    fn turn(&mut self, manager: &mut RibManager, founder: PeerId) {
        let had_build = manager.first_group_build.is_some();
        let was_scanning = had_build && manager.first_group_retiring_slots().is_none();
        manager.advance_pending_initial_registration();
        self.record(manager, founder, had_build, was_scanning);
    }

    fn departure_unit(&mut self, manager: &mut RibManager, founder: PeerId) {
        let had_build = manager.first_group_build.is_some();
        let was_scanning = had_build && manager.first_group_retiring_slots().is_none();
        manager.poll_source_departure_turn();
        self.record(manager, founder, had_build, was_scanning);
    }

    fn drain_departure(&mut self, manager: &mut RibManager, founder: PeerId) {
        for _ in 0..10_000 {
            if manager.source_departure.is_none() {
                return;
            }
            self.departure_unit(manager, founder);
        }
        panic!("source departure did not finish");
    }

    fn finish(&mut self, manager: &mut RibManager, founder: PeerId) {
        for _ in 0..10_000 {
            if manager.grouped_member_of(founder).is_some() && manager.first_group_build.is_none() {
                self.completed = true;
                assert_eq!(manager.pending_initial_registrations.len(), 0);
                return;
            }
            self.turn(manager, founder);
        }
        panic!("first-group build did not finish");
    }
}

fn source_peer_down(manager: &mut RibManager) {
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(OTHER),
        session_id: 0,
    });
    assert!(
        manager.source_departure.is_some(),
        "5,000 withdrawn best routes detach into a paused departure"
    );
}

fn source_peer_returns(manager: &mut RibManager, flap: &[Route]) {
    let threshold = manager.first_group_build_min_routes;
    manager.first_group_build_min_routes = usize::MAX;
    register_test_peer(manager, peer_v4(OTHER), 0);
    manager.first_group_build_min_routes = threshold;
    manager.handle_update(test_routes_received(peer_v4(OTHER), flap.to_vec()));
    assert!(!manager.pending_route_batches.is_empty());
}

#[tokio::test]
async fn flapping_source_keeps_one_first_build_without_overflow() {
    let (mut manager, _primary, inventory, flap) = populate();
    let founder = receiver(1);
    let mut founder_rx = join(&mut manager, founder, 1, &DUAL);
    assert!(manager.first_group_build.is_some());
    let mut attempts = BuildAttempts::new(&manager);

    for cycle in 0..3 {
        for _ in 0..3 {
            attempts.turn(&mut manager, founder);
        }
        assert!(manager.first_group_build.is_some());
        assert!(manager.grouped_member_of(founder).is_none());

        source_peer_down(&mut manager);
        attempts.drain_departure(&mut manager, founder);
        assert_eq!(manager.loc_rib.len(), usize::from(BASE_PER_FAMILY) * 2);
        let overflows = attempts.overflows;
        attempts.turn(&mut manager, founder);
        assert_eq!(attempts.overflows, overflows);
        assert!(
            attempts.discarded_work.is_empty(),
            "cycle {cycle} discarded {:?}",
            attempts.discarded_work
        );
        assert!(manager.first_group_build.is_some());

        source_peer_returns(&mut manager, &flap);
        let mut chunks = 0usize;
        while manager.process_next_route_chunk() {
            chunks += 1;
            if manager.first_group_build.is_some() {
                attempts.turn(&mut manager, founder);
            }
        }
        assert_eq!(
            chunks,
            usize::try_from(FLAP_ROUTES)
                .unwrap()
                .div_ceil(crate::manager::ROUTES_RECEIVED_CHUNK_SIZE)
        );
        assert_eq!(manager.loc_rib.len(), inventory.len());
        assert!(
            manager.grouped_member_of(founder).is_none(),
            "cycle {cycle} completed the build despite the flap"
        );
        assert!(
            founder_rx.try_recv().is_err(),
            "waiting client saw output before the build completed"
        );
    }

    assert_eq!(attempts.overflows, 0);
    assert_eq!(attempts.attempts, 1);
    assert_eq!(attempts.discarded_work, Vec::new());
    assert!(!attempts.completed);
    attempts.finish(&mut manager, founder);
    assert_eq!(attempts.attempts, 1);
    assert!(manager.grouped_member_of(founder).is_some());
    assert_initial(&mut founder_rx, &inventory, &DUAL).await;
    assert!(
        founder_rx.try_recv().is_err(),
        "output after final End-of-RIB"
    );
}

#[tokio::test]
async fn rpki_revalidation_over_4096_routes_keeps_the_first_build() {
    use rustbgpd_rpki::{VrpEntry, VrpTable};

    let (mut manager, _primary, inventory, _flap) = populate();
    let founder = receiver(1);
    let mut founder_rx = join(&mut manager, founder, 1, &DUAL);
    assert!(manager.first_group_build.is_some());
    manager.vrp_table = Some(Arc::new(VrpTable::new(vec![])));
    let mut attempts = BuildAttempts::new(&manager);
    for _ in 0..3 {
        attempts.turn(&mut manager, founder);
    }

    let vrp = VrpEntry {
        prefix: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)),
        prefix_len: 12,
        max_len: 32,
        origin_asn: 65009,
    };
    manager.handle_update(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate {
            table: Arc::new(VrpTable::new(vec![vrp.clone()])),
            delta: Some(vec![vrp]),
        }
        .into(),
        admission: None,
    });
    let mut validation_pages = 0usize;
    if manager.validation_walk.is_some() {
        validation_pages += 1;
    }
    for _ in 0..10_000 {
        if manager.grouped_member_of(founder).is_some() && manager.validation_walk.is_none() {
            break;
        }
        if manager.validation_walk.is_some() {
            manager.advance_validation_walk();
            validation_pages += 1;
        }
        if manager.first_group_build.is_some() {
            attempts.turn(&mut manager, founder);
        }
    }
    assert!(manager.grouped_member_of(founder).is_some());
    assert!(manager.validation_walk.is_none());
    assert_eq!(attempts.overflows, 0);
    assert_eq!(attempts.discarded_work, Vec::new());
    assert!(
        validation_pages > 1,
        "the validation walk covered multiple pages: {validation_pages}"
    );
    let invalid_adj = manager.ribs[&peer_v4(OTHER)]
        .iter()
        .filter(|route| route.validation_state == RpkiValidation::Invalid)
        .count();
    assert_eq!(invalid_adj, usize::try_from(FLAP_ROUTES).unwrap());
    let invalid_loc = manager
        .loc_rib
        .iter()
        .filter(|route| route.validation_state == RpkiValidation::Invalid)
        .count();
    assert_eq!(invalid_loc, usize::try_from(FLAP_ROUTES).unwrap());
    assert_initial(&mut founder_rx, &inventory, &DUAL).await;
    assert!(
        founder_rx.try_recv().is_err(),
        "output after final End-of-RIB"
    );
}

// Give each event the same amount of completed discovery to put at risk.
const DISCOVERY_PAGES: usize = 3;

fn start_bulk_build(
    m: &mut RibManager,
    families: &[(Afi, Safi)],
) -> (BuildAttempts, mpsc::Receiver<OutboundRouteUpdate>) {
    let founder = receiver(1);
    let rx = join(m, founder, 1, families);
    let mut attempts = BuildAttempts::new(m);
    for _ in 0..DISCOVERY_PAGES {
        attempts.turn(m, founder);
    }
    assert_eq!(
        attempts.discovery_work,
        DISCOVERY_PAGES * crate::loc_rib::REGISTRATION_PAGE_SIZE
    );
    assert!(m.first_group_build.is_some());
    (attempts, rx)
}

async fn finish_bulk_build(
    m: &mut RibManager,
    (mut attempts, mut rx): (BuildAttempts, mpsc::Receiver<OutboundRouteUpdate>),
    expected: &Inventory,
    families: &[(Afi, Safi)],
    restarts: usize,
) {
    attempts.finish(m, receiver(1));
    assert_eq!(attempts.attempts, 1 + restarts);
    assert_eq!(
        paced_fallbacks(m, "job", "first_group_build"),
        f64::from(u32::try_from(restarts).unwrap())
    );
    assert_eq!(
        attempts.discarded_work,
        vec![(DISCOVERY_PAGES * crate::loc_rib::REGISTRATION_PAGE_SIZE, 0); restarts]
    );
    assert_initial(&mut rx, expected, families).await;
    assert!(rx.try_recv().is_err(), "output after final End-of-RIB");
}

#[tokio::test]
async fn aspa_update_over_4096_routes_keeps_the_first_build() {
    use rustbgpd_rpki::{AspaRecord, AspaTable};
    use rustbgpd_wire::{AspaValidation, AspaValidationContext, BgpRole};

    let (mut m, _primary, mut expected) = fixture(BASE_PER_FAMILY);
    let context = crate::route::AspaContextId::intern(AspaValidationContext {
        neighbor_asn: Some(65004),
        local_role: Some(BgpRole::Customer),
        first_as_check_exempt: false,
    });
    let rows = (0..FLAP_ROUTES)
        .map(|i| {
            let Prefix::V4(prefix) = flap_prefix(i) else {
                unreachable!()
            };
            let mut row = make_route_with_as_path(prefix, OTHER, vec![65004, 65003, 65002, 65001]);
            row.aspa_context = context;
            expected.insert(row.prefix, (row.peer, 100));
            row
        })
        .collect();
    m.handle_update(test_routes_received(peer_v4(OTHER), rows));
    drain_route_chunks(&mut m);
    let valid = |m: &RibManager| {
        m.loc_rib
            .iter()
            .filter(|row| row.peer == peer_v4(OTHER) && row.aspa_state == AspaValidation::Valid)
            .count()
    };
    assert_eq!(valid(&m), 0);
    let mut build = start_bulk_build(&mut m, &DUAL);
    m.handle_update(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate {
            table: Arc::new(AspaTable::new(
                (65002..=65004)
                    .map(|customer_asn| AspaRecord {
                        customer_asn,
                        provider_asns: vec![customer_asn - 1],
                    })
                    .collect(),
            )),
            changed_customer_asns: None,
        }
        .into(),
        admission: None,
    });
    // Validation gets one page before registration on ordinary actor turns.
    assert!(m.validation_walk.is_some());
    while m.advance_validation_walk() {
        if m.first_group_build.is_some() {
            build.0.turn(&mut m, receiver(1));
        }
    }
    assert_eq!(valid(&m), usize::try_from(FLAP_ROUTES).unwrap());
    finish_bulk_build(&mut m, build, &expected, &DUAL, 0).await;
}

fn v4_eor(peer: PeerId, session_id: u64) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer,
        session_id,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    }
}

fn restart_without_replay(m: &mut RibManager, peer: PeerId) {
    mark_stale_peer(m, peer, false);
    m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: 1,
        peer_restart_state: true,
        peer_gr_helper: true,
        peer_restart_time: 10,
        peer_gr_families: preserved(ipv4_sendable()),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    register_test_peer(m, peer, 1);
    assert_eq!(m.retained_stale_count(peer), u64::from(FLAP_ROUTES));
}

#[tokio::test]
async fn end_of_rib_sweeps_over_4096_unreplayed_routes_during_first_build() {
    let (mut m, _primary, _, _) = populate();
    let peer = peer_v4(OTHER);
    restart_without_replay(&mut m, peer);
    let mut build = start_bulk_build(&mut m, &DUAL);
    m.handle_update(v4_eor(peer, 1));
    assert!(m.paging_retention(), "5,000 stale routes end in pages");
    build.0.drain_departure(&mut m, receiver(1));
    let expected = initial_inventory(BASE_PER_FAMILY);
    assert_eq!(m.loc_rib.len(), expected.len());
    // The build repairs each page's rows before the next one adds more.
    finish_bulk_build(&mut m, build, &expected, &DUAL, 0).await;
}

/// A second source with as many routes as `OTHER`, and both of them.
fn two_large_sources(m: &mut RibManager) -> [PeerId; 2] {
    let third = Ipv4Addr::new(192, 0, 2, 3);
    let second = peer_v4(third);
    register_test_peer(m, second, 0);
    let rows = (FLAP_ROUTES..2 * FLAP_ROUTES)
        .map(|i| route(flap_prefix(i), third, 100))
        .collect();
    m.handle_update(test_routes_received(second, rows));
    drain_route_chunks(m);
    [peer_v4(OTHER), second]
}

#[tokio::test]
async fn two_restarting_sources_leave_the_founder_on_the_paged_path() {
    let (mut m, _primary, _, _) = populate();
    let [first, second] = two_large_sources(&mut m);
    restart_without_replay(&mut m, first);
    restart_without_replay(&mut m, second);

    let mut build = start_bulk_build(&mut m, &DUAL);
    for source in [first, second] {
        m.handle_update(v4_eor(source, 1));
        assert!(m.paging_retention());
        build.0.drain_departure(&mut m, receiver(1));
    }
    finish_bulk_build(&mut m, build, &initial_inventory(BASE_PER_FAMILY), &DUAL, 0).await;
}

#[tokio::test]
async fn enhanced_refresh_sweeps_over_4096_unreplayed_routes_during_first_build() {
    let (mut m, _primary, _, _) = populate();
    let peer = peer_v4(OTHER);
    m.handle_update(RibUpdate::BeginRouteRefresh {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    let build = start_bulk_build(&mut m, &DUAL);
    m.handle_update(RibUpdate::EndRouteRefresh {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    let expected = initial_inventory(BASE_PER_FAMILY);
    assert_eq!(m.loc_rib.len(), expected.len());
    finish_bulk_build(&mut m, build, &expected, &DUAL, 1).await;
}

/// Each sweep takes one turn and overflows the build's repair log.
#[tokio::test]
async fn two_enhanced_refreshes_restart_the_build_twice_and_keep_it_paged() {
    let (mut m, _primary, _, _) = populate();
    let [first, second] = two_large_sources(&mut m);
    let (afi, safi) = (Afi::Ipv4, Safi::Unicast);
    for peer in [first, second] {
        m.handle_update(RibUpdate::BeginRouteRefresh {
            peer,
            session_id: 0,
            afi,
            safi,
        });
    }
    let end = |peer| RibUpdate::EndRouteRefresh {
        peer,
        session_id: 0,
        afi,
        safi,
    };
    let mut build = start_bulk_build(&mut m, &DUAL);
    m.handle_update(end(first));
    // Let retirement finish and put three fresh pages at risk.
    let page = crate::loc_rib::REGISTRATION_PAGE_SIZE;
    for _ in 0..32 {
        build.0.turn(&mut m, receiver(1));
        if build.0.attempts == 2 && build.0.attempt_discovery == DISCOVERY_PAGES * page {
            break;
        }
    }
    assert_eq!(build.0.attempts, 2);
    assert_eq!(build.0.attempt_discovery, DISCOVERY_PAGES * page);
    m.handle_update(end(second));
    // A synchronous handoff would produce the right rows without a third scan.
    finish_bulk_build(&mut m, build, &initial_inventory(BASE_PER_FAMILY), &DUAL, 2).await;
}

// Each full chunk closes the distribution window. With two waiters, moving
// past the fallback at admission can leave every boundary to the warm join.
#[tokio::test]
async fn actor_completes_a_fallback_beside_a_warm_waiter_under_continuous_input() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};

    let (mut m, primary, mut expected) = fixture(1024);
    let (founder, waiter, member) = (receiver(1), receiver(2), receiver(3));
    // A configured outbound limit keeps the primary lane in FIFO order.
    prepare(&mut m, 1, limit_config(&[(member, Some(4096), None)], &[])).unwrap();
    apply(&mut m, 1, true).unwrap();
    let _member_rx = join(&mut m, member, 1, &DUAL[..1]);
    BuildAttempts::new(&m).finish(&mut m, member);
    m.initial_dump_defer_min_routes = 1;
    let mut rx = join(&mut m, founder, 1, &DUAL);
    // Start at the handoff after the founder has exhausted its retries.
    m.live_sessions
        .get_mut(&founder)
        .unwrap()
        .last_mut()
        .unwrap()
        .registration_policy_fallback = true;
    m.advance_first_group_build();
    let _waiter_rx = join(&mut m, waiter, 1, &DUAL[..1]);
    assert!(m.first_group_build.is_none());
    assert_eq!(m.pending_initial_registrations, [founder, waiter]);

    let (reply, during) = oneshot::channel();
    let feed = |pref| {
        let rows = (0..1024)
            .map(|i| route(prefixes(i)[0], SOURCE, pref))
            .collect();
        primary
            .try_send(test_routes_received(peer_v4(SOURCE), rows))
            .unwrap();
    };
    for pref in 101..109 {
        feed(pref);
    }
    primary
        .try_send(RibUpdate::QueryPeerUpdateGroup {
            peer: founder,
            reply,
        })
        .unwrap();
    feed(109);
    let actor = tokio::spawn(m.run_actor());
    assert!(
        !during.await.unwrap().is_empty(),
        "missed every batch boundary"
    );
    for i in 0..1024 {
        expected.insert(prefixes(i)[0], (peer_v4(SOURCE), 101));
    }
    assert_initial(&mut rx, &expected, &DUAL).await;
    drop(primary);
    actor.await.unwrap();
}

// Keep the FIFO nonempty across sweeps. Each refill gets its normal chunk
// turns, but an empty refresh window removes all 5,000 keys at once.
#[tokio::test]
async fn repeated_empty_refreshes_cannot_starve_a_cold_founder() {
    const CYCLES: usize = 8;
    let (mut m, primary, base) = fixture(BASE_PER_FAMILY);
    let peer = peer_v4(OTHER);
    let founder = receiver(1);
    let mut rx = join(&mut m, founder, 1, &DUAL);
    assert!(m.first_group_build.is_some());
    for _ in 0..CYCLES {
        for update in [
            test_routes_received(peer, flap_routes()),
            RibUpdate::BeginRouteRefresh {
                peer,
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
            RibUpdate::EndRouteRefresh {
                peer,
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            },
        ] {
            primary.try_send(update).unwrap();
        }
    }

    // Same primary/build alternation as the registration branch in run().
    let mut search = 0;
    let mut turns = 0;
    let mut primary_turns = 0;
    while m.grouped_member_of(founder).is_none() {
        assert!(turns < 256, "registration did not finish");
        if m.drain_ready_updates().await {
            primary_turns += 1;
        }
        if !m.pending_route_batches.is_empty()
            || (m.can_receive_release_primary() && m.primary_backlog() > 0)
        {
            m.advance_busy_first_group(&mut search);
        } else {
            m.advance_pending_initial_registration();
        }
        turns += 1;
    }
    let remaining = m.primary_backlog();
    let overflows = paced_fallbacks(&m, "job", "first_group_build");
    eprintln!(
        "{CYCLES} refreshes: {overflows} overflows, {turns} registration turns, \
         {primary_turns} primary turns, {remaining} queued at registration"
    );

    // Publication can fall on either side of the sweep, never mid-refill.
    let mut wire = base.clone();
    if m.loc_rib.len() != base.len() {
        wire.extend((0..FLAP_ROUTES).map(|i| (flap_prefix(i), (peer, 100))));
    }
    assert_initial(&mut rx, &wire, &DUAL).await;
    while m.drain_ready_updates().await {
        while let Ok(update) = rx.try_recv() {
            for &(prefix, path_id) in update.unicast_withdrawals() {
                assert_eq!(path_id, 0);
                wire.remove(&prefix);
            }
            for row in update.announce.iter() {
                assert_eq!(row.path_id, 0);
                wire.insert(row.prefix, (row.peer, row.local_pref()));
            }
        }
    }
    assert_eq!(wire, base);
    assert!(remaining >= 3, "joined only once the refresh stream ended");
    assert_eq!(overflows, 4.0);
    assert_eq!(paced_fallbacks(&m, "cause", "scan_repair_limit"), overflows);
    // Eight primary turns per cycle: admission, five chunks and two markers.
    // Allow one cycle per attempt plus two for retirement and the batch boundary.
    assert!(turns <= 6 * 8, "registration took {turns} turns");
}

#[tokio::test(start_paused = true)]
async fn lease_expiry_withdraws_over_4096_routes_during_first_build() {
    let (mut m, _primary, expected) = fixture(BASE_PER_FAMILY);
    for i in 0..FLAP_ROUTES {
        let mut row = route(flap_prefix(i), Ipv4Addr::UNSPECIFIED, 100);
        row.origin_type = crate::route::RouteOrigin::Local;
        row.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED),
        ]);
        let (reply, mut rx) = oneshot::channel();
        m.handle_update(RibUpdate::InjectLeasedRoute {
            route: row,
            owner: "controller".to_string(),
            lease_seconds: 30,
            reply,
        });
        rx.try_recv().unwrap().unwrap();
    }
    assert_eq!(
        m.loc_rib.len(),
        expected.len() + usize::try_from(FLAP_ROUTES).unwrap()
    );
    let build = start_bulk_build(&mut m, &DUAL);
    tokio::time::advance(Duration::from_secs(31)).await;
    let (leases, _) = m.injection_leases.take_expired();
    assert_eq!(leases.len(), 1);
    m.handle_update(RibUpdate::ExpireInjectionLeases { leases });
    assert_eq!(m.loc_rib.len(), expected.len());
    finish_bulk_build(&mut m, build, &expected, &DUAL, 1).await;
}

#[tokio::test(start_paused = true)]
async fn selection_release_over_4096_routes_during_other_family_first_build() {
    use crate::manager::tests::{lifecycle::test_session_routes_received, paced_selection_release};

    // A held family excludes its own founder. The other family is eligible
    // and shares the same Loc-RIB registration scan.
    let (_primary, rx) = mpsc::channel(32);
    let mut m = paced_selection_release::gated_source(rx);
    m.test_force_ungrouped = false;
    // Match fixture(): isolate the build from the separate paced replay.
    m.initial_member_replays.min_routes = Some(usize::MAX);
    m.outbound_row_credit_override = None;
    let expected: Inventory = (0..BASE_PER_FAMILY)
        .map(|i| (prefixes(i)[1], (peer_v4(SOURCE), 100)))
        .collect();
    let rows = expected
        .keys()
        .copied()
        .chain((0..FLAP_ROUTES).map(flap_prefix))
        .map(|prefix| route(prefix, SOURCE, 100))
        .collect();
    m.handle_update(test_session_routes_received(peer_v4(SOURCE), 1, rows));
    drain_route_chunks(&mut m);
    assert_eq!(m.loc_rib.len(), expected.len());
    let build = start_bulk_build(&mut m, &DUAL[1..]);
    m.handle_update(v4_eor(peer_v4(SOURCE), 1));
    // The release branch continues before the registration branch.
    assert!(m.unicast_release_runnable());
    drain_unicast_release(&mut m);
    assert!(!m.selection_deferred(DUAL[0]));
    assert_eq!(
        m.loc_rib.len(),
        expected.len() + usize::try_from(FLAP_ROUTES).unwrap()
    );
    finish_bulk_build(&mut m, build, &expected, &DUAL[1..], 1).await;
}

#[tokio::test]
async fn gr_expiry_over_4096_stale_routes_keeps_the_first_build() {
    let (mut manager, _primary, inventory, flap) = populate();
    let source = peer_v4(OTHER);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: source,
        session_id: 0,
        restart_time: 10,
        stale_routes_time: 30,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    drain_source_departure(&mut manager);
    assert_eq!(manager.retained_stale_count(source), u64::from(FLAP_ROUTES));

    let founder = receiver(1);
    let mut founder_rx = join(&mut manager, founder, 1, &DUAL);
    let mut attempts = BuildAttempts::new(&manager);
    for _ in 0..3 {
        attempts.turn(&mut manager, founder);
    }
    assert!(manager.first_group_build.is_some());

    manager.sweep_gr_stale(source);
    assert!(manager.source_departure.is_some());
    attempts.drain_departure(&mut manager, founder);
    assert_eq!(manager.loc_rib.len(), usize::from(BASE_PER_FAMILY) * 2);
    assert_ne!(
        manager.loc_rib.registration_scan_status(),
        RegistrationScanStatus::Overflow
    );
    let overflows = attempts.overflows;
    attempts.turn(&mut manager, founder);
    assert_eq!(attempts.overflows, overflows);
    assert_eq!(attempts.discarded_work, Vec::new());
    assert!(
        founder_rx.try_recv().is_err(),
        "waiting client saw output before the build completed"
    );

    attempts.finish(&mut manager, founder);
    assert_eq!(attempts.attempts, 1);
    assert!(manager.grouped_member_of(founder).is_some());
    let mut expected = inventory;
    for entry in &flap {
        expected.remove(&entry.prefix);
    }
    assert_eq!(expected.len(), usize::from(BASE_PER_FAMILY) * 2);
    assert_initial(&mut founder_rx, &expected, &DUAL).await;
    assert!(
        founder_rx.try_recv().is_err(),
        "output after final End-of-RIB"
    );
}

#[tokio::test]
async fn departure_finishes_while_a_retained_replay_waits_for_the_build() {
    let (mut manager, _primary, _inventory, _flap) = populate();
    let founder = receiver(1);
    let _founder_rx = join(&mut manager, founder, 1, &DUAL);
    let mut attempts = BuildAttempts::new(&manager);
    for _ in 0..3 {
        attempts.turn(&mut manager, founder);
    }
    source_peer_down(&mut manager);
    manager.retain_first_group_intent(RibUpdate::PeerDown {
        peer: receiver(2),
        session_id: 0,
    });
    assert!(manager.first_group_replay_due());
    let mut turns = 0usize;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        turns += 1;
        assert!(turns < 10_000, "departure waited for the build");
    }
    assert!(turns > 0);
    assert!(manager.first_group_build.is_some());
    assert!(manager.first_group_replay_due());
    assert_eq!(manager.loc_rib.len(), usize::from(BASE_PER_FAMILY) * 2);
}

#[test]
fn departure_without_build_keeps_turn_and_page_work() {
    let (mut manager, _primary, _inventory, _flap) = populate();
    assert!(manager.first_group_build.is_none());
    let work_before = first_group_work();
    let _ = crate::manager::source_departure::take_departure_pages();
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(OTHER),
        session_id: 0,
    });
    assert!(manager.source_departure.is_some());
    let mut turns = 0usize;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        turns += 1;
        assert!(turns < 10_000);
    }
    let pages = crate::manager::source_departure::take_departure_pages();
    assert!(pages > 0 && pages <= turns, "turns={turns} pages={pages}");
    assert_eq!(
        first_group_work(),
        work_before,
        "a departure with no active build does no first-group work"
    );
    assert_eq!(manager.loc_rib.len(), usize::from(BASE_PER_FAMILY) * 2);
}

/// Stage a cold build until its scan is Ready while a synthetic multi-chunk
/// withdrawal keeps it unpublished. Draining the chunks leaves the build
/// complete and still unpublished, ready for a departure to publish it.
fn stage_ready_first_build(manager: &mut RibManager, founder: PeerId) {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    let mut hold = test_routes_received(peer, Vec::new());
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut hold else {
        unreachable!()
    };
    *withdrawn = (0..2 * crate::manager::ROUTES_RECEIVED_CHUNK_SIZE)
        .map(|i| {
            (
                Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::from(0xe000_0000 + u32::try_from(i).unwrap()),
                    32,
                )),
                0,
            )
        })
        .collect();
    manager.handle_update(hold);
    assert!(!manager.pending_route_batches.is_empty());
    for _ in 0..10_000 {
        if manager.loc_rib.registration_scan_status() == RegistrationScanStatus::Ready {
            break;
        }
        manager.advance_first_group_build();
    }
    assert_eq!(
        manager.loc_rib.registration_scan_status(),
        RegistrationScanStatus::Ready
    );
    assert_eq!(manager.grouped_member_of(founder), None);
    assert!(
        manager.first_group_build.is_some(),
        "the pending route batch keeps the ready build unpublished"
    );
    while manager.process_next_route_chunk() {}
    assert!(manager.pending_route_batches.is_empty());
    assert!(manager.first_group_build.is_some());
}

fn departure_pair_prefixes() -> (Prefix, Prefix) {
    (prefixes(9_000)[1], prefixes(9_001)[1])
}

async fn finish_actor(
    primary: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<RibManager>,
) -> RibManager {
    drop(primary);
    tokio::time::timeout(Duration::from_secs(30), actor)
        .await
        .expect("actor did not exit after all senders closed")
        .unwrap_or_else(|error| panic!("RIB actor failed: {error}"))
}

fn departure_fixture() -> (
    RibManager,
    mpsc::Sender<RibUpdate>,
    Inventory,
    Prefix,
    Prefix,
) {
    let (mut manager, primary, _base) = fixture(1);
    let (withdrawn, replaced) = departure_pair_prefixes();
    let other = peer_v4(OTHER);
    let mut from_source = vec![route(withdrawn, SOURCE, 100), route(replaced, SOURCE, 100)];
    let padding = u32::from(BASE_PER_FAMILY) + 2_000;
    from_source.extend((0..padding).map(|i| route(flap_prefix(i), SOURCE, 100)));
    manager.handle_update(test_routes_received(peer_v4(SOURCE), from_source));
    manager.handle_update(test_routes_received(
        other,
        vec![route(replaced, OTHER, 50)],
    ));
    drain_route_chunks(&mut manager);
    register_test_peer(&mut manager, peer_v4(Ipv4Addr::new(192, 0, 2, 3)), 0);
    let expected = Inventory::from([(replaced, (other, 50))]);
    (manager, primary, expected, withdrawn, replaced)
}

async fn departure_never_registers_a_waiting_client(cold_founder: bool) {
    let (mut manager, primary, expected, withdrawn, replaced) = departure_fixture();
    let (client, receiver) = if cold_founder {
        let founder = receiver(1);
        let rx = join(&mut manager, founder, 1, &[(Afi::Ipv6, Safi::Unicast)]);
        (founder, rx)
    } else {
        let member = receiver(1);
        let _member_rx = join(&mut manager, member, 1, &[(Afi::Ipv6, Safi::Unicast)]);
        finish(&mut manager);
        assert!(manager.grouped_member_of(member).is_some());
        let cold = receiver(3);
        let _cold_rx = join(&mut manager, cold, 3, &[(Afi::Ipv4, Safi::Unicast)]);
        assert!(manager.first_group_build.is_some());
        let warm = receiver(2);
        let rx = join(&mut manager, warm, 2, &[(Afi::Ipv6, Safi::Unicast)]);
        assert!(manager.pending_initial_registrations.contains(&warm));
        (warm, rx)
    };
    if cold_founder {
        stage_ready_first_build(&mut manager, client);
    }
    assert!(
        manager.pending_initial_registrations.contains(&client),
        "cold_founder={cold_founder}: the waiting client must be queued"
    );
    if cold_founder {
        assert_eq!(
            manager.loc_rib.registration_scan_status(),
            RegistrationScanStatus::Ready
        );
        assert!(manager.first_group_build.is_some());
    }
    let mut receiver = receiver;
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 0,
    });
    assert!(manager.source_departure.is_some());
    assert!(manager.departure_input_page_due());
    assert!(
        !manager.first_group_replay_due(),
        "cold_founder={cold_founder}: no retained replay owns the build slot"
    );
    let actor = tokio::spawn(manager.run_actor());
    assert_initial(&mut receiver, &expected, &[(Afi::Ipv6, Safi::Unicast)]).await;
    assert!(
        receiver.try_recv().is_err(),
        "cold_founder={cold_founder}: output after End-of-RIB"
    );
    let manager = finish_actor(primary, actor).await;
    assert_eq!(manager.loc_rib.len(), 1);
    assert!(manager.loc_rib.get(&replaced).is_some());
    assert!(manager.loc_rib.get(&withdrawn).is_none());
    assert!(receiver.is_empty());
}

/// A warm joiner of an existing group waits through a source departure for
/// the post-departure table, including one withdrawn and one replaced prefix.
#[tokio::test]
async fn warm_joiner_departure_never_registers_before_its_table_settles() {
    departure_never_registers_a_waiting_client(false).await;
}

/// A cold founder waits through a source departure for the post-departure
/// table, including one withdrawn and one replaced prefix.
#[tokio::test]
async fn cold_founder_departure_never_registers_before_its_table_settles() {
    departure_never_registers_a_waiting_client(true).await;
}

fn mark_stale_peer(manager: &mut RibManager, peer: PeerId, llgr: bool) {
    let family = (Afi::Ipv4, Safi::Unicast);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: if llgr { 0 } else { 10 },
        stale_routes_time: if llgr { 360 } else { 30 },
        gr_families: vec![family],
        peer_notification_gr: false,
        peer_llgr_capable: llgr,
        peer_llgr_families: if llgr {
            vec![rustbgpd_wire::LlgrFamily {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                forwarding_preserved: true,
                stale_time: 3600,
            }]
        } else {
            vec![]
        },
        llgr_stale_time: if llgr { 3600 } else { 0 },
    });
    drain_source_departure(manager);
}

fn disjoint_update_prefix() -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 99), 32))
}

std::thread_local! {
    static CUTOFF_UPDATE_VIOLATION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

async fn shared_expiry_keeps_the_first_build(llgr: bool) {
    let (mut manager, primary, _inventory, _flap) = populate();
    let first = peer_v4(OTHER);
    let second = peer_v4(Ipv4Addr::new(192, 0, 2, 3));
    let third = peer_v4(Ipv4Addr::new(192, 0, 2, 4));
    register_test_peer(&mut manager, second, 0);
    register_test_peer(&mut manager, third, 0);
    manager.handle_update(test_routes_received(
        second,
        vec![route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32)),
            Ipv4Addr::new(192, 0, 2, 3),
            100,
        )],
    ));
    drain_route_chunks(&mut manager);
    mark_stale_peer(&mut manager, first, llgr);
    mark_stale_peer(&mut manager, second, llgr);
    let deadline = if llgr {
        let deadline = manager.next_llgr_deadline().expect("LLGR deadline");
        assert_eq!(
            manager
                .llgr_stale_deadlines
                .get(&(first, Afi::Ipv4, Safi::Unicast)),
            Some(&deadline)
        );
        assert_eq!(
            manager
                .llgr_stale_deadlines
                .get(&(second, Afi::Ipv4, Safi::Unicast)),
            Some(&deadline)
        );
        crate::manager::graceful_restart::StaleExpiry::Llgr(deadline)
    } else {
        let deadline = manager.next_gr_deadline().expect("GR deadline");
        assert_eq!(manager.gr_stale_deadlines.get(&first), Some(&deadline));
        assert_eq!(manager.gr_stale_deadlines.get(&second), Some(&deadline));
        crate::manager::graceful_restart::StaleExpiry::Gr(deadline)
    };
    assert_eq!(manager.retained_stale_count(first), u64::from(FLAP_ROUTES));
    assert_eq!(manager.retained_stale_count(second), 1);

    let founder = receiver(1);
    let mut founder_rx = join(&mut manager, founder, 1, &DUAL);
    let mut attempts = BuildAttempts::new(&manager);
    for _ in 0..3 {
        attempts.turn(&mut manager, founder);
    }
    assert!(manager.first_group_build.is_some());

    manager.advance_stale_expiry(deadline);
    assert!(manager.source_departure.is_some());
    assert!(
        manager.stale_expiry.is_some(),
        "the second peer at the same cutoff keeps the shared expiry pending"
    );
    assert_eq!(manager.retained_stale_count(first), 0);
    assert_eq!(manager.retained_stale_count(second), 1);
    let disjoint = disjoint_update_prefix();
    primary
        .try_send(test_routes_received(
            third,
            vec![route(disjoint, Ipv4Addr::new(192, 0, 2, 4), 100)],
        ))
        .unwrap();
    CUTOFF_UPDATE_VIOLATION.with(|violation| violation.set(false));
    manager.actor_turn_check = Some(|m| {
        if m.stale_expiry.is_some() && m.loc_rib.get(&disjoint_update_prefix()).is_some() {
            CUTOFF_UPDATE_VIOLATION.with(|violation| violation.set(true));
        }
    });
    let actor = tokio::spawn(manager.run_actor());
    let mut expected = initial_inventory(BASE_PER_FAMILY);
    expected.insert(disjoint, (third, 100));
    assert_initial(&mut founder_rx, &expected, &DUAL).await;
    assert!(founder_rx.try_recv().is_err());
    let manager = finish_actor(primary, actor).await;
    assert_eq!(
        paced_fallbacks(&manager, "job", "first_group_build"),
        0.0,
        "the shared expiry restarted the build"
    );
    assert!(
        !CUTOFF_UPDATE_VIOLATION.with(std::cell::Cell::get),
        "the disjoint UPDATE crossed the shared cutoff"
    );
    assert!(manager.stale_expiry.is_none());
    assert!(manager.source_departure.is_none());
    assert_eq!(manager.loc_rib.len(), expected.len());
    for (prefix, &(peer, local_pref)) in &expected {
        assert_eq!(
            manager
                .loc_rib
                .get(prefix)
                .map(|route| (route.peer, route.local_pref())),
            Some((peer, local_pref)),
            "{prefix}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn shared_gr_expiry_keeps_the_first_build() {
    shared_expiry_keeps_the_first_build(false).await;
}

#[tokio::test(start_paused = true)]
async fn shared_llgr_expiry_keeps_the_first_build() {
    shared_expiry_keeps_the_first_build(true).await;
}

#[tokio::test(start_paused = true)]
async fn ready_member_replay_does_not_starve_the_first_build_during_departure() {
    let (mut manager, _primary, _expected, _withdrawn, _replaced) = departure_fixture();
    manager.initial_member_replays.min_routes = Some(1);
    let replay_threshold = manager.first_group_build_min_routes;
    manager.first_group_build_min_routes = usize::MAX;
    let member = receiver(2);
    let mut member_rx = join(&mut manager, member, 2, &[(Afi::Ipv4, Safi::Unicast)]);
    manager.first_group_build_min_routes = replay_threshold;
    for _ in 0..256 {
        if manager.is_initial_member_replay(member) {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    assert!(manager.is_initial_member_replay(member));
    for _ in 0..256 {
        if member_rx.try_recv().is_ok() {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    assert!(
        !member_rx.is_empty() || manager.initial_member_replays.runnable(),
        "the replay has started and remains unfinished"
    );
    let (reply, _pending) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer: member,
        reply,
        done: None,
    });
    assert!(manager.initial_member_replays.runnable());
    let founder = receiver(1);
    let _founder_rx = join(&mut manager, founder, 1, &DUAL);
    assert!(manager.first_group_build.is_some());
    let mut attempts = BuildAttempts::new(&manager);
    for _ in 0..3 {
        attempts.turn(&mut manager, founder);
    }

    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 0,
    });
    assert!(manager.source_departure.is_some());
    let mut input_pages = 0usize;
    for _ in 0..10_000 {
        if manager.source_departure.is_none() {
            break;
        }
        let loc_before = manager.loc_rib.len();
        let retirement = manager.departure_input_page_due() || manager.departure_private_page_due();
        let work_before = first_group_work();
        attempts.departure_unit(&mut manager, founder);
        let work_after = first_group_work();
        if !retirement {
            assert_eq!(work_before, work_after, "delivery cannot also build a page");
        }
        if manager.loc_rib.len() < loc_before {
            input_pages += 1;
            assert!(
                work_after.0 > work_before.0 || work_after.1 > work_before.1,
                "input page {input_pages} gave the build no page"
            );
        }
    }
    assert!(manager.source_departure.is_none());
    assert!(input_pages > 0);
    assert_eq!(attempts.overflows, 0);
    assert_eq!(attempts.discarded_work, Vec::new());
    assert!(
        attempts.repair_work > 0,
        "the build repaired during the departure"
    );
    assert!(
        manager.first_group_build.is_some(),
        "the build survived the departure"
    );
    assert!(manager.is_initial_member_replay(member));
}

#[tokio::test]
async fn long_departure_keeps_the_build_for_a_waiting_command() {
    use crate::manager::first_group_build::BEHIND_TURNS_BEFORE_SEAL;
    use crate::manager::source_departure::take_departure_pages;

    let (mut manager, _primary, _expected) = fixture(0);
    let (out, mut incumbent_rx) = mpsc::channel(32);
    let mut up = test_peer_up(receiver(1), 1, out);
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
    *sendable_families = DUAL.to_vec();
    *export_policy = Some(deny_default_prefix_chain());
    manager.handle_update(up);
    finish(&mut manager);
    while incumbent_rx.try_recv().is_ok() {}
    let incumbent = receiver(1);
    let routes: Vec<Route> = (0..70_000u32)
        .map(|i| {
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0xac10_0000 + i), 32)),
                SOURCE,
                100,
            )
        })
        .collect();
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes));
    drain_route_chunks(&mut manager);
    let founder = receiver(100);
    let _founder_rx = join(&mut manager, founder, 1, &DUAL);
    assert!(manager.first_group_build.is_some());

    let (command, mut response) = other_destination(incumbent, 0xfde8_2415);
    manager.handle_update(command);
    assert!(manager.first_group_pending_writer().is_some());
    assert_eq!(manager.first_group_deferred_intents.len(), 1);

    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 0,
    });
    assert!(manager.source_departure.is_some());
    let _ = take_departure_pages();
    let mut units = 0usize;
    let mut restarted = None;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        units += 1;
        assert!(units < 20_000, "source departure did not finish");
        if manager.first_group_retiring_slots().is_some() {
            restarted.get_or_insert(units);
        }
    }
    let pages = take_departure_pages();
    assert!(
        pages > usize::from(BEHIND_TURNS_BEFORE_SEAL),
        "expected a long departure, got {pages} pages in {units} units"
    );
    assert_eq!(paced_fallbacks(&manager, "cause", "lag"), 0.0);
    assert_eq!(restarted, None, "the build restarted during the departure");
    assert!(manager.first_group_build.is_some());

    let (mut primary_due, mut search) = (true, 0usize);
    let mut replied = false;
    for turn in 1..=20_000 {
        let sealed = manager.first_group_commit_remaining == Some(0)
            && manager.first_group_pending_writer().is_some();
        owner_turn(&mut manager, sealed, &mut primary_due, &mut search).await;
        if let Ok(result) = response.try_recv() {
            result.expect("waiting policy command failed");
            replied = true;
            break;
        }
        assert!(turn < 20_000, "waiting policy command did not complete");
    }
    assert!(replied);
    assert_eq!(paced_fallbacks(&manager, "cause", "lag"), 0.0);
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one departure and UPDATE order read top to bottom"
)]
async fn admitted_multi_chunk_update_gives_the_build_a_page_per_chunk_during_departure() {
    use crate::manager::ROUTES_RECEIVED_CHUNK_SIZE;

    let (mut manager, primary, expected, withdrawn, replaced) = departure_fixture();
    let founder = receiver(1);
    let (founder_tx, mut founder_rx) = mpsc::channel(16_384);
    let mut up = test_peer_up(founder, 1, founder_tx);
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
    *sendable_families = DUAL.to_vec();
    manager.handle_update(up);
    assert!(manager.first_group_build.is_some());
    let third_ip = Ipv4Addr::new(192, 0, 2, 4);
    let third = peer_v4(third_ip);
    register_test_peer(&mut manager, third, 0);
    let extra: Vec<Route> = (0..5_000u32)
        .map(|i| {
            route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0xcb00_7100 + i), 32)),
                third_ip,
                100,
            )
        })
        .collect();
    let mut final_expected = expected;
    for entry in &extra {
        final_expected.insert(entry.prefix, (third, 100));
    }
    let first_extra = extra[0].prefix;
    let chunks = extra.len().div_ceil(ROUTES_RECEIVED_CHUNK_SIZE);
    primary
        .try_send(test_routes_received(third, extra))
        .unwrap();
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 0,
    });
    assert!(manager.source_departure.is_some());
    let mut admission_units = 0usize;
    while manager.pending_route_batches.is_empty() {
        assert!(manager.source_departure.is_some());
        manager.poll_source_departure_turn();
        admission_units += 1;
        assert!(admission_units < 10_000, "UPDATE was never admitted");
    }
    assert!(manager.source_departure.is_some());
    assert!(manager.first_group_build.is_some());
    assert!(manager.grouped_member_of(founder).is_none());

    let mut work_before = first_group_work();
    let mut chunk_progress = Vec::with_capacity(chunks);
    let mut chunk_turns = 0usize;
    while !manager.pending_route_batches.is_empty() {
        manager.poll_source_departure_turn();
        let work_after = first_group_work();
        chunk_progress.push((
            work_after.0.saturating_sub(work_before.0),
            work_after.1.saturating_sub(work_before.1),
        ));
        work_before = work_after;
        chunk_turns += 1;
        assert!(chunk_turns <= chunks + 2, "chunks did not finish");
        assert!(
            manager.first_group_retiring_slots().is_none(),
            "the build restarted during chunk {chunk_turns}"
        );
        assert!(
            manager.grouped_member_of(founder).is_none(),
            "the build published before the departure and UPDATE finished"
        );
        assert!(founder_rx.try_recv().is_err());
    }
    assert_eq!(chunk_turns, chunks);
    for (index, progress) in chunk_progress.iter().enumerate() {
        assert!(
            progress.0 + progress.1 > 0,
            "chunk {} gave the build no private page",
            index + 1
        );
    }
    assert!(manager.source_departure.is_some());
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        assert!(manager.first_group_retiring_slots().is_none());
        assert!(manager.grouped_member_of(founder).is_none());
        assert!(founder_rx.try_recv().is_err());
        admission_units += 1;
        assert!(admission_units < 20_000, "departure did not finish");
    }
    assert!(manager.grouped_member_of(founder).is_none());
    assert!(manager.loc_rib.get(&withdrawn).is_none());
    assert!(manager.loc_rib.get(&replaced).is_some());
    assert!(manager.loc_rib.get(&first_extra).is_some());
    let actor = tokio::spawn(manager.run_actor());
    assert_initial(&mut founder_rx, &final_expected, &DUAL).await;
    assert!(founder_rx.try_recv().is_err());
    let manager = finish_actor(primary, actor).await;
    assert!(manager.loc_rib.get(&withdrawn).is_none());
    assert!(manager.loc_rib.get(&replaced).is_some());
    assert!(manager.loc_rib.get(&first_extra).is_some());
}
