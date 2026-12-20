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

/// Count every build attempt, the pages staged in it, and the pages discarded
/// when an event overflows its repair log.
#[derive(Debug, Default)]
struct BuildAttempts {
    attempts: usize,
    attempt_pages: usize,
    overflows: usize,
    discarded_pages: Vec<usize>,
    completed: bool,
}

impl BuildAttempts {
    fn new(manager: &RibManager) -> Self {
        Self {
            attempts: usize::from(manager.first_group_build.is_some()),
            ..Self::default()
        }
    }

    fn turn(&mut self, manager: &mut RibManager, founder: PeerId) {
        let had_build = manager.first_group_build.is_some();
        let was_scanning = had_build && manager.first_group_retiring_slots().is_none();
        manager.advance_pending_initial_registration();
        let now_build = manager.first_group_build.is_some();
        let now_retiring = manager.first_group_retiring_slots().is_some();
        let now_scanning = now_build && !now_retiring;
        if was_scanning && now_retiring {
            self.overflows += 1;
            self.discarded_pages.push(self.attempt_pages);
            self.attempt_pages = 0;
        } else if was_scanning && now_scanning {
            self.attempt_pages += 1;
        } else if was_scanning && !now_build {
            if manager.grouped_member_of(founder).is_some() {
                self.attempt_pages += 1;
                self.completed = true;
            } else {
                self.overflows += 1;
                self.discarded_pages.push(self.attempt_pages);
                self.attempt_pages = 0;
            }
        } else if !had_build && now_scanning {
            self.attempts += 1;
            self.attempt_pages = 1;
        }
    }

    fn wait_for_scanning(&mut self, manager: &mut RibManager, founder: PeerId) {
        for _ in 0..64 {
            if manager.first_group_build.is_some() && manager.first_group_retiring_slots().is_none()
            {
                return;
            }
            self.turn(manager, founder);
        }
        panic!("first-group build did not start another attempt");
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
    drain_source_departure(manager);
    assert_eq!(manager.loc_rib.len(), usize::from(BASE_PER_FAMILY) * 2);
    assert_eq!(
        manager.loc_rib.registration_scan_status(),
        RegistrationScanStatus::Overflow,
        "one 5,000-key event exceeds the 4,096-key repair log"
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
async fn flapping_source_restarts_the_first_build_on_every_large_event() {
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
        let overflows = attempts.overflows;
        attempts.turn(&mut manager, founder);
        assert_eq!(attempts.overflows, overflows + 1);
        assert_eq!(attempts.discarded_pages.len(), cycle + 1);
        assert!(attempts.discarded_pages[cycle] >= 3);
        attempts.wait_for_scanning(&mut manager, founder);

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

    assert_eq!(attempts.overflows, 3);
    assert_eq!(attempts.attempts, 4);
    assert_eq!(attempts.discarded_pages, vec![3, 9, 9]);
    assert!(!attempts.completed);
    attempts.finish(&mut manager, founder);
    assert_eq!(attempts.attempts, 4);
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
    manager.handle_update(RibUpdate::RpkiCacheUpdate {
        table: Arc::new(VrpTable::new(vec![vrp.clone()])),
        delta: Some(vec![vrp]),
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
    assert_eq!(attempts.discarded_pages, Vec::<usize>::new());
    assert_eq!(validation_pages, 5);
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

#[tokio::test]
async fn gr_expiry_over_4096_stale_routes_restarts_the_first_build_once() {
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
    drain_source_departure(&mut manager);
    assert_eq!(manager.loc_rib.len(), usize::from(BASE_PER_FAMILY) * 2);
    assert_eq!(
        manager.loc_rib.registration_scan_status(),
        RegistrationScanStatus::Overflow
    );
    attempts.turn(&mut manager, founder);
    assert_eq!(attempts.overflows, 1);
    assert_eq!(attempts.discarded_pages, vec![3]);
    assert!(
        founder_rx.try_recv().is_err(),
        "waiting client saw output before the build completed"
    );

    attempts.finish(&mut manager, founder);
    assert_eq!(attempts.attempts, 2);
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
