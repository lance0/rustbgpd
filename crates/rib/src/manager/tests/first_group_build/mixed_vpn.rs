//! First tables for grouped single-best reflector clients with unicast and VPN.

mod histories;
mod rtc;

use super::*;
use crate::manager::slice_timing::checkpoint_count;
use crate::manager::tests::cursor_presize::prefix_dataset;
use crate::manager::tests::exportability::MockExactExportEncoder;
use crate::manager::tests::local_route_export::allowed_dataset_chain;
use crate::manager::tests::orr_and_held_first_table::PageSizeGuard;
use crate::manager::tests::update_groups::community_chain;
use crate::route::VpnRibRouteKey;
use crate::update::DatasetSwap;
use crate::{SelectionDeferralConfig, SelectionDeferralWaiterConfig};
use rustbgpd_policy::PolicyChain;
use rustbgpd_wire::RouteRefreshSubtype;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const VPN4: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const MIXED: [(Afi, Safi); 2] = [V4, VPN4];
const UNICAST_ROWS: u16 = 2_300;
const VPN_ROWS: u8 = 200;
const FOUNDER: fn() -> PeerId = || receiver(200);
const WAITER: u8 = 9;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RowValue {
    peer: PeerId,
    local_pref: u32,
    labels: Vec<MplsLabelEntry>,
    communities: Vec<u32>,
}

type Table = BTreeMap<Prefix, RowValue>;

fn unicast_row(row: &Route) -> RowValue {
    RowValue {
        labels: vec![],
        peer: row.peer,
        local_pref: row.local_pref(),
        communities: row.communities().to_vec(),
    }
}

fn vpn_row(row: &VpnRibRoute) -> RowValue {
    RowValue {
        labels: row.nlri.labels.clone(),
        peer: row.peer,
        local_pref: row.local_pref_attr().unwrap_or(0),
        communities: row.communities().to_vec(),
    }
}

fn vpn_key_prefix(key: &VpnRibRouteKey) -> Prefix {
    match key.nlri_key.prefix {
        rustbgpd_wire::VpnPrefix::V4 { addr, len } => Prefix::V4(Ipv4Prefix::new(addr, len)),
        rustbgpd_wire::VpnPrefix::V6 { addr, len } => Prefix::V6(Ipv6Prefix::new(addr, len)),
    }
}

// Enough rows for several unicast pages.
fn learned_routes() -> (Vec<Route>, Table, Vec<VpnRibRoute>, Table) {
    let unicast_routes: Vec<Route> = (0..UNICAST_ROWS)
        .map(|index| route(prefixes(index)[0], SOURCE, 100))
        .collect();
    let unicast = unicast_routes
        .iter()
        .map(|row| (row.prefix, unicast_row(row)))
        .collect();
    let vpn_routes: Vec<VpnRibRoute> = (1..=VPN_ROWS)
        .map(|octet| make_vpn_rib_route(SOURCE, octet, 100, 120))
        .collect();
    let vpn = vpn_routes
        .iter()
        .map(|row| (row.inner_prefix(), vpn_row(row)))
        .collect();
    (unicast_routes, unicast, vpn_routes, vpn)
}

fn feed_learned(manager: &mut RibManager, routes: &[Route], vpn_routes: &[VpnRibRoute]) {
    manager.handle_update(test_routes_received(peer_v4(SOURCE), routes.to_vec()));
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vpn_routes.to_vec(),
        withdrawn: vec![],
    });
    drain_route_chunks(manager);
    assert_eq!(manager.loc_rib.len(), routes.len());
    assert_eq!(manager.loc_rib.vpn_len(), vpn_routes.len());
}

fn peer_up_mixed(
    manager: &mut RibManager,
    peer: PeerId,
    session: u64,
    capacity: usize,
    policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out, rx) = mpsc::channel(capacity);
    let mut up = test_peer_up(peer, session, out);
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
    *sendable_families = MIXED.to_vec();
    *export_policy = policy;
    manager.handle_update(up);
    rx
}

fn join_mixed(
    manager: &mut RibManager,
    peer: PeerId,
    session: u64,
    capacity: usize,
    policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let rx = peer_up_mixed(manager, peer, session, capacity, policy);
    assert!(
        manager.is_initial_member_replay(peer),
        "a single-best mixed client must page its first table"
    );
    rx
}

#[derive(Debug, Default)]
struct Page {
    unicast_announce: Vec<Prefix>,
    vpn_announce: Vec<Prefix>,
    eor: Vec<(Afi, Safi)>,
}

#[derive(Debug, Default)]
struct Delivered {
    unicast: Table,
    vpn: Table,
    eor_counts: [usize; 2],
    pages: Vec<Page>,
    unicast_withdrawals: Vec<Prefix>,
    vpn_withdrawals: Vec<Prefix>,
    refresh_markers: Vec<(usize, (Afi, Safi), RouteRefreshSubtype)>,
}

impl Delivered {
    fn eor(&self, family: (Afi, Safi)) -> usize {
        self.eor_counts[usize::from(family == VPN4)]
    }

    fn read(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(update) = rx.try_recv() {
            self.apply(&update);
        }
    }

    fn apply(&mut self, update: &OutboundRouteUpdate) {
        let page_index = self.pages.len();
        let mut page = Page::default();
        for &(prefix, _) in update.unicast_withdrawals() {
            assert!(
                self.unicast.remove(&prefix).is_some(),
                "withdrew an unsent unicast prefix {prefix}"
            );
            self.unicast_withdrawals.push(prefix);
        }
        for (index, row) in update.announce.iter().enumerate() {
            if update.announces(index) {
                self.unicast.insert(row.prefix, unicast_row(row));
                page.unicast_announce.push(row.prefix);
            }
        }
        for key in &update.vpn_withdraw {
            let prefix = vpn_key_prefix(key);
            assert!(
                self.vpn.remove(&prefix).is_some(),
                "withdrew an unsent VPN prefix {prefix}"
            );
            self.vpn_withdrawals.push(prefix);
        }
        for row in update.vpn_announce.iter() {
            let prefix = row.inner_prefix();
            self.vpn.insert(prefix, vpn_row(row));
            page.vpn_announce.push(prefix);
        }
        for &family in &update.end_of_rib {
            assert!(MIXED.contains(&family), "unexpected End-of-RIB {family:?}");
            self.eor_counts[usize::from(family == VPN4)] += 1;
            page.eor.push(family);
        }
        for &(afi, safi, marker) in &update.refresh_markers {
            let family = (afi, safi);
            self.refresh_markers.push((page_index, family, marker));
        }
        self.pages.push(page);
    }

    fn assert_tables(&self, expected_unicast: &Table, expected_vpn: &Table) {
        assert_eq!(self.unicast, *expected_unicast, "unicast table diverged");
        assert_eq!(self.vpn, *expected_vpn, "VPN table diverged");
    }

    /// Both one-step and recovered tables carry one End-of-RIB per family and
    /// leave no key behind.
    fn assert_settled(&self, expected_unicast: &Table, expected_vpn: &Table) {
        self.assert_tables(expected_unicast, expected_vpn);
        for family in MIXED {
            assert_eq!(self.eor(family), 1, "initial EOR for {family:?}");
        }
    }
    fn assert_strict_initial_order(&self, unicast: &Table, vpn: &Table) {
        self.assert_settled(unicast, vpn);
        assert_eq!(self.refresh_markers, []);
        assert!(self.unicast_withdrawals.is_empty() && self.vpn_withdrawals.is_empty());
        let at = |family| {
            self.pages
                .iter()
                .position(|p| p.eor.contains(&family))
                .unwrap()
        };
        let vpn_end = at(VPN4);
        let unicast_end = at(V4);
        assert!(vpn_end < unicast_end);
        let mut counts = [0, 0];
        for (i, p) in self.pages.iter().enumerate() {
            if !p.vpn_announce.is_empty() {
                assert!(i <= vpn_end);
                assert_eq!(p.vpn_announce.len(), vpn.len());
                counts[1] += 1;
            }
            if !p.unicast_announce.is_empty() {
                assert!(i > vpn_end && i <= unicast_end);
                counts[0] += p.unicast_announce.len();
            }
        }
        assert_eq!(counts, [unicast.len(), 1]);
    }
}
struct Published {
    manager: RibManager,
    primary: mpsc::Sender<RibUpdate>,
    founder_unicast: Table,
    founder_vpn: Table,
}

fn published_mixed_with_policy(policy: Option<PolicyChain>) -> Published {
    let (mut manager, primary, _) = fixture(0);
    manager.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    let (routes, unicast, vpn_routes, vpn) = learned_routes();
    feed_learned(&mut manager, &routes, &vpn_routes);
    let founder = FOUNDER();
    let mut founder_rx = peer_up_mixed(&mut manager, founder, 1, 128, policy);
    finish(&mut manager);
    let mut founder_delivered = Delivered::default();
    founder_delivered.read(&mut founder_rx);
    assert!(!manager.is_initial_member_replay(founder));
    assert!(manager.grouped_member_of(founder).is_some());
    founder_delivered.assert_settled(&unicast, &vpn);
    manager.initial_member_replays.min_routes = Some(1);
    Published {
        manager,
        primary,
        founder_unicast: founder_delivered.unicast,
        founder_vpn: founder_delivered.vpn,
    }
}

fn published_mixed() -> Published {
    published_mixed_with_policy(None)
}

/// One-step peer for the final policy and dataset: the delivered oracle.
fn one_step_tables(policy: Option<PolicyChain>) -> (Table, Table) {
    let (mut manager, _tx, _) = fixture(0);
    manager.cluster_id = Some(Ipv4Addr::new(10, 0, 0, 254));
    manager.first_group_build_min_routes = usize::MAX;
    let (routes, _, vpn_routes, _) = learned_routes();
    feed_learned(&mut manager, &routes, &vpn_routes);
    let peer = receiver(1);
    let mut rx = peer_up_mixed(&mut manager, peer, 7, 256, policy);
    let mut delivered = Delivered::default();
    delivered.read(&mut rx);
    assert_eq!((delivered.eor(V4), delivered.eor(VPN4)), (1, 1));
    (delivered.unicast, delivered.vpn)
}

fn advance_turn(manager: &mut RibManager) {
    let _ = manager.wake_initial_member_replay();
    manager.advance_pending_initial_registration();
}

fn clean_and_delivered(
    manager: &RibManager,
    peer: PeerId,
    delivered: &Delivered,
    expected_unicast: &Table,
    expected_vpn: &Table,
) -> bool {
    !manager.is_initial_member_replay(peer)
        && !manager.dirty_peers.contains(&peer)
        && !manager.force_outbound_peers.contains(&peer)
        && !manager.one_turn_resync_owed(peer)
        && manager.pending_group_admitted.get(&peer).is_none()
        && manager.pending_initial_registrations.is_empty()
        && manager.first_group_build.is_none()
        && manager.eor_pending(peer).is_empty()
        && manager.owing(peer).is_none()
        && delivered.unicast == *expected_unicast
        && delivered.vpn == *expected_vpn
        && delivered.eor(V4) >= 1
        && delivered.eor(VPN4) >= 1
}

fn pump(
    manager: &mut RibManager,
    peer: PeerId,
    delivered: &mut Delivered,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    mut done: impl FnMut(&RibManager, &Delivered) -> bool,
) {
    for turn in 0..20_000 {
        delivered.read(rx);
        if done(manager, delivered) {
            return;
        }
        match turn % 3 {
            0 => advance_turn(manager),
            1 => {
                manager.resync_dirty_peers_bounded();
                advance_turn(manager);
            }
            _ => {
                advance_turn(manager);
                manager.resync_dirty_peers_bounded();
                while manager.drain_outbound_limit_recovery() {}
                drain_unicast_release(manager);
                drain_source_departure(manager);
            }
        }
    }
    delivered.read(rx);
    panic!(
        "mixed replay for {peer:?} did not settle: unicast={} vpn={} eor={:?} \
         replaying={} dirty={} pending={} eor_pending={:?} owed_one_turn={}",
        delivered.unicast.len(),
        delivered.vpn.len(),
        delivered.eor_counts,
        manager.is_initial_member_replay(peer),
        manager.dirty_peers.contains(&peer),
        manager.pending_initial_registrations.len(),
        manager.eor_pending(peer),
        manager.one_turn_resync_owed(peer)
    );
}

fn settle_mixed(
    manager: &mut RibManager,
    peer: PeerId,
    delivered: &mut Delivered,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    expected_unicast: &Table,
    expected_vpn: &Table,
) {
    pump(manager, peer, delivered, rx, |manager, delivered| {
        clean_and_delivered(manager, peer, delivered, expected_unicast, expected_vpn)
    });
    delivered.read(rx);
}

#[test]
fn mixed_initial_replay_sends_vpn_once_then_vpn_eor_before_unicast() {
    let Published {
        mut manager,
        primary: _primary,
        founder_unicast,
        founder_vpn,
        ..
    } = published_mixed();
    let peer = receiver(1);
    let mut rx = join_mixed(&mut manager, peer, 7, 64, None);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    let mut delivered = Delivered::default();
    settle_mixed(
        &mut manager,
        peer,
        &mut delivered,
        &mut rx,
        &founder_unicast,
        &founder_vpn,
    );
    assert!(rx.try_recv().is_err());
    delivered.assert_strict_initial_order(&founder_unicast, &founder_vpn);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.force_outbound_peers.contains(&peer));
    assert!(manager.pending_group_admitted.get(&peer).is_none());
    assert_eq!(
        manager.neighbor_rib_snapshot(peer).advertised_count,
        founder_unicast.len()
    );
    assert_paced_fallbacks(&manager.metrics, &[]);
}

#[test]
fn mixed_replay_full_writer_parks_without_work_or_fallback_then_resumes() {
    let Published {
        mut manager,
        primary: _primary,
        founder_unicast,
        founder_vpn,
        ..
    } = published_mixed();
    let peer = receiver(1);
    let mut rx = join_mixed(&mut manager, peer, 7, 1, None);
    let outbound = manager.outbound_peers[&peer].clone();
    outbound
        .try_send(OutboundRouteUpdate::default())
        .expect("prefill the one-slot writer");
    assert!(manager.outbound_channel_full(peer));
    let work = |stage: &str| {
        crate::manager::slice_timing::group_work()
            .get(stage)
            .copied()
            .unwrap_or(0)
    };
    let (walked, visits) = (
        work("initial_member_proof_walk_rows"),
        work("initial_member_replay_visits"),
    );
    for _ in 0..8 {
        advance_turn(&mut manager);
    }
    assert_eq!(work("initial_member_proof_walk_rows"), walked);
    assert_eq!(work("initial_member_replay_visits"), visits);
    assert!(matches!(
        manager.initial_member_replay_owner(peer),
        Some((false, 0, 1))
    ));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_paced_fallbacks(&manager.metrics, &[]);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    assert_eq!(
        rx.try_recv()
            .expect("only the prefilled message")
            .end_of_rib,
        []
    );
    assert!(rx.try_recv().is_err(), "the parked writer sent a page");
    let mut delivered = Delivered::default();
    settle_mixed(
        &mut manager,
        peer,
        &mut delivered,
        &mut rx,
        &founder_unicast,
        &founder_vpn,
    );
    delivered.assert_strict_initial_order(&founder_unicast, &founder_vpn);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.force_outbound_peers.contains(&peer));
    assert_paced_fallbacks(&manager.metrics, &[]);
}

/// The VPN table took the last slot of the writer. Its End-of-RIB is next, and
/// a hold of that marker does not stop the unicast pages.
#[test]
fn vpn_marker_follows_its_table_before_the_next_unicast_page() {
    for held in [false, true] {
        let Published {
            mut manager,
            primary: _primary,
            ..
        } = published_mixed();
        let peer = receiver(1);
        let mut rx = join_mixed(&mut manager, peer, 7, 1, None);
        let mut turns = 0;
        let table = loop {
            assert!(turns < 100, "no VPN table");
            turns += 1;
            advance_turn(&mut manager);
            if let Ok(update) = rx.try_recv() {
                break update;
            }
        };
        assert_eq!(table.vpn_announce.len(), usize::from(VPN_ROWS));
        assert_eq!(table.end_of_rib, []);
        drop(table);
        if held {
            manager = hold_waiter(manager, VPN4);
        }
        let offers = || {
            let work = crate::manager::slice_timing::group_work();
            work.get("vpn_marker_offers").copied().unwrap_or(0)
        };
        let before = offers();
        // The turns of the replay alone, without the tick that retries markers.
        let mut sent = Vec::new();
        for _ in 0..4 {
            advance_turn(&mut manager);
            // The writer is busy until it drops the message.
            let row_count = |u: OutboundRouteUpdate| (u.announce.len(), u.end_of_rib.clone());
            sent.extend(rx.try_recv().map(row_count));
        }
        let pages = sent.iter().filter(|(rows, _)| *rows > 0).count();
        assert!(pages > 0, "held={held}: no unicast page: {sent:?}");
        assert_eq!(offers() - before, usize::from(!held), "one per owed marker");
        if held {
            let mut ends = sent.iter().flat_map(|(_, ends)| ends);
            assert!(ends.all(|&family| family == V4), "{sent:?}");
        } else {
            assert_eq!(sent[0], (0, vec![VPN4]));
        }
    }
}

/// The VPN part of a first table runs under a readiness owner: the count of the
/// denied routes, and each page of the keys that the record of the table adds.
#[test]
fn vpn_first_table_work_serves_readiness() {
    let _guard = PageSizeGuard::set(64, 256);
    let (policy, dataset) = allowed_dataset_chain(
        "policy p { term t { if route.prefix in allowed { reject } accept } }",
        false,
    );
    let Published {
        mut manager,
        primary: _primary,
        founder_vpn,
        ..
    } = published_mixed_with_policy(Some(policy.clone()));
    let prior = dataset.pin();
    let denied: [Prefix; 50] = std::array::from_fn(|n| *founder_vpn.keys().nth(n).unwrap());
    assert!(dataset.refresh(prefix_dataset(denied)).is_some());
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![FOUNDER()],
        swaps: Some(vec![DatasetSwap {
            handle: Arc::clone(&dataset),
            prior,
        }]),
        reply,
    });
    assert!(response.try_recv().unwrap().is_ok());
    let peer = receiver(1);
    let observed = owned_checkpoints(&mut manager, |manager| {
        let _rx = join_mixed(manager, peer, 7, 64, Some(policy));
        for _ in 0..200 {
            advance_turn(manager);
        }
    });
    let count = |stage| observed.iter().filter(|(seen, _)| *seen == stage).count();
    let counts = [count("vpn_replay_policy"), count("vpn_universe_page")];
    assert_eq!(counts, [50, 150_usize.div_ceil(64)]);
    assert_owned_inside_handoff("join", &observed, "vpn_replay_policy");
}

#[test]
fn mixed_replay_send_refusal_takes_counted_dirty_recovery() {
    for position in ["before_vpn", "after_vpn", "after_unicast_page"] {
        let Published {
            mut manager,
            primary: _primary,
            founder_unicast,
            founder_vpn,
            ..
        } = published_mixed();
        let peer = receiver(1);
        let mut rx = join_mixed(&mut manager, peer, 7, 64, None);
        let mut delivered = Delivered::default();
        match position {
            "before_vpn" => {}
            "after_vpn" => pump(&mut manager, peer, &mut delivered, &mut rx, |_, d| {
                d.eor(VPN4) >= 1
            }),
            "after_unicast_page" => pump(&mut manager, peer, &mut delivered, &mut rx, |_, d| {
                d.eor(VPN4) >= 1 && !d.unicast.is_empty()
            }),
            _ => unreachable!(),
        }
        assert!(
            manager.is_initial_member_replay(peer),
            "{position}: replay ended early"
        );
        let pending_before = manager.eor_pending(peer);
        assert!(
            pending_before.contains(&V4),
            "{position}: unicast EOR debt gone"
        );
        manager.peer_export_encoders.remove(&peer);
        for _ in 0..16 {
            if !manager.is_initial_member_replay(peer) {
                break;
            }
            advance_turn(&mut manager);
            delivered.read(&mut rx);
        }
        assert!(
            !manager.is_initial_member_replay(peer),
            "{position}: refusal did not fall back"
        );
        assert!(
            manager.dirty_peers.contains(&peer),
            "{position}: refusal left no dirty resync"
        );
        assert!(
            manager.one_turn_resync_owed(peer),
            "{position}: no dirty recovery owed"
        );
        assert!(
            manager.pending_group_admitted.contains_key(&peer),
            "{position}: refusal dropped actual admissions"
        );
        assert_eq!(
            manager.eor_pending(peer),
            pending_before,
            "{position}: refusal changed the owed End-of-RIBs"
        );
        assert_paced_fallbacks(
            &manager.metrics,
            &[("initial_replay", "commit_refused", 1.0)],
        );
        manager
            .peer_export_encoders
            .insert(peer, MockExactExportEncoder::accepting(1));
        settle_mixed(
            &mut manager,
            peer,
            &mut delivered,
            &mut rx,
            &founder_unicast,
            &founder_vpn,
        );
        delivered.assert_settled(&founder_unicast, &founder_vpn);
        assert!(
            !manager.dirty_peers.contains(&peer),
            "{position}: still dirty"
        );
        assert!(manager.pending_group_admitted.get(&peer).is_none());
        assert_paced_fallbacks(
            &manager.metrics,
            &[("initial_replay", "commit_refused", 1.0)],
        );
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_replay_route_refresh_waits_for_both_initial_eors() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    for (refresh_family, extra_turns) in [(V4, 0_u8), (VPN4, 1_u8)] {
        let Published {
            mut manager,
            primary,
            founder_unicast,
            founder_vpn,
            ..
        } = published_mixed();
        let peer = receiver(1);
        let mut rx = join_mixed(&mut manager, peer, 7, 64, None);
        let mut delivered = Delivered::default();
        pump(&mut manager, peer, &mut delivered, &mut rx, |manager, d| {
            d.eor(VPN4) >= 1 && !d.unicast.is_empty() && manager.is_initial_member_replay(peer)
        });
        for _ in 0..extra_turns {
            advance_turn(&mut manager);
            delivered.read(&mut rx);
        }
        assert!(manager.is_initial_member_replay(peer));
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id: 7,
            afi: refresh_family.0,
            safi: refresh_family.1,
            queued: Arc::default(),
        });
        let actor = tokio::spawn(manager.run_actor());
        let collected = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                delivered.read(&mut rx);
                if delivered
                    .refresh_markers
                    .iter()
                    .any(|(_, family, marker)| *family == refresh_family && *marker == EoRR)
                {
                    break;
                }
                let update = rx
                    .recv()
                    .await
                    .expect("live client must receive its refresh");
                delivered.apply(&update);
            }
        })
        .await;
        assert!(
            collected.is_ok(),
            "{refresh_family:?}: refresh did not finish"
        );
        drop(primary);
        let _ = actor.await.unwrap();
        delivered.assert_tables(&founder_unicast, &founder_vpn);

        let [(first_refresh, family, begin), (last, other, end)] = delivered.refresh_markers[..]
        else {
            panic!("expected a bracketed refresh")
        };
        assert_eq!(
            (family, begin, other, end),
            (refresh_family, BoRR, refresh_family, EoRR)
        );
        for family in MIXED {
            assert_eq!(
                delivered.pages[..first_refresh]
                    .iter()
                    .filter(|p| p.eor.contains(&family))
                    .count(),
                1
            );
        }
        let refreshed: BTreeSet<_> = delivered.pages[first_refresh..=last]
            .iter()
            .flat_map(|p| {
                if refresh_family == V4 {
                    &p.unicast_announce
                } else {
                    &p.vpn_announce
                }
            })
            .copied()
            .collect();
        let expected: BTreeSet<_> = if refresh_family == V4 {
            founder_unicast.keys().copied().collect()
        } else {
            founder_vpn.keys().copied().collect()
        };
        assert_eq!(refreshed, expected, "{refresh_family:?}: refresh payload");
    }
}

#[test]
fn mixed_replay_policy_change_matches_synchronous_peer() {
    const TAG: u32 = 0xfde8_0021;
    let Published {
        mut manager,
        primary: _primary,
        ..
    } = published_mixed();
    let peer = receiver(1);
    let mut rx = join_mixed(&mut manager, peer, 7, 64, None);
    let mut delivered = Delivered::default();
    pump(&mut manager, peer, &mut delivered, &mut rx, |manager, d| {
        d.eor(VPN4) >= 1 && !d.unicast.is_empty() && manager.is_initial_member_replay(peer)
    });
    assert!(manager.is_initial_member_replay(peer));
    let policy = community_chain(TAG);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer,
        expected_registration: None,
        export_policy: Some(policy.clone()),
        reply,
    });
    assert!(response.try_recv().unwrap().is_ok());
    assert_paced_fallbacks(
        &manager.metrics,
        &[("initial_replay", "group_changed", 1.0)],
    );
    let (expected_unicast, expected_vpn) = one_step_tables(Some(policy));
    settle_mixed(
        &mut manager,
        peer,
        &mut delivered,
        &mut rx,
        &expected_unicast,
        &expected_vpn,
    );
    assert!(
        delivered
            .unicast
            .values()
            .all(|row| row.communities.contains(&TAG))
    );
    assert!(
        delivered
            .vpn
            .values()
            .all(|row| row.communities.contains(&TAG))
    );
    delivered.assert_settled(&expected_unicast, &expected_vpn);
    assert!(!manager.is_initial_member_replay(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.pending_group_admitted.get(&peer).is_none());
    assert_paced_fallbacks(
        &manager.metrics,
        &[("initial_replay", "group_changed", 1.0)],
    );
}

/// A dataset change serves the whole group, whichever member it names.
#[test]
fn mixed_replay_dataset_change_withdraws_delivered_vpn_and_unicast() {
    for named in [receiver(1), FOUNDER()] {
        dataset_change_withdraws_delivered_routes(named);
    }
}

fn dataset_change_withdraws_delivered_routes(named: PeerId) {
    let (policy, dataset) = allowed_dataset_chain(
        "policy p { term t { if route.prefix in allowed { reject } accept } }",
        false,
    );
    let Published {
        mut manager,
        primary: _primary,
        founder_unicast,
        founder_vpn,
        ..
    } = published_mixed_with_policy(Some(policy.clone()));
    let peer = receiver(1);
    let mut rx = join_mixed(&mut manager, peer, 7, 64, Some(policy.clone()));
    let mut delivered = Delivered::default();
    pump(&mut manager, peer, &mut delivered, &mut rx, |manager, d| {
        d.eor(VPN4) >= 1 && !d.unicast.is_empty() && manager.is_initial_member_replay(peer)
    });
    assert!(manager.is_initial_member_replay(peer));
    let denied_unicast = *delivered
        .unicast
        .keys()
        .next()
        .expect("delivered unicast row");
    let denied_vpn = *delivered.vpn.keys().next().expect("delivered VPN row");
    // An earlier resync of this session, which ended.
    let mut ended = crate::manager::DirtyEpisode::start();
    ended.since -= Duration::from_secs(3600);
    manager.dirty_since.insert(peer, ended);
    let prior = dataset.pin();
    assert!(
        dataset
            .refresh(prefix_dataset([denied_unicast, denied_vpn]))
            .is_some()
    );
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReevaluatePeerExportPolicies {
        peers: vec![named],
        swaps: Some(vec![DatasetSwap {
            handle: Arc::clone(&dataset),
            prior,
        }]),
        reply,
    });
    assert!(response.try_recv().unwrap().is_ok());
    // It counts as pending for as long as it holds a route now denied.
    delivered.read(&mut rx);
    assert!(delivered.unicast.contains_key(&denied_unicast));
    while delivered.unicast.contains_key(&denied_unicast) || delivered.vpn.contains_key(&denied_vpn)
    {
        let status = manager.neighbor_rib_snapshot(peer).outbound_resync;
        assert!(
            status.pending && status.dirty_secs < Some(3600),
            "{status:?}"
        );
        assert_eq!(manager.outbound_convergence().pending_peers, 1);
        advance_turn(&mut manager);
        delivered.read(&mut rx);
    }
    let (expected_unicast, expected_vpn) = one_step_tables(Some(policy));
    assert!(!expected_unicast.contains_key(&denied_unicast));
    assert!(!expected_vpn.contains_key(&denied_vpn));
    settle_mixed(
        &mut manager,
        peer,
        &mut delivered,
        &mut rx,
        &expected_unicast,
        &expected_vpn,
    );
    assert!(delivered.unicast_withdrawals.contains(&denied_unicast));
    assert!(delivered.vpn_withdrawals.contains(&denied_vpn));
    delivered.assert_settled(&expected_unicast, &expected_vpn);
    assert!(!delivered.unicast.contains_key(&denied_unicast));
    assert!(!delivered.vpn.contains_key(&denied_vpn));
    assert!(!manager.is_initial_member_replay(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.pending_group_admitted.get(&peer).is_none());
    // The synchronous founder under the old dataset held both rows; the
    // denied rows must have been delivered before their withdrawals.
    assert!(founder_unicast.contains_key(&denied_unicast));
    assert!(founder_vpn.contains_key(&denied_vpn));
}

#[test]
fn mixed_replay_limit_change_preserves_live_vpn_and_counts_prefix_limit() {
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    let Published {
        mut manager,
        primary: _primary,
        founder_unicast,
        founder_vpn,
        ..
    } = published_mixed();
    let peer = receiver(1);
    let mut rx = join_mixed(&mut manager, peer, 7, 64, None);
    let mut delivered = Delivered::default();
    pump(&mut manager, peer, &mut delivered, &mut rx, |manager, d| {
        d.eor(VPN4) >= 1 && !d.unicast.is_empty() && manager.is_initial_member_replay(peer)
    });
    assert!(manager.is_initial_member_replay(peer));
    let sent = delivered.unicast.len();
    assert!(
        sent > 0 && sent < founder_unicast.len(),
        "partial unicast replay {sent}"
    );
    let limit = u32::try_from(sent + 64).unwrap();
    assert!((limit as usize) < founder_unicast.len());
    prepare(
        &mut manager,
        1,
        limit_config(&[(peer, Some(limit), None)], &[]),
    )
    .expect("current admitted rows fit the limit");
    apply(&mut manager, 1, true).expect("limit applies mid-replay");
    pump(&mut manager, peer, &mut delivered, &mut rx, |manager, _| {
        manager.outbound_blocking(peer, Afi::Ipv4)
    });
    assert!(
        manager.is_initial_member_replay(peer),
        "the limit blocked after the replay finished"
    );
    let row = manager
        .outbound_prefix_limit_rows(peer)
        .into_iter()
        .find(|row| row.family == "ipv4_unicast")
        .expect("IPv4 limit row");
    assert_eq!(
        (row.usage, row.limit, row.blocking),
        (u64::from(limit), Some(limit), true)
    );
    assert_eq!(delivered.vpn, founder_vpn, "the VPN sibling was disturbed");
    assert!(
        delivered.vpn_withdrawals.is_empty(),
        "the VPN sibling was withdrawn"
    );

    prepare(&mut manager, 2, limit_config(&[(peer, None, None)], &[])).expect("remove limit");
    apply(&mut manager, 2, true).expect("removal applies mid-replay");
    assert_paced_fallbacks(&manager.metrics, &[("initial_replay", "prefix_limit", 1.0)]);
    settle_mixed(
        &mut manager,
        peer,
        &mut delivered,
        &mut rx,
        &founder_unicast,
        &founder_vpn,
    );
    delivered.assert_settled(&founder_unicast, &founder_vpn);
    let vpn_sent: usize = delivered
        .pages
        .iter()
        .map(|page| page.vpn_announce.len())
        .sum();
    assert!(
        vpn_sent >= founder_vpn.len(),
        "VPN rows were not delivered across the limit recovery"
    );
    assert_eq!(delivered.vpn_withdrawals, []);
    assert_eq!(delivered.unicast_withdrawals, []);
    assert!(!manager.outbound_limit_recovery_pending());
    assert!(!manager.outbound_prefix_limits.contains_key(&peer));
    assert!(!manager.outbound_blocking(peer, Afi::Ipv4));
    assert!(!manager.is_initial_member_replay(peer));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.pending_group_admitted.get(&peer).is_none());
    assert_paced_fallbacks(&manager.metrics, &[("initial_replay", "prefix_limit", 1.0)]);
}

fn hold_waiter(manager: RibManager, family: (Afi, Safi)) -> RibManager {
    let waiter = receiver(WAITER);
    let mut manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_mins(5),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    for update in super::super::receive_only_waiter(waiter, 7, &[family]) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(family));
    manager
}

fn release_hold(manager: &mut RibManager, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: receiver(WAITER),
        session_id: 7,
        afi: family.0,
        safi: family.1,
    });
    assert!(!manager.selection_deferred(family));
    drain_unicast_release(manager);
}

#[test]
fn mixed_replay_selection_hold_on_each_family_alone_preserves_live_sibling() {
    for held in MIXED {
        let live = if held == V4 { VPN4 } else { V4 };
        let Published {
            manager,
            primary: _primary,
            founder_unicast,
            founder_vpn,
            ..
        } = published_mixed();
        let mut manager = hold_waiter(manager, held);
        let peer = receiver(1);
        let mut rx = peer_up_mixed(&mut manager, peer, 7, 64, None);
        let mut delivered = Delivered::default();
        pump(
            &mut manager,
            peer,
            &mut delivered,
            &mut rx,
            |_, delivered| {
                if delivered.eor(live) < 1 {
                    return false;
                }
                if held == V4 {
                    delivered.unicast.is_empty() && delivered.vpn == founder_vpn
                } else {
                    delivered.vpn.is_empty() && delivered.unicast == founder_unicast
                }
            },
        );
        delivered.read(&mut rx);
        let before_release = delivered.pages.len();
        for _ in 0..8 {
            advance_turn(&mut manager);
            manager.resync_dirty_peers_bounded();
            delivered.read(&mut rx);
        }
        delivered.read(&mut rx);
        assert!(
            manager.selection_deferred(held),
            "{held:?}: hold released early"
        );
        assert_eq!(delivered.eor(held), 0, "{held:?}: held End-of-RIB was sent");
        if held == V4 {
            assert!(delivered.unicast.is_empty(), "held unicast rows were sent");
            assert_eq!(delivered.vpn, founder_vpn);
        } else {
            assert!(delivered.vpn.is_empty(), "held VPN rows were sent");
            assert_eq!(delivered.unicast, founder_unicast);
        }
        assert_eq!(delivered.eor(live), 1, "{live:?}: live sibling End-of-RIB");
        assert_eq!(delivered.unicast_withdrawals, []);
        assert_eq!(delivered.vpn_withdrawals, []);

        release_hold(&mut manager, held);
        settle_mixed(
            &mut manager,
            peer,
            &mut delivered,
            &mut rx,
            &founder_unicast,
            &founder_vpn,
        );
        delivered.assert_settled(&founder_unicast, &founder_vpn);
        assert_eq!(delivered.eor(V4), 1);
        assert_eq!(delivered.eor(VPN4), 1);
        assert_eq!(delivered.unicast_withdrawals, []);
        assert_eq!(delivered.vpn_withdrawals, []);
        let released_rows = delivered.pages.iter().skip(before_release).any(|page| {
            if held == V4 {
                !page.unicast_announce.is_empty()
            } else {
                !page.vpn_announce.is_empty()
            }
        });
        assert!(released_rows, "{held:?}: release delivered no held rows");
        assert!(!manager.selection_deferred(held));
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(manager.pending_group_admitted.get(&peer).is_none());
    }
}

#[test]
fn mixed_replay_session_down_and_replacement_release_job_and_proof() {
    for mode in [
        "down_then_rejoin",
        "replacement_new_session",
        "replacement_same_session",
    ] {
        let Published {
            mut manager,
            primary: _primary,
            founder_unicast,
            founder_vpn,
            ..
        } = published_mixed();
        let peer = receiver(1);
        let mut old_rx = join_mixed(&mut manager, peer, 7, 64, None);
        let mut old_delivered = Delivered::default();
        pump(
            &mut manager,
            peer,
            &mut old_delivered,
            &mut old_rx,
            |manager, d| {
                d.eor(VPN4) >= 1 && !d.unicast.is_empty() && manager.is_initial_member_replay(peer)
            },
        );
        assert!(manager.is_initial_member_replay(peer));
        let old_sender = manager.outbound_peers[&peer].clone();
        let session = if mode == "replacement_same_session" {
            7
        } else {
            8
        };
        if mode == "down_then_rejoin" {
            manager.handle_update(RibUpdate::PeerDown {
                peer,
                session_id: 7,
            });
            assert!(!manager.is_initial_member_replay(peer));
            assert!(manager.grouped_member_of(peer).is_none());
            assert!(manager.pending_group_admitted.get(&peer).is_none());
            assert!(manager.eor_pending(peer).is_empty());
            for _ in 0..8 {
                advance_turn(&mut manager);
            }
            assert!(old_rx.try_recv().is_err(), "{mode}: old writer saw a page");
        }
        let mut fresh = join_mixed(&mut manager, peer, session, 64, None);
        if mode != "down_then_rejoin" {
            assert!(!old_sender.same_channel(&manager.outbound_peers[&peer]));
            assert!(manager.pending_group_admitted.contains_key(&peer));
        }
        assert_eq!(
            manager.actual_unicast_advertised_count(peer),
            0,
            "{mode}: inherited permits"
        );
        assert!(
            manager
                .initial_group_admitted_counts(peer)
                .is_none_or(|counts| counts.iter().all(|&count| count == 0)),
            "{mode}: inherited admitted counts"
        );
        for _ in 0..8 {
            advance_turn(&mut manager);
            manager.resync_dirty_peers_bounded();
        }
        assert!(
            old_rx.try_recv().is_err(),
            "{mode}: old writer received a later page"
        );
        let mut delivered = Delivered::default();
        settle_mixed(
            &mut manager,
            peer,
            &mut delivered,
            &mut fresh,
            &founder_unicast,
            &founder_vpn,
        );
        delivered.assert_strict_initial_order(&founder_unicast, &founder_vpn);
        assert!(!manager.is_initial_member_replay(peer));
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(manager.pending_group_admitted.get(&peer).is_none());
        assert_eq!(
            manager.neighbor_rib_snapshot(peer).advertised_count,
            founder_unicast.len()
        );
        assert_paced_fallbacks(&manager.metrics, &[]);
        assert!(old_rx.try_recv().is_err() && fresh.try_recv().is_err());
    }
}

/// Input that ends the pages again and again must not keep a new client
/// without its table: the first of a group, or one that joins it.
#[test]
fn steady_changes_do_not_keep_a_mixed_client_waiting() {
    const PAGE: u16 = 64;
    crate::loc_rib::TEST_PAGE_ROWS.set(usize::from(PAGE));
    let send = |manager: &mut RibManager, new: &[u16], gone: &[u16]| {
        let rows = new.iter().map(|n| route(prefixes(*n)[0], SOURCE, 100));
        let mut update = test_routes_received(peer_v4(SOURCE), rows.collect());
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
            withdrawn.extend(gone.iter().map(|n| (prefixes(*n)[0], 0)));
        }
        manager.handle_update(update);
        drain_route_chunks(manager);
    };
    // The route count falls below the least for pages and comes back, or more
    // than a page of routes that are new since the start of the pages. New
    // routes that leave the pages no room can delay any paged first table.
    for (joins, grows, periods) in [
        (false, false, &[1, 2, 3, 5][..]),
        (true, false, &[1, 2, 3, 5]),
        (false, true, &[5]),
        (true, true, &[2, 3, 5]),
    ] {
        for &period in periods {
            let context = format!("joins {joins} grows {grows}, every {period} turns");
            let Published {
                mut manager,
                primary: _primary,
                mut founder_unicast,
                founder_vpn,
            } = published_mixed();
            if !joins {
                manager.handle_update(RibUpdate::PeerDown {
                    peer: FOUNDER(),
                    session_id: 1,
                });
                finish(&mut manager);
            }
            let least = usize::from(UNICAST_ROWS);
            manager.first_group_build_min_routes = least;
            manager.initial_member_replays.min_routes = Some(least);
            let peer = receiver(1);
            let mut rx = peer_up_mixed(&mut manager, peer, 7, 4096, None);
            let mut got = Delivered::default();
            assert_eq!(manager.is_initial_member_replay(peer), joins, "{context}");
            assert_eq!(manager.first_group_build.is_some(), !joins, "{context}");
            let mut changes = 0;
            while got.eor(V4) == 0 {
                assert!(changes < 200, "{context}: no table");
                (0..period).for_each(|_| advance_turn(&mut manager));
                if grows {
                    let from = UNICAST_ROWS + changes * (PAGE + 1);
                    let new: Vec<_> = (from..=from + PAGE).collect();
                    send(&mut manager, &new, &[]);
                    let rows = new.iter().map(|n| route(prefixes(*n)[0], SOURCE, 100));
                    founder_unicast.extend(rows.map(|row| (row.prefix, unicast_row(&row))));
                } else {
                    send(&mut manager, &[], &[0]);
                    advance_turn(&mut manager);
                    send(&mut manager, &[0], &[]);
                }
                drain_source_departure(&mut manager);
                manager.resync_dirty_peers_bounded();
                got.read(&mut rx);
                changes += 1;
            }
            settle_mixed(
                &mut manager,
                peer,
                &mut got,
                &mut rx,
                &founder_unicast,
                &founder_vpn,
            );
            assert_eq!([got.eor(V4), got.eor(VPN4)], [1, 1], "{context}");
        }
    }
}

/// A restart hold of a family that the client did not negotiate leaves its
/// first table's policy counts alone: no walk over the injected routes.
#[test]
fn an_unrelated_hold_adds_no_walk_of_injected_routes() {
    const LOCAL: u16 = 500;
    let work = |hold: Option<(Afi, Safi)>| {
        let Published {
            mut manager,
            primary: _primary,
            ..
        } = published_mixed();
        for index in 0..LOCAL {
            inject_local(
                &mut manager,
                local_route(prefixes(UNICAST_ROWS + index)[0], 100),
            );
        }
        if let Some(family) = hold {
            manager = hold_waiter(manager, family);
        }
        let peer = receiver(1);
        let _rx = peer_up_mixed(&mut manager, peer, 7, 64, None);
        let gid = manager.grouped_member_of(FOUNDER()).unwrap();
        assert_eq!(manager.grouped_member_of(peer), Some(gid));
        [FOUNDER(), peer].map(|peer| {
            let before = checkpoint_count();
            manager.start_initial_replay_policy(peer, gid);
            checkpoint_count() - before
        })
    };
    let open = work(None);
    assert_eq!(work(Some((Afi::Ipv6, Safi::Unicast))), open);
    // A held family of the client itself evaluates the exempt routes.
    let held = work(Some(V4));
    assert!(
        held.iter()
            .zip(open)
            .all(|(held, open)| *held >= open + usize::from(LOCAL)),
        "{held:?} against {open:?}"
    );
}
