//! VPN and labeled-unicast selection on the receive path reads the paths an
//! UPDATE changed plus the stored best, not every stored path of the key.
//!
//! The differential test drives random receives (announce, replace and
//! withdraw with Add-Path IDs, a withdraw and an announce of one path in one
//! message), Graceful Restart entry, GR and LLGR expiry, End-of-RIB,
//! enhanced route refresh, the in-place stale seams and session teardown,
//! and after every step compares the Loc-RIB best of every key with the
//! minimum over all stored paths, computed from the Adj-RIB-Ins alone. The
//! receive path compares changed paths with the Loc-RIB's stored copy of the
//! best, so the test also catches an in-place Adj-RIB-In change whose key is
//! not recomputed. The work tests bound the candidate reads and path-index
//! lookups of one non-best change.

use proptest::prelude::*;

use super::work_scaling::checkpoints_in;
use super::*;
use crate::loc_rib::LocRib;
use crate::route::{LabeledRibRoute, LabeledRibRouteKey, VpnRibRouteKey};
use crate::test_support::peer_v4;

const PEERS: u8 = 3;
const KEYS: u8 = 3;
const PATHS: u32 = 4;
const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const LABELED: (Afi, Safi) = (Afi::Ipv4, Safi::LabeledUnicast);

fn source(peer: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, peer + 1)
}

/// Attribute variants with few distinct ranks, so most pairs tie down to the
/// peer address, path identifier and stable handle steps.
fn variant_attrs(variant: u8) -> Arc<AttrSet> {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(if variant.is_multiple_of(2) { 100 } else { 200 }),
    ];
    if variant >= 2 {
        attrs.push(PathAttribute::Med(5));
    }
    AttrSet::new(attrs)
}

fn vpn_route(peer: u8, key: u8, path_id: u32, variant: u8) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(source(peer), key, 100 + u32::from(variant), 100);
    route.attributes = variant_attrs(variant);
    // One BGP Identifier everywhere: the peer address step decides ties.
    route.peer_router_id = Ipv4Addr::new(192, 0, 2, 1);
    route.path_id = path_id;
    route
}

fn labeled_route(peer: u8, key: u8, path_id: u32, variant: u8) -> LabeledRibRoute {
    let mut route = make_labeled_rib_route(source(peer), key, 100 + u32::from(variant), 100);
    route.attributes = variant_attrs(variant);
    route.peer_router_id = Ipv4Addr::new(192, 0, 2, 1);
    route.path_id = path_id;
    route
}

fn receive_vpn(
    manager: &mut RibManager,
    peer: u8,
    announced: Vec<VpnRibRoute>,
    withdrawn: Vec<VpnRibRouteKey>,
) {
    let peer = peer_v4(source(peer));
    register_test_peer(manager, peer, 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn,
    });
    drain_route_chunks(manager);
}

fn receive_labeled(
    manager: &mut RibManager,
    peer: u8,
    announced: Vec<LabeledRibRoute>,
    withdrawn: Vec<LabeledRibRouteKey>,
) {
    let peer = peer_v4(source(peer));
    register_test_peer(manager, peer, 0);
    manager.handle_update(RibUpdate::LabeledRoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn,
    });
    drain_route_chunks(manager);
}

#[derive(Debug, Clone)]
enum Op {
    /// One received UPDATE: withdrawals are applied before announcements,
    /// so a path in both lists ends present.
    Receive {
        peer: u8,
        vpn: bool,
        announce: Vec<(u8, u32, u8)>,
        withdraw: Vec<(u8, u32)>,
    },
    /// GR entry seam: mark the family stale in place, then recompute.
    MarkStale { peer: u8, vpn: bool },
    /// LLGR promotion seam: GR-stale to LLGR-stale in place, then recompute.
    PromoteLlgr { peer: u8, vpn: bool },
    /// Production `PeerDown` teardown.
    SessionDown { peer: u8 },
    /// Production `PeerGracefulRestart` for both families, with or without
    /// LLGR.
    GracefulRestart { peer: u8, llgr: bool },
    /// Production GR timer expiry: purge, or promote under LLGR.
    SweepGr { peer: u8 },
    /// Production LLGR timer expiry for both families.
    SweepLlgr { peer: u8 },
    /// Production End-of-RIB for one family.
    EndOfRib { peer: u8, vpn: bool },
    /// Production Beginning-of-RIB-Refresh (RFC 7313) for one family.
    BeginRefresh { peer: u8, vpn: bool },
    /// Production End-of-RIB-Refresh: sweeps the paths not re-announced
    /// since the matching `BoRR`.
    EndRefresh { peer: u8, vpn: bool },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    let announce = proptest::collection::vec((0..KEYS, 0..PATHS, 0u8..4), 0..4);
    let withdraw = proptest::collection::vec((0..KEYS, 0..PATHS), 0..4);
    prop_oneof![
        12 => (0..PEERS, any::<bool>(), announce, withdraw).prop_map(
            |(peer, vpn, announce, withdraw)| Op::Receive { peer, vpn, announce, withdraw }
        ),
        1 => (0..PEERS, any::<bool>()).prop_map(|(peer, vpn)| Op::MarkStale { peer, vpn }),
        1 => (0..PEERS, any::<bool>()).prop_map(|(peer, vpn)| Op::PromoteLlgr { peer, vpn }),
        1 => (0..PEERS).prop_map(|peer| Op::SessionDown { peer }),
        2 => (0..PEERS, any::<bool>())
            .prop_map(|(peer, llgr)| Op::GracefulRestart { peer, llgr }),
        1 => (0..PEERS).prop_map(|peer| Op::SweepGr { peer }),
        1 => (0..PEERS).prop_map(|peer| Op::SweepLlgr { peer }),
        1 => (0..PEERS, any::<bool>()).prop_map(|(peer, vpn)| Op::EndOfRib { peer, vpn }),
        1 => (0..PEERS, any::<bool>()).prop_map(|(peer, vpn)| Op::BeginRefresh { peer, vpn }),
        1 => (0..PEERS, any::<bool>()).prop_map(|(peer, vpn)| Op::EndRefresh { peer, vpn }),
    ]
}

/// GR entry for both families; with `llgr`, expiry promotes instead of purging.
fn graceful_restart(peer: PeerId, llgr: bool) -> RibUpdate {
    let llgr_family = |(afi, safi)| rustbgpd_wire::LlgrFamily {
        afi,
        safi,
        forwarding_preserved: true,
        stale_time: 3600,
    };
    RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 0,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![VPN, LABELED],
        peer_notification_gr: false,
        peer_llgr_capable: llgr,
        peer_llgr_families: if llgr {
            [VPN, LABELED].map(llgr_family).to_vec()
        } else {
            vec![]
        },
        llgr_stale_time: if llgr { 3600 } else { 0 },
    }
}

fn apply(manager: &mut RibManager, op: &Op) {
    match op {
        Op::Receive {
            peer,
            vpn: true,
            announce,
            withdraw,
        } => receive_vpn(
            manager,
            *peer,
            announce
                .iter()
                .map(|&(key, path_id, variant)| vpn_route(*peer, key, path_id, variant))
                .collect(),
            withdraw
                .iter()
                .map(|&(key, path_id)| vpn_route(*peer, key, path_id, 0).key())
                .collect(),
        ),
        Op::Receive {
            peer,
            vpn: false,
            announce,
            withdraw,
        } => receive_labeled(
            manager,
            *peer,
            announce
                .iter()
                .map(|&(key, path_id, variant)| labeled_route(*peer, key, path_id, variant))
                .collect(),
            withdraw
                .iter()
                .map(|&(key, path_id)| labeled_route(*peer, key, path_id, 0).key())
                .collect(),
        ),
        Op::MarkStale { peer, vpn } => {
            let Some(rib) = manager.ribs.get_mut(&peer_v4(source(*peer))) else {
                return;
            };
            if *vpn {
                let mut affected: HashSet<_> = rib.iter_vpn().map(VpnRibRoute::key).collect();
                affected.extend(rib.mark_stale_vpn(VPN));
                manager.recompute_vpn_keys(&affected);
            } else {
                let mut affected: HashSet<_> =
                    rib.iter_labeled().map(LabeledRibRoute::key).collect();
                affected.extend(rib.mark_stale_labeled(LABELED));
                manager.recompute_labeled_keys(&affected);
            }
        }
        Op::PromoteLlgr { peer, vpn } => {
            let Some(rib) = manager.ribs.get_mut(&peer_v4(source(*peer))) else {
                return;
            };
            let mut intern = crate::attr_intern::AttrInternTable::new();
            if *vpn {
                let affected = rib.promote_to_llgr_stale_vpn(VPN, &mut intern);
                manager.recompute_vpn_keys(&affected.into_iter().collect());
            } else {
                let affected = rib.promote_to_llgr_stale_labeled(LABELED, &mut intern);
                manager.recompute_labeled_keys(&affected.into_iter().collect());
            }
        }
        Op::SessionDown { peer } => manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(source(*peer)),
            session_id: 0,
        }),
        Op::GracefulRestart { peer, llgr } => {
            manager.handle_update(graceful_restart(peer_v4(source(*peer)), *llgr));
        }
        Op::SweepGr { peer } => manager.sweep_gr_stale(peer_v4(source(*peer))),
        Op::SweepLlgr { peer } => {
            manager.sweep_llgr_stale(peer_v4(source(*peer)), &[VPN, LABELED]);
        }
        Op::EndOfRib { peer, vpn } => {
            let (afi, safi) = if *vpn { VPN } else { LABELED };
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(source(*peer)),
                session_id: 0,
                afi,
                safi,
            });
        }
        Op::BeginRefresh { peer, vpn } => refresh(manager, *peer, *vpn, true),
        Op::EndRefresh { peer, vpn } => refresh(manager, *peer, *vpn, false),
    }
}

/// Production `BoRR` (`begin`) or `EoRR` for one family.
fn refresh(manager: &mut RibManager, peer: u8, vpn: bool, begin: bool) {
    let peer = peer_v4(source(peer));
    register_test_peer(manager, peer, 0);
    let (afi, safi) = if vpn { VPN } else { LABELED };
    manager.handle_update(if begin {
        RibUpdate::BeginRouteRefresh {
            peer,
            session_id: 0,
            afi,
            safi,
        }
    } else {
        RibUpdate::EndRouteRefresh {
            peer,
            session_id: 0,
            afi,
            safi,
        }
    });
    drain_route_chunks(manager);
}

/// The fields the Loc-RIB change check compares.
macro_rules! assert_same_best {
    ($step:expr, $key:expr, $expected:expr, $actual:expr) => {
        match ($expected, $actual) {
            (None, None) => {}
            (Some(expected), Some(actual)) => assert!(
                expected.peer == actual.peer
                    && expected.path_id == actual.path_id
                    && expected.is_stale == actual.is_stale
                    && expected.is_llgr_stale() == actual.is_llgr_stale()
                    && expected.next_hop == actual.next_hop
                    && expected.peer_router_id == actual.peer_router_id
                    && expected.nlri == actual.nlri
                    && expected.attributes == actual.attributes,
                "step {}: best mismatch for {:?}:\n expected {expected:?}\n actual {actual:?}",
                $step,
                $key,
            ),
            (expected, actual) => panic!(
                "step {}: best presence mismatch for {:?}: expected {expected:?}, actual {actual:?}",
                $step, $key,
            ),
        }
    };
}

/// The Loc-RIB best of every key equals the minimum over every stored path.
fn check_bests(manager: &RibManager, step: usize) {
    let mut reference = LocRib::new();
    for key in 0..KEYS {
        let vpn = vpn_route(0, key, 0, 0).nlri.key();
        reference.recompute_vpn(
            vpn,
            manager
                .ribs
                .values()
                .flat_map(|rib| rib.iter_vpn_for_nlri(&vpn)),
        );
        assert_same_best!(
            step,
            vpn,
            reference.get_vpn(&vpn),
            manager.loc_rib.get_vpn(&vpn)
        );

        let labeled = labeled_route(0, key, 0, 0).nlri.key();
        reference.recompute_labeled(
            labeled,
            manager
                .ribs
                .values()
                .flat_map(|rib| rib.iter_labeled_for_prefix(&labeled)),
        );
        assert_same_best!(
            step,
            labeled,
            reference.get_labeled(&labeled),
            manager.loc_rib.get_labeled(&labeled)
        );
    }
}

fn manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        ..ProptestConfig::default()
    })]

    #[test]
    fn vpn_and_labeled_receive_selection_matches_full_rescan(
        ops in proptest::collection::vec(op_strategy(), 1..80)
    ) {
        let mut manager = manager();
        for (step, op) in ops.iter().enumerate() {
            apply(&mut manager, op);
            check_bests(&manager, step);
        }
    }
}

/// A better path arrives while another peer holds the best, the best is
/// replaced by a worse path, and the best is withdrawn: the three receives
/// where the stored best must not simply be kept.
#[test]
fn receive_selection_follows_a_challenger_a_worse_best_and_a_withdrawn_best() {
    let mut manager = manager();
    receive_vpn(&mut manager, 0, vec![vpn_route(0, 0, 1, 0)], vec![]);
    receive_labeled(&mut manager, 0, vec![labeled_route(0, 0, 1, 0)], vec![]);
    let vpn = vpn_route(0, 0, 0, 0).nlri.key();
    let labeled = labeled_route(0, 0, 0, 0).nlri.key();
    let bests = |manager: &RibManager| {
        let vpn = manager.loc_rib.get_vpn(&vpn).unwrap();
        let labeled = manager.loc_rib.get_labeled(&labeled).unwrap();
        assert_eq!((vpn.peer, vpn.path_id), (labeled.peer, labeled.path_id));
        (vpn.peer, vpn.path_id, vpn.local_pref_attr())
    };

    // Challenger from another peer wins on LOCAL_PREF.
    receive_vpn(&mut manager, 1, vec![vpn_route(1, 0, 7, 1)], vec![]);
    receive_labeled(&mut manager, 1, vec![labeled_route(1, 0, 7, 1)], vec![]);
    assert_eq!(bests(&manager), (peer_v4(source(1)), 7, Some(200)));
    check_bests(&manager, 0);

    // The best is replaced by a worse version of itself: peer 0 wins the tie.
    receive_vpn(&mut manager, 1, vec![vpn_route(1, 0, 7, 0)], vec![]);
    receive_labeled(&mut manager, 1, vec![labeled_route(1, 0, 7, 0)], vec![]);
    assert_eq!(bests(&manager), (peer_v4(source(0)), 1, Some(100)));
    check_bests(&manager, 1);

    // The best is withdrawn: the other peer's path takes over.
    receive_vpn(&mut manager, 0, vec![], vec![vpn_route(0, 0, 1, 0).key()]);
    receive_labeled(
        &mut manager,
        0,
        vec![],
        vec![labeled_route(0, 0, 1, 0).key()],
    );
    assert_eq!(bests(&manager), (peer_v4(source(1)), 7, Some(100)));
    check_bests(&manager, 2);
}

/// Selection checkpoints once per candidate it reads. `[replace, withdraw]`
/// of one non-best path of a key that holds `stored` paths from one session,
/// as `(vpn, labeled)` selection-stage checkpoints.
fn non_best_change_reads(stored: u32) -> [(usize, usize); 2] {
    let mut manager = manager();
    // Path 1 is the best; every other path ties below it.
    let paths = |variant_of: fn(u32) -> u8| (1..=stored).map(move |id| (id, variant_of(id)));
    let first_best = |id| u8::from(id == 1);
    receive_vpn(
        &mut manager,
        0,
        paths(first_best)
            .map(|(id, v)| vpn_route(0, 0, id, v))
            .collect(),
        vec![],
    );
    receive_labeled(
        &mut manager,
        0,
        paths(first_best)
            .map(|(id, v)| labeled_route(0, 0, id, v))
            .collect(),
        vec![],
    );
    let stage = |work: &super::work_scaling::Work, stage| work.get(stage).copied().unwrap_or(0);
    let steps: [(Vec<_>, Vec<_>, Vec<_>, Vec<_>); 2] = [
        (
            vec![vpn_route(0, 0, 2, 2)],
            vec![],
            vec![labeled_route(0, 0, 2, 2)],
            vec![],
        ),
        (
            vec![],
            vec![vpn_route(0, 0, 3, 0).key()],
            vec![],
            vec![labeled_route(0, 0, 3, 0).key()],
        ),
    ];
    let mut reads = [(0, 0); 2];
    for (step, (vpn_in, vpn_out, labeled_in, labeled_out)) in steps.into_iter().enumerate() {
        let work = checkpoints_in(|| receive_vpn(&mut manager, 0, vpn_in, vpn_out));
        reads[step].0 = stage(&work, "selection_vpn");
        let work = checkpoints_in(|| receive_labeled(&mut manager, 0, labeled_in, labeled_out));
        reads[step].1 = stage(&work, "selection_labeled");
        check_bests(&manager, step);
    }
    let rib = &manager.ribs[&peer_v4(source(0))];
    let expected = usize::try_from(stored).unwrap() - 1;
    assert_eq!((rib.vpn_len(), rib.labeled_len()), (expected, expected));
    let vpn = vpn_route(0, 0, 0, 0).nlri.key();
    let labeled = labeled_route(0, 0, 0, 0).nlri.key();
    assert_eq!(manager.loc_rib.get_vpn(&vpn).unwrap().path_id, 1);
    assert_eq!(manager.loc_rib.get_labeled(&labeled).unwrap().path_id, 1);
    reads
}

#[test]
fn non_best_change_reads_do_not_grow_with_stored_paths() {
    let small = non_best_change_reads(64);
    let large = non_best_change_reads(1024);
    assert_eq!(small, large, "candidate reads at 64 and 1,024 stored paths");
    for (vpn, labeled) in large {
        assert!(
            (1..=16).contains(&vpn) && (1..=16).contains(&labeled),
            "selection checkpoints per non-best change: vpn {vpn}, labeled {labeled}"
        );
    }
}

/// Path-index lookups of one non-best change of a key holding 64 paths from
/// one session, `[replace, withdraw]` as `(vpn, labeled)`: the storage
/// write plus what selection reads.
fn non_best_change_index_lookups() -> [(usize, usize); 2] {
    let mut manager = manager();
    let paths = || (1..=64).map(|id| (id, u8::from(id == 1)));
    receive_vpn(
        &mut manager,
        0,
        paths().map(|(id, v)| vpn_route(0, 0, id, v)).collect(),
        vec![],
    );
    receive_labeled(
        &mut manager,
        0,
        paths().map(|(id, v)| labeled_route(0, 0, id, v)).collect(),
        vec![],
    );
    let steps: [(Vec<_>, Vec<_>, Vec<_>, Vec<_>); 2] = [
        (
            vec![vpn_route(0, 0, 2, 2)],
            vec![],
            vec![labeled_route(0, 0, 2, 2)],
            vec![],
        ),
        (
            vec![],
            vec![vpn_route(0, 0, 3, 0).key()],
            vec![],
            vec![labeled_route(0, 0, 3, 0).key()],
        ),
    ];
    let mut lookups = [(0, 0); 2];
    for (step, (vpn_in, vpn_out, labeled_in, labeled_out)) in steps.into_iter().enumerate() {
        crate::adj_rib_in::path_index_lookups::take();
        receive_vpn(&mut manager, 0, vpn_in, vpn_out);
        lookups[step].0 = crate::adj_rib_in::path_index_lookups::take();
        receive_labeled(&mut manager, 0, labeled_in, labeled_out);
        lookups[step].1 = crate::adj_rib_in::path_index_lookups::take();
        check_bests(&manager, step);
    }
    lookups
}

/// A non-best replace looks up the replaced path to store it and again to
/// compare it with the Loc-RIB's stored best; a non-best withdraw looks up
/// only the path it removes.
#[test]
fn non_best_change_index_lookups_per_update() {
    assert_eq!(non_best_change_index_lookups(), [(2, 2), (1, 1)]);
}

/// An `SRv6` Prefix-SID whose SID structure is ineligible keeps a VPN path out
/// of selection: a challenger that would win on `LOCAL_PREF` leaves the
/// stored best selected. Labeled unicast has no eligibility filter.
#[test]
fn an_ineligible_vpn_challenger_does_not_displace_the_stored_best() {
    let mut manager = manager();
    receive_vpn(&mut manager, 0, vec![vpn_route(0, 0, 1, 0)], vec![]);
    let mut challenger = vpn_route(1, 0, 7, 1);
    AttrSet::edit(&mut challenger.attributes, |attrs| {
        attrs.push(crate::srv6::tests::service_attribute(
            5,
            "2001:db8:111:1::".parse().unwrap(),
            19,
            Some([255; 6]),
        ));
    });
    assert!(!crate::srv6::vpn_eligible(&challenger));
    receive_vpn(&mut manager, 1, vec![challenger], vec![]);
    let key = vpn_route(0, 0, 0, 0).nlri.key();
    let best = manager.loc_rib.get_vpn(&key).unwrap();
    assert_eq!((best.peer, best.path_id), (peer_v4(source(0)), 1));
    check_bests(&manager, 0);
}

/// Two live handles on one endpoint share an endpoint rank, but route
/// selection orders them by the immutable handle. The stored lower handle
/// stays selected against the newer challenger.
#[test]
fn an_equal_challenger_does_not_displace_the_stored_best() {
    let endpoint =
        crate::peer_id::PeerEndpoint::new("fe80::1".parse().unwrap(), Some("eth0"), None);
    let old = PeerId::allocate(endpoint.clone());
    old.supersede();
    let new = PeerId::allocate(endpoint);
    assert_ne!(old, new);
    assert_eq!(old.cmp_selection(new), std::cmp::Ordering::Equal);
    let (stored, challenger) = if old < new { (old, new) } else { (new, old) };

    let mut manager = manager();
    let from = |peer: PeerId| {
        let (mut vpn, mut labeled) = (vpn_route(0, 0, 1, 0), labeled_route(0, 0, 1, 0));
        (vpn.peer, labeled.peer) = (peer, peer);
        (vpn, labeled)
    };
    for (session, peer) in [(1, stored), (2, challenger)] {
        manager.handle_update(registering_peer_up(peer, session));
        let (vpn, labeled) = from(peer);
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer,
            session_id: session,
            announced: vec![vpn],
            withdrawn: vec![],
        });
        manager.handle_update(RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: session,
            announced: vec![labeled],
            withdrawn: vec![],
        });
    }
    let (vpn, labeled) = from(challenger);
    assert_eq!(manager.ribs[&challenger].vpn_len(), 1);
    assert_eq!(manager.ribs[&challenger].labeled_len(), 1);
    assert_eq!(
        manager.loc_rib.get_vpn(&vpn.nlri.key()).unwrap().peer,
        stored
    );
    assert_eq!(
        manager
            .loc_rib
            .get_labeled(&labeled.nlri.key())
            .unwrap()
            .peer,
        stored
    );
}

/// The predecessor's LLGR-retained path and its successor's received
/// `LLGR_STALE` path, from different ASes, tie on every selection step until
/// the final handle order. Returns the AS of the VPN, labeled and unicast
/// bests after a better third path is withdrawn.
#[expect(
    clippy::too_many_lines,
    reason = "one fixture drives the three families through the same arrival and deletion order"
)]
fn tied_speaker_bests(successor_first: bool) -> ([u32; 3], u32) {
    const UNICAST: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    let endpoint = crate::peer_id::PeerEndpoint::new("192.0.2.7".parse().unwrap(), None, None);
    let old = PeerId::allocate(endpoint.clone());
    let new = PeerId::allocate(endpoint);
    let other = peer_v4(source(1));
    let mut manager = manager();
    let attributes = |asn: u32, local_pref: u32, stale: bool| {
        let mut attrs = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![asn])],
            }),
            PathAttribute::LocalPref(local_pref),
        ];
        if stale {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_LLGR_STALE,
            ]));
        }
        AttrSet::new(attrs)
    };
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let send = |manager: &mut RibManager, peer: PeerId, attributes: Arc<AttrSet>, up: bool| {
        register_test_peer(manager, peer, 0);
        let (mut vpn, mut labeled) = (vpn_route(0, 0, 0, 0), labeled_route(0, 0, 0, 0));
        let mut unicast = make_route(prefix, Ipv4Addr::new(192, 0, 2, 1));
        (vpn.peer, labeled.peer, unicast.peer) = (peer, peer, peer);
        vpn.origin_type = crate::route::RouteOrigin::Ebgp;
        labeled.origin_type = crate::route::RouteOrigin::Ebgp;
        vpn.attributes = Arc::clone(&attributes);
        labeled.attributes = Arc::clone(&attributes);
        unicast.attributes = attributes;
        let (vpn_key, labeled_key) = (vpn.key(), labeled.key());
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 0,
            announced: if up { vec![vpn] } else { vec![] },
            withdrawn: if up { vec![] } else { vec![vpn_key] },
        });
        manager.handle_update(RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: 0,
            announced: if up { vec![labeled] } else { vec![] },
            withdrawn: if up { vec![] } else { vec![labeled_key] },
        });
        manager.enqueue_routes_received(
            peer,
            if up { vec![unicast] } else { vec![] },
            if up {
                vec![]
            } else {
                vec![(Prefix::V4(prefix), 0)]
            },
            vec![],
            vec![],
            vec![],
            vec![],
            None,
        );
        drain_route_chunks(manager);
    };
    let retain_old = |manager: &mut RibManager| {
        send(manager, old, attributes(65001, 100, false), true);
        let RibUpdate::PeerGracefulRestart {
            peer,
            session_id,
            restart_time,
            stale_routes_time,
            mut gr_families,
            peer_notification_gr,
            peer_llgr_capable,
            mut peer_llgr_families,
            llgr_stale_time,
        } = graceful_restart(old, true)
        else {
            unreachable!()
        };
        gr_families.push(UNICAST);
        let mut unicast = peer_llgr_families[0];
        (unicast.afi, unicast.safi) = UNICAST;
        peer_llgr_families.push(unicast);
        manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer,
            session_id,
            restart_time,
            stale_routes_time,
            gr_families,
            peer_notification_gr,
            peer_llgr_capable,
            peer_llgr_families,
            llgr_stale_time,
        });
        manager.sweep_gr_stale(old);
        old.supersede();
    };
    if successor_first {
        send(&mut manager, new, attributes(65002, 100, true), true);
        retain_old(&mut manager);
    } else {
        retain_old(&mut manager);
        send(&mut manager, new, attributes(65002, 100, true), true);
    }
    send(&mut manager, other, attributes(65003, 200, false), true);
    send(&mut manager, other, attributes(65003, 200, false), false);

    let vpn = vpn_route(0, 0, 0, 0).nlri.key();
    let labeled = labeled_route(0, 0, 0, 0).nlri.key();
    let asn = |attributes: &AttrSet| {
        attributes
            .iter()
            .find_map(|attr| match attr {
                PathAttribute::AsPath(path) => path.asns().next(),
                _ => None,
            })
            .unwrap()
    };
    assert_eq!(manager.ribs[&old].vpn_len(), 1);
    assert_eq!(manager.ribs[&new].vpn_len(), 1);
    let (old_path, new_path) = (
        manager.ribs[&old].get(&Prefix::V4(prefix), 0).unwrap(),
        manager.ribs[&new].get(&Prefix::V4(prefix), 0).unwrap(),
    );
    assert_ne!(
        crate::best_path::best_path_cmp(old_path, new_path, manager.loc_rib.validation_ranking()),
        std::cmp::Ordering::Equal
    );
    let expected = if old < new { 65001 } else { 65002 };
    let bests = [
        asn(&manager.loc_rib.get_vpn(&vpn).unwrap().attributes),
        asn(&manager.loc_rib.get_labeled(&labeled).unwrap().attributes),
        asn(&manager.loc_rib.get(&Prefix::V4(prefix)).unwrap().attributes),
    ];
    assert_eq!(
        bests, [expected; 3],
        "every family selects the lower handle in either arrival order"
    );
    manager.handle_update(RibUpdate::PeerDeleted {
        peer: old,
        label: None,
        keep_series: true,
    });
    let best = manager.loc_rib.get(&Prefix::V4(prefix)).unwrap();
    assert_eq!(asn(&best.attributes), 65002, "the deletion settles it");
    assert!(old.release() && new.release());
    (bests, expected)
}

/// One history, the only order production sends: the same route every time.
#[test]
fn tied_speakers_select_one_route_for_one_history() {
    for _ in 0..32 {
        let (bests, expected) = tied_speaker_bests(false);
        assert_eq!(bests, [expected; 3], "each run picks its own lower handle");
    }
}

/// Each fresh pair chooses its own lower handle in either arrival order,
/// not the first one seen.
#[test]
fn tied_speakers_select_the_same_unicast_route_in_either_order() {
    for successor_first in [false, true] {
        let (bests, expected) = tied_speaker_bests(successor_first);
        assert_eq!(bests[2], expected);
    }
}

/// Both handles carry identical attributes, so deleting the winning lower
/// handle must still replace the stored route with the surviving higher one.
#[test]
fn deleting_the_lower_handle_selects_the_surviving_higher_peer_with_identical_attributes() {
    let endpoint = crate::peer_id::PeerEndpoint::new("192.0.2.7".parse().unwrap(), None, None);
    let first = PeerId::allocate(endpoint.clone());
    let second = PeerId::allocate(endpoint);
    let (lower, higher) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    let mut manager = manager();
    let attributes = Arc::new(AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65001])],
        }),
        PathAttribute::LocalPref(100),
    ]));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
    let send = |manager: &mut RibManager, peer: PeerId| {
        register_test_peer(manager, peer, 0);
        let (mut vpn, mut labeled) = (vpn_route(0, 0, 0, 0), labeled_route(0, 0, 0, 0));
        let mut unicast = make_route(prefix, Ipv4Addr::new(192, 0, 2, 1));
        (vpn.peer, labeled.peer, unicast.peer) = (peer, peer, peer);
        vpn.origin_type = crate::route::RouteOrigin::Ebgp;
        labeled.origin_type = crate::route::RouteOrigin::Ebgp;
        vpn.peer_router_id = Ipv4Addr::new(192, 0, 2, 254);
        labeled.peer_router_id = Ipv4Addr::new(192, 0, 2, 254);
        unicast.peer_router_id = Ipv4Addr::new(192, 0, 2, 254);
        vpn.attributes = Arc::clone(&attributes);
        labeled.attributes = Arc::clone(&attributes);
        unicast.attributes = Arc::clone(&attributes);
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![vpn],
            withdrawn: vec![],
        });
        manager.handle_update(RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![labeled],
            withdrawn: vec![],
        });
        manager.enqueue_routes_received(
            peer,
            vec![unicast],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            None,
        );
        drain_route_chunks(manager);
    };
    for peer in [lower, higher] {
        send(&mut manager, peer);
    }
    let vpn_key = vpn_route(0, 0, 0, 0).nlri.key();
    let labeled_key = labeled_route(0, 0, 0, 0).nlri.key();
    let best_peers = |manager: &RibManager| {
        [
            manager.loc_rib.get_vpn(&vpn_key).unwrap().peer,
            manager.loc_rib.get_labeled(&labeled_key).unwrap().peer,
            manager.loc_rib.get(&Prefix::V4(prefix)).unwrap().peer,
        ]
    };
    assert_eq!(best_peers(&manager), [lower; 3]);
    manager.handle_update(RibUpdate::PeerDeleted {
        peer: lower,
        label: None,
        keep_series: true,
    });
    assert_eq!(best_peers(&manager), [higher; 3]);
    assert!(lower.release() && higher.release());
}

/// The predecessor's EVPN route and its successor's route share one key and
/// endpoint, tied through every EVPN decision step until the final handle
/// order. Returns the Loc-RIB EVPN best and that run's lower handle after a
/// better third route withdraws.
fn tied_evpn_speaker_best(successor_first: bool) -> (PeerId, PeerId) {
    let endpoint = crate::peer_id::PeerEndpoint::new("192.0.2.7".parse().unwrap(), None, None);
    let old = PeerId::allocate(endpoint.clone());
    let new = PeerId::allocate(endpoint);
    let route = || make_evpn_imet(Ipv4Addr::new(192, 0, 2, 7), 100);
    let key = route().key();
    let send = |manager: &mut RibManager, peer: PeerId, mut announced: EvpnRibRoute| {
        register_test_peer(manager, peer, 0);
        announced.peer = peer;
        manager.handle_update(RibUpdate::RoutesReceived {
            peer,
            session_id: 0,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![announced],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(manager);
    };
    let mut manager = manager();
    if successor_first {
        send(&mut manager, new, route());
        send(&mut manager, old, route());
    } else {
        send(&mut manager, old, route());
        send(&mut manager, new, route());
    }
    assert!(manager.ribs[&old].get_evpn(&key).is_some());
    assert!(manager.ribs[&new].get_evpn(&key).is_some());
    let other = peer_v4(source(1));
    let mut better = route();
    AttrSet::edit(&mut better.attributes, |attrs| {
        attrs.push(PathAttribute::LocalPref(200));
    });
    send(&mut manager, other, better);
    // Withdraw the better third route so the rescan runs with old and new
    // both present.
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: other,
        session_id: 0,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![key],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let best = manager.loc_rib.get_evpn(&key).unwrap().peer;
    let lower = old.min(new);
    assert!(old.release() && new.release());
    (best, lower)
}

/// One EVPN history selects the lower handle every time.
#[test]
fn tied_evpn_speakers_select_one_route_for_one_history() {
    for _ in 0..32 {
        let (best, lower) = tied_evpn_speaker_best(false);
        assert_eq!(best, lower, "EVPN selection must use the lower handle");
    }
}

/// EVPN selection does not depend on which handle arrived first.
#[test]
fn tied_evpn_speakers_select_the_same_route_in_either_order() {
    for successor_first in [false, true] {
        let (best, lower) = tied_evpn_speaker_best(successor_first);
        assert_eq!(best, lower);
    }
}

/// Build a `RibManager` with `empty_clients` connected neighbors whose
/// Adj-RIB-In holds only a single IPv4 unicast prefix (zero VPN, EVPN,
/// labeled-unicast, or `FlowSpec` routes).
fn manager_with_unicast_only_clients(empty_clients: usize) -> RibManager {
    let mut manager = manager();
    for client_idx in 0..empty_clients {
        let [hi, lo] = u16::try_from(client_idx + 1).unwrap().to_be_bytes();
        let addr = Ipv4Addr::new(198, 51, hi, lo);
        let peer = peer_v4(addr);
        register_test_peer(&mut manager, peer, 0);
        let unicast = make_route_with_as_path(
            Ipv4Prefix::new(Ipv4Addr::new(10, 200, hi, lo), 32),
            addr,
            vec![65001],
        );
        manager.handle_update(RibUpdate::RoutesReceived {
            peer,
            session_id: 0,
            announced: vec![unicast],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        let rib = &manager.ribs[&peer];
        assert_eq!(
            (
                rib.vpn_len(),
                rib.evpn_len(),
                rib.labeled_len(),
                rib.flowspec_len()
            ),
            (0, 0, 0, 0)
        );
    }
    assert_eq!(manager.ribs.len(), empty_clients);
    manager
}

/// Selection checkpoints for one batch of `keys` routes in each of
/// `[vpn, evpn, labeled, flowspec, vpn_flowspec]` with `empty_clients`
/// unicast-only neighbors.
fn selection_work_with_empty_clients(empty_clients: usize, keys: u8) -> [usize; 5] {
    let mut manager = manager_with_unicast_only_clients(empty_clients);

    let src = source(0);
    let src_peer = peer_v4(src);
    register_test_peer(&mut manager, src_peer, 0);
    let stage = |work: &super::work_scaling::Work, name| work.get(name).copied().unwrap_or(0);

    let vpn_routes: Vec<_> = (0..keys).map(|k| vpn_route(0, k, 0, 0)).collect();
    let vpn_work = checkpoints_in(|| receive_vpn(&mut manager, 0, vpn_routes, vec![]));

    let evpn_routes: Vec<_> = (0..keys)
        .map(|k| make_evpn_imet(src, u32::from(k)))
        .collect();
    let evpn_work = checkpoints_in(|| {
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: src_peer,
            session_id: 0,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: evpn_routes,
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    });

    let labeled_routes: Vec<_> = (0..keys).map(|k| labeled_route(0, k, 0, 0)).collect();
    let labeled_work = checkpoints_in(|| receive_labeled(&mut manager, 0, labeled_routes, vec![]));

    let make_fs = |k: u8, rd: Option<RouteDistinguisher>| {
        let mut route = crate::test_support::make_flowspec_route(src);
        route.peer = src_peer;
        route.rd = rd;
        route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, k, 0), 24)),
        )];
        route
    };
    let fs_routes: Vec<_> = (0..keys).map(|k| make_fs(k, None)).collect();
    let fs_work = checkpoints_in(|| {
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: src_peer,
            session_id: 0,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: fs_routes,
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    });

    // Enable RFC 9117 validation and exercise VPN FlowSpec (rd.is_some()),
    // which still scans Adj-RIBs-In directly.
    let mut validated_manager = manager.with_flowspec_validation(65_000);
    let vpn_rd = Some(RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]));
    let vpn_fs_routes: Vec<_> = (0..keys).map(|k| make_fs(k, vpn_rd)).collect();
    let vpn_fs_work = checkpoints_in(|| {
        validated_manager.handle_update(RibUpdate::RoutesReceived {
            peer: src_peer,
            session_id: 0,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vpn_fs_routes,
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut validated_manager);
    });

    let lens = validated_manager.loc_rib.family_lens();
    let n = usize::from(keys);
    assert_eq!(lens.vpn[0], n);
    assert_eq!(validated_manager.loc_rib.evpn_len(), n);
    assert_eq!(lens.labeled[0], n);
    assert_eq!(lens.flowspec[0], n);
    assert_eq!(lens.flowspec_vpn[0], n);

    [
        stage(&vpn_work, "selection_vpn"),
        stage(&evpn_work, "selection_evpn"),
        stage(&labeled_work, "selection_labeled"),
        stage(&fs_work, "selection_flowspec"),
        stage(&vpn_fs_work, "selection_flowspec"),
    ]
}

/// Per-key selection work must stay flat from 8 to 128 neighbors whose
/// Adj-RIB-In holds no routes of the selected family.
#[test]
fn selection_skips_empty_neighbor_tables() {
    let per_key = |clients: usize| {
        let small = selection_work_with_empty_clients(clients, 16);
        let large = selection_work_with_empty_clients(clients, 48);
        let mut slope = [0usize; 5];
        for i in 0..5 {
            let delta = large[i] - small[i];
            assert_eq!(
                delta % 32,
                0,
                "non-integer per-key checkpoints for family {i} at {clients} clients: {small:?} -> {large:?}"
            );
            slope[i] = delta / 32;
        }
        slope
    };
    let at_8 = per_key(8);
    let at_128 = per_key(128);
    assert_eq!(
        at_8, at_128,
        "selection checkpoints per key grew with empty neighbors (8 vs 128 clients): {at_8:?} -> {at_128:?}"
    );
    for (i, &count) in at_128.iter().enumerate() {
        assert!(
            (1..=4).contains(&count),
            "unexpected per-key selection checkpoints for family {i}: {count} ({at_128:?})"
        );
    }
}

/// Hashes of neighbor handles in one EVPN selection of 32 keys when all
/// `neighbors` have an EVPN route, each its own.
fn evpn_selection_peer_hashes(neighbors: u16) -> usize {
    let mut manager = manager();
    let mut affected = HashSet::new();
    for n in 0..neighbors {
        let [hi, lo] = (n + 1).to_be_bytes();
        let from = Ipv4Addr::new(198, 51, hi, lo);
        let peer = peer_v4(from);
        register_test_peer(&mut manager, peer, 0);
        let evpn_announced: Vec<_> = (0..32 / neighbors.min(32))
            .map(|k| make_evpn_imet(from, (n * 32 + k).into()))
            .collect();
        if affected.len() < 32 {
            affected.extend(evpn_announced.iter().map(EvpnRibRoute::key));
        }
        manager.handle_update(RibUpdate::RoutesReceived {
            peer,
            session_id: 0,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced,
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        assert!(manager.ribs[&peer].evpn_len() > 0);
    }
    assert_eq!(affected.len(), 32);
    // Nothing changed, so this is the selection without the sending.
    crate::peer_id::peer_hashes::take();
    manager.recompute_and_distribute_evpn(&affected);
    let hashes = crate::peer_id::peer_hashes::take();
    assert_eq!(manager.ribs.len(), usize::from(neighbors));
    hashes
}

/// With no empty table to skip, EVPN selection reads each table directly. It
/// does not look its neighbor up again for each key.
#[test]
fn evpn_selection_does_not_look_neighbors_up_per_key() {
    let [at_8, at_128] = [8, 128].map(evpn_selection_peer_hashes);
    assert_eq!(at_8, at_128, "neighbor lookups grew with EVPN neighbors");
    assert!(
        at_128 < 32,
        "neighbor lookups per key: {at_128} for 32 keys"
    );
}
