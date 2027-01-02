//! ADR-0099 amendment (slice 1b): owed-key sets for private families. A receiver whose
//! row credit is spent is owed keys instead of being marked dirty; the
//! resync tick drains them from current state, barriers absorb them, and
//! shutdown flushes their withdrawals.

use std::collections::BTreeMap;

use super::super::eor_hold::EorHold;
use super::super::outbound_owing::OwedFamily;
use super::ingest_readiness::{CountedTurn, counted_turn};
use super::llgr_promotion::PRE_QUEUED;
use super::*;
use crate::outbound_credit::CHUNK_ROWS;
use crate::route::FlowSpecKey;

mod admission_edges;
mod bgpls_cursor;
mod close_eviction;
mod flowspec_cursor;
mod forced_hold;
mod refresh_barrier;

const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);

/// A manager whose peers stay ungrouped (private unicast) at `credit` rows.
fn manager(credit: usize) -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 100)),
        BgpMetrics::new(),
    )
    .with_outbound_row_credit(credit);
    manager.test_force_ungrouped = true;
    manager
}

fn up_session(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    families: Vec<(Afi, Safi)>,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, output) = mpsc::channel(capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 200),
        outbound_tx,
        export_policy: None,
        sendable_families: families,
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    output
}

fn up(
    manager: &mut RibManager,
    peer: PeerId,
    families: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    up_session(manager, peer, 0, families, 4096)
}

/// A session that reads everything queued: the envelopes drop.
fn send_all(output: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    std::iter::from_fn(|| output.try_recv().ok().map(delivered)).collect()
}

/// Every queued envelope, still holding its charge and latch: a stalled
/// session.
fn held(output: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    std::iter::from_fn(|| output.try_recv().ok()).collect()
}

fn route(index: u32, variant: u32) -> Route {
    let mut route = make_indexed_route(index + 1, SOURCE);
    route.peer = peer_v4(SOURCE);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
        PathAttribute::Med(variant),
    ]);
    route
}

fn evpn_route(tag: u32, variant: u32) -> EvpnRibRoute {
    let mut route = make_evpn_imet(SOURCE, tag);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(100),
        PathAttribute::Med(variant),
    ]);
    route
}

fn received(
    manager: &mut RibManager,
    announced: Vec<Route>,
    withdrawn: Vec<(Prefix, u32)>,
    evpn_announced: Vec<EvpnRibRoute>,
    evpn_withdrawn: Vec<rustbgpd_wire::EvpnRouteKey>,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(SOURCE),
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced,
        evpn_withdrawn,
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn rows(updates: &[OutboundRouteUpdate]) -> usize {
    updates
        .iter()
        .map(|update| {
            update.announce.len()
                + update.unicast_withdrawals().count()
                + update.evpn_announce.len()
                + update.evpn_withdraw.len()
        })
        .sum()
}

/// One receiver's view: each route it holds, and the order of everything.
#[derive(Default, Debug, PartialEq, Eq)]
struct Wire {
    unicast: BTreeMap<(Prefix, u32), String>,
    evpn: BTreeMap<String, String>,
}

impl Wire {
    fn apply(&mut self, updates: &[OutboundRouteUpdate]) {
        for update in updates {
            for key in update.unicast_withdrawals() {
                assert!(
                    self.unicast.remove(key).is_some(),
                    "withdrawal of {key:?}, which the receiver does not hold"
                );
            }
            for route in update.announce.iter() {
                self.unicast.insert(
                    (route.prefix, route.path_id),
                    format!("{:?}", route.attributes),
                );
            }
            for key in &update.evpn_withdraw {
                assert!(
                    self.evpn.remove(&format!("{key:?}")).is_some(),
                    "withdrawal of {key:?}, which the receiver does not hold"
                );
            }
            for route in update.evpn_announce.iter() {
                self.evpn.insert(
                    format!("{:?}", route.key()),
                    format!("{:?}", route.attributes),
                );
            }
        }
    }
}

/// Run resync ticks, reading `rx` into `wire` after each, until the peer
/// owes nothing and a tick sends nothing. Returns the rows delivered.
fn drain_owed(
    manager: &mut RibManager,
    peer: PeerId,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut Wire,
) -> usize {
    let mut total = 0;
    for _ in 0..64 {
        let updates = send_all(rx);
        total += rows(&updates);
        wire.apply(&updates);
        if updates.is_empty() && manager.owing(peer).is_none() {
            return total;
        }
        manager.resync_dirty_peers_bounded();
    }
    panic!("{peer} still owes after 64 ticks");
}

/// `bgp_rib_outbound_owing_fallback_total`.
fn owing_fallbacks(manager: &RibManager) -> f64 {
    manager
        .metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|family| family.name() == "bgp_rib_outbound_owing_fallback_total")
        .flat_map(|family| family.get_metric().to_vec())
        .map(|metric| metric.get_counter().get_value())
        .sum()
}

fn owed(manager: &RibManager, peer: PeerId, family: (Afi, Safi)) -> usize {
    manager.owed_key_count(peer, OwedFamily::of(family).unwrap())
}

/// A stalled private unicast receiver with spent credit is owed the keys a
/// churning source changes, stays clean, and is sent each key once from its
/// current value when credit returns: rows delivered stay within the
/// distinct keys changed plus its credit, whatever the churn, and the final
/// state equals an always-reading receiver's. Red with slice 1a's refusal:
/// the receiver goes dirty.
#[test]
fn spent_credit_owes_keys_and_drains_each_once() {
    const KEYS: u32 = 32;
    const ROUNDS: u32 = 40;
    let credit = 64;
    let mut manager = manager(credit);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let reference = peer_v4(Ipv4Addr::new(10, 0, 1, 1));
    let mut reference_rx = up(&mut manager, reference, ipv4_sendable());
    let stalled = peer_v4(Ipv4Addr::new(10, 0, 1, 2));
    let mut stalled_rx = up(&mut manager, stalled, ipv4_sendable());
    let mut reference_wire = Wire::default();
    let mut stalled_wire = Wire::default();
    reference_wire.apply(&send_all(&mut reference_rx));
    stalled_wire.apply(&send_all(&mut stalled_rx));
    let mut queued = Vec::new();
    for round in 0..ROUNDS {
        let announced = (0..KEYS).map(|key| route(key, round)).collect();
        received(&mut manager, announced, vec![], vec![], vec![]);
        send_all(&mut source);
        reference_wire.apply(&send_all(&mut reference_rx));
        queued.extend(held(&mut stalled_rx));
        assert!(
            !manager.dirty_peers.contains(&stalled),
            "round {round}: spent credit owes keys instead of a resync"
        );
    }
    assert!(owed(&manager, stalled, V4) > 0, "the receiver owes keys");
    assert!(
        rows(&queued) <= credit + 2,
        "{} rows queued against {credit}",
        rows(&queued)
    );
    stalled_wire.apply(&queued);
    let staged_while_stalled = rows(&queued);
    drop(queued);
    let drained = drain_owed(&mut manager, stalled, &mut stalled_rx, &mut stalled_wire);
    assert!(
        drained <= usize::try_from(KEYS).unwrap(),
        "{drained} rows drained for {KEYS} owed keys"
    );
    assert!(staged_while_stalled + drained <= usize::try_from(KEYS).unwrap() + credit + 2);
    assert_eq!(stalled_wire, reference_wire);
    assert!(manager.owing(stalled).is_none());
    assert!(!manager.dirty_peers.contains(&stalled));
    assert!(owing_fallbacks(&manager) < 0.5, "no gated batch fell back");
}

/// Fresh-key rotation toward stalled private EVPN receivers: each round
/// announces new keys and withdraws the last round's, so every owed key it
/// marks is cancelled once nothing offers it and the receiver never held
/// it. The owed state is the same size after 4× the rounds. Red without
/// cancellation (with the byte cap raised so it cannot flip): the sets
/// grow with the rounds.
#[test]
fn owed_keys_stay_flat_under_fresh_rotation() {
    const KEYS: u32 = 64;
    let run = |rounds: u32| {
        let mut manager = manager(64).with_owing_theta_floor(1 << 30);
        let mut source = up(&mut manager, peer_v4(SOURCE), evpn_sendable());
        let stalled: Vec<_> = (0..4)
            .map(|index| {
                let peer = peer_v4(Ipv4Addr::new(10, 0, 2, index + 1));
                let mut rx = up(&mut manager, peer, evpn_sendable());
                send_all(&mut rx);
                (peer, rx)
            })
            .collect();
        let mut queued = Vec::new();
        for round in 0..rounds {
            let base = round * KEYS;
            let announced = (0..KEYS).map(|key| evpn_route(base + key, 0)).collect();
            let withdrawn = if round == 0 {
                vec![]
            } else {
                (0..KEYS)
                    .map(|key| evpn_route(base - KEYS + key, 0).key())
                    .collect()
            };
            received(&mut manager, vec![], vec![], announced, withdrawn);
            send_all(&mut source);
        }
        let mut bytes = Vec::new();
        for (peer, mut rx) in stalled {
            queued.extend(held(&mut rx));
            assert!(!manager.dirty_peers.contains(&peer));
            assert!(!manager.owes_whole(peer, OwedFamily::EVPN));
            bytes.push((owed(&manager, peer, EVPN), manager.owing_bytes(peer)));
        }
        bytes
    };
    let short = run(64);
    let long = run(256);
    for (short, long) in short.iter().zip(&long) {
        assert_eq!(short.0, long.0, "owed keys flat in the churn rounds");
        // Capacity slack differs between runs; growth would be 4x.
        assert!(
            long.1 <= short.1 + short.1 / 2,
            "owed bytes {} after 4x the rounds against {}",
            long.1,
            short.1
        );
    }
    assert!(
        short.iter().all(|(keys, _)| *keys <= 2 * KEYS as usize),
        "{short:?}"
    );
}

/// The byte cap: a stalled receiver owed more keys than a quarter of its
/// family (or the floor) owes the family whole instead. For unicast its
/// set is kept and stops growing, a row cursor covers what changes
/// afterwards, and the drain sends both in charged steps and clears the
/// flag. Red without the cap: the set keeps growing with every pass.
#[test]
fn oversized_owed_set_flips_to_the_whole_family_and_drains() {
    let mut manager = manager(64).with_owing_theta_floor(256);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let reference = peer_v4(Ipv4Addr::new(10, 0, 3, 1));
    let mut reference_rx = up(&mut manager, reference, ipv4_sendable());
    let stalled = peer_v4(Ipv4Addr::new(10, 0, 3, 2));
    let mut stalled_rx = up(&mut manager, stalled, ipv4_sendable());
    let mut reference_wire = Wire::default();
    let mut stalled_wire = Wire::default();
    reference_wire.apply(&send_all(&mut reference_rx));
    stalled_wire.apply(&send_all(&mut stalled_rx));
    let announced = (0..200).map(|key| route(key, 0)).collect();
    received(&mut manager, announced, vec![], vec![], vec![]);
    send_all(&mut source);
    reference_wire.apply(&send_all(&mut reference_rx));
    let queued = held(&mut stalled_rx);
    assert!(manager.owes_whole(stalled, OwedFamily::IPV4_UNICAST));
    let kept = owed(&manager, stalled, V4);
    assert_ne!(kept, 0, "the set is kept");
    assert!(!manager.dirty_peers.contains(&stalled));
    // A later pass is logged for the cursor, not marked into the set.
    let later = (200..264).map(|key| route(key, 0)).collect();
    received(&mut manager, later, vec![], vec![], vec![]);
    send_all(&mut source);
    reference_wire.apply(&send_all(&mut reference_rx));
    assert_eq!(owed(&manager, stalled, V4), kept, "the set stops growing");
    stalled_wire.apply(&queued);
    drop(queued);
    drain_owed(&mut manager, stalled, &mut stalled_rx, &mut stalled_wire);
    // The reference reads at once but has the same credit: it drains too.
    drain_owed(
        &mut manager,
        reference,
        &mut reference_rx,
        &mut reference_wire,
    );
    assert_eq!(stalled_wire.unicast.len(), 264);
    assert_eq!(stalled_wire, reference_wire);
    assert!(!manager.owes_whole(stalled, OwedFamily::IPV4_UNICAST));
}

/// A whole-family drain whose diff turns out empty (the churn reverted)
/// still settles the family: two steps (the kept set, then the cursor)
/// clear the flag, drop the owed state and stop the backlog cadence. Red
/// when only a committed drain settles: the flag stays and every tick
/// reads the family again.
#[test]
fn empty_whole_family_drain_clears_the_flag() {
    let mut manager = manager(8).with_owing_theta_floor(0);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let stalled = peer_v4(Ipv4Addr::new(10, 0, 4, 2));
    let mut stalled_rx = up(&mut manager, stalled, ipv4_sendable());
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    let mut wire = Wire::default();
    wire.apply(&send_all(&mut stalled_rx));
    // Spend the credit, then change and revert one key while it is spent.
    let filler: Arc<crate::outbound_credit::OutboundCredit> =
        manager.outbound_credit_handle(stalled);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 1)], vec![], vec![], vec![]);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    assert!(manager.owes_whole(stalled, OwedFamily::IPV4_UNICAST));
    drop(charge);
    // One tick at the default poll budget; one per step at a shorter one.
    manager.resync_dirty_peers_bounded();
    manager.resync_dirty_peers_bounded();
    assert!(
        send_all(&mut stalled_rx)
            .iter()
            .all(|update| update.announce.is_empty())
    );
    assert!(manager.owing(stalled).is_none(), "two steps settle it");
    assert!(!manager.resync_tick_pending(), "the backlog cadence stops");
}

/// An ordinary pass toward a receiver halfway through its credit stages
/// complete keys only until the remaining credit is used, and owes the
/// rest: rows queued stay within the credit plus one key. Red without the
/// budget: the whole pass is queued past the credit.
#[test]
fn pass_stages_within_the_remaining_credit() {
    let credit = 256;
    // A cap that never flips the set, so every unstaged key is counted.
    let mut manager = manager(credit).with_owing_theta_floor(1 << 30);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 5, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, credit / 2);
    let announced = (0..500).map(|key| route(key, 0)).collect();
    received(&mut manager, announced, vec![], vec![], vec![]);
    send_all(&mut source);
    let queued = held(&mut rx);
    assert!(
        credit / 2 + rows(&queued) <= credit + 1,
        "{} rows queued at {} of {credit}",
        rows(&queued),
        credit / 2
    );
    assert!(rows(&queued) > 0, "the remaining credit is used");
    assert_eq!(rows(&queued) + owed(&manager, peer, V4), 500);
    assert!(!manager.dirty_peers.contains(&peer));
    drop(charge);
}

/// A drain step refused for a reason that cannot clear by itself (here the
/// session has no export encoder) gives up on owed keys once: the peer
/// resyncs instead, and the drain does not retry every tick. Red when every
/// refusal re-owes: the peer keeps owing and the backlog cadence never
/// stops.
#[test]
fn persistent_drain_refusal_escalates_to_a_resync() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 6, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    manager.peer_export_encoders.remove(&peer);
    drop(charge);
    let before = owing_fallbacks(&manager);
    manager.resync_dirty_peers_bounded();
    assert!(manager.owing(peer).is_none(), "the owed state is dropped");
    assert!(
        manager.dirty_peers.contains(&peer),
        "the peer resyncs instead"
    );
    assert!((owing_fallbacks(&manager) - before - 1.0).abs() < f64::EPSILON);
}

/// A session that ends while owing drops what it owed: the next session,
/// even one reusing the session id, starts from its initial table and is
/// never sent the old session's owed keys. Red without the fence at
/// registration: the old keys drain into the new session.
#[test]
fn a_new_session_owes_nothing_from_the_last() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 7, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    // The replacement session registers (same id) before the old one's
    // teardown is seen, as a collision supersede does.
    let mut next = up_session(&mut manager, peer, 0, ipv4_sendable(), 4096);
    assert!(manager.owing(peer).is_none());
    drop(charge);
    drop(rx);
    let dump = send_all(&mut next);
    assert_eq!(rows(&dump), 1, "the initial table carries the route once");
    manager.resync_dirty_peers_bounded();
    assert!(
        send_all(&mut next).is_empty(),
        "no owed key of the old session follows"
    );
}

/// A mixed receiver (grouped unicast, private EVPN) whose credit is spent
/// owes its EVPN keys and stays clean, so its grouped unicast keeps the
/// shared emission and captures nothing. Red with slice 1a's refusal: the
/// member goes dirty and its group admission is captured.
#[test]
fn mixed_peer_owes_private_evpn_and_keeps_its_group() {
    let mut manager = manager(8);
    manager.test_force_ungrouped = false;
    let both = vec![V4, EVPN];
    let mut source = up(&mut manager, peer_v4(SOURCE), both.clone());
    let members: Vec<_> = (0..2)
        .map(|index| {
            let peer = peer_v4(Ipv4Addr::new(10, 0, 8, index + 1));
            let mut rx = up(&mut manager, peer, both.clone());
            send_all(&mut rx);
            (peer, rx)
        })
        .collect();
    let stalled = members[0].0;
    assert!(
        manager.grouped_member_of(stalled).is_some(),
        "grouped unicast"
    );
    assert!(
        manager.evpn_grouped_member_of(stalled).is_none(),
        "private EVPN"
    );
    let filler = manager.outbound_credit_handle(stalled);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(
        &mut manager,
        vec![route(0, 0)],
        vec![],
        vec![evpn_route(1, 0)],
        vec![],
    );
    send_all(&mut source);
    assert_eq!(owed(&manager, stalled, EVPN), 1);
    assert!(!manager.dirty_peers.contains(&stalled));
    assert!(!manager.pending_group_admitted.contains_key(&stalled));
    let mut members = members;
    let queued = held(&mut members[0].1);
    assert!(
        queued.iter().any(|update| update
            .announce
            .iter()
            .any(|route| route.prefix == route_prefix(0))),
        "the grouped unicast still reaches the member"
    );
    drop(charge);
}

/// A policy denying `prefix` whose neighbor-set match keeps its member out
/// of every update group.
fn ungroupable_deny(prefix: Prefix) -> rustbgpd_policy::PolicyChain {
    let mut policy = deny_prefixes_chain(&[prefix]);
    policy.policies[0].policy.entries[0].match_neighbor_set = Some(
        rustbgpd_policy::NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![65000],
            peer_groups: vec![],
        }
        .into(),
    );
    rustbgpd_policy::PolicyChain::from_named(policy.policies)
}

fn assert_mixed_regroup_withdraws_old_route(owe_evpn: bool, refuse_capture: bool) {
    use crate::manager::update_groups::RecoveryFallbackCause;
    use crate::manager::update_groups::admitted_recovery::AdmittedRecovery;
    use crate::update::ExactExportKey;

    let mut manager = manager(8);
    manager.test_force_ungrouped = false;
    let both = vec![V4, EVPN];
    let mut source = up(&mut manager, peer_v4(SOURCE), both.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 8, 3));
    let mut rx = up_session(&mut manager, peer, 0, both, 8);
    send_all(&mut rx);
    assert!(manager.grouped_member_of(peer).is_some());
    assert!(manager.evpn_grouped_member_of(peer).is_none());

    let mut wire = Wire::default();
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    wire.apply(&send_all(&mut rx));
    let old = (route_prefix(0), 0);
    assert!(wire.unicast.contains_key(&old));
    assert_eq!(manager.adj_ribs_out[&peer].len(), 0);

    let credit = manager.outbound_credit_handle(peer);
    let charge = owe_evpn.then(|| crate::outbound_credit::OutboundCharge::new(&credit, 8));
    received(&mut manager, vec![], vec![], vec![evpn_route(1, 0)], vec![]);
    send_all(&mut source);
    wire.apply(&send_all(&mut rx));
    assert_eq!(owed(&manager, peer, EVPN), usize::from(owe_evpn));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.pending_group_admitted.contains_key(&peer));
    assert_eq!(manager.group_recovery_fallback(peer), None);
    drop(charge);

    if refuse_capture {
        manager.pending_group_admitted = AdmittedRecovery::with_test_limits(0, 512 * 1024 * 1024);
    }
    // Pause admission so the regroup's proof can be observed before recovery consumes it.
    let sender = manager.outbound_peers[&peer].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect();
    manager
        .replace_peer_export_policy_synchronously(peer, Some(ungroupable_deny(old.0)))
        .unwrap();
    assert!(manager.grouped_member_of(peer).is_none());
    let captured_old = manager
        .pending_group_admitted
        .get(&peer)
        .is_some_and(|proof| proof.contains(&ExactExportKey::Unicast(old.0, old.1)));
    let fallback = manager.group_recovery_fallback(peer);
    drop(occupied);

    manager.resync_dirty_peers_bounded();
    let recovered = send_all(&mut rx);
    wire.apply(&recovered);
    assert!(
        wire.unicast.is_empty(),
        "regroup must withdraw the admitted route denied by the new policy"
    );
    assert_eq!(
        recovered
            .iter()
            .flat_map(|update| update.unicast_withdrawals().copied())
            .collect::<Vec<_>>(),
        vec![old]
    );
    assert_eq!(
        wire.evpn.keys().collect::<Vec<_>>(),
        vec![&format!("{:?}", evpn_route(1, 0).key())]
    );
    assert!(manager.owing(peer).is_none());
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.pending_group_admitted.contains_key(&peer));
    assert_eq!(manager.group_recovery_fallback(peer), None);
    if refuse_capture {
        assert!(!captured_old);
        assert_eq!(fallback, Some(RecoveryFallbackCause::PeerLimit));
    } else {
        assert_eq!(captured_old, owe_evpn);
        assert_eq!(fallback, None);
    }
    manager.resync_dirty_peers_bounded();
    assert!(send_all(&mut rx).is_empty());
}

#[test]
fn owed_evpn_regroup_withdraws_the_old_group_route() {
    assert_mixed_regroup_withdraws_old_route(true, false);
}

#[test]
fn owed_evpn_regroup_keeps_withdrawals_when_capture_is_refused() {
    assert_mixed_regroup_withdraws_old_route(true, true);
}

#[test]
fn mixed_regroup_without_debt_keeps_withdrawals() {
    for refuse_capture in [false, true] {
        assert_mixed_regroup_withdraws_old_route(false, refuse_capture);
    }
}

/// A drain refused for a missing encoder (`owing_fallback`) dirties a
/// grouped member. It must capture the member's group-admitted routes, so a
/// policy change that moves it to the private path before any resync still
/// withdraws the route the new policy denies.
#[test]
fn owing_fallback_then_private_regroup_withdraws_the_denied_route() {
    let mut manager = manager(8);
    manager.test_force_ungrouped = false;
    let both = vec![V4, EVPN];
    let mut source = up(&mut manager, peer_v4(SOURCE), both.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 8, 3));
    let mut rx = up_session(&mut manager, peer, 0, both, 8);
    send_all(&mut rx);
    assert!(manager.grouped_member_of(peer).is_some());
    assert!(manager.evpn_grouped_member_of(peer).is_none());
    let mut wire = Wire::default();
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    wire.apply(&send_all(&mut rx));
    let old = (route_prefix(0), 0);
    assert!(wire.unicast.contains_key(&old));

    let credit = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&credit, 8);
    received(&mut manager, vec![], vec![], vec![evpn_route(1, 0)], vec![]);
    send_all(&mut source);
    wire.apply(&send_all(&mut rx));
    assert_eq!(owed(&manager, peer, EVPN), 1);
    drop(charge);

    let encoder = manager.peer_export_encoders.remove(&peer).unwrap();
    manager.drain_owing_bounded(std::time::Instant::now());
    assert!(
        manager.owing(peer).is_none(),
        "the refused drain drops the debt"
    );
    assert!(manager.dirty_peers.contains(&peer));
    assert!((owing_fallbacks(&manager) - 1.0).abs() < f64::EPSILON);
    manager.peer_export_encoders.insert(peer, encoder);

    manager
        .replace_peer_export_policy_synchronously(peer, Some(ungroupable_deny(old.0)))
        .unwrap();
    assert!(manager.grouped_member_of(peer).is_none());
    let mut withdrawn = Vec::new();
    for _ in 0..8 {
        let sent = send_all(&mut rx);
        withdrawn.extend(
            sent.iter()
                .flat_map(|update| update.unicast_withdrawals().copied()),
        );
        wire.apply(&sent);
        manager.resync_dirty_peers_bounded();
    }
    let sent = send_all(&mut rx);
    withdrawn.extend(
        sent.iter()
            .flat_map(|update| update.unicast_withdrawals().copied()),
    );
    wire.apply(&sent);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(
        wire.unicast.is_empty(),
        "the route the new policy denies must be withdrawn: {:?}",
        wire.unicast
    );
    assert_eq!(withdrawn, vec![old]);
    assert_eq!(
        wire.evpn.keys().collect::<Vec<_>>(),
        vec![&format!("{:?}", evpn_route(1, 0).key())]
    );
}

#[test]
fn full_grouped_channel_defers_private_evpn_without_staging() {
    for closed in [false, true] {
        let mut manager = manager(8);
        manager.test_force_ungrouped = false;
        let both = vec![V4, EVPN];
        let mut source = up(&mut manager, peer_v4(SOURCE), both.clone());
        let peer = peer_v4(Ipv4Addr::new(10, 0, 8, 4));
        let mut rx = up_session(&mut manager, peer, 0, both, 4);
        send_all(&mut rx);
        let group = manager.grouped_member_of(peer).unwrap();
        assert!(manager.evpn_grouped_member_of(peer).is_none());
        for key in 0..4 {
            received(&mut manager, vec![route(key, 0)], vec![], vec![], vec![]);
            send_all(&mut source);
        }
        assert!(manager.outbound_channel_full(peer));
        assert_eq!(rx.len(), 4);
        assert_eq!(manager.outbound_credit_rows(peer), 0);
        assert!(manager.owing(peer).is_none());
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(!manager.pending_group_admitted.contains_key(&peer));
        assert_eq!(manager.group_recovery_fallback(peer), None);
        if closed {
            rx.close();
        }

        let stagings = manager.outbound_stagings(peer);
        received(&mut manager, vec![], vec![], vec![evpn_route(1, 0)], vec![]);
        send_all(&mut source);
        assert_eq!(
            manager.outbound_stagings(peer),
            stagings,
            "fresh private EVPN must not stage against a full channel"
        );
        assert_eq!(owed(&manager, peer, EVPN), usize::from(!closed));
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(!manager.group_ribs[&group].dirty_members.contains(&peer));
        assert!(!manager.pending_group_admitted.contains_key(&peer));
        assert_eq!(manager.group_recovery_fallback(peer), None);
        assert_eq!(manager.grouped_member_of(peer), Some(group));
        assert_eq!(manager.outbound_credit_rows(peer), 0);

        let mut wire = Wire::default();
        let grouped = send_all(&mut rx);
        assert_eq!(rows(&grouped), 4);
        wire.apply(&grouped);
        assert_eq!(wire.unicast.len(), 4);
        assert!(wire.evpn.is_empty());
        manager.resync_dirty_peers_bounded();
        let deferred = send_all(&mut rx);
        if closed {
            assert!(deferred.is_empty());
        } else {
            assert_eq!(rows(&deferred), 1);
            assert!(deferred.iter().all(|update| update.announce.is_empty()
                && update.unicast_withdrawals().next().is_none()
                && update.evpn_withdraw.is_empty()));
            assert_eq!(
                deferred
                    .iter()
                    .flat_map(|update| update.evpn_announce.iter().map(EvpnRibRoute::key))
                    .collect::<Vec<_>>(),
                vec![evpn_route(1, 0).key()]
            );
            wire.apply(&deferred);
            assert_eq!(wire.unicast.len(), 4);
            assert_eq!(wire.evpn.len(), 1);
        }
        assert!(manager.owing(peer).is_none());
        assert!(!manager.dirty_peers.contains(&peer));
        manager.resync_dirty_peers_bounded();
        assert!(send_all(&mut rx).is_empty());
    }
}

fn route_prefix(index: u32) -> Prefix {
    route(index, 0).prefix
}

/// Shutdown: a stalled private EVPN receiver owing 20 withdrawals and 5
/// announcements gets the withdrawals queued by `BeginClose`, ahead of its
/// Cease; the announcements stay owed. Red without the close flush: the
/// withdrawals stay owed and are lost with the session.
#[test]
fn begin_close_flushes_owed_withdrawals() {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    // The reply wakes the waiter inside the turn. Sampling only after
    // handle_update returns would miss an acknowledgement before the flush.
    struct AtReply {
        writer: mpsc::Sender<OutboundRouteUpdate>,
        queued: AtomicUsize,
    }
    impl Wake for AtReply {
        fn wake(self: Arc<Self>) {
            let queued = self.writer.max_capacity() - self.writer.capacity();
            self.queued.store(queued, Ordering::Relaxed);
        }
    }

    let mut manager = manager(1 << 20);
    let mut source = up(&mut manager, peer_v4(SOURCE), evpn_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 9, 1));
    let mut rx = up(&mut manager, peer, evpn_sendable());
    send_all(&mut rx);
    let gone: Vec<_> = (0..20).map(|tag| evpn_route(tag, 0)).collect();
    received(&mut manager, vec![], vec![], gone.clone(), vec![]);
    send_all(&mut source);
    let mut wire = Wire::default();
    wire.apply(&send_all(&mut rx));
    manager.outbound_row_credit_override = Some(1);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 1);
    received(
        &mut manager,
        vec![],
        vec![],
        (100..105).map(|tag| evpn_route(tag, 0)).collect(),
        gone.iter().map(EvpnRibRoute::key).collect(),
    );
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, EVPN), 25);
    assert!(held(&mut rx).is_empty(), "spent credit queues nothing");
    let at_reply = Arc::new(AtReply {
        writer: manager.outbound_peers[&peer].clone(),
        queued: AtomicUsize::new(usize::MAX),
    });
    let waker = Waker::from(Arc::clone(&at_reply));
    let (reply, mut done) = oneshot::channel();
    assert!(
        Pin::new(&mut done)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    manager.handle_update(RibUpdate::BeginClose { reply });
    done.try_recv().unwrap();
    let queued = held(&mut rx);
    assert_eq!(
        at_reply.queued.load(Ordering::Relaxed),
        queued.len(),
        "reply came before the flush"
    );
    let (reply, mut again) = oneshot::channel();
    manager.handle_update(RibUpdate::BeginClose { reply });
    again.try_recv().unwrap();
    assert!(held(&mut rx).is_empty(), "second close repeated the flush");
    let withdrawn: usize = queued.iter().map(|update| update.evpn_withdraw.len()).sum();
    let announced: usize = queued.iter().map(|update| update.evpn_announce.len()).sum();
    assert_eq!((withdrawn, announced), (20, 0));
    assert_eq!(owed(&manager, peer, EVPN), 5, "the announcements stay owed");
    wire.apply(&queued);
    assert!(wire.evpn.is_empty());
    drop(charge);
}

fn readiness_manager(credit: usize) -> (RibManager, mpsc::Sender<crate::RibReadinessQuery>) {
    let (_tx, rx) = mpsc::channel(8);
    let (readiness_tx, readiness_rx) = mpsc::channel(2);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 100)),
        BgpMetrics::new(),
    )
    .with_outbound_row_credit(credit)
    .with_readiness_queries(readiness_rx);
    manager.test_force_ungrouped = true;
    (manager, readiness_tx)
}

fn begin_close_owing_flush_count(receivers: usize, table: u32) -> (CountedTurn, usize, usize) {
    let (mut manager, readiness_tx) = readiness_manager(1 << 20);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peers: Vec<_> = (0..receivers)
        .map(|index| {
            peer_v4(Ipv4Addr::new(
                10,
                0,
                9,
                u8::try_from(index + 1).expect("receiver fits one octet"),
            ))
        })
        .collect();
    let mut outputs: Vec<_> = peers
        .iter()
        .map(|&peer| up(&mut manager, peer, ipv4_sendable()))
        .collect();
    let table_rows = usize::try_from(table).expect("table fits usize");
    let initial: Vec<_> = (0..table).map(|key| route(key, 0)).collect();
    received(&mut manager, initial, vec![], vec![], vec![]);
    send_all(&mut source);
    for output in &mut outputs {
        assert_eq!(
            rows(&send_all(output)),
            table_rows,
            "each receiver holds the table"
        );
    }
    manager.outbound_row_credit_override = Some(1);
    let handles: Vec<_> = peers
        .iter()
        .map(|&peer| manager.outbound_credit_handle(peer))
        .collect();
    let charges: Vec<_> = handles
        .iter()
        .map(|handle| crate::outbound_credit::OutboundCharge::new(handle, 1))
        .collect();
    let changed = table / 2;
    let changed_rows = usize::try_from(changed).expect("changed rows fit usize");
    let update: Vec<_> = (0..changed).map(|key| route(key, 1)).collect();
    received(&mut manager, update, vec![], vec![], vec![]);
    send_all(&mut source);
    for (output, peer) in outputs.iter_mut().zip(&peers) {
        assert!(output.try_recv().is_err(), "spent credit queues nothing");
        assert_eq!(
            manager.owed_key_count(*peer, OwedFamily::IPV4_UNICAST),
            changed_rows,
            "each receiver owes the largest allowed keyed set"
        );
    }
    assert!(manager.dirty_peers.is_empty(), "receivers stay clean");
    assert!(
        manager.force_outbound_peers.is_empty(),
        "receivers are not forced"
    );
    assert!(
        peers
            .iter()
            .all(|&peer| manager.owes_whole(peer, OwedFamily::IPV4_UNICAST)),
        "the keyed set is at the byte cap"
    );
    let turn = counted_turn(&mut manager, readiness_tx, "", |manager| {
        manager.handle_update(RibUpdate::test_begin_close());
    });
    let serviced: usize = manager
        .replacement_readiness_receipts
        .iter()
        .map(|receipt| receipt.serviced)
        .sum();
    drop(charges);
    (turn, changed_rows * receivers, serviced)
}

/// The shutdown-only owing-key flush runs in one `BeginClose` turn. The
/// MED-only fixture owes announcements only: these counts cover the
/// announcement-key flush, not withdrawals (`begin_close_flushes_owed_withdrawals`
/// covers withdrawal correctness). Count unnamed checkpoints, per-stage
/// answered readiness queries, and readiness owners for K = 8 and 32
/// receivers at a 1,024-route table, each holding the largest allowed keyed
/// set (512 keys).
#[test]
fn begin_close_owing_flush_count_at_table_size() {
    for receivers in [8usize, 32] {
        let (turn, keys, serviced) = begin_close_owing_flush_count(receivers, 1_024);
        eprintln!(
            "BeginClose owing flush: receivers={receivers} keys={keys} visited={} answered={} stages={:?} serviced={serviced} owners={} kinds={:?}",
            turn.visited,
            turn.answered,
            turn.stages,
            turn.owners.len(),
            turn.owners
        );
        assert_eq!(
            turn.stages.get(PRE_QUEUED).copied().unwrap_or(0),
            1,
            "the pre-queued readiness query is answered inside the turn"
        );
        assert_eq!(
            turn.stages.get("retirement").copied().unwrap_or(0),
            8 * receivers,
            "retirement readiness queries answered inside the flush"
        );
        assert_eq!(
            turn.stages.get("terminal_cleanup").copied().unwrap_or(0),
            2 * receivers - 1,
            "terminal_cleanup readiness queries answered inside the flush"
        );
        assert!(turn.visited > 0, "the flush checkpoints");
        assert_eq!(turn.owners.len(), 2 * receivers, "per-drain owners");
        assert!(
            turn.owners
                .iter()
                .all(|kind| *kind == ReadinessOwnerKind::Replacement),
            "the flush's readiness owners are all replacement owners: {:?}",
            turn.owners
        );
        assert!(serviced > 0, "the pre-queued readiness query was answered");
    }
}

#[test]
fn otc_fallback_close_flushes_unrelated_owed_withdrawal() {
    let mut manager = manager(1);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 9, 2));
    manager.handle_update(registering_peer_up(peer_v4(SOURCE), 0));
    manager.handle_update(RibUpdate::SetPeerExportContext {
        peer,
        session_id: 0,
        local_role: Some(rustbgpd_wire::BgpRole::Customer),
    });
    let (tx, mut rx) = mpsc::channel(32);
    let mut registration = peer_up_message(peer, ipv4_sendable(), tx);
    if let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        per_client_best,
        ..
    } = &mut registration
    {
        *is_ebgp = true;
        *route_reflector_client = false;
        *per_client_best = true;
    }
    manager.handle_update(registration);
    send_all(&mut rx);

    let withdrawn = route_prefix(1);
    received(&mut manager, vec![route(1, 0)], vec![], vec![], vec![]);
    assert_eq!(send_all(&mut rx)[0].announce[0].prefix, withdrawn);
    let credit = manager.outbound_credit_handle(peer);
    let _charge = crate::outbound_credit::OutboundCharge::new(&credit, 1);
    let mut blocked = route(2, 0);
    AttrSet::edit(&mut blocked.attributes, |attrs| {
        attrs.push(PathAttribute::OnlyToCustomer(64512));
    });
    received(
        &mut manager,
        vec![blocked],
        vec![(withdrawn, 0)],
        vec![],
        vec![],
    );
    assert_eq!(owed(&manager, peer, V4), 2);
    assert!(held(&mut rx).is_empty());

    manager.handle_update(RibUpdate::test_begin_close());
    let queued = send_all(&mut rx);
    assert_eq!(
        queued.len(),
        1,
        "the unrelated withdrawal must pass spent credit"
    );
    assert_eq!(
        queued[0].unicast_withdrawals().copied().collect::<Vec<_>>(),
        [(withdrawn, 0)]
    );
    assert!(queued[0].announce.is_empty() && queued[0].otc_blocked.is_empty());
    assert_eq!(
        owed(&manager, peer, V4),
        1,
        "the unreconciled diagnostic stays owed"
    );
}

fn close_marker_held_by_withdrawal() -> (
    RibManager,
    PeerId,
    mpsc::Receiver<OutboundRouteUpdate>,
    crate::outbound_credit::OutboundCharge,
) {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 9, 2));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    send_all(&mut rx);
    received(&mut manager, vec![route(1, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    send_all(&mut rx);
    manager.outbound_row_credit_override = Some(1);
    let credit = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&credit, 1);
    received(
        &mut manager,
        vec![],
        vec![(route_prefix(1), 0)],
        vec![],
        vec![],
    );
    assert_eq!(owed(&manager, peer, V4), 1);
    manager.owe_eor(peer, V4);
    assert!(manager.eor_holds(peer, V4).contains(EorHold::OwedKeys));
    assert!(held(&mut rx).is_empty());
    (manager, peer, rx, charge)
}

/// The close flush releases the last owed key before the actor checks its
/// marker obligations; the marker must follow the withdrawal in that turn.
#[test]
fn begin_close_settles_the_marker_freed_by_owed_withdrawals() {
    let (mut manager, peer, mut rx, _charge) = close_marker_held_by_withdrawal();
    manager.handle_update(RibUpdate::test_begin_close());
    manager.assert_eor_settled();
    let queued = send_all(&mut rx);
    assert_eq!(queued.len(), 2);
    assert_eq!(
        queued[0].unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(route_prefix(1), 0)]
    );
    assert_eq!(queued[1].end_of_rib, vec![V4]);
    assert!(!manager.eor.owes(peer, V4));
    manager.retry_eor_markers_bounded();
    assert_eq!(manager.eor.unsettled_tick_finds, 0);
    assert!(send_all(&mut rx).is_empty());
}

#[test]
fn begin_close_retries_a_refused_marker_without_a_missed_release() {
    let (mut manager, peer, mut rx, _charge) = close_marker_held_by_withdrawal();
    let sender = manager.outbound_peers[&peer].clone();
    // Leave exactly the withdrawal's slot; the following marker is refused.
    let permits: Vec<_> = sender
        .try_reserve_many(sender.capacity() - 1)
        .unwrap()
        .collect();
    manager.handle_update(RibUpdate::test_begin_close());
    assert_eq!(owed(&manager, peer, V4), 0);
    assert!(manager.eor_holds(peer, V4).contains(EorHold::Writer));
    assert!(!manager.dirty_peers.contains(&peer));
    let queued = send_all(&mut rx);
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].unicast_withdrawals().count(), 1);
    assert_eq!(queued[0].end_of_rib, []);
    drop(permits);
    manager.retry_eor_markers_bounded();
    assert_eq!(manager.eor.unsettled_tick_finds, 0);
    let retried = send_all(&mut rx);
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].end_of_rib, vec![V4]);
    assert!(!manager.eor.owes(peer, V4));
}

#[test]
fn begin_close_keeps_the_marker_behind_remaining_announcements() {
    let (mut manager, peer, mut rx, _charge) = close_marker_held_by_withdrawal();
    received(&mut manager, vec![route(2, 0)], vec![], vec![], vec![]);
    assert_eq!(owed(&manager, peer, V4), 2);
    manager.handle_update(RibUpdate::test_begin_close());
    let queued = send_all(&mut rx);
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].unicast_withdrawals().count(), 1);
    assert!(queued[0].announce.is_empty());
    assert_eq!(queued[0].end_of_rib, []);
    assert_eq!(owed(&manager, peer, V4), 1);
    assert!(manager.eor.owes(peer, V4));
    manager.retry_eor_markers_bounded();
    assert_eq!(manager.eor.unsettled_tick_finds, 0);
    assert!(send_all(&mut rx).is_empty());
}

#[test]
fn begin_close_keeps_the_marker_behind_another_hold() {
    let (mut manager, peer, mut rx, _charge) = close_marker_held_by_withdrawal();
    manager.owe_eor_behind_orf_table(peer, V4);
    manager.handle_update(RibUpdate::test_begin_close());
    let queued = send_all(&mut rx);
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0].unicast_withdrawals().count(), 1);
    assert_eq!(queued[0].end_of_rib, []);
    assert_eq!(owed(&manager, peer, V4), 0);
    assert!(manager.eor.owes(peer, V4));
    manager.retry_eor_markers_bounded();
    assert_eq!(manager.eor.unsettled_tick_finds, 0);
    assert!(send_all(&mut rx).is_empty());
}

/// An End-of-RIB that waits on a family's owed keys is never sent ahead of
/// them by the pending-marker retry; the owed-key drain absorbs the keys
/// and sends the marker behind them once the live whole-table operation
/// drains. Red without the owed clause in the marker predicate: the retry
/// sends the End-of-RIB at once, ahead of the owed announcement.
#[test]
fn pending_marker_waits_behind_owed_keys() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    received(&mut manager, vec![route(5, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 11, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    // The receiver does not read its initial table: its operation latch
    // stays live.
    let dump = held(&mut rx);
    assert!(manager.outbound_operation_live(peer));
    // A full writer leaves the marker runnable until the next update owes a row.
    let writer = manager.outbound_peers[&peer].clone();
    let slots = writer.try_reserve_many(writer.capacity()).unwrap();
    manager.owe_eor(peer, V4);
    manager.settle_free_eor(peer);
    assert!(manager.eor_holds(peer, V4).contains(EorHold::Writer));
    assert!(manager.marker_retry_pending());
    drop(slots);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    assert!(
        !manager.marker_retry_pending(),
        "the owed row parks the marker"
    );
    for _ in 0..3 {
        manager.retry_eor_markers_bounded();
        manager.resync_dirty_peers_bounded();
    }
    assert!(
        held(&mut rx)
            .iter()
            .all(|update| !update.end_of_rib.contains(&V4)),
        "no End-of-RIB while the key is owed and the latch is live"
    );
    assert!(manager.eor_pending(peer).contains(&V4));
    drop(dump);
    drop(charge);
    manager.resync_dirty_peers_bounded();
    let sent = send_all(&mut rx);
    let eor = sent
        .iter()
        .position(|update| update.end_of_rib.contains(&V4))
        .expect("the End-of-RIB is sent once the latch drains");
    let announced = sent
        .iter()
        .position(|update| update.announce.iter().any(|r| r.prefix == route_prefix(0)))
        .expect("the owed announcement is sent");
    assert!(announced < eor, "the owed key precedes the End-of-RIB");
    assert!(manager.owing(peer).is_none());
    assert!(!manager.dirty_peers.contains(&peer));
}

/// A ROUTE-REFRESH while the receiver owes the withdrawal of a route it
/// holds: the answer absorbs the owed key first, so the withdrawal reaches
/// the peer before the End-of-RIB/EoRR that closes the refresh, and never
/// after it. Red without absorption: the refresh re-announces the table
/// without the route, and the withdrawal follows the marker later.
#[test]
fn refresh_answer_absorbs_owed_withdrawal_first() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 12, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    received(
        &mut manager,
        vec![route(0, 0), route(1, 0)],
        vec![],
        vec![],
        vec![],
    );
    send_all(&mut source);
    let mut wire = Wire::default();
    wire.apply(&send_all(&mut rx));
    assert_eq!(wire.unicast.len(), 2);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(
        &mut manager,
        vec![],
        vec![(route_prefix(0), 0)],
        vec![],
        vec![],
    );
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    drop(charge);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    let sent = send_all(&mut rx);
    let marker = sent
        .iter()
        .position(|update| update.end_of_rib.contains(&V4) || !update.refresh_markers.is_empty())
        .expect("the refresh answer carries its markers");
    let withdrawal = sent
        .iter()
        .position(|update| {
            update
                .unicast_withdrawals()
                .any(|(prefix, _)| *prefix == route_prefix(0))
        })
        .expect("the owed withdrawal is sent with the answer");
    assert!(withdrawal <= marker, "the withdrawal precedes the markers");
    assert!(manager.owing(peer).is_none(), "absorbed");
    wire.apply(&sent);
    assert_eq!(wire.unicast.len(), 1);
}

fn credit_rule(safi: Safi, index: u8, terms: usize) -> FlowSpecRoute {
    use rustbgpd_wire::{FlowSpecComponent, FlowSpecPrefix, NumericMatch};

    let mut rule = make_flowspec_route(SOURCE);
    if safi == Safi::FlowSpecVpn {
        rule.rd = Some(RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 40]));
    }
    rule.rule.components = vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, index), 32),
    ))];
    if terms != 0 {
        rule.rule
            .components
            .push(FlowSpecComponent::DestinationPort(
                (0..terms)
                    .map(|i| NumericMatch {
                        end_of_list: i + 1 == terms,
                        and_bit: false,
                        lt: false,
                        gt: false,
                        eq: true,
                        value: 1000 + u64::try_from(i).unwrap(),
                    })
                    .collect(),
            ));
    }
    rule
}

/// The rules `updates` announce and withdraw, in order.
fn flowspec_sent(updates: &[OutboundRouteUpdate]) -> (Vec<FlowSpecKey>, Vec<FlowSpecKey>) {
    (
        updates
            .iter()
            .flat_map(|update| &update.flowspec_announce)
            .map(FlowSpecRoute::selection_key)
            .collect(),
        updates
            .iter()
            .flat_map(|update| update.flowspec_withdraw.iter().cloned())
            .collect(),
    )
}

/// A second receiver never reads. A tick whose poll budget ends at that
/// spent receiver leaves the refunded peer to the next tick.
#[test]
fn flowspec_credit_owes_at_the_rule_weight_and_resumes_on_partial_refund() {
    for safi in [Safi::FlowSpec, Safi::FlowSpecVpn] {
        for (terms, admitted) in [(32, 2), (0, 12), (256, 1), (1024, 1)] {
            let family = (Afi::Ipv4, safi);
            let mut manager = manager(12);
            register_test_peer(&mut manager, peer_v4(SOURCE), 0);
            let stopped = peer_v4(Ipv4Addr::new(10, 0, 12, 1));
            let stopped_rx = up(&mut manager, stopped, vec![family]);
            let peer = peer_v4(Ipv4Addr::new(10, 0, 12, 2));
            let mut rx = up(&mut manager, peer, vec![family]);
            send_all(&mut rx);
            let rules: Vec<_> = (0..=admitted)
                .map(|i| credit_rule(safi, i, terms))
                .collect();
            for withdraw in [false, true] {
                for rule in &rules {
                    receive_discard_rule(&mut manager, rule, withdraw);
                }
                let mut queued = held(&mut rx);
                assert_eq!(
                    queued.len(),
                    usize::from(admitted),
                    "{safi:?} {terms} terms, withdraw={withdraw}"
                );
                assert!(manager.owes(peer, family));
                assert!(!manager.dirty_peers.contains(&peer));
                let key = rules.last().unwrap().selection_key();
                assert_eq!(
                    manager.adj_ribs_out[&peer].get_flowspec(&key).is_some(),
                    withdraw
                );

                manager.resync_dirty_peers_bounded();
                assert!(rx.is_empty(), "no recovery while the charge is held");
                drop(queued.remove(0));
                let stopped_queued = stopped_rx.len();
                if !withdraw {
                    assert_eq!(manager.owing_cursor, None);
                    assert_eq!(manager.owing_peers.first(), Some(&stopped));
                }
                drain_resync_ticks(&mut manager);
                let once = if withdraw {
                    (vec![], vec![key])
                } else {
                    (vec![key], vec![])
                };
                assert_eq!(flowspec_sent(&send_all(&mut rx)), once);
                assert!(!manager.owes(peer, family));
                assert!(manager.dirty_peers.is_empty());
                assert!(manager.owes(stopped, family));
                assert_eq!(stopped_rx.len(), stopped_queued, "spent credit must hold");
                drop(queued);
                let credit = manager.outbound_credit_handle(peer);
                assert_eq!((credit.rows(), credit.units()), (0, 0));
            }
        }
    }
}

#[test]
fn flowspec_credit_follows_each_envelope_through_consumption_and_cancellation() {
    use super::super::distribution::enqueue_charged_outbound_update;

    for capacity in [1, 2] {
        let mut manager = manager(12);
        let peer = peer_v4(Ipv4Addr::new(10, 0, 12, 3));
        let credit = manager.outbound_credit_handle(peer);
        let (tx, mut rx) = mpsc::channel(capacity);
        let update = OutboundRouteUpdate {
            flowspec_withdraw: vec![
                credit_rule(Safi::FlowSpecVpn, 1, 32).selection_key();
                CHUNK_ROWS
            ],
            flowspec_announce: vec![
                credit_rule(Safi::FlowSpec, 2, 0),
                credit_rule(Safi::FlowSpec, 3, 256),
                credit_rule(Safi::FlowSpec, 4, 1024),
            ],
            ..OutboundRouteUpdate::default()
        };
        enqueue_charged_outbound_update(
            &tx,
            tx.try_reserve().unwrap(),
            update,
            &credit,
            manager.private_families(peer),
        );
        assert_eq!(rx.len(), capacity);
        assert_eq!(credit.rows(), CHUNK_ROWS + 3);
        assert_eq!(credit.units(), CHUNK_ROWS * 6 + 1 + 34 + 130);
        let mut first = rx.try_recv().unwrap();
        first.flowspec_withdraw.clear();
        first.flowspec_announce.clear();
        drop(first);
        assert_eq!(credit.units(), if capacity == 1 { 0 } else { 165 });
        drop(rx);
        assert_eq!((credit.rows(), credit.units()), (0, 0));
    }
}

fn receive_credit_rule(manager: &mut RibManager, index: u8) {
    receive_discard_rule(manager, &credit_rule(Safi::FlowSpec, index, 32), false);
}

/// A dirty receiver takes the preflight and the commit check instead of the
/// owed-key gate. Red when both compare rows with the limit: the rules keep
/// queueing past the weighted credit.
#[test]
fn a_dirty_receiver_stays_at_its_weighted_flowspec_credit() {
    let family = (Afi::Ipv4, Safi::FlowSpec);
    let mut manager = manager(12);
    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 12, 4));
    let mut rx = up(&mut manager, peer, vec![family]);
    send_all(&mut rx);
    for index in 0..2 {
        receive_credit_rule(&mut manager, index);
    }
    manager.dirty_peers.insert(peer);
    for index in 2..6 {
        receive_credit_rule(&mut manager, index);
    }
    assert_eq!(manager.outbound_credit_handle(peer).units(), 12);
}

/// Two receivers owe the family and only one gets credit back. Red when the
/// drain step compares rows with the limit: the stopped receiver is sent the
/// whole family, uncharged, past its spent credit. Red when the tick check
/// does: every tick takes the executor handoff for nothing.
#[test]
fn a_tick_for_one_receiver_sends_nothing_to_another_with_spent_weight() {
    let family = (Afi::Ipv4, Safi::FlowSpec);
    let mut manager = manager(12);
    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    let [stopped, reading] = [5, 6].map(|host| peer_v4(Ipv4Addr::new(10, 0, 12, host)));
    let mut stopped_rx = up(&mut manager, stopped, vec![family]);
    let mut reading_rx = up(&mut manager, reading, vec![family]);
    send_all(&mut stopped_rx);
    send_all(&mut reading_rx);
    for index in 0..3 {
        receive_credit_rule(&mut manager, index);
    }
    let queued = held(&mut stopped_rx);
    assert!(manager.owes(stopped, family) && manager.owes(reading, family));
    assert!(!manager.owing_tick_due(), "no receiver has credit");
    manager.sample_outbound_credit_gauges();
    let gauge = |name| gauge_metric_value(&manager.metrics, name, &[]);
    assert!((gauge("bgp_rib_outbound_credit_rows") - 4.0).abs() < f64::EPSILON);
    assert!((gauge("bgp_rib_outbound_credit_units") - 24.0).abs() < f64::EPSILON);

    let owed = || {
        (
            vec![credit_rule(Safi::FlowSpec, 2, 32).selection_key()],
            vec![],
        )
    };
    assert_eq!(send_all(&mut reading_rx).len(), 2);
    assert!(manager.owing_tick_due());
    // The stopped receiver is first in the ring and may end a tick's poll
    // budget alone.
    drain_resync_ticks(&mut manager);
    assert_eq!(flowspec_sent(&send_all(&mut reading_rx)), owed());
    assert!(stopped_rx.is_empty(), "spent credit holds the owed family");
    assert!(manager.owes(stopped, family) && !manager.owes(reading, family));
    assert!(!manager.owing_tick_due(), "only spent credit is left");
    drop(queued);
    drain_resync_ticks(&mut manager);
    assert_eq!(flowspec_sent(&send_all(&mut stopped_rx)), owed());
    assert!(!manager.resync_tick_pending(), "nothing is owed or dirty");
    for peer in [stopped, reading] {
        let credit = manager.outbound_credit_handle(peer);
        assert_eq!((credit.rows(), credit.units()), (0, 0));
    }
}

/// With a zero poll budget every tick ends after one owing receiver, and the
/// first in the ring keeps its credit spent. The actor's own timer must
/// carry the drain on to the next receiver: nothing else wakes it, and no
/// further credit returns. Red when owed keys do not keep the timer armed,
/// or when each tick restarts at the spent receiver.
#[tokio::test(start_paused = true)]
async fn a_paused_flowspec_drain_resumes_on_the_actor_timer_alone() {
    let family = (Afi::Ipv4, Safi::FlowSpec);
    let (tx, rx) = mpsc::channel(64);
    let mut manager = manager(12);
    manager.rx = rx;
    manager.flush_poll_budget = Duration::ZERO;
    let metrics = manager.metrics.clone();
    let cleared = || {
        counter_metric_value(
            &metrics,
            "bgp_rib_dirty_resync_total",
            &[("outcome", "cleared")],
        )
    };
    let [stopped, reading] = [5, 6].map(|host| peer_v4(Ipv4Addr::new(10, 0, 12, host)));
    register_test_peer(&mut manager, peer_v4(SOURCE), 0);
    let mut stopped_rx = up(&mut manager, stopped, vec![family]);
    let mut reading_rx = up(&mut manager, reading, vec![family]);
    send_all(&mut stopped_rx);
    send_all(&mut reading_rx);
    let credits = [stopped, reading].map(|peer| manager.outbound_credit_handle(peer));
    let actor = tokio::spawn(manager.run());
    let rules = [0, 1, 2].map(|index| credit_rule(Safi::FlowSpec, index, 32));
    let keys = rules.each_ref().map(FlowSpecRoute::selection_key);
    let mut spent = Vec::new();

    for withdraw in [false, true] {
        for rule in &rules {
            tx.send(discard_rule_received(rule, withdraw))
                .await
                .unwrap();
            actor_barrier(&tx).await;
        }
        // Two rules spend the credit; the third is owed.
        spent.extend(held(&mut stopped_rx));
        assert_eq!(send_all(&mut reading_rx).len(), 2, "withdraw={withdraw}");
        let refunded = tokio::time::Instant::now();
        let owed = tokio::time::timeout(Duration::from_millis(50), reading_rx.recv())
            .await
            .expect("the actor's timer resumes the paused drain")
            .unwrap();
        assert!(
            refunded.elapsed() >= DIRTY_RESYNC_BACKLOG_INTERVAL,
            "the initial poll is still needed to notice the credit return"
        );
        let once = if withdraw {
            (vec![], vec![keys[2].clone()])
        } else {
            (vec![keys[2].clone()], vec![])
        };
        assert_eq!(flowspec_sent(&[delivered(owed)]), once);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(reading_rx.is_empty(), "the owed rule is sent once");
        assert!(stopped_rx.is_empty(), "spent credit holds the owed family");
        assert!(cleared() < 0.5, "the stopped receiver still owes");
    }

    // The stopped receiver reads last: the two rules it holds are withdrawn
    // and the third, gone before it was sent, never reaches it.
    assert_eq!(flowspec_sent(&spent), (keys[..2].to_vec(), vec![]));
    drop(spent);
    tokio::time::sleep(Duration::from_secs(3)).await;
    // Both withdrawals spend the window. The third rule disappeared
    // before delivery, but the cursor cannot inspect it until we read.
    assert_eq!(credits[0].units(), 12);
    assert!(cleared() < 0.5);
    let (announced, mut withdrawn) = flowspec_sent(&send_all(&mut stopped_rx));
    withdrawn.sort_by_key(|key| keys.iter().position(|known| known == key));
    assert_eq!((announced, withdrawn), (vec![], keys[..2].to_vec()));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(stopped_rx.is_empty(), "the unsent rule needs no withdrawal");
    // The timer disarms only with no owed family and no dirty peer.
    assert!((cleared() - 1.0).abs() < f64::EPSILON);
    assert!(reading_rx.is_empty());
    for credit in credits {
        assert_eq!((credit.rows(), credit.units()), (0, 0));
    }
    drop(tx);
    actor.await.unwrap();
}

/// The weight's edges: 128 heap bytes cost one unit, the next component or
/// term more, and bitmask terms count too.
#[test]
fn flowspec_credit_prices_the_threshold_and_bitmask_terms() {
    use rustbgpd_wire::{BitmaskMatch, FlowSpecComponent};

    let credit = Arc::new(crate::outbound_credit::OutboundCredit::default());
    let cost = |rule: &FlowSpecRoute| {
        let update = OutboundRouteUpdate {
            flowspec_announce: vec![rule.clone()],
            ..OutboundRouteUpdate::default()
        };
        let charge = crate::OutboundCharge::for_update(&credit, 1, &update);
        let units = credit.units();
        drop(charge);
        assert_eq!(credit.units(), 0);
        units
    };
    // Two components of 32 bytes; numeric terms of 16 bytes.
    assert_eq!(cost(&credit_rule(Safi::FlowSpec, 1, 4)), 1);
    assert_eq!(cost(&credit_rule(Safi::FlowSpec, 1, 5)), 2);
    let mut flags = credit_rule(Safi::FlowSpec, 1, 0);
    flags.rule.components.push(FlowSpecComponent::TcpFlags(
        (0..100)
            .map(|value| BitmaskMatch {
                end_of_list: value == 99,
                and_bit: false,
                not_bit: false,
                match_bit: false,
                value,
            })
            .collect(),
    ));
    // 80 + 64 + 600 bytes.
    assert_eq!(cost(&flags), 6);
}

#[test]
fn vpn_flowspec_refresh_absorbs_only_its_own_owed_withdrawals() {
    const GLOBAL: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
    const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpecVpn);
    for global in [false, true] {
        let mut manager = manager(8);
        let peer = peer_v4(Ipv4Addr::new(10, 0, 12, 2));
        let mut rx = up(
            &mut manager,
            peer,
            if global { vec![GLOBAL, VPN] } else { vec![VPN] },
        );
        send_all(&mut rx);
        let mut keys = Vec::new();
        for rd in [
            None,
            Some(rustbgpd_wire::RouteDistinguisher([
                0, 0, 0xfb, 0xf4, 0, 0, 0, 40,
            ])),
        ] {
            let mut rule = make_flowspec_route(Ipv4Addr::UNSPECIFIED);
            rule.peer = crate::PeerId::LOCAL;
            rule.origin_type = crate::route::RouteOrigin::Local;
            rule.rd = rd;
            keys.push(rule.selection_key());
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::InjectFlowSpec { route: rule, reply });
            result.try_recv().unwrap().unwrap();
        }
        let initial = send_all(&mut rx);
        assert_eq!(
            initial
                .iter()
                .map(|update| update.flowspec_announce.len())
                .sum::<usize>(),
            1 + usize::from(global)
        );
        let held_credit = crate::OutboundCharge::new(&manager.outbound_credit_handle(peer), 8);
        for key in &keys {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::WithdrawFlowSpec {
                key: key.clone(),
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
                reply,
            });
            result.try_recv().unwrap().unwrap();
        }
        assert!(send_all(&mut rx).is_empty());
        assert!(!manager.dirty_peers.contains(&peer));
        let owed_vpn = manager.owes(peer, VPN);
        drop(held_credit);
        for (family, key) in [(VPN, &keys[1]), (GLOBAL, &keys[0])] {
            if family == GLOBAL && !global {
                continue;
            }
            manager.handle_update(RibUpdate::RouteRefreshRequest {
                peer,
                session_id: 0,
                afi: family.0,
                safi: family.1,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            });
            let sent = send_all(&mut rx);
            let withdrawal = sent
                .iter()
                .position(|update| update.flowspec_withdraw.contains(key))
                .expect("the family's owed withdrawal is absorbed before its refresh completes");
            let marker = sent
                .iter()
                .position(|update| update.end_of_rib.contains(&family))
                .expect("the refresh completes its family");
            assert!(withdrawal <= marker);
            assert_eq!(
                sent.iter()
                    .flat_map(|update| &update.flowspec_withdraw)
                    .collect::<Vec<_>>(),
                [key]
            );
            assert!(
                sent.iter()
                    .all(|update| update.flowspec_announce.is_empty())
            );
            assert!(!manager.owes(peer, family));
            if family == VPN {
                assert!(owed_vpn, "VPN debt is recorded under SAFI 134");
                assert_eq!(
                    manager.owes(peer, GLOBAL),
                    global,
                    "global debt is independent"
                );
                assert!(
                    sent.iter()
                        .all(|update| !update.end_of_rib.contains(&GLOBAL))
                );
            }
        }
        assert!(manager.owing(peer).is_none());
    }
}

/// A lease expiry withdraws an owner's global IPv4 and IPv6 VPN `FlowSpec`
/// rules in one pass while the receiver's credit is spent. Both families
/// are owed whole, and both withdrawals reach the wire once credit returns.
/// Red when IPv6 VPN `FlowSpec` has no owed family: the pass owes only the
/// global family and skips the VPN withdrawal without marking the peer.
#[tokio::test(start_paused = true)]
async fn lease_expiry_owes_ipv6_vpn_flowspec_beside_global_flowspec() {
    const GLOBAL: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
    const VPN6: (Afi, Safi) = (Afi::Ipv6, Safi::FlowSpecVpn);
    let mut manager = manager(8);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 12, 3));
    let mut rx = up(&mut manager, peer, vec![GLOBAL, VPN6]);
    send_all(&mut rx);
    let mut keys = HashSet::new();
    for (afi, rd) in [
        (Afi::Ipv4, None),
        (
            Afi::Ipv6,
            Some(RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 40])),
        ),
    ] {
        let mut rule = make_flowspec_route(Ipv4Addr::UNSPECIFIED);
        rule.peer = crate::PeerId::LOCAL;
        rule.origin_type = crate::route::RouteOrigin::Local;
        rule.afi = afi;
        rule.rd = rd;
        rule.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPort(vec![
            rustbgpd_wire::NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: 80,
            },
        ])];
        keys.insert(rule.selection_key());
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectLeasedFlowSpec {
            route: rule,
            owner: "ctl".to_string(),
            lease_seconds: 30,
            reply,
        });
        result.try_recv().unwrap().unwrap();
    }
    let announced: HashSet<_> = send_all(&mut rx)
        .iter()
        .flat_map(|update| {
            update
                .flowspec_announce
                .iter()
                .map(FlowSpecRoute::selection_key)
        })
        .collect();
    assert_eq!(announced, keys, "both rules reach the peer");

    let held = crate::OutboundCharge::new(&manager.outbound_credit_handle(peer), 8);
    tokio::time::advance(Duration::from_secs(30)).await;
    let (expired, _) = manager.injection_leases().take_expired();
    assert_eq!(expired.len(), 1);
    manager.handle_expire_injection_leases(&expired);
    assert!(send_all(&mut rx).is_empty(), "spent credit stages nothing");
    assert!(manager.owes(peer, GLOBAL));
    assert!(manager.owes(peer, VPN6), "the VPN withdrawal is owed");
    drop(held);
    let mut withdrawn = HashSet::new();
    for _ in 0..64 {
        manager.resync_dirty_peers_bounded();
        let sent = send_all(&mut rx);
        withdrawn.extend(
            sent.iter()
                .flat_map(|update| update.flowspec_withdraw.iter().cloned()),
        );
        if sent.is_empty() && manager.owing(peer).is_none() && !manager.dirty_peers.contains(&peer)
        {
            break;
        }
    }
    assert_eq!(withdrawn, keys, "both withdrawals reach the wire");
    assert!(manager.owing(peer).is_none());
}

/// An operator replay refused at its acceptance point (another whole-table
/// update is live) sends nothing and leaves the owed keys exactly as they
/// were; accepted later, the owed keys go ahead of the families and the
/// terminal. Red when absorption pops the keys before acceptance: the
/// refused replay loses them.
#[test]
fn refused_replay_leaves_owed_keys_and_accepted_replay_absorbs_them() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    received(&mut manager, vec![route(5, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 13, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    let dump = held(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(
        &mut manager,
        vec![route(0, 0), route(1, 0)],
        vec![],
        vec![],
        vec![],
    );
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 2);
    let bytes = manager.owing_bytes(peer);
    let replay = |manager: &mut RibManager| {
        let (token, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_secs(5));
        let (ack, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplayPeerOutbound {
            peer,
            session_id: 0,
            families: vec![V4],
            replay: token,
            reply: ack,
        });
        response.try_recv().expect("synchronous response")
    };
    assert!(replay(&mut manager).is_err(), "the live dump refuses it");
    assert!(held(&mut rx).is_empty(), "nothing sent");
    assert_eq!(owed(&manager, peer, V4), 2);
    assert_eq!(manager.owing_bytes(peer), bytes, "owed state untouched");
    drop(dump);
    drop(charge);
    assert!(replay(&mut manager).is_ok());
    let sent = send_all(&mut rx);
    let terminal = sent
        .iter()
        .position(|update| update.replay.is_some())
        .expect("terminal");
    assert_eq!(terminal, sent.len() - 1);
    assert!(manager.owing(peer).is_none(), "absorbed");
}

/// An operator replay sends each replayed family's whole table, owed keys
/// included, so it is what an End-of-RIB the session still owed was waiting
/// for. That marker goes out as its own ordinary envelope behind the
/// tables: the session writes the terminal's End-of-RIB only while the
/// replay token is valid, so a terminal that is discarded (the token
/// expired or was cancelled first) must not be the only copy.
#[test]
fn operator_replay_sends_the_owed_marker_as_an_ordinary_envelope() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 28, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    manager.owe_eor(peer, V4);
    drop(charge);
    let (token, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_secs(5));
    let (ack, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplayPeerOutbound {
        peer,
        session_id: 0,
        families: vec![V4],
        replay: Arc::clone(&token),
        reply: ack,
    });
    assert!(response.try_recv().expect("synchronous response").is_ok());
    // The replay is cancelled before the session reaches the terminal, so
    // the session will discard the terminal's own End-of-RIB.
    token.cancel();
    let sent = send_all(&mut rx);
    let table = sent
        .iter()
        .position(|update| update.announce.iter().any(|r| r.prefix == route_prefix(0)))
        .expect("the owed route is replayed");
    let ordinary: Vec<usize> = sent
        .iter()
        .enumerate()
        .filter(|(_, update)| update.replay.is_none() && update.end_of_rib.contains(&V4))
        .map(|(index, _)| index)
        .collect();
    let terminal = sent
        .iter()
        .position(|update| update.replay.is_some())
        .expect("terminal");
    assert_eq!(
        ordinary.len(),
        1,
        "exactly one End-of-RIB that cannot be discarded"
    );
    assert!(table < ordinary[0] && ordinary[0] < terminal);
    assert_eq!(terminal, sent.len() - 1);
    assert!(!sent[terminal].replay.as_ref().unwrap().is_valid());
    assert!(manager.owing(peer).is_none(), "absorbed");
    assert!(manager.eor_pending(peer).is_empty());
    manager.resync_dirty_peers_bounded();
    assert!(
        send_all(&mut rx)
            .iter()
            .all(|update| update.end_of_rib.is_empty()),
        "nothing further"
    );
}

/// An accepted replay reserves all six slots. Artificially lose the
/// reservation after IPv4 absorption or after both absorptions. No replay
/// terminal can certify the partial result.
fn interrupted_replay(slots: usize) {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let families = vec![V4, V6];
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), families.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 28, 2));
    let mut rx = up_session(&mut manager, peer, 0, families.clone(), 6);
    send_all(&mut rx);
    let charge = crate::OutboundCharge::new(&manager.outbound_credit_handle(peer), 8);
    let mut v6 = route(1, 0);
    v6.prefix = typed_prefix(Afi::Ipv6, 1);
    v6.next_hop = "2001:db8::1".parse().unwrap();
    received(&mut manager, vec![route(0, 0), v6], vec![], vec![], vec![]);
    send_all(&mut source);
    for &family in &families {
        assert_eq!(owed(&manager, peer, family), 1);
        manager.owe_eor(peer, family);
    }
    drop(charge);

    // Exercise the production fallback rather than the test-only assertion
    // that rejects leaving a free marker for the tick.
    manager.eor.allow_unsettled = true;
    manager.test_replay_slots_after_accept = Some(slots);
    let (token, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_secs(5));
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplayPeerOutbound {
        peer,
        session_id: 0,
        families,
        replay: Arc::clone(&token),
        reply,
    });
    response
        .try_recv()
        .unwrap()
        .expect("accepted before failure");
    assert!(!token.is_valid(), "publication failed");
    let sent = send_all(&mut rx);
    assert!(sent.iter().all(|update| update.replay.is_none()));
    assert_eq!(sent[0].announce[0].prefix, route_prefix(0));
    assert_eq!(manager.owes(peer, V6), slots == 1);
    if slots == 2 {
        assert_eq!(sent[1].announce[0].prefix, typed_prefix(Afi::Ipv6, 1));
    }
    assert!(sent.iter().all(|update| update.end_of_rib.is_empty()));
    assert_eq!(manager.eor_pending(peer), HashSet::from([V4, V6]));
    assert!(manager.eor_retry_ready(peer, V4));
    assert_eq!(manager.eor_retry_ready(peer, V6), slots == 2);
    assert!(manager.marker_retry_pending());

    manager.retry_eor_markers_bounded();
    let sent = send_all(&mut rx);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].replay.is_none());
    let expected = if slots == 1 { vec![V4] } else { vec![V4, V6] };
    assert_eq!(sent[0].end_of_rib.len(), expected.len());
    for family in expected {
        assert!(sent[0].end_of_rib.contains(&family));
        assert!(!manager.eor.owes(peer, family));
    }
    assert_eq!(manager.eor.owes(peer, V6), slots == 1);
    manager.retry_eor_markers_bounded();
    assert!(send_all(&mut rx).is_empty(), "no second marker");
    assert_eq!(manager.eor.unsettled_tick_finds, slots);
}

#[test]
fn replay_interrupt_during_second_absorption() {
    interrupted_replay(1);
}

#[test]
fn replay_interrupt_during_first_table() {
    interrupted_replay(2);
}

/// A marker waits only for its family's owed key, and a release cannot
/// absorb the key while the receiver's last operation is live. The source
/// then withdraws the route: the key was never sent, so it is cancelled,
/// and that cancellation is what frees the marker. It leaves in that turn.
#[test]
fn cancelling_the_last_owed_key_sends_the_marker_it_held() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    received(&mut manager, vec![route(5, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 29, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    // The receiver does not read its initial table: its operation stays live.
    let dump = held(&mut rx);
    assert!(manager.outbound_operation_live(peer));
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    manager.owe_eor(peer, V4);
    manager.settle_eor_now(peer);
    assert!(
        held(&mut rx).is_empty(),
        "the key is owed and cannot be absorbed"
    );

    received(
        &mut manager,
        vec![],
        vec![(route_prefix(0), 0)],
        vec![],
        vec![],
    );
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 0, "cancelled, never sent");
    let sent = held(&mut rx);
    assert_eq!(rows(&sent), 0);
    let markers: Vec<_> = sent.iter().flat_map(|update| &update.end_of_rib).collect();
    assert_eq!(markers, [&V4]);
    assert!(manager.eor_pending(peer).is_empty());
    assert!(!manager.dirty_peers.contains(&peer));
    drop(dump);
    drop(charge);
}

/// A ROUTE-REFRESH absorbs the family's owed key on the writer's only free
/// slot, so its answer is deferred, with no resync. The marker that waited
/// only for that key is offered at once; the full writer refuses it, which
/// leaves it to the tick's marker retry like any refused marker, not to a
/// later unrelated event. It reaches the peer behind the owed withdrawal
/// and ahead of the deferred answer's `BoRR`.
#[test]
fn refresh_absorbing_on_the_last_slot_offers_the_marker_it_freed() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 30, 1));
    let mut rx = up_session(&mut manager, peer, 0, ipv4_sendable(), 4);
    received(
        &mut manager,
        vec![route(0, 0), route(1, 0)],
        vec![],
        vec![],
        vec![],
    );
    send_all(&mut source);
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(
        &mut manager,
        vec![],
        vec![(route_prefix(0), 0)],
        vec![],
        vec![],
    );
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    drop(charge);
    manager.owe_eor(peer, V4);
    let sender = manager.outbound_peers[&peer].clone();
    for _ in 0..3 {
        sender.try_send(OutboundRouteUpdate::default()).unwrap();
    }
    let refresh = || RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    };
    manager.handle_update(refresh());
    assert!(manager.owing(peer).is_none(), "absorbed on the last slot");
    assert!(
        manager.pending_refresh[&peer].contains(&V4),
        "answer deferred"
    );
    assert!(!manager.dirty_peers.contains(&peer), "no resync");
    assert!(
        manager.eor_pending(peer).contains(&V4),
        "refused, still owed"
    );
    let absorbed = send_all(&mut rx);
    assert!(absorbed.iter().all(|update| update.end_of_rib.is_empty()));
    assert!(
        absorbed.iter().any(|update| update
            .unicast_withdrawals()
            .any(|(prefix, _)| *prefix == route_prefix(0))),
        "the owed withdrawal went out first"
    );

    // A second refresh can arrive after the withdrawal drains, before the
    // tick retries the initial marker. It may coalesce with the first.
    manager.handle_update(refresh());
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(manager.pending_refresh[&peer].contains(&V4));
    manager.resync_dirty_peers_bounded();
    let sent = send_all(&mut rx);
    let marker = sent
        .iter()
        .position(|update| update.end_of_rib.contains(&V4))
        .expect("the marker retry sends the End-of-RIB");
    let answer = sent
        .iter()
        .position(|update| !update.refresh_markers.is_empty())
        .expect("the deferred answer follows");
    assert!(marker < answer, "the initial End-of-RIB precedes the BoRR");
    assert!(manager.eor_pending(peer).is_empty());
    assert_eq!(manager.eor.unsettled_tick_finds, 0, "an ordinary retry");
}

/// The keep-set: a marked key is kept while the peer holds it, a source
/// offers it, or a per-key record names it, and cancelled otherwise.
#[test]
fn owed_key_keep_set_follows_the_resync_sources() {
    use super::super::outbound_owing::OwedKey;
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 14, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    send_all(&mut rx);
    let key = |index| OwedKey::Unicast(route_prefix(index));
    assert!(
        manager.owed_key_kept(peer, &key(0), &mut None, &mut None),
        "offered and held"
    );
    assert!(
        !manager.owed_key_kept(peer, &key(7), &mut None, &mut None),
        "neither offered nor held"
    );
    // A retained policy denial names the key.
    manager
        .policy_filtered_routes
        .entry(peer)
        .or_default()
        .insert(
            route_prefix(7),
            crate::manager::PolicyFilteredBucket::One(crate::manager::PolicyFilteredRouteKey {
                target_peer: peer,
                source_peer: peer_v4(SOURCE),
                prefix: route_prefix(7),
                path_id: 0,
            }),
        );
    assert!(
        manager.owed_key_kept(peer, &key(7), &mut None, &mut None),
        "a policy denial keeps it"
    );
    // An OTC block names the key.
    manager.policy_filtered_routes.remove(&peer);
    assert!(!manager.owed_key_kept(peer, &key(7), &mut None, &mut None));
    manager
        .peer_otc_blocked
        .entry(peer)
        .or_default()
        .insert(route_prefix(7), HashSet::from([0]));
    assert!(
        manager.owed_key_kept(peer, &key(7), &mut None, &mut None),
        "an OTC block keeps it"
    );
}

fn peer_up_message(
    peer: PeerId,
    families: Vec<(Afi, Safi)>,
    outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    RibUpdate::PeerUp {
        supersedes: None,
        per_client_best: false,
        interpret_rfc1997: true,
        session_id: 0,
        peer,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 200),
        outbound_tx,
        export_policy: None,
        sendable_families: families,
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        add_path_send_families: vec![],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    }
}

async fn actor_barrier(tx: &mpsc::Sender<RibUpdate>) {
    for _ in 0..2 {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::QueryLocRibCount { reply })
            .await
            .unwrap();
        response.await.unwrap();
    }
}

/// Refill latency, through the actor's own loop on a paused clock: once a
/// stalled receiver reads its queue, the keys it was owed are sent by the
/// next backlog tick, 10 ms later, not at the 1 s resync interval. Red with
/// owed keys left on the ordinary interval: nothing arrives at 10 ms.
#[tokio::test(start_paused = true)]
async fn owed_keys_follow_returned_credit_within_one_backlog_tick() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_outbound_row_credit(4);
    manager.test_force_ungrouped = true;
    let handle = tokio::spawn(manager.run());
    let (source_tx, mut source_rx) = mpsc::channel(64);
    tx.send(peer_up_message(peer_v4(SOURCE), ipv4_sendable(), source_tx))
        .await
        .unwrap();
    let peer = peer_v4(Ipv4Addr::new(10, 0, 15, 1));
    let (peer_tx, mut peer_rx) = mpsc::channel(64);
    tx.send(peer_up_message(peer, ipv4_sendable(), peer_tx))
        .await
        .unwrap();
    actor_barrier(&tx).await;
    send_all(&mut peer_rx);
    let announce = |routes: Vec<Route>| RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(SOURCE),
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    // Four rows spend the credit; the receiver holds them.
    tx.send(announce((0..4).map(|key| route(key, 0)).collect()))
        .await
        .unwrap();
    actor_barrier(&tx).await;
    let stalled = held(&mut peer_rx);
    assert_eq!(rows(&stalled), 4);
    tx.send(announce(vec![route(9, 0)])).await.unwrap();
    actor_barrier(&tx).await;
    while source_rx.try_recv().is_ok() {}
    assert!(held(&mut peer_rx).is_empty(), "the fifth key is owed");
    // The session reads its queue: credit returns without telling the RIB.
    drop(stalled);
    tokio::time::advance(Duration::from_millis(11)).await;
    actor_barrier(&tx).await;
    let sent = send_all(&mut peer_rx);
    assert!(
        sent.iter()
            .any(|update| update.announce.iter().any(|r| r.prefix == route_prefix(9))),
        "the owed key is sent by the next backlog tick"
    );
    drop(tx);
    handle.await.unwrap();
}

/// Owed keys of a selection-deferred family are neither drained nor polled
/// for: while the hold lasts the drain leaves them and the resync timer
/// disarms. After the release they drain. Red when the drain ignores the
/// gate: the deferred keys are staged inside the hold.
#[test]
fn owed_keys_of_a_deferred_family_wait_for_the_release() {
    use super::selection_deferral_dirty_rtbh::{connect, manager_with_dormant_waiter};
    const DEFERRAL_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 81);
    const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);
    let mut manager = manager_with_dormant_waiter().with_outbound_row_credit(8);
    manager.test_force_ungrouped = true;
    let mut source = connect(&mut manager, DEFERRAL_SOURCE, 4096, false, false);
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 90));
    let mut rx = connect(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 90),
        4096,
        false,
        false,
    );
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    let announced = (0..4u8)
        .map(|index| {
            make_route_with_lp(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, index), 32),
                DEFERRAL_SOURCE,
                100,
            )
        })
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: u64::from(DEFERRAL_SOURCE.octets()[3]),
        peer: peer_v4(DEFERRAL_SOURCE),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 4);
    // The waiter arrives: IPv4 selection is held.
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(V4));
    drop(charge);
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
    }
    assert!(
        send_all(&mut rx)
            .iter()
            .all(|update| update.announce.is_empty()),
        "nothing of a held family is staged"
    );
    assert_eq!(owed(&manager, peer, V4), 4, "the keys stay owed");
    assert!(
        !manager.resync_tick_pending(),
        "the timer does not spin on them"
    );
    manager.expire_selection_deferral();
    let mut announced = 0;
    for _ in 0..8 {
        manager.resync_dirty_peers_bounded();
        announced += send_all(&mut rx)
            .iter()
            .map(|update| update.announce.len())
            .sum::<usize>();
    }
    assert_eq!(announced, 4, "released, the owed keys are sent");
    assert!(manager.owing(peer).is_none());
}

/// Several owed prefixes that each hold more paths than the receiver's
/// credit, toward an Add-Path send-all receiver: each drain step stages one
/// complete prefix, all its paths, and leaves the rest owed until the
/// receiver reads, so queued rows stay within the credit plus that one
/// prefix. Red with a flat key count per step: every prefix is staged at
/// once, four times the credit.
#[test]
fn oversized_send_all_keys_drain_one_per_credit_window() {
    const SOURCES: u8 = 40;
    const PREFIXES: u32 = 4;
    let credit = 32;
    let mut manager = manager(credit);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 16, 1));
    let (outbound_tx, mut rx) = mpsc::channel(4096);
    let mut registration = peer_up_message(peer, ipv4_sendable(), outbound_tx);
    if let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut registration
    {
        *add_path_send_families = add_path_limits(ipv4_sendable(), u32::MAX);
    }
    manager.handle_update(registration);
    send_all(&mut rx);
    let mut sources = Vec::new();
    for index in 0..SOURCES {
        let address = Ipv4Addr::new(10, 0, 17, index + 1);
        sources.push(up(&mut manager, peer_v4(address), ipv4_sendable()));
    }
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, credit);
    for index in 0..SOURCES {
        let address = Ipv4Addr::new(10, 0, 17, index + 1);
        let announced = (0..PREFIXES)
            .map(|key| {
                let mut path = route(key, u32::from(index));
                path.peer = peer_v4(address);
                path.next_hop = IpAddr::V4(address);
                path
            })
            .collect();
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(address),
            announced,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
    }
    for source in &mut sources {
        send_all(source);
    }
    assert_eq!(owed(&manager, peer, V4), PREFIXES as usize);
    drop(charge);
    let paths = usize::from(SOURCES);
    for step in 0..PREFIXES as usize {
        manager.resync_dirty_peers_bounded();
        let queued = held(&mut rx);
        assert_eq!(
            rows(&queued),
            paths,
            "step {step}: one complete prefix, every path"
        );
        assert!(rows(&queued) <= credit + paths);
        assert_eq!(owed(&manager, peer, V4), PREFIXES as usize - step - 1);
        // Still held: the next tick finds the credit spent.
        manager.resync_dirty_peers_bounded();
        assert!(
            held(&mut rx).is_empty(),
            "step {step}: nothing past the credit"
        );
        drop(queued);
    }
    assert!(manager.owing(peer).is_none());
    assert!(!manager.dirty_peers.contains(&peer));
}

/// A resync tick whose poll budget the owed-key drain uses up still gives
/// the dirty ring its slice: a dirty peer is resynced in the same tick.
/// Red when the tick returns once the budget is spent after draining owed
/// keys: the dirty peer is never resynced, and under a paused clock the
/// backlog cadence spins forever.
#[test]
fn owed_key_drain_never_starves_the_dirty_ring() {
    let mut manager = manager(8);
    manager.flush_poll_budget = Duration::ZERO;
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let owing = peer_v4(Ipv4Addr::new(10, 0, 18, 1));
    let mut owing_rx = up(&mut manager, owing, ipv4_sendable());
    let dirty = peer_v4(Ipv4Addr::new(10, 0, 18, 2));
    let mut dirty_rx = up(&mut manager, dirty, ipv4_sendable());
    send_all(&mut owing_rx);
    send_all(&mut dirty_rx);
    let filler = manager.outbound_credit_handle(owing);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    send_all(&mut dirty_rx);
    assert_eq!(owed(&manager, owing, V4), 1);
    drop(charge);
    let refresh = peer_v4(Ipv4Addr::new(10, 0, 18, 3));
    let mut refresh_rx = up(&mut manager, refresh, ipv4_sendable());
    let dump = held(&mut refresh_rx);
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: refresh,
        session_id: 0,
        afi: V4.0,
        safi: V4.1,
        queued: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    assert!(refresh_rx.is_empty());
    drop(dump);
    manager.mark_outbound_dirty(dirty);
    manager.resync_dirty_peers_bounded();
    assert_eq!(rows(&send_all(&mut refresh_rx)), 1, "refresh ran this tick");
    assert!(manager.owing(owing).is_none(), "the owed key drained");
    assert!(
        !manager.dirty_peers.contains(&dirty),
        "the dirty peer resynced in the same tick"
    );
}

/// A full channel keeps keys owed without staging or a resync; they go
/// out once the channel has room, even when row credit was always free.
#[test]
fn a_drain_refused_by_a_full_channel_keeps_its_keys() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 19, 1));
    let mut rx = up_session(&mut manager, peer, 0, ipv4_sendable(), 4);
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    drop(charge);
    let sender = manager.outbound_peers[&peer].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect();
    assert!(manager.outbound_channel_full(peer));
    assert_eq!(manager.outbound_credit_rows(peer), 0);
    let stagings = manager.outbound_stagings(peer);
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
        assert_eq!(owed(&manager, peer, V4), 1, "the key stays owed");
        assert_eq!(
            manager.outbound_stagings(peer),
            stagings,
            "a full channel must not repeatedly stage owed keys"
        );
        assert!(!manager.dirty_peers.contains(&peer));
    }
    drop(occupied);
    manager.resync_dirty_peers_bounded();
    let sent = send_all(&mut rx);
    assert!(
        sent.iter()
            .any(|update| update.announce.iter().any(|r| r.prefix == route_prefix(0))),
        "the key is sent once the channel has room"
    );
    assert!(manager.owing(peer).is_none());
}

/// Labeled and VPN unicast are private families too: a fresh route toward
/// a full channel is owed, not staged into a send that fails and dirties
/// the peer.
#[test]
fn a_full_channel_defers_private_labeled_and_vpn_without_staging() {
    for family in [
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv6, Safi::MplsVpn),
    ] {
        let mut manager = manager(8);
        let mut source = up(&mut manager, peer_v4(SOURCE), vec![family]);
        let peer = peer_v4(Ipv4Addr::new(10, 0, 19, 2));
        let mut rx = up_session(&mut manager, peer, 0, vec![family], 4);
        send_all(&mut rx);
        let sender = manager.outbound_peers[&peer].clone();
        let occupied: Vec<_> =
            std::iter::from_fn(|| sender.clone().try_reserve_owned().ok()).collect();
        assert!(manager.outbound_channel_full(peer));
        assert_eq!(manager.outbound_credit_rows(peer), 0);
        let stagings = manager.outbound_stagings(peer);
        typed_received(&mut manager, family, &[(1, 0)], &[], 0);
        send_all(&mut source);
        assert_eq!(
            manager.outbound_stagings(peer),
            stagings,
            "{family:?}: a fresh route must not stage against a full channel"
        );
        assert_eq!(owed(&manager, peer, family), 1, "{family:?}");
        assert!(!manager.dirty_peers.contains(&peer), "{family:?}");

        drop(occupied);
        manager.resync_dirty_peers_bounded();
        let mut wire = TypedWire::new();
        assert_eq!(apply_typed_wire(&mut wire, &send_all(&mut rx)), (1, 0));
        assert!(wire.contains_key(&(typed_key(family, 1), 0)), "{family:?}");
        assert!(manager.owing(peer).is_none());
        assert!(!manager.dirty_peers.contains(&peer));
    }
}

/// Debt that waits on a full channel cannot drain, so the tick stays the
/// cheap scan with no executor handoff until the receiver reads.
#[test]
fn full_channel_debt_skips_the_executor_handoff_tick() {
    let handoffs = |manager: &mut RibManager| {
        let before = super::super::executor_handoffs().0;
        manager.resync_dirty_peers_bounded();
        super::super::executor_handoffs().0 - before
    };
    let mut manager = manager(8);
    manager.test_force_ungrouped = false;
    let both = vec![V4, EVPN];
    let mut source = up(&mut manager, peer_v4(SOURCE), both.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 8, 4));
    let mut rx = up_session(&mut manager, peer, 0, both, 4);
    send_all(&mut rx);
    for key in 0..4 {
        received(&mut manager, vec![route(key, 0)], vec![], vec![], vec![]);
        send_all(&mut source);
    }
    assert!(manager.outbound_channel_full(peer));
    received(&mut manager, vec![], vec![], vec![evpn_route(1, 0)], vec![]);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, EVPN), 1);
    assert!(manager.outbound_credit_rows(peer) < manager.outbound_row_credit());

    for _ in 0..5 {
        assert_eq!(handoffs(&mut manager), 0, "no drain can progress");
        assert_eq!(owed(&manager, peer, EVPN), 1);
    }
    assert_eq!(rows(&send_all(&mut rx)), 4);
    assert!(
        handoffs(&mut manager) > 0,
        "room in the channel makes the tick due"
    );
    assert!(manager.owing(peer).is_none());
    assert_eq!(rows(&send_all(&mut rx)), 1);
}

/// Each step takes the oldest complete keys that fit its remaining credit.
#[test]
fn a_partial_credit_window_preserves_the_oldest_owed_keys() {
    const CREDIT: usize = 10;
    const HELD: usize = 4;
    for cap in [0, 2, u32::MAX] {
        let mut manager = manager(CREDIT).with_owing_theta_floor(1 << 30);
        manager.flush_poll_budget = Duration::ZERO;
        let mut sources = Vec::new();
        for address in [SOURCE, Ipv4Addr::new(10, 0, 0, 2)] {
            sources.push((address, up(&mut manager, peer_v4(address), ipv4_sendable())));
        }
        let peer = peer_v4(Ipv4Addr::new(10, 0, 19, 2));
        let (sender, mut rx) = mpsc::channel(64);
        let mut registration = peer_up_message(peer, ipv4_sendable(), sender);
        if let RibUpdate::PeerUp {
            add_path_send_families,
            ..
        } = &mut registration
            && cap != 0
        {
            *add_path_send_families = add_path_limits(ipv4_sendable(), cap);
        }
        manager.handle_update(registration);
        send_all(&mut rx);
        let credit = manager.outbound_credit_handle(peer);
        let retained = crate::OutboundCharge::new(&credit, HELD);
        let spent = crate::OutboundCharge::new(&credit, CREDIT - HELD);
        for index in 0..8 {
            for (address, _) in &sources {
                let mut path = route(index, 0);
                path.peer = peer_v4(*address);
                path.next_hop = IpAddr::V4(*address);
                manager.handle_update(RibUpdate::RoutesReceived {
                    session_id: 0,
                    peer: peer_v4(*address),
                    announced: vec![path],
                    withdrawn: vec![],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                });
                drain_route_chunks(&mut manager);
            }
        }
        for (_, source) in &mut sources {
            send_all(source);
        }
        assert_eq!(owed(&manager, peer, V4), 8);
        drop(spent);
        assert!(manager.drain_owing_bounded(std::time::Instant::now()));
        let queued = held(&mut rx);
        let count = if cap == 0 { 3 } else { 1 };
        let prefixes: std::collections::BTreeSet<_> = queued
            .iter()
            .flat_map(|update| update.announce.iter().map(|route| route.prefix))
            .collect();
        assert_eq!(
            prefixes,
            (0..count).map(route_prefix).collect(),
            "cap {cap}"
        );
        assert_eq!(rows(&queued), if cap == 0 { 3 } else { 2 });
        assert_eq!(owed(&manager, peer, V4), 8 - count as usize);
        assert_eq!(manager.outbound_credit_rows(peer), HELD + rows(&queued));
        assert!(manager.outbound_credit_rows(peer) <= CREDIT);
        drop((queued, retained));
    }
}

#[test]
fn an_owed_tick_keeps_draining_while_credit_and_time_remain() {
    let mut manager = manager(16).with_owing_theta_floor(1 << 30);
    manager.flush_poll_budget = Duration::from_secs(10);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 19, 3));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    send_all(&mut rx);
    let spent = crate::OutboundCharge::new(&manager.outbound_credit_handle(peer), 16);
    received(
        &mut manager,
        (0..12).map(|key| route(key, 0)).collect(),
        vec![],
        vec![],
        vec![],
    );
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 12);
    drop(spent);
    assert!(!manager.drain_owing_bounded(std::time::Instant::now()));
    let queued = held(&mut rx);
    assert_eq!(
        queued
            .iter()
            .map(|update| update.announce.len())
            .collect::<Vec<_>>(),
        [8, 4],
        "the second round uses the remaining credit in the same tick"
    );
    assert_eq!(manager.outbound_credit_rows(peer), 12);
    assert!(manager.owing(peer).is_none());
}

#[test]
fn owed_key_row_bounds_include_both_sides_and_every_family_cap() {
    use super::super::outbound_owing::pass_budget;
    let mut manager = manager(32);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 19, 4));
    let families = [(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)];
    manager
        .peer_add_path_send_limits
        .insert(peer, HashMap::from([(families[0], 2), (families[1], 8)]));
    let bound = manager.owing_rows_per_key(peer, true, &families);
    assert_eq!(
        bound,
        Some(16),
        "eight paths can each withdraw and announce"
    );
    assert_eq!(pass_budget(2, bound, 31), 31);
    assert_eq!(pass_budget(2, bound, 32), usize::MAX);
    manager
        .peer_add_path_send_limits
        .get_mut(&peer)
        .unwrap()
        .insert(families[1], u32::MAX);
    assert_eq!(manager.owing_rows_per_key(peer, true, &families), None);
    assert_eq!(manager.owing_rows_per_key(peer, false, &families), Some(2));
}

#[test]
fn owing_rows_use_each_familys_exact_limit_without_a_scalar() {
    let mut manager = manager(32);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 19, 6));
    let (tx, _rx) = mpsc::channel(8);
    let mut registration = peer_up_message(
        peer,
        vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)],
        tx,
    );
    let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut registration
    else {
        unreachable!()
    };
    *add_path_send_families = vec![((Afi::Ipv6, Safi::MplsVpn), 8)];
    manager.handle_update(registration);

    let v4 = [(Afi::Ipv4, Safi::MplsVpn)];
    let v6 = [(Afi::Ipv6, Safi::MplsVpn)];
    let both = [(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::MplsVpn)];
    assert_eq!(manager.owing_rows_per_key(peer, true, &v6), Some(16));
    assert_eq!(
        manager.owing_rows_per_key(peer, true, &v4),
        Some(2),
        "a sibling family's Add-Path limit does not bound a non-Add-Path family"
    );
    assert_eq!(manager.owing_rows_per_key(peer, true, &both), Some(16));
    assert_eq!(manager.owing_step_keys(peer, OwedFamily::VPNV4, 1024), 512);
    assert_eq!(manager.owing_step_keys(peer, OwedFamily::VPNV6, 1024), 64);
    assert_eq!(manager.add_path_send_max_for_family(peer, v4[0]), 0);
    assert_eq!(manager.add_path_send_max_for_family(peer, v6[0]), 8);
    assert!(manager.peer_vpn_add_path_send(peer));

    manager
        .peer_add_path_send_limits
        .get_mut(&peer)
        .unwrap()
        .insert(v4[0], u32::MAX);
    assert_eq!(manager.owing_rows_per_key(peer, true, &v4), None);
    assert_eq!(manager.owing_rows_per_key(peer, true, &v6), Some(16));
    assert_eq!(manager.owing_rows_per_key(peer, true, &both), None);

    let unlocked = peer_v4(Ipv4Addr::new(10, 0, 19, 7));
    let (tx, _rx) = mpsc::channel(8);
    manager.handle_update(peer_up_message(unlocked, Vec::new(), tx));
    assert_eq!(
        manager.add_path_send_max_for_family(unlocked, (Afi::Ipv4, Safi::LabeledUnicast)),
        0
    );
    assert!(!manager.peer_labeled_add_path_send(unlocked));
    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer: unlocked,
        session_id: 0,
        family: (Afi::Ipv4, Safi::LabeledUnicast),
        add_path_send_limit: Some(8),
    });
    assert_eq!(
        manager.add_path_send_max_for_family(unlocked, (Afi::Ipv4, Safi::LabeledUnicast)),
        8
    );
    assert!(manager.peer_labeled_add_path_send(unlocked));
    assert_eq!(
        manager.owing_rows_per_key(unlocked, true, &[(Afi::Ipv4, Safi::LabeledUnicast)]),
        Some(16)
    );

    let withheld = peer_v4(Ipv4Addr::new(10, 0, 19, 8));
    let (tx, _rx) = mpsc::channel(8);
    manager.handle_update(peer_up_message(withheld, ipv4_sendable(), tx));
    assert!(!manager.peer_has_any_add_path_send(withheld));
    assert_eq!(
        manager.owing_rows_per_key(withheld, true, &[(Afi::Ipv4, Safi::LabeledUnicast)]),
        Some(2)
    );

    let zero = peer_v4(Ipv4Addr::new(10, 0, 19, 9));
    let (tx, _rx) = mpsc::channel(8);
    let mut registration = peer_up_message(zero, vec![(Afi::Ipv4, Safi::LabeledUnicast)], tx);
    let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut registration
    else {
        unreachable!()
    };
    *add_path_send_families = vec![((Afi::Ipv4, Safi::LabeledUnicast), 0)];
    manager.handle_update(registration);
    assert_eq!(
        manager.add_path_send_max_for_family(zero, (Afi::Ipv4, Safi::LabeledUnicast)),
        0
    );
    assert!(!manager.peer_labeled_add_path_send(zero));
    assert_eq!(
        manager.owing_rows_per_key(zero, true, &[(Afi::Ipv4, Safi::LabeledUnicast)]),
        Some(2)
    );
}

#[test]
fn unavailable_unicast_families_create_no_owed_keys() {
    for orf in [false, true] {
        let mut manager = manager(4);
        let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
        let peer = peer_v4(Ipv4Addr::new(10, 0, 19, 5));
        let (sender, mut rx) = mpsc::channel(64);
        let mut registration = peer_up_message(
            peer,
            vec![if orf { V4 } else { (Afi::Ipv6, Safi::Unicast) }],
            sender,
        );
        if let RibUpdate::PeerUp {
            negotiated_orf_recv,
            ..
        } = &mut registration
            && orf
        {
            *negotiated_orf_recv = vec![V4];
        }
        manager.handle_update(registration);
        send_all(&mut rx);
        let spent = crate::OutboundCharge::new(&manager.outbound_credit_handle(peer), 4);
        received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
        send_all(&mut source);
        assert!(manager.owing(peer).is_none(), "orf={orf}");
        assert!(
            manager.take_owing_log(peer).is_empty(),
            "no transient debt either"
        );
        assert!(!manager.dirty_peers.contains(&peer));
        assert!(
            send_all(&mut rx)
                .iter()
                .all(|update| update.announce.is_empty())
        );
        drop(spent);
    }
}

#[test]
fn a_targeted_pass_still_serves_other_dirty_and_forced_peers() {
    let mut manager = manager(32);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peers = [6, 7, 8].map(|octet| peer_v4(Ipv4Addr::new(10, 0, 19, octet)));
    let mut receivers = peers.map(|peer| up(&mut manager, peer, ipv4_sendable()));
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    for rx in &mut receivers {
        send_all(rx);
    }
    // Ungrouped peers: a change event's targeted pass still resyncs them.
    assert!(manager.grouped_member_of(peers[1]).is_none());
    manager.mark_outbound_dirty(peers[1]);
    manager.force_outbound_peers.insert(peers[2]);
    manager.distribute_changes_to_targets(&HashSet::new(), &HashSet::from([peers[0]]));
    assert!(!manager.dirty_peers.contains(&peers[1]));
    assert!(!manager.force_outbound_peers.contains(&peers[2]));
    assert!(send_all(&mut receivers[0]).is_empty());
    assert_eq!(rows(&send_all(&mut receivers[2])), 1);
}

/// A resync covers every family it enumerated: the peer owes nothing after
/// it, and no owed state is left to re-walk. Red when the resync leaves the
/// owed sets in place: the peer still owes after its resync.
#[test]
fn a_resync_settles_what_the_peer_owed() {
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 20, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(
        &mut manager,
        vec![route(0, 0), route(1, 0)],
        vec![],
        vec![],
        vec![],
    );
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 2);
    drop(charge);
    manager.mark_outbound_dirty(peer);
    manager.resync_dirty_peers_bounded();
    assert!(!manager.dirty_peers.contains(&peer), "the resync ran");
    assert!(
        manager.owing(peer).is_none(),
        "the resync covered the owed keys"
    );
    let mut wire = Wire::default();
    wire.apply(&send_all(&mut rx));
    assert_eq!(wire.unicast.len(), 2);
}

// ---------------------------------------------------------------------------
// Review round 1 reproductions (fail at the reviewed head).
// ---------------------------------------------------------------------------

fn inject_local(manager: &mut RibManager, prefix: Prefix, blackhole: bool) {
    let mut route = match prefix {
        Prefix::V4(prefix) => make_route(prefix, SOURCE),
        Prefix::V6(prefix) => make_v6_route(prefix, "2001:db8::1".parse().unwrap()),
    };
    route.peer = crate::PeerId::LOCAL;
    route.origin_type = crate::route::RouteOrigin::Local;
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ];
    if blackhole {
        attributes.push(PathAttribute::Communities(vec![
            rustbgpd_wire::COMMUNITY_BLACKHOLE,
        ]));
    }
    route.attributes = AttrSet::new(attributes);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
}

fn withdraw_local(manager: &mut RibManager, prefix: Prefix) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix,
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(result.try_recv().unwrap().unwrap().removed);
}

/// Review P1. Local host and BLACKHOLE routes are exempt from a GR
/// selection hold (they stage while ordinary routes are frozen). A
/// receiver whose credit is spent is owed the withdrawal of such a route;
/// once its credit returns the withdrawal goes out inside the hold, as it
/// did when spent credit meant a resync. Red at the reviewed head: the
/// drain treats the whole deferred family as gated, and the withdrawal
/// waits for the release.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "ordinary held debt, exempt withdrawal and family release form one dual-stack lifecycle"
)]
fn review_p1_owed_exempt_withdrawal_drains_inside_a_selection_hold() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let family = (afi, Safi::Unicast);
        for floor in [0, 1 << 30] {
            for blackhole in [false, true] {
                const DEFERRAL_SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 81);
                const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);
                let mut manager = deferral_manager(vec![family], 8).with_owing_theta_floor(floor);
                manager.flush_poll_budget = Duration::ZERO;
                let _source = connect_families(&mut manager, DEFERRAL_SOURCE, vec![family], false);
                let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 91));
                let (target_tx, mut rx) = mpsc::channel(4096);
                let mut target = peer_up_message(peer, vec![family], target_tx);
                if let RibUpdate::PeerUp { export_policy, .. } = &mut target {
                    *export_policy = Some(super::selection_deferral_dirty_rtbh::private_policy(
                        Some(rustbgpd_wire::COMMUNITY_BLACKHOLE),
                    ));
                }
                manager.handle_update(target);
                send_all(&mut rx);
                let filler = manager.outbound_credit_handle(peer);
                let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
                let mut ordinary = route(40, 0);
                if afi == Afi::Ipv6 {
                    ordinary.prefix =
                        Prefix::V6(Ipv6Prefix::new("2001:db8:101::".parse().unwrap(), 64));
                    ordinary.next_hop = "2001:db8::81".parse().unwrap();
                }
                set_peer(&mut ordinary, peer_v4(DEFERRAL_SOURCE));
                let ordinary_key = ordinary.prefix;
                manager.handle_update(RibUpdate::RoutesReceived {
                    session_id: u64::from(DEFERRAL_SOURCE.octets()[3]),
                    peer: peer_v4(DEFERRAL_SOURCE),
                    announced: vec![ordinary],
                    withdrawn: vec![],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                });
                drain_route_chunks(&mut manager);
                assert!(manager.owes(peer, family));
                assert!(send_all(&mut rx).is_empty());
                drop(charge);
                let _waiter = connect_families(&mut manager, WAITER, vec![family], true);
                assert!(manager.selection_deferred(family));
                manager.owe_eor(peer, family);
                let rtbh = if afi == Afi::Ipv6 {
                    Prefix::V6(Ipv6Prefix::new(
                        "2001:db8:100::".parse().unwrap(),
                        if blackhole { 64 } else { 128 },
                    ))
                } else {
                    Prefix::V4(Ipv4Prefix::new(
                        Ipv4Addr::new(198, 51, 100, 0),
                        if blackhole { 24 } else { 32 },
                    ))
                };
                inject_local(&mut manager, rtbh, blackhole);
                manager.resync_dirty_peers_bounded();
                let mut wire = Wire::default();
                wire.apply(&send_all(&mut rx));
                assert!(
                    wire.unicast.contains_key(&(rtbh, 0)),
                    "the exempt RTBH is advertised inside the hold"
                );
                assert!(!wire.unicast.contains_key(&(ordinary_key, 0)));
                let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
                withdraw_local(&mut manager, rtbh);
                assert!(
                    send_all(&mut rx).is_empty(),
                    "spent credit owes the withdrawal"
                );
                assert!(manager.owes(peer, family));
                // Past the byte cap the set keeps the ordinary key and the
                // withdrawal is logged for the cursor.
                assert_eq!(owed(&manager, peer, family), 1 + usize::from(floor != 0));
                let other_afi = if afi == Afi::Ipv4 {
                    Afi::Ipv6
                } else {
                    Afi::Ipv4
                };
                assert!(!manager.owes(peer, (other_afi, Safi::Unicast)));
                drop(charge);
                assert!(
                    manager.owing_runnable(),
                    "the exempt withdrawal is runnable"
                );
                for _ in 0..3 {
                    manager.resync_dirty_peers_bounded();
                    wire.apply(&send_all(&mut rx));
                }
                assert!(manager.selection_deferred(family), "still inside the hold");
                assert!(
                    !wire.unicast.contains_key(&(rtbh, 0)),
                    "the exempt withdrawal is sent inside the hold once credit returns"
                );
                assert!(!manager.owing_runnable(), "no second pass inside the hold");
                assert!(!manager.owing_tick_due());
                assert!(manager.owes(peer, family), "the ordinary key stays owed");
                assert_eq!(owed(&manager, peer, family), 1);

                // A whole family keeps its held remainder; later local changes re-arm it.
                inject_local(&mut manager, rtbh, blackhole);
                manager.resync_dirty_peers_bounded();
                wire.apply(&send_all(&mut rx));
                assert!(wire.unicast.contains_key(&(rtbh, 0)));
                withdraw_local(&mut manager, rtbh);
                manager.resync_dirty_peers_bounded();
                wire.apply(&send_all(&mut rx));
                assert!(!wire.unicast.contains_key(&(rtbh, 0)));
                assert!(manager.selection_deferred(family));
                assert!(!manager.owing_runnable());
                assert!(!manager.owing_tick_due());
                assert!(!wire.unicast.contains_key(&(ordinary_key, 0)));
                assert!(manager.eor_pending(peer).contains(&family));
                manager.expire_selection_deferral();
                let mut released = Vec::new();
                for _ in 0..4 {
                    manager.resync_dirty_peers_bounded();
                    let sent = send_all(&mut rx);
                    wire.apply(&sent);
                    released.extend(sent);
                }
                assert!(
                    manager.owing(peer).is_none(),
                    "the release settles its family"
                );
                assert_eq!(wire.unicast.len(), 1);
                assert!(wire.unicast.contains_key(&(ordinary_key, 0)));
                let data = released
                    .iter()
                    .position(|update| {
                        update
                            .announce
                            .iter()
                            .any(|route| route.prefix == ordinary_key)
                    })
                    .expect("release sends the ordinary route");
                let marker = released
                    .iter()
                    .position(|update| update.end_of_rib.contains(&family))
                    .expect("release sends the held End-of-RIB");
                assert!(
                    data <= marker,
                    "ordinary debt is delivered before its End-of-RIB"
                );
            }
        }
    }
}

/// Review P2 (fair draining). An old owed withdrawal and a set of hot keys
/// that change again before every credit window: each window's drain must
/// eventually reach the old key. Red at the reviewed head: the drain pops
/// the newest keys first, so the hot keys fill every window and the old
/// withdrawal never goes.
#[test]
fn review_p2_old_owed_withdrawal_is_not_starved_by_hot_keys() {
    let hot_keys = u32::try_from(CHUNK_ROWS).expect("the test chunk size fits u32");
    let credit = CHUNK_ROWS;
    let mut manager = manager(credit).with_owing_theta_floor(1 << 30);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 21, 1));
    let mut rx = up(&mut manager, peer, ipv4_sendable());
    let old = route(hot_keys + 7, 0);
    received(&mut manager, vec![old.clone()], vec![], vec![], vec![]);
    send_all(&mut source);
    let mut wire = Wire::default();
    wire.apply(&send_all(&mut rx));
    assert!(wire.unicast.contains_key(&(old.prefix, 0)));
    // Spend the credit, then owe the old route's withdrawal first.
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, credit);
    received(&mut manager, vec![], vec![(old.prefix, 0)], vec![], vec![]);
    let hot = |variant: u32| {
        (0..hot_keys)
            .map(|key| route(key, variant))
            .collect::<Vec<_>>()
    };
    received(&mut manager, hot(0), vec![], vec![], vec![]);
    send_all(&mut source);
    drop(charge);
    for window in 1..=4 {
        // One credit window drains; the receiver holds what it got while
        // the hot keys change again.
        manager.resync_dirty_peers_bounded();
        let queued = held(&mut rx);
        received(&mut manager, hot(window), vec![], vec![], vec![]);
        send_all(&mut source);
        wire.apply(&queued);
        drop(queued);
        if !wire.unicast.contains_key(&(old.prefix, 0)) {
            return;
        }
    }
    panic!("the old owed withdrawal was never drained in four credit windows");
}

/// Review P2 (Add-Path family caps). The scalar Add-Path send limit is the
/// smallest family cap; a VPN family negotiated with a larger cap stages
/// more paths per key. A pass must still stage within the remaining
/// credit plus one key. Red at the reviewed head: the pass estimates two
/// rows a path at the scalar cap, stages unbounded, and queues 128 rows
/// against 64.
#[test]
fn review_p2_vpn_add_path_pass_budgets_with_the_family_cap() {
    const KEYS: u8 = 16;
    const PATHS: u32 = 8;
    let credit = 64;
    let mut manager = manager(credit).with_owing_theta_floor(1 << 30);
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let source_address = Ipv4Addr::new(10, 0, 22, 9);
    let (source_tx, mut source_rx) = mpsc::channel(4096);
    manager.handle_update(peer_up_message(
        peer_v4(source_address),
        vec![V4, vpn],
        source_tx,
    ));
    send_all(&mut source_rx);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 22, 1));
    let (outbound_tx, mut rx) = mpsc::channel(4096);
    let mut registration = peer_up_message(peer, vec![V4, vpn], outbound_tx);
    if let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut registration
    {
        *add_path_send_families = vec![(V4, 1), (vpn, PATHS)];
    }
    manager.handle_update(registration);
    send_all(&mut rx);
    let announced = (0..KEYS)
        .flat_map(|key| {
            (0..PATHS).map(move |path| {
                let mut route = make_vpn_rib_route(source_address, key + 1, 100 + path, 100);
                route.path_id = path + 1;
                route.attributes = AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::LocalPref(100),
                    PathAttribute::Med(path),
                ]);
                route
            })
        })
        .collect();
    super::super::STAGING_LISTS_BUILT.set(0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(source_address),
        session_id: 0,
        announced,
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let queued = held(&mut rx);
    let rows: usize = queued
        .iter()
        .map(|update| update.vpn_announce.len() + update.vpn_withdraw.len())
        .sum();
    assert_eq!(rows, credit, "the pass uses exactly the available credit");
    assert_eq!(
        super::super::STAGING_LISTS_BUILT.get(),
        1,
        "the keys of one pass share the list of neighbors"
    );
    assert!(
        rows <= credit + 2 * PATHS as usize,
        "{rows} VPN rows queued against {credit}"
    );
}

/// Review P2 (cadence). Owed keys that appear while the resync timer is
/// already armed at the one-second interval for unrelated work (a dirty
/// peer behind a full channel) are still drained at the backlog cadence
/// once credit returns. Red at the reviewed head: the armed one-second
/// deadline is kept, and nothing arrives within 10 ms.
#[tokio::test(start_paused = true)]
async fn review_p2_owed_keys_shorten_an_armed_one_second_timer() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_outbound_row_credit(4);
    manager.test_force_ungrouped = true;
    let handle = tokio::spawn(manager.run());
    let (source_tx, mut source_rx) = mpsc::channel(64);
    tx.send(peer_up_message(peer_v4(SOURCE), ipv4_sendable(), source_tx))
        .await
        .unwrap();
    // A peer whose one-slot channel stays full: it goes dirty and arms the
    // resync timer at the ordinary interval.
    let (blocked_tx, _blocked_rx) = {
        let (tx_inner, rx_inner) = mpsc::channel(1);
        tx_inner.try_send(OutboundRouteUpdate::default()).unwrap();
        (tx_inner, rx_inner)
    };
    tx.send(peer_up_message(
        peer_v4(Ipv4Addr::new(10, 0, 23, 9)),
        ipv4_sendable(),
        blocked_tx,
    ))
    .await
    .unwrap();
    let peer = peer_v4(Ipv4Addr::new(10, 0, 23, 1));
    let (peer_tx, mut peer_rx) = mpsc::channel(64);
    tx.send(peer_up_message(peer, ipv4_sendable(), peer_tx))
        .await
        .unwrap();
    actor_barrier(&tx).await;
    send_all(&mut peer_rx);
    let announce = |routes: Vec<Route>| RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(SOURCE),
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    tx.send(announce((0..4).map(|key| route(key, 0)).collect()))
        .await
        .unwrap();
    actor_barrier(&tx).await;
    let stalled = held(&mut peer_rx);
    assert_eq!(rows(&stalled), 4);
    tx.send(announce(vec![route(9, 0)])).await.unwrap();
    actor_barrier(&tx).await;
    while source_rx.try_recv().is_ok() {}
    assert!(held(&mut peer_rx).is_empty(), "the fifth key is owed");
    drop(stalled);
    tokio::time::advance(Duration::from_millis(11)).await;
    actor_barrier(&tx).await;
    let sent = send_all(&mut peer_rx);
    assert!(
        sent.iter()
            .any(|update| update.announce.iter().any(|r| r.prefix == route_prefix(9))),
        "the owed key is sent by the next backlog tick"
    );
    drop(tx);
    handle.await.unwrap();
}

// ---------------------------------------------------------------------------
// Review round 1, further regressions.
// ---------------------------------------------------------------------------

/// A selection-deferral manager whose waiter holds `families`.
fn deferral_manager(families: Vec<(Afi, Safi)>, credit: usize) -> RibManager {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 100)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)).into(),
            families,
        }],
    })
    .with_outbound_row_credit(credit);
    manager.test_force_ungrouped = true;
    manager
}

/// Register `address` for `families` on session `session_id`; a `waiter`
/// lists them as GR families, which arms a configured selection hold.
fn connect_families(
    manager: &mut RibManager,
    address: Ipv4Addr,
    families: Vec<(Afi, Safi)>,
    waiter: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    let session_id = u64::from(address.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: if waiter {
            preserved(families.clone())
        } else {
            vec![]
        },
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(4096);
    let mut registration = peer_up_message(peer, families, outbound_tx);
    if let RibUpdate::PeerUp { session_id: id, .. } = &mut registration {
        *id = session_id;
    }
    manager.handle_update(registration);
    outbound_rx
}

/// Inside a selection hold that covers EVPN, owed EVPN keys stay owed:
/// EVPN has no hold exemption, so nothing of it is staged until the
/// release, after which the keys drain. Pins the seam of the exempt-only
/// drain: a family without exemptions keeps its keys.
#[test]
fn owed_evpn_keys_wait_for_the_selection_release() {
    let mut manager = deferral_manager(vec![EVPN], 8);
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let mut source_rx = connect_families(&mut manager, source, evpn_sendable(), false);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 24, 1));
    let mut rx = connect_families(
        &mut manager,
        Ipv4Addr::new(10, 0, 24, 1),
        evpn_sendable(),
        false,
    );
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    let routes: Vec<_> = (0..3).map(|tag| evpn_route(tag, 0)).collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id: 1,
        peer: peer_v4(source),
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: routes,
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    send_all(&mut source_rx);
    assert_eq!(owed(&manager, peer, EVPN), 3);
    let _waiter = connect_families(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 83),
        evpn_sendable(),
        true,
    );
    assert!(manager.selection_deferred(EVPN));
    drop(charge);
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
    }
    assert!(
        send_all(&mut rx)
            .iter()
            .all(|update| update.evpn_announce.is_empty()),
        "nothing of a held family without exemptions is staged"
    );
    assert_eq!(owed(&manager, peer, EVPN), 3);
    manager.expire_selection_deferral();
    let mut announced = 0;
    for _ in 0..8 {
        manager.resync_dirty_peers_bounded();
        announced += send_all(&mut rx)
            .iter()
            .map(|update| update.evpn_announce.len())
            .sum::<usize>();
    }
    assert_eq!(announced, 3, "released, the owed keys are sent");
    assert!(manager.owing(peer).is_none());
}

/// A locally injected `FlowSpec` rule is exempt from a GR selection hold.
/// Revoked while the receiver's credit is spent, its family is owed whole;
/// once credit returns the withdrawal goes out inside the hold, the family
/// stays owed for the release without a second pass, and the release
/// settles it. Red when the drain treats the held family as gated: the
/// withdrawal waits for the release.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "revocation, sibling absorption, rearming and release form one family lifecycle"
)]
fn owed_flowspec_revocation_drains_inside_a_selection_hold() {
    for flowspec in [
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::Ipv6, Safi::FlowSpec),
        (Afi::Ipv4, Safi::FlowSpecVpn),
        (Afi::Ipv6, Safi::FlowSpecVpn),
    ] {
        let afi = flowspec.0;
        let owed_family = OwedFamily::of(flowspec).unwrap();
        let mut manager = deferral_manager(vec![flowspec], 8).with_owing_theta_floor(0);
        manager.flush_poll_budget = Duration::ZERO;
        let peer = peer_v4(Ipv4Addr::new(10, 0, 25, 1));
        let mut rx = connect_families(
            &mut manager,
            Ipv4Addr::new(10, 0, 25, 1),
            vec![V4, flowspec],
            false,
        );
        send_all(&mut rx);
        let _waiter = connect_families(
            &mut manager,
            Ipv4Addr::new(192, 0, 2, 83),
            vec![flowspec],
            true,
        );
        assert!(manager.selection_deferred(flowspec));
        manager.owe_eor(peer, flowspec);
        let mut rule = make_flowspec_route(Ipv4Addr::UNSPECIFIED);
        rule.peer = crate::PeerId::LOCAL;
        if afi == Afi::Ipv6 {
            rule.afi = afi;
            rule.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
                    prefix: Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 64),
                    offset: 0,
                }),
            )];
        }
        if flowspec.1 == Safi::FlowSpecVpn {
            rule.rd = Some(RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 40]));
        }
        let key = rule.selection_key();
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectFlowSpec {
            route: rule.clone(),
            reply,
        });
        result.try_recv().unwrap().unwrap();
        let sent = send_all(&mut rx);
        assert!(
            sent.iter()
                .any(|update| !update.flowspec_announce.is_empty()),
            "the local rule is advertised inside the hold"
        );
        let filler = manager.outbound_credit_handle(peer);
        let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawFlowSpec {
            key: key.clone(),
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        result.try_recv().unwrap().unwrap();
        assert!(send_all(&mut rx).is_empty());
        assert!(manager.owes_whole(peer, owed_family));
        drop(charge);
        assert!(manager.owing_runnable());
        assert!(manager.owing_tick_due());
        manager.resync_dirty_peers_bounded();
        let sent = send_all(&mut rx);
        assert!(
            sent.iter()
                .any(|update| update.flowspec_withdraw.contains(&key)),
            "the revocation is sent inside the hold"
        );
        assert!(
            manager.owes_whole(peer, owed_family),
            "the family stays owed for the release"
        );
        assert!(!manager.owing_runnable(), "the held pass already ran");
        assert!(!manager.owing_tick_due());
        for _ in 0..3 {
            manager.resync_dirty_peers_bounded();
        }
        assert!(send_all(&mut rx).is_empty(), "one pass per hold");
        let unicast = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 7), 32));
        // A unicast step sends that one family, its End-of-RIB follows the
        // step that settles it, and a drained or rearmed held sibling is
        // preserved.
        for rearm in [false, true] {
            let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
            if rearm {
                let (reply, mut result) = oneshot::channel();
                manager.handle_update(RibUpdate::InjectFlowSpec {
                    route: rule.clone(),
                    reply,
                });
                result.try_recv().unwrap().unwrap();
                withdraw_local(&mut manager, unicast);
            } else {
                inject_local(&mut manager, unicast, false);
            }
            assert!(manager.owes_whole(peer, OwedFamily::IPV4_UNICAST));
            assert!(send_all(&mut rx).is_empty());
            drop(charge);
            manager.owe_eor(peer, V4);
            assert!(manager.owing_drain_step(
                peer,
                OwedFamily::IPV4_UNICAST,
                super::super::outbound_owing::DrainScope::All,
                8
            ));
            let sibling = send_all(&mut rx);
            assert_eq!(
                sibling
                    .iter()
                    .flat_map(|update| update.announce.iter().map(|route| route.prefix))
                    .collect::<Vec<_>>(),
                if rearm { vec![] } else { vec![unicast] },
            );
            assert_eq!(
                sibling
                    .iter()
                    .flat_map(OutboundRouteUpdate::unicast_withdrawals)
                    .copied()
                    .collect::<Vec<_>>(),
                if rearm { vec![(unicast, 0)] } else { vec![] },
            );
            assert_eq!(
                sibling
                    .iter()
                    .flat_map(|update| update.end_of_rib.iter())
                    .copied()
                    .collect::<Vec<_>>(),
                vec![V4],
            );
            assert!(sibling.iter().all(|update| {
                update.flowspec_announce.is_empty() && update.flowspec_withdraw.is_empty()
            }));
            assert!(!manager.owes(peer, V4));
            assert!(manager.owes_whole(peer, owed_family));
            assert_eq!(
                manager.owing_runnable(),
                rearm,
                "clearing a sibling preserves the held pass"
            );
            assert_eq!(manager.owing_tick_due(), rearm);
        }
        manager.resync_dirty_peers_bounded();
        assert!(
            send_all(&mut rx)
                .iter()
                .any(|update| !update.flowspec_announce.is_empty()),
            "a new local change re-arms the held whole family"
        );
        assert!(!manager.owing_runnable());
        assert!(!manager.owing_tick_due());
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawFlowSpec {
            key: key.clone(),
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        result.try_recv().unwrap().unwrap();
        manager.resync_dirty_peers_bounded();
        assert!(
            send_all(&mut rx)
                .iter()
                .any(|update| update.flowspec_withdraw.contains(&key)),
            "a second revocation also drains inside the hold"
        );
        assert!(!manager.owing_runnable());
        assert!(!manager.owing_tick_due());
        assert!(manager.eor_pending(peer).contains(&flowspec));
        manager.expire_selection_deferral();
        let mut released_eor = Vec::new();
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            let sent = send_all(&mut rx);
            released_eor.extend(
                sent.iter()
                    .flat_map(|update| update.end_of_rib.iter())
                    .copied(),
            );
        }
        assert!(manager.owing(peer).is_none(), "the release settles it");
        assert_eq!(released_eor, vec![flowspec]);
    }
}

/// Only otherwise-eligible whole-family debt needs its live operation's
/// release notification. Keyed debt and a held non-exempt family do not.
#[test]
fn only_eligible_whole_debt_waits_on_a_live_latch() {
    use super::super::outbound_owing::OwingGate;

    for (whole, held_family, live_latch) in [
        (true, false, false),
        (false, false, true),
        (true, true, true),
        (true, false, true),
    ] {
        // Only RT-Constrain still needs a whole-family operation.
        let family = if whole {
            (Afi::Ipv4, Safi::RtConstrain)
        } else {
            (Afi::Ipv4, Safi::MplsVpn)
        };
        let owed_family = OwedFamily::of(family).unwrap();
        let mut manager = deferral_manager(vec![family], 8).with_owing_theta_floor(1 << 30);
        let mut source = up(&mut manager, peer_v4(SOURCE), vec![V4, family]);
        let peer = peer_v4(Ipv4Addr::new(10, 0, 25, 2));
        let mut rx = up(&mut manager, peer, vec![V4, family]);
        send_all(&mut rx);
        let credit = manager.outbound_credit_handle(peer);
        let charge = crate::outbound_credit::OutboundCharge::new(&credit, 8);
        manager.handle_update(if whole {
            RibUpdate::RtcRoutesReceived {
                peer: peer_v4(SOURCE),
                session_id: 0,
                announced: vec![make_rtc_rib_route(SOURCE, 1, 100)],
                withdrawn: vec![],
            }
        } else {
            RibUpdate::VpnRoutesReceived {
                peer: peer_v4(SOURCE),
                session_id: 0,
                announced: vec![typed_vpn_route(Afi::Ipv4, 0)],
                withdrawn: vec![],
            }
        });
        drain_route_chunks(&mut manager);
        send_all(&mut source);
        assert!(send_all(&mut rx).is_empty());
        assert!(manager.owes(peer, family));
        assert_eq!(manager.owes_whole(peer, owed_family), whole);
        let _waiter = held_family.then(|| {
            connect_families(
                &mut manager,
                Ipv4Addr::new(192, 0, 2, 83),
                vec![family],
                true,
            )
        });
        assert_eq!(manager.selection_deferred(family), held_family);
        if whole {
            assert_eq!(manager.owing_gate(peer, owed_family), OwingGate::Whole);
        }
        drop(charge);
        let operation = live_latch.then(|| manager.begin_outbound_operation(peer, 1).unwrap());
        assert_eq!(manager.outbound_operation_live(peer), live_latch);
        assert_eq!(
            manager.owing_latch_pending(),
            whole && live_latch && !held_family,
            "whole={whole}, held={held_family}, live={live_latch}",
        );
        assert_eq!(
            manager.owing_runnable(),
            !whole || (!live_latch && !held_family)
        );
        assert_eq!(
            manager.owing_tick_due(),
            !whole || (!live_latch && !held_family)
        );
        drop(operation);
        assert!(!manager.owing_latch_pending());
    }
}

/// The drain step's absorption for a waiting End-of-RIB, when it cannot be
/// admitted (here the session has no export encoder), escalates the peer to
/// a resync and keeps every End-of-RIB pending: no marker goes out ahead of
/// the routes the peer was owed, and a hold release before the resync
/// sends none either. Red when the failed absorption reports success: the
/// End-of-RIB is sent at once.
#[test]
fn a_failed_absorption_keeps_the_end_of_rib() {
    let families = [V4, (Afi::Ipv6, Safi::Unicast)];
    let mut manager = manager(8);
    let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 26, 1));
    let mut rx = up(&mut manager, peer, families.to_vec());
    send_all(&mut rx);
    let filler = manager.outbound_credit_handle(peer);
    let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    send_all(&mut source);
    assert_eq!(owed(&manager, peer, V4), 1);
    drop(charge);
    for family in families {
        manager.owe_eor(peer, family);
    }
    let encoder = manager.peer_export_encoders.remove(&peer).unwrap();
    manager.drain_owing_bounded(std::time::Instant::now());
    assert!(
        send_all(&mut rx)
            .iter()
            .all(|update| update.end_of_rib.is_empty()),
        "no family End-of-RIB overtakes the failed absorption"
    );
    assert!(
        families
            .iter()
            .all(|family| manager.eor_pending(peer).contains(family))
    );
    assert!(
        manager.dirty_peers.contains(&peer),
        "the peer resyncs instead"
    );
    manager.settle_eor_now(peer);
    assert!(
        send_all(&mut rx).is_empty(),
        "a retry still waits for the resync"
    );
    manager.peer_export_encoders.insert(peer, encoder);
    manager.resync_dirty_peers_bounded();
    let recovered = send_all(&mut rx);
    let data = recovered
        .iter()
        .position(|update| !update.announce.is_empty())
        .unwrap();
    let marker = recovered
        .iter()
        .position(|update| update.end_of_rib.contains(&V4))
        .unwrap();
    assert!(data <= marker, "recovery admits data before its End-of-RIB");
    assert!(families.iter().all(|family| {
        recovered
            .iter()
            .any(|update| update.end_of_rib.contains(family))
    }));
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(manager.owing(peer).is_none());
}

/// The byte cap compares bytes with bytes: a quarter of the family, priced
/// per key like the floor. A receiver of a 2,000-route table owes 300
/// changed keys as keys; most of the table changing owes it whole. Red
/// when the cap compares the set's bytes with a route count: 300 keys
/// already flip the family.
#[test]
fn byte_cap_is_a_quarter_of_the_family_in_bytes() {
    const TABLE: u32 = 2_000;
    let run = |changed: u32| {
        let mut manager = manager(1 << 20);
        let mut source = up(&mut manager, peer_v4(SOURCE), ipv4_sendable());
        let peer = peer_v4(Ipv4Addr::new(10, 0, 27, 1));
        let mut rx = up(&mut manager, peer, ipv4_sendable());
        received(
            &mut manager,
            (0..TABLE).map(|key| route(key, 0)).collect(),
            vec![],
            vec![],
            vec![],
        );
        send_all(&mut source);
        send_all(&mut rx);
        manager.outbound_row_credit_override = Some(8);
        let filler = manager.outbound_credit_handle(peer);
        let charge = crate::outbound_credit::OutboundCharge::new(&filler, 8);
        received(
            &mut manager,
            (0..changed).map(|key| route(key, 1)).collect(),
            vec![],
            vec![],
            vec![],
        );
        send_all(&mut source);
        drop(charge);
        (
            manager.owes_whole(peer, OwedFamily::IPV4_UNICAST),
            owed(&manager, peer, V4),
        )
    };
    assert_eq!(run(300), (false, 300), "300 of 2,000 keys stay keyed");
    assert!(run(1_900).0, "most of the table owes the family whole");
}

/// The labeled twin of the VPN family-cap regression: a labeled Add-Path
/// family negotiated with a larger cap than the scalar limit still stages
/// within the remaining credit plus one key. Red at the reviewed head:
/// 128 rows queued against 64.
#[test]
fn labeled_add_path_pass_budgets_with_the_family_cap() {
    const KEYS: u8 = 16;
    const PATHS: u32 = 8;
    let credit = 64;
    let mut manager = manager(credit).with_owing_theta_floor(1 << 30);
    let labeled = (Afi::Ipv4, Safi::LabeledUnicast);
    let source_address = Ipv4Addr::new(10, 0, 28, 9);
    let (source_tx, mut source_rx) = mpsc::channel(4096);
    manager.handle_update(peer_up_message(
        peer_v4(source_address),
        vec![V4, labeled],
        source_tx,
    ));
    send_all(&mut source_rx);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 28, 1));
    let (outbound_tx, mut rx) = mpsc::channel(4096);
    let mut registration = peer_up_message(peer, vec![V4, labeled], outbound_tx);
    if let RibUpdate::PeerUp {
        add_path_send_families,
        ..
    } = &mut registration
    {
        *add_path_send_families = vec![(V4, 1), (labeled, PATHS)];
    }
    manager.handle_update(registration);
    send_all(&mut rx);
    let announced = (0..KEYS)
        .flat_map(|key| {
            (0..PATHS).map(move |path| {
                let mut route = make_labeled_rib_route(source_address, key + 1, 100 + path, 100);
                route.path_id = path + 1;
                route.attributes = AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::LocalPref(100),
                    PathAttribute::Med(path),
                ]);
                route
            })
        })
        .collect();
    super::super::STAGING_LISTS_BUILT.set(0);
    manager.handle_update(RibUpdate::LabeledRoutesReceived {
        peer: peer_v4(source_address),
        session_id: 0,
        announced,
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let queued = held(&mut rx);
    let rows: usize = queued
        .iter()
        .map(|update| update.labeled_announce.len() + update.labeled_withdraw.len())
        .sum();
    assert_eq!(rows, credit, "the pass uses exactly the available credit");
    assert_eq!(
        super::super::STAGING_LISTS_BUILT.get(),
        1,
        "the keys of one pass share the list of neighbors"
    );
    assert!(
        rows <= credit + 2 * PATHS as usize,
        "{rows} labeled rows queued against {credit}"
    );
}

/// A helper page that ends exactly at its last key leaves no recheck behind,
/// so debt that waits on a latch keeps the ordinary retry interval.
#[tokio::test(start_paused = true)]
async fn an_exact_last_helper_page_does_not_shorten_a_latched_retry() {
    use std::cell::Cell;
    thread_local! { static TURNS: Cell<usize> = const { Cell::new(0) }; }

    let family = (Afi::Ipv4, Safi::RtConstrain);
    let mut manager = deferral_manager(vec![family], 8).with_owing_theta_floor(1 << 30);
    let helper = peer_v4(SOURCE);
    let _source = up(&mut manager, helper, vec![V4]);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 25, 2));
    let mut rx = up(&mut manager, peer, vec![V4, family]);
    send_all(&mut rx);
    // Keep the helper independent of RTC membership changes and their resync.
    manager.owe_whole_family(peer, OwedFamily::of(family).unwrap());
    let _operation = manager.begin_outbound_operation(peer, 1).unwrap();
    assert!(manager.owing_latch_pending() && !manager.owing_runnable());

    let rows = u32::try_from(crate::outbound_credit::CHUNK_ROWS).unwrap();
    manager.helper_stale_exempt.insert(
        helper,
        crate::manager::HelperStaleExempt {
            ended: mpsc::channel(1).0.downgrade(),
            keys: (0..rows).map(|key| (route_prefix(key), 0).into()).collect(),
            after: None,
            settled: false,
            release_changed: [false; 2],
            orf_blocked: vec![],
            gate_blocked: vec![],
        },
    );
    manager.flush_helper_stale_exempt(&HashSet::new());
    assert!(manager.helper_stale_exempt.is_empty());
    assert_eq!(manager.helper_retry_after, Some(helper));

    let (_tx, input) = mpsc::channel(1);
    manager.rx = input;
    manager.actor_turn_check = Some(|_| TURNS.set(TURNS.get() + 1));
    let run = Box::pin(manager.run_actor());
    let waited = tokio::time::timeout(Duration::from_millis(900), run).await;
    assert!(waited.is_err());
    assert!(TURNS.get() < 10, "{} turns while only waiting", TURNS.get());
}

/// Whole-family debt that waits only for the receiver's live operation
/// latch keeps the resync timer armed, so the latch release drains it
/// with no other activity. RT-Constrain alone needs this latch. Red when
/// such debt does not keep the timer: the timer disarms and the latch
/// release wakes nothing.
#[tokio::test(start_paused = true)]
async fn whole_family_debt_behind_a_latch_drains_when_it_releases() {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 100)),
        BgpMetrics::new(),
    )
    .with_outbound_row_credit(4)
    .with_owing_theta_floor(0);
    manager.test_force_ungrouped = true;
    let handle = tokio::spawn(manager.run());
    let (source_tx, mut source_rx) = mpsc::channel(64);
    let rtc = (Afi::Ipv4, Safi::RtConstrain);
    tx.send(peer_up_message(peer_v4(SOURCE), vec![V4, rtc], source_tx))
        .await
        .unwrap();
    let announce = |routes: Vec<Route>| RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(SOURCE),
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    tx.send(announce(vec![route(50, 0)])).await.unwrap();
    actor_barrier(&tx).await;
    let peer = peer_v4(Ipv4Addr::new(10, 0, 29, 1));
    let (peer_tx, mut peer_rx) = mpsc::channel(64);
    tx.send(peer_up_message(peer, vec![V4, rtc], peer_tx))
        .await
        .unwrap();
    actor_barrier(&tx).await;
    // The receiver holds its initial table: the operation latch stays live.
    let dump = held(&mut peer_rx);
    assert!(!dump.is_empty());
    // Four unicast rows spend the credit.
    tx.send(announce((0..4).map(|key| route(key, 0)).collect()))
        .await
        .unwrap();
    actor_barrier(&tx).await;
    let spent = held(&mut peer_rx);
    assert_eq!(rows(&spent), 4);
    // An RT-Constrain route is owed now, whole.
    let owed = make_rtc_rib_route(SOURCE, 9, 100);
    tx.send(RibUpdate::RtcRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![owed.clone()],
        withdrawn: vec![],
    })
    .await
    .unwrap();
    actor_barrier(&tx).await;
    while source_rx.try_recv().is_ok() {}
    drop(spent);
    // Credit is back, but the whole family needs the latch: let any timer
    // that would run expire before the latch drops.
    tokio::time::advance(Duration::from_secs(3)).await;
    actor_barrier(&tx).await;
    assert!(
        held(&mut peer_rx).is_empty(),
        "nothing before the latch drops"
    );
    drop(dump);
    // No query may wake the actor after the latch release.
    let owed = owed.key();
    tokio::time::timeout(Duration::from_millis(50), async {
        loop {
            let update = peer_rx.recv().await.expect("the actor keeps its sender");
            if update.rtc_announce.iter().any(|route| route.key() == owed) {
                break;
            }
        }
    })
    .await
    .expect("the latch release drains the whole family");
    drop(tx);
    handle.await.unwrap();
}

/// A ready cut yields the actor, not a credit-poll interval. Queue primary
/// work at the first cut, so none of it can run before the initial tick.
#[tokio::test(start_paused = true)]
async fn ready_owed_cuts_share_turns_without_idle_ticks() {
    use std::cell::RefCell;
    use tokio::time::Instant;

    thread_local! {
        static FEED: RefCell<Option<mpsc::Sender<RibUpdate>>> = const { RefCell::new(None) };
        static CUTS: RefCell<Vec<(usize, Instant, usize)>> = const { RefCell::new(Vec::new()) };
    }
    for queued in [false, true] {
        for count in [8_u8, 32] {
            let (tx, rx) = mpsc::channel(128);
            let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
                .with_outbound_row_credit(8);
            m.test_force_ungrouped = true;
            m.flush_poll_budget = Duration::ZERO;
            let _source = up(&mut m, peer_v4(SOURCE), ipv4_sendable());
            let mut charges = Vec::new();
            let mut outputs = Vec::new();
            for i in 1..=count {
                let peer = peer_v4(Ipv4Addr::new(10, 0, 31, i));
                let mut out = up(&mut m, peer, ipv4_sendable());
                send_all(&mut out);
                charges.push(crate::OutboundCharge::new(
                    &m.outbound_credit_handle(peer),
                    8,
                ));
                outputs.push(out);
            }
            received(&mut m, vec![route(0, 0)], vec![], vec![], vec![]);
            assert_eq!(m.owing_peers.len(), usize::from(count));
            drop(charges);
            // A sibling's refresh waits on a live operation. It must not
            // impose its retry cadence on the ready peers.
            let refresh = peer_v4(Ipv4Addr::new(10, 0, 32, 1));
            let mut refresh_rx = up(&mut m, refresh, ipv4_sendable());
            let dump = held(&mut refresh_rx);
            m.handle_update(RibUpdate::RouteRefreshRequest {
                peer: refresh,
                session_id: 0,
                afi: V4.0,
                safi: V4.1,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            });
            assert!(m.deferred_refresh_pending());
            FEED.set(queued.then(|| tx.clone()));
            m.actor_turn_check = Some(|m| {
                CUTS.with_borrow_mut(|cuts| {
                    let left = m.owing_peers.len();
                    if cuts.last().is_some_and(|c| c.0 == left) {
                        return;
                    }
                    if cuts.len() == 1
                        && let Some(tx) = FEED.take()
                    {
                        for _ in 0..64 {
                            let (reply, _response) = oneshot::channel();
                            tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
                        }
                    }
                    cuts.push((left, Instant::now(), m.primary_backlog()));
                });
            });
            let actor = tokio::spawn(m.run());
            for out in &mut outputs {
                let update = out.recv().await.unwrap();
                assert_eq!(update.announce[0].prefix, route_prefix(0));
            }
            drop(tx);
            actor.await.unwrap();
            assert!(refresh_rx.is_empty());
            drop(dump);
            let cuts = CUTS.take();
            assert_eq!(cuts.len(), usize::from(count) + 1, "one peer per slice");
            let idle_ticks = cuts[1..].windows(2).filter(|w| w[0].1 != w[1].1).count();
            assert_eq!(idle_ticks, 0, "K={count}, queued={queued}");
            if queued {
                for pair in cuts[1..].windows(2) {
                    assert_eq!(pair[0].2 - pair[1].2, 1, "one primary unit per cut");
                }
            }
        }
    }
}

/// An interrupted drain with credit available offers queued updates one
/// flush budget. The next receiver still gets a fresh poll, not the tail of
/// the one that ran the updates.
#[tokio::test(start_paused = true)]
async fn owed_resume_batches_unchanged_updates_before_the_next_receiver() {
    use super::lifecycle::test_routes_received;
    use std::future::Future;
    use std::task::{Context, Waker};

    let mut observed = Vec::new();
    for backlog in [64, 256] {
        let (tx, rx) = mpsc::channel(backlog + 1);
        let mut m = manager(8);
        m.rx = rx;
        m.flush_poll_budget = Duration::MAX;
        let source = peer_v4(SOURCE);
        let _source = up(&mut m, source, ipv4_sendable());
        let peer = peer_v4(Ipv4Addr::new(10, 0, 33, 1));
        let mut out = up(&mut m, peer, ipv4_sendable());
        send_all(&mut out);
        let spent = crate::OutboundCharge::new(&m.outbound_credit_handle(peer), 8);
        received(&mut m, vec![route(0, 0)], vec![], vec![], vec![]);
        assert!(m.owing(peer).is_some());
        drop(spent);
        m.after_owed_cut().await;

        for _ in 0..backlog {
            tx.try_send(test_routes_received(source, vec![route(0, 0)]))
                .unwrap();
        }
        let (reply, mut behind) = oneshot::channel();
        tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
        let mut actor = Box::pin(m.run_actor());
        let mut cx = Context::from_waker(Waker::noop());
        let mut polls = 0;
        while behind.is_empty() {
            polls += 1;
            assert!(polls <= 2 * backlog + 1);
            assert!(actor.as_mut().poll(&mut cx).is_pending());
            assert!(out.is_empty(), "owed work stacked with primary input");
        }
        assert_eq!(behind.try_recv().unwrap(), 1);
        observed.push(polls);
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        let updates = send_all(&mut out);
        assert_eq!(rows(&updates), 1);
        assert_eq!(updates[0].announce[0].prefix, route_prefix(0));
        drop(tx);
        assert!(actor.await.owing_peers.is_empty());
    }
    assert_eq!(observed, [1, 1], "primary polls at 64 and 256 updates");
}

/// Change the owed key and add fresh ones. Compare every receiver with
/// a continuously credited peer, including the last attribute replacement.
#[tokio::test(start_paused = true)]
async fn owed_resume_batches_changed_routes_at_eight_and_thirty_two_receivers() {
    use super::lifecycle::test_routes_received;

    fn final_routes(updates: &[OutboundRouteUpdate]) -> BTreeMap<(Prefix, u32), &Route> {
        let mut routes = BTreeMap::new();
        for update in updates {
            for key in update.unicast_withdrawals() {
                assert!(routes.remove(key).is_some());
            }
            for (i, route) in update.announce.iter().enumerate() {
                if update.announces(i) {
                    assert!(update.next_hop_override.get(i).is_none_or(Option::is_none));
                    routes.insert((route.prefix, route.path_id), route);
                }
            }
        }
        routes
    }

    for count in [8_u8, 32] {
        let (tx, rx) = mpsc::channel(16);
        let mut m = manager(32);
        m.rx = rx;
        m.flush_poll_budget = Duration::MAX;
        let source = peer_v4(SOURCE);
        let _source = up(&mut m, source, ipv4_sendable());
        let mut reference = up(
            &mut m,
            peer_v4(Ipv4Addr::new(10, 0, 34, 0)),
            ipv4_sendable(),
        );
        let mut charges = Vec::new();
        let mut outputs = Vec::new();
        for i in 1..=count {
            let peer = peer_v4(Ipv4Addr::new(10, 0, 34, i));
            outputs.push(up(&mut m, peer, ipv4_sendable()));
            charges.push(crate::OutboundCharge::new(
                &m.outbound_credit_handle(peer),
                32,
            ));
        }
        received(&mut m, vec![route(0, 0)], vec![], vec![], vec![]);
        assert_eq!(m.owing_peers.len(), usize::from(count));
        drop(charges);
        m.after_owed_cut().await;
        for variant in 1..=8 {
            let mut changed = route(variant % 4, variant);
            changed.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, u8::try_from(variant).unwrap()));
            tx.try_send(test_routes_received(source, vec![changed]))
                .unwrap();
        }
        let (reply, mut behind) = oneshot::channel();
        tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
        let mut actor = Box::pin(m.run_actor());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        assert_eq!(behind.try_recv(), Ok(4), "K={count}: one primary poll");
        assert!(actor.as_mut().poll(&mut cx).is_pending());
        let baseline = send_all(&mut reference);
        let expected = final_routes(&baseline);
        assert_eq!(expected.len(), 4);
        for mut out in outputs {
            let updates = send_all(&mut out);
            let actual = final_routes(&updates);
            assert_eq!(actual.len(), expected.len(), "K={count}");
            for (key, route) in &expected {
                super::dataplane_paging::assert_route_field_equivalent(actual[key], route);
            }
        }
        drop(tx);
        assert!(actor.await.owing_peers.is_empty());
    }
}

/// A shared retry that became due during inspection must let the head
/// through, then start its owed send in a separate poll.
#[tokio::test(start_paused = true)]
async fn owed_resume_yields_before_an_already_due_shared_retry() {
    use super::lifecycle::test_routes_received;
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Waker};

    let (tx, rx) = mpsc::channel(2);
    let mut m = manager(8);
    m.rx = rx;
    m.flush_poll_budget = Duration::MAX;
    let source = peer_v4(SOURCE);
    let _source = up(&mut m, source, ipv4_sendable());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 33, 1));
    let mut out = up(&mut m, peer, ipv4_sendable());
    send_all(&mut out);
    let spent = crate::OutboundCharge::new(&m.outbound_credit_handle(peer), 8);
    received(&mut m, vec![route(0, 0)], vec![], vec![], vec![]);
    drop(spent);
    m.after_owed_cut().await;

    // Force a read-ahead poll without consuming the first admission.
    tx.try_send(test_routes_received(source, vec![route(0, 0); 17]))
        .unwrap();
    let mut other = route(0, 1);
    other.peer = peer;
    tx.try_send(test_routes_received(peer, vec![other]))
        .unwrap();
    let admitted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&admitted);
    m.test_primary_update_hook = Some(Arc::new(move |_| {
        count.fetch_add(1, Ordering::Relaxed);
    }));
    let mut actor = Box::pin(m.run_actor());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(admitted.load(Ordering::Relaxed), 0);
    tokio::time::advance(Duration::from_millis(11)).await;
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(admitted.load(Ordering::Relaxed), 1);
    assert!(out.is_empty(), "shared retry stacked with the head");
    assert!(actor.as_mut().poll(&mut cx).is_pending());
    assert_eq!(rows(&send_all(&mut out)), 1);
    drop(tx);
    assert!(actor.await.owing_peers.is_empty());
    assert_eq!(admitted.load(Ordering::Relaxed), 2);
}

/// Keep the actor off the executor for longer than a poll interval after
/// each cut. A new timeout cannot displace queued input or hide EOF.
#[tokio::test(start_paused = true)]
async fn a_late_owed_wake_serves_primary_then_observes_eof() {
    for expire in [false, true] {
        Box::pin(late_owed_wake(expire, false)).await;
    }
}

/// The input closes with nothing in it, right after a tick. The refresh that
/// is due by then still goes out before the actor ends.
#[tokio::test(start_paused = true)]
async fn a_due_refresh_goes_out_before_an_empty_input_ends() {
    // Without the tick, chance decides whether the end or the timer is first.
    for _ in 0..32 {
        Box::pin(late_owed_wake(false, true)).await;
    }
}

async fn late_owed_wake(expire: bool, close_early: bool) {
    use std::future::poll_fn;
    use std::task::Poll;

    let (tx, rx) = mpsc::channel(8);
    let mut m = manager(8);
    m.rx = rx;
    if expire {
        // Due on the delayed wake, with two primary messages in its cutoff.
        m = m.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_millis(20),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)).into(),
                families: vec![EVPN],
            }],
        });
    }
    m.flush_poll_budget = Duration::ZERO;
    let _source = up(&mut m, peer_v4(SOURCE), ipv4_sendable());
    let mut receivers = Vec::new();
    let mut spent = Vec::new();
    for i in 1..=4 {
        let peer = peer_v4(Ipv4Addr::new(10, 0, 33, i));
        let mut out = up(&mut m, peer, ipv4_sendable());
        send_all(&mut out);
        spent.push(crate::OutboundCharge::new(
            &m.outbound_credit_handle(peer),
            8,
        ));
        receivers.push(out);
    }
    received(&mut m, vec![route(0, 0)], vec![], vec![], vec![]);
    drop(spent);
    let refresh = peer_v4(Ipv4Addr::new(10, 0, 33, 5));
    let mut refresh_rx = up(&mut m, refresh, ipv4_sendable());
    let dump = held(&mut refresh_rx);
    m.handle_update(RibUpdate::RouteRefreshRequest {
        peer: refresh,
        session_id: 0,
        afi: V4.0,
        safi: V4.1,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    });
    assert!(m.deferred_refresh_pending());
    let mut actor = std::pin::pin!(m.run_actor());
    let mut poll_once = async || {
        assert!(
            poll_fn(|cx| Poll::Ready(actor.as_mut().poll(cx)))
                .await
                .is_pending()
        );
    };
    poll_once().await;
    tokio::time::advance(Duration::from_millis(11)).await;
    poll_once().await;
    assert_eq!(rows(&send_all(&mut receivers[0])), 1);
    if close_early {
        drop((dump, tx));
        tokio::time::advance(Duration::from_millis(11)).await;
        let owing = actor.await.owing_peers.len();
        let refreshed = rows(&send_all(&mut refresh_rx));
        assert_eq!((refreshed, owing), (1, 2), "due refresh, one tick");
        return;
    }
    let (reply, mut response) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    let (reply, mut second) = oneshot::channel();
    if expire {
        tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    }
    tokio::time::advance(Duration::from_millis(11)).await;
    poll_once().await;
    assert!(response.try_recv().is_ok(), "primary wins a late wake");
    assert!(receivers[1].is_empty());
    poll_once().await;
    assert_eq!(rows(&send_all(&mut receivers[1])), 1);
    if expire {
        assert!(matches!(
            second.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        poll_once().await;
        assert!(second.try_recv().is_ok(), "resume the captured FIFO");
    }
    assert!(refresh_rx.is_empty());
    drop(dump);
    let (reply, mut buffered) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    drop(tx);
    tokio::time::advance(Duration::from_millis(11)).await;
    let owing = actor.await.owing_peers.len();
    assert!(buffered.try_recv().is_ok());
    assert_eq!(
        rows(&send_all(&mut refresh_rx)),
        1,
        "due refresh before EOF"
    );
    assert_eq!(owing, 1, "one shared tick, no continuation");
}

/// Owed keys drained by the actor across many poll slices: with a zero
/// poll budget each tick drains one owing peer's step, a query is served
/// between slices, the round-robin resumes after the last peer, and every
/// receiver converges exactly. Red without the owed lane's budget check:
/// the first tick drains every peer.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "actor ordering, pacing assertions and convergence form one scenario"
)]
async fn owed_keys_drain_across_poll_slices_through_the_actor() {
    thread_local! {
        static ORDER: std::cell::RefCell<Vec<PeerId>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    const PEERS: u8 = 3;
    const KEYS: u32 = 12;
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_outbound_row_credit(4)
        .with_owing_theta_floor(1 << 30);
    manager.test_force_ungrouped = true;
    manager.flush_poll_budget = Duration::ZERO;
    manager.actor_turn_check = Some(|m| {
        if let Some(peer) = m.owing_cursor {
            ORDER.with_borrow_mut(|order| {
                if order.last() != Some(&peer) {
                    order.push(peer);
                }
            });
        }
    });
    let handle = tokio::spawn(manager.run());
    let (source_tx, mut source_rx) = mpsc::channel(4096);
    tx.send(peer_up_message(peer_v4(SOURCE), ipv4_sendable(), source_tx))
        .await
        .unwrap();
    let mut receivers = Vec::new();
    for index in 0..PEERS {
        let peer = peer_v4(Ipv4Addr::new(10, 0, 30, index + 1));
        let (peer_tx, peer_rx) = mpsc::channel(4096);
        tx.send(peer_up_message(peer, ipv4_sendable(), peer_tx))
            .await
            .unwrap();
        receivers.push((peer, peer_rx, Wire::default()));
    }
    actor_barrier(&tx).await;
    for (_, peer_rx, wire) in &mut receivers {
        wire.apply(&send_all(peer_rx));
    }
    let announce = |routes: Vec<Route>| RibUpdate::RoutesReceived {
        session_id: 0,
        peer: peer_v4(SOURCE),
        announced: routes,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    // Each receiver takes four rows of credit and owes the other keys.
    tx.send(announce((0..KEYS).map(|key| route(key, 0)).collect()))
        .await
        .unwrap();
    actor_barrier(&tx).await;
    while source_rx.try_recv().is_ok() {}
    let mut held_rows: Vec<Vec<OutboundRouteUpdate>> = receivers
        .iter_mut()
        .map(|(_, peer_rx, _)| held(peer_rx))
        .collect();
    for ((_, _, wire), queued) in receivers.iter_mut().zip(&held_rows) {
        assert_eq!(rows(queued), 4);
        wire.apply(queued);
    }
    held_rows.clear();
    // Observe the cursor at actor boundaries: several slices now fit in
    // one timer interval. Hold this round's credit until all three run.
    let mut round = Vec::new();
    for (_, peer_rx, wire) in &mut receivers {
        let update = peer_rx.recv().await.unwrap();
        wire.apply(std::slice::from_ref(&update));
        round.push(update);
    }
    actor_barrier(&tx).await;
    let order = ORDER.take();
    assert!(order.len() >= receivers.len());
    for (step, peer) in order.iter().enumerate() {
        assert_eq!(*peer, receivers[step % receivers.len()].0, "step {step}");
    }
    drop(round);
    // Later ticks, with the receivers reading, converge every receiver.
    for _ in 0..64 {
        tokio::time::advance(Duration::from_millis(11)).await;
        actor_barrier(&tx).await;
        for (_, peer_rx, wire) in &mut receivers {
            wire.apply(&send_all(peer_rx));
        }
    }
    let expected_keys: std::collections::BTreeSet<_> =
        (0..KEYS).map(|key| (route_prefix(key), 0)).collect();
    for (peer, _, wire) in &receivers {
        assert_eq!(
            wire.unicast
                .keys()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            expected_keys,
            "{peer} converged on every key"
        );
        let admitted: BTreeMap<_, _> = collect_advertised_routes(&tx, *peer)
            .await
            .into_iter()
            .map(|route| {
                (
                    (route.prefix, route.path_id),
                    format!("{:?}", route.attributes),
                )
            })
            .collect();
        assert_eq!(
            wire.unicast, admitted,
            "{peer} received every admitted attribute"
        );
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::TestQueryPeerOutboundOwed { peer: *peer, reply })
            .await
            .unwrap();
        let owed = response.await.unwrap();
        assert!(owed.owed_pending.is_empty() && !owed.resync);
    }
    drop(tx);
    handle.await.unwrap();
}

fn typed_prefix(afi: Afi, index: u16) -> Prefix {
    match afi {
        Afi::Ipv4 => {
            let [hi, lo] = index.to_be_bytes();
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, hi, lo, 0), 24))
        }
        Afi::Ipv6 => Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, index, 0, 0, 0, 0, 0),
            48,
        )),
        _ => unreachable!("the fixture uses IP prefixes"),
    }
}

fn typed_vpn_route(afi: Afi, index: u16) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(SOURCE, 0, 100, 100);
    let prefix = typed_prefix(afi, index);
    route.nlri.prefix = match prefix {
        Prefix::V4(p) => VpnPrefix::v4(p.addr, p.len).unwrap(),
        Prefix::V6(p) => VpnPrefix::v6(p.addr, p.len).unwrap(),
    };
    if afi == Afi::Ipv6 {
        route.next_hop = IpAddr::V6("2001:db8::1".parse().unwrap());
    }
    route
}

fn typed_labeled_route(afi: Afi, index: u16) -> crate::route::LabeledRibRoute {
    let mut route = make_labeled_rib_route(SOURCE, 0, 100, 100);
    route.nlri.prefix = typed_prefix(afi, index);
    if afi == Afi::Ipv6 {
        route.next_hop = IpAddr::V6("2001:db8::1".parse().unwrap());
    }
    route
}

fn typed_key(family: (Afi, Safi), index: u16) -> super::super::outbound_owing::OwedKey {
    use super::super::outbound_owing::OwedKey;
    match family.1 {
        Safi::Unicast => OwedKey::Unicast(typed_prefix(family.0, index)),
        Safi::LabeledUnicast => OwedKey::Labeled(typed_prefix(family.0, index)),
        Safi::MplsVpn => OwedKey::Vpn(typed_vpn_route(family.0, index).nlri.key()),
        Safi::Evpn => OwedKey::Evpn(evpn_route(u32::from(index), 0).key()),
        _ => unreachable!("the fixture uses keyed families"),
    }
}

/// The tuples carry source key and path ID; each update uses one attribute version.
fn typed_received(
    manager: &mut RibManager,
    family: (Afi, Safi),
    announced: &[(u16, u32)],
    withdrawn: &[(u16, u32)],
    variant: u32,
) {
    let attributes = |path| {
        AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
            PathAttribute::Med(variant + path),
        ])
    };
    let update = match family.1 {
        Safi::Unicast | Safi::Evpn => RibUpdate::RoutesReceived {
            session_id: 0,
            peer: peer_v4(SOURCE),
            announced: announced
                .iter()
                .filter(|_| family.1 == Safi::Unicast)
                .map(|&(index, path)| {
                    let mut route = route(u32::from(index), variant);
                    route.prefix = typed_prefix(family.0, index);
                    if family.0 == Afi::Ipv6 {
                        route.next_hop = IpAddr::V6("2001:db8::1".parse().unwrap());
                    }
                    route.path_id = path;
                    route.attributes = attributes(path);
                    route
                })
                .collect(),
            withdrawn: withdrawn
                .iter()
                .filter(|_| family.1 == Safi::Unicast)
                .map(|&(index, path)| (typed_prefix(family.0, index), path))
                .collect(),
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: announced
                .iter()
                .filter(|_| family.1 == Safi::Evpn)
                .map(|&(index, _)| evpn_route(u32::from(index), variant))
                .collect(),
            evpn_withdrawn: withdrawn
                .iter()
                .filter(|_| family.1 == Safi::Evpn)
                .map(|&(index, _)| evpn_route(u32::from(index), variant).key())
                .collect(),
            validated_with: None,
        },
        Safi::MplsVpn => RibUpdate::VpnRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: announced
                .iter()
                .map(|&(index, path)| {
                    let mut route = typed_vpn_route(family.0, index);
                    route.path_id = path;
                    route.attributes = attributes(path);
                    route
                })
                .collect(),
            withdrawn: withdrawn
                .iter()
                .map(|&(index, path_id)| crate::route::VpnRibRouteKey {
                    nlri_key: typed_vpn_route(family.0, index).nlri.key(),
                    path_id,
                })
                .collect(),
        },
        Safi::LabeledUnicast => RibUpdate::LabeledRoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 0,
            announced: announced
                .iter()
                .map(|&(index, path)| {
                    let mut route = typed_labeled_route(family.0, index);
                    route.path_id = path;
                    route.attributes = attributes(path);
                    route
                })
                .collect(),
            withdrawn: withdrawn
                .iter()
                .map(|&(index, path_id)| crate::route::LabeledRibRouteKey {
                    prefix: typed_prefix(family.0, index),
                    path_id,
                })
                .collect(),
        },
        _ => unreachable!("the fixture uses keyed families"),
    };
    manager.handle_update(update);
    drain_route_chunks(manager);
}

type TypedWire = HashMap<(super::super::outbound_owing::OwedKey, u32), String>;

/// Apply real outbound rows, rejecting withdrawals the receiver never held.
fn apply_typed_wire(wire: &mut TypedWire, updates: &[OutboundRouteUpdate]) -> (usize, usize) {
    use super::super::outbound_owing::OwedKey;
    let (mut announced, mut withdrawn) = (0, 0);
    for update in updates {
        let withdrawals = update
            .unicast_withdrawals()
            .map(|&(prefix, path)| (OwedKey::Unicast(prefix), path))
            .chain(
                update
                    .evpn_withdraw
                    .iter()
                    .map(|&key| (OwedKey::Evpn(key), 0)),
            )
            .chain(
                update
                    .vpn_withdraw
                    .iter()
                    .map(|key| (OwedKey::Vpn(key.nlri_key), key.path_id)),
            )
            .chain(
                update
                    .labeled_withdraw
                    .iter()
                    .map(|key| (OwedKey::Labeled(key.prefix), key.path_id)),
            );
        for key in withdrawals {
            assert!(
                wire.remove(&key).is_some(),
                "unadvertised withdrawal: {key:?}"
            );
            withdrawn += 1;
        }
        let announcements = update
            .announce
            .iter()
            .map(|route| {
                (
                    (OwedKey::Unicast(route.prefix), route.path_id),
                    format!("{route:?}"),
                )
            })
            .chain(
                update
                    .evpn_announce
                    .iter()
                    .map(|route| ((OwedKey::Evpn(route.key()), 0), format!("{route:?}"))),
            )
            .chain(update.vpn_announce.iter().map(|route| {
                (
                    (OwedKey::Vpn(route.nlri.key()), route.path_id),
                    format!("{route:?}"),
                )
            }))
            .chain(update.labeled_announce.iter().map(|route| {
                (
                    (OwedKey::Labeled(route.nlri.key()), route.path_id),
                    format!("{route:?}"),
                )
            }));
        for (key, route) in announcements {
            wire.insert(key, route);
            announced += 1;
        }
    }
    (announced, withdrawn)
}

/// Typed FIFO batches use remaining credit, account for every cumulative
/// announcement/withdrawal delta, and settle both AFIs from current state.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one transcript pins the first finite batch, remaining debt and final wire state"
)]
fn typed_owed_drains_use_partial_credit_and_converge() {
    for family in [
        EVPN,
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv6, Safi::LabeledUnicast),
    ] {
        for gone in [0, 6, 8] {
            let mut manager = manager(20).with_owing_theta_floor(1 << 30);
            manager.flush_poll_budget = Duration::ZERO;
            let families = if family == EVPN {
                vec![V4, EVPN]
            } else {
                vec![family]
            };
            let mut source = up(&mut manager, peer_v4(SOURCE), families.clone());
            let reference = peer_v4(Ipv4Addr::new(10, 0, 31, 1));
            let peer = peer_v4(Ipv4Addr::new(10, 0, 31, 2));
            let [mut reference_rx, mut rx] = [reference, peer].map(|target| {
                let (tx, rx) = mpsc::channel(4096);
                let mut registration = peer_up_message(target, families.clone(), tx);
                if family == EVPN
                    && let RibUpdate::PeerUp {
                        add_path_send_families,
                        ..
                    } = &mut registration
                {
                    *add_path_send_families = add_path_limits([V4], u32::MAX);
                }
                manager.handle_update(registration);
                rx
            });
            send_all(&mut source);
            send_all(&mut reference_rx);
            send_all(&mut rx);
            let mut reference_wire = TypedWire::new();
            let mut wire = TypedWire::new();
            typed_received(
                &mut manager,
                family,
                &(1..=gone).map(|key| (key, 0)).collect::<Vec<_>>(),
                &[],
                0,
            );
            apply_typed_wire(&mut reference_wire, &send_all(&mut reference_rx));
            apply_typed_wire(&mut wire, &send_all(&mut rx));
            assert_eq!(wire.len(), usize::from(gone));
            let credit = manager.outbound_credit_handle(peer);
            let retained = crate::outbound_credit::OutboundCharge::new(&credit, 4);
            let spent = crate::outbound_credit::OutboundCharge::new(&credit, 16);
            for key in 1..=12 {
                if key <= gone {
                    typed_received(&mut manager, family, &[], &[(key, 0)], 0);
                } else {
                    typed_received(&mut manager, family, &[(key, 0)], &[], 10);
                }
                send_all(&mut source);
                apply_typed_wire(&mut reference_wire, &send_all(&mut reference_rx));
            }
            assert_eq!(owed(&manager, peer, family), 12);
            assert!(held(&mut rx).is_empty());
            drop(spent);
            assert_eq!(credit.rows(), 4);
            manager.resync_dirty_peers_bounded();
            let first = held(&mut rx);
            assert_eq!(
                apply_typed_wire(&mut wire, &first),
                (usize::from(8 - gone), usize::from(gone)),
                "{family:?}, gone={gone}: one finite batch"
            );
            assert_eq!(
                credit.rows(),
                12,
                "four retained plus eight newly queued rows"
            );
            assert_eq!(owed(&manager, peer, family), 4);
            let expected: TypedWire = reference_wire
                .iter()
                .filter(|((key, _), _)| {
                    (gone + 1..=8).any(|index| *key == typed_key(family, index))
                })
                .map(|(key, value)| (*key, value.clone()))
                .collect();
            assert_eq!(
                wire, expected,
                "{family:?}: exact first-step keys and bodies"
            );
            drop(first);
            for _ in 0..8 {
                manager.resync_dirty_peers_bounded();
                apply_typed_wire(&mut wire, &send_all(&mut rx));
                if manager.owing(peer).is_none() {
                    break;
                }
            }
            assert_eq!(wire, reference_wire, "{family:?}: exact final state");
            assert!(manager.owing(peer).is_none());
            assert!(!manager.dirty_peers.contains(&peer));
            assert_eq!(credit.rows(), 4);
            drop(retained);
        }
    }
}

/// Whole VPN/labeled debt enumerates only the runnable AFI, keeps its held
/// sibling intact, then converges that sibling when selection releases.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "held and released AFI episodes share the same receiver and exact wire history"
)]
fn whole_typed_debt_isolates_held_and_ready_afis() {
    for safi in [Safi::MplsVpn, Safi::LabeledUnicast] {
        for held_afi in [Afi::Ipv4, Afi::Ipv6] {
            let held_family = (held_afi, safi);
            let ready_family = (
                if held_afi == Afi::Ipv4 {
                    Afi::Ipv6
                } else {
                    Afi::Ipv4
                },
                safi,
            );
            let families = vec![held_family, ready_family];
            let mut manager = deferral_manager(vec![held_family], 64).with_owing_theta_floor(0);
            manager.flush_poll_budget = Duration::ZERO;
            let mut source = up(&mut manager, peer_v4(SOURCE), families.clone());
            let reference = peer_v4(Ipv4Addr::new(10, 0, 32, 1));
            let mut reference_rx = up(&mut manager, reference, families.clone());
            let peer = peer_v4(Ipv4Addr::new(10, 0, 32, 2));
            let mut rx = up(&mut manager, peer, families.clone());
            send_all(&mut rx);
            send_all(&mut reference_rx);
            let mut reference_wire = TypedWire::new();
            let mut wire = TypedWire::new();
            for family in &families {
                typed_received(&mut manager, *family, &[(1, 0)], &[], 0);
            }
            apply_typed_wire(&mut reference_wire, &send_all(&mut reference_rx));
            apply_typed_wire(&mut wire, &send_all(&mut rx));
            assert_eq!(wire.len(), 2);
            let initial = wire.clone();
            let credit = manager.outbound_credit_handle(peer);
            let spent = crate::outbound_credit::OutboundCharge::new(&credit, 64);
            for family in &families {
                typed_received(&mut manager, *family, &[(2, 0), (3, 0)], &[(1, 0)], 10);
                assert!(manager.owes_whole(peer, OwedFamily::of(*family).unwrap()));
            }
            send_all(&mut source);
            apply_typed_wire(&mut reference_wire, &send_all(&mut reference_rx));
            let _waiter = connect_families(
                &mut manager,
                Ipv4Addr::new(192, 0, 2, 83),
                vec![held_family],
                true,
            );
            assert!(manager.selection_deferred(held_family));
            assert!(!manager.selection_deferred(ready_family));
            drop(spent);
            manager.resync_dirty_peers_bounded();
            assert_eq!(apply_typed_wire(&mut wire, &send_all(&mut rx)), (2, 1));
            let expected: TypedWire = initial
                .into_iter()
                .filter(|((key, _), _)| key.family() == OwedFamily::of(held_family).unwrap())
                .chain(
                    reference_wire
                        .iter()
                        .filter(|((key, _), _)| {
                            key.family() == OwedFamily::of(ready_family).unwrap()
                        })
                        .map(|(key, value)| (*key, value.clone())),
                )
                .collect();
            assert_eq!(wire, expected, "{held_family:?}: held AFI is unchanged");
            assert!(manager.owes_whole(peer, OwedFamily::of(held_family).unwrap()));
            assert!(!manager.owes(peer, ready_family));
            manager.resync_dirty_peers_bounded();
            assert!(
                send_all(&mut rx).is_empty(),
                "no held-family output before release"
            );
            manager.expire_selection_deferral();
            for _ in 0..8 {
                manager.resync_dirty_peers_bounded();
                apply_typed_wire(&mut wire, &send_all(&mut rx));
                if manager.owing(peer).is_none() {
                    break;
                }
            }
            assert_eq!(wire, reference_wire, "{held_family:?}: both AFIs converge");
            assert!(manager.owing(peer).is_none());
            assert!(!manager.dirty_peers.contains(&peer));

            // With both AFIs runnable, one whole pass must still exclude its sibling.
            let before = wire.clone();
            let spent = crate::outbound_credit::OutboundCharge::new(&credit, 64);
            for family in &families {
                typed_received(
                    &mut manager,
                    *family,
                    &[(4, 0), (5, 0)],
                    &[(2, 0), (3, 0)],
                    20,
                );
                assert!(manager.owes_whole(peer, OwedFamily::of(*family).unwrap()));
            }
            send_all(&mut source);
            apply_typed_wire(&mut reference_wire, &send_all(&mut reference_rx));
            drop(spent);
            manager.resync_dirty_peers_bounded();
            assert_eq!(apply_typed_wire(&mut wire, &send_all(&mut rx)), (2, 2));
            let v4 = OwedFamily::of((Afi::Ipv4, safi)).unwrap();
            let expected: TypedWire = before
                .into_iter()
                .filter(|((key, _), _)| key.family() != v4)
                .chain(
                    reference_wire
                        .iter()
                        .filter(|((key, _), _)| key.family() == v4)
                        .map(|(key, value)| (*key, value.clone())),
                )
                .collect();
            assert_eq!(wire, expected, "one runnable AFI per whole-family step");
            assert!(!manager.owes(peer, (Afi::Ipv4, safi)));
            assert!(manager.owes_whole(peer, OwedFamily::of((Afi::Ipv6, safi)).unwrap()));
            manager.resync_dirty_peers_bounded();
            assert_eq!(apply_typed_wire(&mut wire, &send_all(&mut rx)), (2, 2));
            assert_eq!(wire, reference_wire);
            assert!(manager.owing(peer).is_none());
        }
    }
}

/// Closing sends pure withdrawals and an Add-Path move in each IP family,
/// while an announcement-only key remains owed and never reaches the wire.
#[test]
fn begin_close_flushes_typed_withdrawals_and_moves_only() {
    for safi in [Safi::Unicast, Safi::MplsVpn, Safi::LabeledUnicast] {
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            let family = (afi, safi);
            let mut manager = manager(64).with_owing_theta_floor(1 << 30);
            let mut source = up(&mut manager, peer_v4(SOURCE), vec![family]);
            let reference = peer_v4(Ipv4Addr::new(10, 0, 33, 1));
            let peer = peer_v4(Ipv4Addr::new(10, 0, 33, 2));
            let [mut reference_rx, mut rx] = [reference, peer].map(|target| {
                let (tx, rx) = mpsc::channel(4096);
                let mut registration = peer_up_message(target, vec![family], tx);
                if let RibUpdate::PeerUp {
                    add_path_send_families,
                    ..
                } = &mut registration
                {
                    *add_path_send_families = add_path_limits([family], 2);
                }
                manager.handle_update(registration);
                rx
            });
            send_all(&mut rx);
            send_all(&mut reference_rx);
            let mut reference_wire = TypedWire::new();
            let mut wire = TypedWire::new();
            typed_received(&mut manager, family, &[(1, 1), (2, 1), (2, 2)], &[], 0);
            apply_typed_wire(&mut reference_wire, &send_all(&mut reference_rx));
            apply_typed_wire(&mut wire, &send_all(&mut rx));
            assert_eq!(wire.len(), 3);
            let credit = manager.outbound_credit_handle(peer);
            let held_credit = crate::outbound_credit::OutboundCharge::new(&credit, 64);
            typed_received(
                &mut manager,
                family,
                &[(2, 1), (3, 1)],
                &[(1, 1), (2, 2)],
                10,
            );
            send_all(&mut source);
            apply_typed_wire(&mut reference_wire, &send_all(&mut reference_rx));
            assert_eq!(owed(&manager, peer, family), 3);
            assert!(held(&mut rx).is_empty());
            manager.handle_update(RibUpdate::test_begin_close());
            let sent = held(&mut rx);
            assert_eq!(
                apply_typed_wire(&mut wire, &sent),
                (1, 2),
                "{family:?}: move plus withdrawals"
            );
            let expected: TypedWire = reference_wire
                .into_iter()
                .filter(|((key, _), _)| *key == typed_key(family, 2))
                .collect();
            assert_eq!(
                wire, expected,
                "{family:?}: only the moved key remains on wire"
            );
            assert_eq!(
                owed(&manager, peer, family),
                1,
                "announcement-only debt is retained"
            );
            let pending = manager.owing(peer).unwrap().rendered();
            let key = typed_key(family, 3);
            let rendered = match key {
                super::super::outbound_owing::OwedKey::Vpn(key) => format!("{key:?}"),
                super::super::outbound_owing::OwedKey::Unicast(prefix)
                | super::super::outbound_owing::OwedKey::Labeled(prefix) => prefix.to_string(),
                super::super::outbound_owing::OwedKey::Evpn(_) => unreachable!(),
            };
            assert_eq!(pending, vec![((afi as u16, safi as u8), Some(rendered))]);
            assert!(!manager.dirty_peers.contains(&peer));
            drop(sent);
            assert_eq!(
                credit.rows(),
                64,
                "close flush did not consume ordinary credit"
            );
            drop(held_credit);
        }
    }
}

/// A pass whose keys all belong to a family owed whole (a selection release
/// toward each private receiver) is skipped without visiting the keys per
/// receiver: the AFIs the pass carries are read once for the pass. A pass
/// that also carries a key of a streaming AFI still stages that key.
#[test]
fn a_keyed_pass_of_a_whole_owed_family_reads_its_keys_once_for_all_receivers() {
    use super::super::outbound_owing::KeyedPass;
    let families = [
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv6, Safi::LabeledUnicast),
    ];
    let owed = families.map(|family| OwedFamily::of(family).unwrap());
    let keys: HashSet<_> = (1..=4).map(|index| typed_key(families[0], index)).collect();
    let mut mixed = keys.clone();
    let other = typed_key(families[1], 1);
    mixed.insert(other);
    let mut manager = manager(64);
    let visits = std::cell::Cell::new(0);
    let index = |key: &super::super::outbound_owing::OwedKey| usize::from(key.family() == owed[1]);
    let counted = |key: &super::super::outbound_owing::OwedKey| {
        visits.set(visits.get() + 1);
        index(key)
    };
    let (mut carried, mut carried_mixed) = (None, None);
    let mut sessions = Vec::new();
    for receiver in 1..=3 {
        let peer = peer_v4(Ipv4Addr::new(10, 0, 32, receiver));
        sessions.push(up(&mut manager, peer, families.to_vec()));
        manager.owe_whole_family(peer, owed[0]);
        assert!(matches!(
            manager.owing_keyed_pass(peer, &keys, owed, counted, |key| *key, &mut carried),
            KeyedPass::Skip
        ));
        let KeyedPass::Stage { keys: staged, .. } =
            manager.owing_keyed_pass(peer, &mixed, owed, index, |key| *key, &mut carried_mixed)
        else {
            panic!("the streaming AFI's key is staged")
        };
        assert_eq!(staged.iter().copied().collect::<Vec<_>>(), [other]);
    }
    assert_eq!(visits.get(), keys.len(), "one read for three receivers");
}

/// A unicast AFI owed whole stages nothing in a pass, and does not hold a
/// change of the other AFI: the pass that carries it stages it at once.
#[test]
fn a_whole_owed_unicast_afi_does_not_hold_the_other_afis_changes() {
    let (v4, v6) = ((Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast));
    let mut manager = manager(64);
    let mut source = up(&mut manager, peer_v4(SOURCE), vec![v4, v6]);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 33, 1));
    let mut rx = up(&mut manager, peer, vec![v4, v6]);
    send_all(&mut rx);
    manager.owe_whole_family(peer, OwedFamily::IPV4_UNICAST);
    typed_received(&mut manager, v4, &[(1, 0)], &[], 0);
    assert!(send_all(&mut rx).is_empty(), "owed whole: nothing staged");
    typed_received(&mut manager, v6, &[(1, 0)], &[], 0);
    let sent = send_all(&mut rx);
    let announced: Vec<_> = sent
        .iter()
        .flat_map(|update| update.announce.iter().map(|route| route.prefix))
        .collect();
    assert_eq!(announced, [typed_prefix(Afi::Ipv6, 1)]);
    assert!(manager.owes(peer, v4));
    assert!(!manager.owes(peer, v6));
    send_all(&mut source);
}

/// A partial pass can leave unnegotiated keys behind its last staged row.
/// Cancellation must filter that remainder before recording or flipping debt.
#[test]
fn partial_keyed_pass_only_owes_negotiated_families() {
    use super::super::outbound_owing::{KeyedPass, OwedKey, stage_within_budget};
    for safi in [Safi::Unicast, Safi::LabeledUnicast, Safi::MplsVpn] {
        let families = [(Afi::Ipv4, safi), (Afi::Ipv6, safi)];
        let keys: HashSet<_> = families
            .into_iter()
            .flat_map(|family| (1..=2).map(move |index| typed_key(family, index)))
            .collect();
        // Negotiate the first key's family so one real row exhausts the budget
        // before either key of the other family is visited, regardless of hashing.
        let first = *keys.iter().next().unwrap();
        let available = first.family();
        let available_family = available.afi_safis()[0];
        let unavailable_family = families
            .into_iter()
            .find(|family| *family != available_family)
            .unwrap();
        let mut manager = manager(2).with_owing_theta_floor(0);
        let mut source = up(&mut manager, peer_v4(SOURCE), families.to_vec());
        for family in families {
            typed_received(&mut manager, family, &[(1, 0), (2, 0)], &[], 0);
        }
        send_all(&mut source);
        let peer = peer_v4(Ipv4Addr::new(10, 0, 31, 1));
        let mut rx = up(&mut manager, peer, vec![available_family]);
        send_all(&mut rx);
        let held_credit = crate::OutboundCharge::new(&manager.outbound_credit_handle(peer), 1);
        let KeyedPass::Stage { keys: pass, budget } = manager.owing_keyed_pass(
            peer,
            &keys,
            families.map(|family| OwedFamily::of(family).unwrap()),
            |key| usize::from(key.family() == OwedFamily::of(families[1]).unwrap()),
            |key| *key,
            &mut None,
        ) else {
            panic!("one row of credit stages a partial pass")
        };
        assert_eq!(budget, 1);
        let mut staged = Vec::new();
        let remainder = stage_within_budget(&pass, budget, |one| {
            staged.extend(one.iter().copied());
            usize::from(one.iter().all(|key| key.family() == available))
        });
        assert_eq!(staged, [first]);
        assert!(remainder.iter().any(|key| key.family() != available));
        manager.mark_owed(peer, remainder);
        assert!(manager.owes(peer, available_family));
        assert!(!manager.owes(peer, unavailable_family));
        let unavailable_wire = (unavailable_family.0 as u16, unavailable_family.1 as u8);
        assert!(
            manager
                .take_owing_log(peer)
                .iter()
                .all(|(family, _)| *family != unavailable_wire)
        );
        assert!(!manager.dirty_peers.contains(&peer));
        drop(held_credit);
        manager.resync_dirty_peers_bounded();
        assert!(manager.owing(peer).is_none());
        assert!(send_all(&mut rx).iter().all(|update| {
            update
                .announce
                .iter()
                .all(|route| OwedKey::Unicast(route.prefix).family() == available)
                && update
                    .labeled_announce
                    .iter()
                    .all(|route| OwedKey::Labeled(route.nlri.key()).family() == available)
                && update
                    .vpn_announce
                    .iter()
                    .all(|route| OwedKey::Vpn(route.nlri.key()).family() == available)
        }));
    }
}

/// The two BGP-LS SAFIs owe and drain independently, including when only
/// the unheld sibling was negotiated by the receiver.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "both hold directions and the one-family drain share one lifecycle transcript"
)]
fn owed_bgpls_families_drain_independently_of_a_held_sibling() {
    let families = [(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)];
    for held_family in families {
        let ready = families
            .into_iter()
            .find(|family| *family != held_family)
            .unwrap();
        for dual in [false, true] {
            let negotiated = if dual { families.to_vec() } else { vec![ready] };
            let mut manager = deferral_manager(vec![held_family], 64);
            manager.flush_poll_budget = Duration::ZERO;
            let mut source = up(&mut manager, peer_v4(SOURCE), families.to_vec());
            let peer = peer_v4(Ipv4Addr::new(10, 0, 32, 1));
            let mut rx = up(&mut manager, peer, negotiated.clone());
            send_all(&mut rx);
            let receive = |manager: &mut RibManager, preference| {
                let announced = families
                    .into_iter()
                    .map(|family| {
                        let mut route = make_bgpls_route(SOURCE, 1, preference);
                        if family.1 == Safi::BgpLsVpn {
                            route.family = BgpLsFamily::LinkStateVpn;
                            route.nlri.route_distinguisher = Some([0, 0, 0, 0, 0, 0, 0, 1]);
                        }
                        route
                    })
                    .collect();
                manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                    peer: peer_v4(SOURCE),
                    session_id: 0,
                    announced,
                    withdrawn: vec![],
                });
                drain_route_chunks(manager);
            };
            receive(&mut manager, 100);
            send_all(&mut source);
            let initial = send_all(&mut rx);
            assert_eq!(
                initial
                    .iter()
                    .flat_map(|update| update.bgpls_announce.iter())
                    .count(),
                negotiated.len()
            );
            let credit = manager.outbound_credit_handle(peer);
            let held_credit = crate::OutboundCharge::new(&credit, 64);
            receive(&mut manager, 200);
            assert!(send_all(&mut rx).is_empty());
            assert!(manager.owes(peer, ready));
            assert_eq!(
                manager.owes(peer, held_family),
                dual,
                "only negotiated SAFIs acquire whole debt"
            );
            let _waiter = connect_families(
                &mut manager,
                Ipv4Addr::new(192, 0, 2, 83),
                vec![held_family],
                true,
            );
            assert!(manager.selection_deferred(held_family));
            drop(held_credit);
            manager.resync_dirty_peers_bounded();
            let sent = send_all(&mut rx);
            let announced: Vec<_> = sent
                .iter()
                .flat_map(|update| update.bgpls_announce.iter())
                .collect();
            assert_eq!(
                announced.len(),
                1,
                "the unheld sibling drains during the hold"
            );
            assert_eq!(announced[0].family.to_afi_safi(), ready);
            assert_eq!(announced[0].local_pref_attr(), Some(200));
            assert!(!manager.owes(peer, ready));
            assert_eq!(manager.owes(peer, held_family), dual);
            receive(&mut manager, 300);
            let sent = send_all(&mut rx);
            let announced: Vec<_> = sent
                .iter()
                .flat_map(|update| update.bgpls_announce.iter())
                .collect();
            assert_eq!(announced.len(), 1, "new unheld work still streams");
            assert_eq!(announced[0].family.to_afi_safi(), ready);
            assert_eq!(announced[0].local_pref_attr(), Some(300));
            assert_eq!(manager.outbound_credit_rows(peer), 0);
            assert!(!manager.outbound_operation_live(peer));
            manager.resync_dirty_peers_bounded();
            assert!(
                send_all(&mut rx).is_empty(),
                "a retry must keep the held sibling's wire view frozen"
            );
            assert_eq!(
                manager.owes(peer, held_family),
                dual,
                "a retry must preserve the held sibling's debt until release"
            );
            let held_rows: Vec<_> = manager.adj_ribs_out[&peer]
                .iter_bgpls()
                .filter(|route| route.family.to_afi_safi() == held_family)
                .collect();
            assert_eq!(held_rows.len(), usize::from(dual));
            assert!(
                held_rows
                    .iter()
                    .all(|route| route.local_pref_attr() == Some(100))
            );
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)),
                session_id: 83,
                afi: held_family.0,
                safi: held_family.1,
            });
            for _ in 0..4 {
                manager.resync_dirty_peers_bounded();
                send_all(&mut rx);
                send_all(&mut source);
            }
            assert!(!manager.selection_deferred(held_family));
            assert!(manager.owing(peer).is_none());
            let rows: Vec<_> = manager.adj_ribs_out[&peer].iter_bgpls().collect();
            assert_eq!(rows.len(), negotiated.len());
            assert!(
                rows.iter()
                    .all(|route| route.local_pref_attr() == Some(300))
            );
            if dual {
                let held_credit = crate::OutboundCharge::new(&credit, 64);
                receive(&mut manager, 400);
                assert!(
                    families
                        .into_iter()
                        .all(|family| manager.owes(peer, family))
                );
                drop(held_credit);
                manager.resync_dirty_peers_bounded();
                let sent = send_all(&mut rx);
                let announced: Vec<_> = sent
                    .iter()
                    .flat_map(|update| update.bgpls_announce.iter())
                    .collect();
                assert_eq!(
                    announced.len(),
                    1,
                    "one whole family per bounded drain step"
                );
                assert_eq!(announced[0].local_pref_attr(), Some(400));
                assert!(!manager.owes(peer, announced[0].family.to_afi_safi()));
                assert!(manager.owing(peer).is_some(), "the sibling remains owed");
                manager.handle_update(RibUpdate::PeerDown {
                    peer: peer_v4(SOURCE),
                    session_id: 0,
                });
                drain_route_chunks(&mut manager);
                assert!(
                    send_all(&mut rx).is_empty(),
                    "a mixed whole/stream pass must not bypass existing debt"
                );
                assert!(
                    families
                        .into_iter()
                        .all(|family| manager.owes(peer, family))
                );
                let mut drained = HashSet::new();
                for _ in 0..2 {
                    manager.resync_dirty_peers_bounded();
                    let sent = send_all(&mut rx);
                    assert!(sent.iter().all(|update| update.bgpls_announce.is_empty()));
                    let withdrawn: Vec<_> = sent
                        .iter()
                        .flat_map(|update| update.bgpls_withdraw.iter())
                        .collect();
                    assert_eq!(
                        withdrawn.len(),
                        1,
                        "one whole family per bounded drain step"
                    );
                    assert!(drained.insert(withdrawn[0].family.to_afi_safi()));
                }
                assert_eq!(drained, families.into_iter().collect());
                assert!(manager.owing(peer).is_none());
                assert_eq!(manager.adj_ribs_out[&peer].bgpls_len(), 0);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FamilyReleaseCase {
    ForcedRereceive,
    OwedRereceive,
    ForcedDelete,
    ForcedWithoutHold,
}

/// Drain the writer without running the recovery tick, then release the real
/// GR waiter. Every envelope is retained so convergence cannot hide a gap.
fn release_family_and_collect(
    manager: &mut RibManager,
    peer: PeerId,
    family: (Afi, Safi),
    output: &mut mpsc::Receiver<OutboundRouteUpdate>,
    held: bool,
) -> Vec<OutboundRouteUpdate> {
    let queued = send_all(output);
    assert!(
        queued
            .iter()
            .all(|update| update.flowspec_announce.is_empty()
                && update.flowspec_withdraw.is_empty()
                && update.vpn_announce.is_empty()
                && update.vpn_withdraw.is_empty()
                && update.labeled_announce.is_empty()
                && update.labeled_withdraw.is_empty()
                && update.evpn_announce.is_empty()
                && update.evpn_withdraw.is_empty()
                && update.bgpls_announce.is_empty()
                && update.bgpls_withdraw.is_empty()
                && update.end_of_rib.is_empty())
    );
    manager.owe_eor(peer, family);
    if held {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)),
            session_id: 83,
            afi: family.0,
            safi: family.1,
        });
    } else {
        manager.settle_eor_now(peer);
    }
    assert!(!manager.selection_deferred(family));
    let mut sent = send_all(output);
    for _ in 0..8 {
        if !manager.resync_pending(peer) && manager.owing(peer).is_none() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        sent.extend(send_all(output));
    }
    assert!(!manager.resync_pending(peer));
    assert!(manager.owing(peer).is_none());
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(!manager.force_outbound_peers.contains(&peer));
    sent
}

fn refresh_full_receiver(manager: &mut RibManager, peer: PeerId) {
    assert!(manager.outbound_channel_full(peer));
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    response.try_recv().unwrap().unwrap();
    assert!(manager.force_outbound_peers.contains(&peer));
}

fn receive_discard_rule(manager: &mut RibManager, rule: &FlowSpecRoute, withdraw: bool) {
    manager.handle_update(discard_rule_received(rule, withdraw));
    drain_route_chunks(manager);
}

fn discard_rule_received(rule: &FlowSpecRoute, withdraw: bool) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: if withdraw { vec![] } else { vec![rule.clone()] },
        flowspec_withdrawn: if withdraw {
            vec![rule.selection_key()]
        } else {
            vec![]
        },
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// A received discard withdrawn behind a full writer is re-received under
/// the selection hold. The release must replace it without a discard gap.
#[expect(
    clippy::too_many_lines,
    reason = "one received-rule lifecycle records both setup invariants and every release envelope"
)]
fn check_flowspec_family_release(family: (Afi, Safi), case: FamilyReleaseCase) {
    let restored = case != FamilyReleaseCase::ForcedDelete;
    let held = case != FamilyReleaseCase::ForcedWithoutHold;
    let mut manager = deferral_manager(vec![family], 64);
    let _source = up(&mut manager, peer_v4(SOURCE), vec![family]);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 38, 2));
    let mut output = up_session(&mut manager, peer, 0, vec![family], 4);
    send_all(&mut output);
    let discard =
        ExtendedCommunity::from_flowspec_action(&rustbgpd_wire::FlowSpecAction::TrafficRateBytes {
            asn: 65000,
            rate: 0.0,
        });
    let mut rule = make_flowspec_route(SOURCE);
    if family.0 == Afi::Ipv6 {
        rule.afi = Afi::Ipv6;
        rule.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
            rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
                prefix: Ipv6Prefix::new("2001:db8:100::".parse().unwrap(), 64),
                offset: 0,
            }),
        )];
    }
    if family.1 == Safi::FlowSpecVpn {
        rule.rd = Some(RouteDistinguisher([0, 0, 0xfb, 0xf4, 0, 0, 0, 40]));
    }
    rule.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
        PathAttribute::ExtendedCommunities(vec![discard]),
    ]);
    let key = rule.selection_key();
    receive_discard_rule(&mut manager, &rule, false);
    let initial = send_all(&mut output);
    assert_eq!(
        initial
            .iter()
            .map(|update| update.flowspec_announce.len())
            .sum::<usize>(),
        1
    );
    assert!(manager.loc_rib.get_flowspec(&key).is_some());

    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    receive_discard_rule(&mut manager, &rule, true);
    assert!(manager.loc_rib.get_flowspec(&key).is_none());
    assert!(manager.adj_ribs_out[&peer].get_flowspec(&key).is_some());
    assert!(manager.owes_whole(peer, OwedFamily::of(family).unwrap()));
    let _waiter = held.then(|| {
        connect_families(
            &mut manager,
            Ipv4Addr::new(192, 0, 2, 83),
            vec![family],
            true,
        )
    });
    assert_eq!(manager.selection_deferred(family), held);
    if restored {
        receive_discard_rule(&mut manager, &rule, false);
    }
    assert_eq!(
        manager.loc_rib.get_flowspec(&key).is_none(),
        held || !restored
    );
    if case != FamilyReleaseCase::OwedRereceive {
        refresh_full_receiver(&mut manager, peer);
    }

    let sent = release_family_and_collect(&mut manager, peer, family, &mut output, held);
    if case == FamilyReleaseCase::ForcedRereceive {
        assert_eq!(
            sent.iter()
                .map(|update| update.flowspec_announce.len())
                .sum::<usize>(),
            1,
            "one released announcement, without a delta plus forced duplicate"
        );
    }
    if restored {
        assert!(
            sent.iter()
                .all(|update| !update.flowspec_withdraw.contains(&key)),
            "a restored discard must never be withdrawn at release; (announce, withdraw, EoR): {:?}",
            sent.iter()
                .map(|update| (
                    update.flowspec_announce.len(),
                    update.flowspec_withdraw.len(),
                    &update.end_of_rib
                ))
                .collect::<Vec<_>>()
        );
        let route = sent.iter().position(|update| {
            update.flowspec_announce.iter().any(|route| {
                route.selection_key() == key && route.extended_communities().contains(&discard)
            })
        });
        // The withdrawal never left (the writer was full and the family was
        // owed), so the peer still holds the rule: an owed drain announces
        // nothing for it, and a forced resync sends it again.
        assert_eq!(
            route.is_some(),
            case != FamilyReleaseCase::OwedRereceive,
            "{case:?}"
        );
        let marker = sent
            .iter()
            .position(|update| update.end_of_rib.contains(&family))
            .expect("the family marker is sent");
        assert!(
            route.is_none_or(|route| route <= marker),
            "the marker follows the restored discard"
        );
    } else {
        assert!(
            sent.iter()
                .all(|update| update.flowspec_announce.is_empty())
        );
        assert_eq!(
            sent.iter()
                .flat_map(|update| &update.flowspec_withdraw)
                .filter(|gone| **gone == key)
                .count(),
            1
        );
        let withdrawal = sent
            .iter()
            .position(|update| update.flowspec_withdraw.contains(&key))
            .unwrap();
        let marker = sent
            .iter()
            .position(|update| update.end_of_rib.contains(&family))
            .unwrap();
        assert!(
            withdrawal <= marker,
            "the deleted rule leaves before the marker"
        );
    }
    let mut wire: HashMap<_, _> = initial
        .iter()
        .flat_map(|update| update.flowspec_announce.iter())
        .map(|route| (route.selection_key(), route.extended_communities().to_vec()))
        .collect();
    for update in &sent {
        for withdrawn in &update.flowspec_withdraw {
            assert!(
                wire.remove(withdrawn).is_some(),
                "no withdrawal of an unadvertised rule"
            );
        }
        for route in &update.flowspec_announce {
            wire.insert(route.selection_key(), route.extended_communities().to_vec());
        }
    }
    assert_eq!(wire.len(), usize::from(restored), "{case:?}");
    assert_eq!(
        wire.get(&key)
            .is_some_and(|actions| actions.contains(&discard)),
        restored,
        "{case:?}"
    );
    assert_eq!(
        manager.adj_ribs_out[&peer].flowspec_len(),
        usize::from(restored)
    );
}

/// Both storage owners must agree on which row exists before release; the
/// outbound row remains old while its withdrawal is owed behind the writer.
fn typed_release_state(manager: &RibManager, peer: PeerId, family: (Afi, Safi)) -> (bool, bool) {
    match family.1 {
        Safi::MplsVpn => {
            let key = typed_vpn_route(family.0, 1).key();
            (
                manager.loc_rib.get_vpn(&key.nlri_key).is_some(),
                manager.adj_ribs_out[&peer].get_vpn(&key).is_some(),
            )
        }
        Safi::LabeledUnicast => {
            let key = typed_labeled_route(family.0, 1).key();
            (
                manager.loc_rib.get_labeled(&key.prefix).is_some(),
                manager.adj_ribs_out[&peer].get_labeled(&key).is_some(),
            )
        }
        Safi::Evpn => {
            let key = evpn_route(1, 0).key();
            (
                manager.loc_rib.get_evpn(&key).is_some(),
                manager.adj_ribs_out[&peer].get_evpn(&key).is_some(),
            )
        }
        _ => unreachable!("the release fixture uses the three typed non-unicast families"),
    }
}

/// VPN, labeled and private EVPN owe individual keys. Their release must
/// select the current candidate before a forced refresh consumes that debt.
#[expect(
    clippy::too_many_lines,
    reason = "one typed lifecycle checks setup invariants, exact wire state and terminal order"
)]
fn check_typed_family_release(family: (Afi, Safi), case: FamilyReleaseCase) {
    let restored = case != FamilyReleaseCase::ForcedDelete;
    let held = case != FamilyReleaseCase::ForcedWithoutHold;
    let mut manager = deferral_manager(vec![family], 64);
    let _source = up(&mut manager, peer_v4(SOURCE), vec![family]);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 39, 2));
    let mut output = up_session(&mut manager, peer, 0, vec![family], 4);
    send_all(&mut output);
    if family == EVPN {
        assert!(
            manager.evpn_grouped_member_of(peer).is_none(),
            "this fixture covers private EVPN"
        );
    }
    let mut wire = TypedWire::new();
    typed_received(&mut manager, family, &[(1, 0)], &[], 0);
    assert_eq!(apply_typed_wire(&mut wire, &send_all(&mut output)), (1, 0));

    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    typed_received(&mut manager, family, &[], &[(1, 0)], 0);
    assert_eq!(typed_release_state(&manager, peer, family), (false, true));
    assert_eq!(owed(&manager, peer, family), 1);
    let _waiter = held.then(|| {
        connect_families(
            &mut manager,
            Ipv4Addr::new(192, 0, 2, 83),
            vec![family],
            true,
        )
    });
    assert_eq!(manager.selection_deferred(family), held);
    if restored {
        typed_received(&mut manager, family, &[(1, 0)], &[], 10);
    }
    assert_eq!(
        typed_release_state(&manager, peer, family),
        (!held && restored, true)
    );
    if case != FamilyReleaseCase::OwedRereceive {
        refresh_full_receiver(&mut manager, peer);
    }

    let sent = release_family_and_collect(&mut manager, peer, family, &mut output, held);
    let trace: Vec<_> = sent
        .iter()
        .map(|update| {
            (
                update.vpn_announce.len()
                    + update.labeled_announce.len()
                    + update.evpn_announce.len(),
                update.vpn_withdraw.len()
                    + update.labeled_withdraw.len()
                    + update.evpn_withdraw.len(),
                &update.end_of_rib,
            )
        })
        .collect();
    let (announcements, withdrawals) = apply_typed_wire(&mut wire, &sent);
    if case == FamilyReleaseCase::ForcedRereceive {
        assert_eq!(
            announcements, 1,
            "one released announcement, without a delta plus forced duplicate"
        );
    }
    assert_eq!(
        withdrawals,
        usize::from(!restored),
        "{family:?} {case:?}: a restored route must never be withdrawn; (announce, withdraw, EoR): {trace:?}"
    );
    assert_eq!(wire.len(), usize::from(restored), "{family:?} {case:?}");
    assert_eq!(
        wire.contains_key(&(typed_key(family, 1), 0)),
        restored,
        "{family:?} {case:?}"
    );
    if restored {
        assert!(announcements > 0);
        assert!(
            sent.iter().any(|update| update
                .vpn_announce
                .iter()
                .map(VpnRibRoute::med_attr)
                .chain(
                    update
                        .labeled_announce
                        .iter()
                        .map(crate::route::LabeledRibRoute::med_attr)
                )
                .chain(update.evpn_announce.iter().map(EvpnRibRoute::med_attr))
                .any(|med| med == Some(10))),
            "the new attributes reached the receiver"
        );
    } else {
        assert_eq!(announcements, 0);
    }
    let route = trace
        .iter()
        .position(|(announced, withdrawn, _)| announced + withdrawn > 0)
        .expect("the route update is sent");
    let marker = sent
        .iter()
        .position(|update| update.end_of_rib.contains(&family))
        .expect("the family marker is sent");
    assert!(
        route <= marker,
        "{family:?} {case:?}: the marker follows the route update"
    );
    assert_eq!(
        sent.iter()
            .filter(|update| update.end_of_rib.contains(&family))
            .count(),
        1
    );
}

fn receive_bgpls_release_route(manager: &mut RibManager, route: &BgpLsRibRoute, withdraw: bool) {
    manager.handle_update(RibUpdate::BgpLsRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: if withdraw {
            vec![]
        } else {
            vec![route.clone()]
        },
        withdrawn: if withdraw { vec![route.key()] } else { vec![] },
    });
    drain_route_chunks(manager);
}

/// BGP-LS is whole-family debt, so its withdrawal-only release is also a
/// control for retiring that debt when the selected inventory is empty.
#[expect(
    clippy::too_many_lines,
    reason = "one whole-family lifecycle records setup, exact wire state, duplicate count and marker order"
)]
fn check_bgpls_family_release(family: (Afi, Safi), case: FamilyReleaseCase) {
    let restored = case != FamilyReleaseCase::ForcedDelete;
    let held = case != FamilyReleaseCase::ForcedWithoutHold;
    let mut manager = deferral_manager(vec![family], 64);
    let _source = up(&mut manager, peer_v4(SOURCE), vec![family]);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 40, 2));
    let mut output = up_session(&mut manager, peer, 0, vec![family], 4);
    send_all(&mut output);
    let mut route = make_bgpls_route(SOURCE, 1, 100);
    if family.1 == Safi::BgpLsVpn {
        route.family = BgpLsFamily::LinkStateVpn;
        route.nlri.route_distinguisher = Some([0, 0, 0, 0, 0, 0, 0, 1]);
    }
    let key = route.key();
    receive_bgpls_release_route(&mut manager, &route, false);
    let initial = send_all(&mut output);
    let mut wire: HashMap<_, _> = initial
        .iter()
        .flat_map(|update| update.bgpls_announce.iter())
        .map(|route| (route.key(), route.local_pref_attr()))
        .collect();
    assert_eq!(wire, HashMap::from([(key.clone(), Some(100))]));
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    receive_bgpls_release_route(&mut manager, &route, true);
    assert!(manager.loc_rib.get_bgpls(&key).is_none());
    assert!(manager.adj_ribs_out[&peer].get_bgpls(&key).is_some());
    assert!(manager.owes_whole(peer, OwedFamily::of(family).unwrap()));
    let _waiter = held.then(|| {
        connect_families(
            &mut manager,
            Ipv4Addr::new(192, 0, 2, 83),
            vec![family],
            true,
        )
    });
    assert_eq!(manager.selection_deferred(family), held);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(200),
    ]);
    if restored {
        receive_bgpls_release_route(&mut manager, &route, false);
    }
    assert_eq!(manager.loc_rib.get_bgpls(&key).is_none(), held || !restored);
    if case != FamilyReleaseCase::OwedRereceive {
        refresh_full_receiver(&mut manager, peer);
    }
    let sent = release_family_and_collect(&mut manager, peer, family, &mut output, held);
    let trace: Vec<_> = sent
        .iter()
        .map(|update| {
            (
                update.bgpls_announce.len(),
                update.bgpls_withdraw.len(),
                &update.end_of_rib,
            )
        })
        .collect();
    if case == FamilyReleaseCase::ForcedRereceive {
        assert_eq!(
            sent.iter()
                .map(|update| update.bgpls_announce.len())
                .sum::<usize>(),
            1,
            "one released announcement, without a delta plus forced duplicate"
        );
    }
    let mut withdrawals = 0;
    for update in &sent {
        for withdrawn in &update.bgpls_withdraw {
            assert!(
                wire.remove(withdrawn).is_some(),
                "no withdrawal of an unadvertised row"
            );
            withdrawals += 1;
        }
        for route in &update.bgpls_announce {
            wire.insert(route.key(), route.local_pref_attr());
        }
    }
    assert_eq!(
        withdrawals,
        usize::from(!restored),
        "{family:?} {case:?}: a restored row must never be withdrawn; (announce, withdraw, EoR): {trace:?}"
    );
    let expected = if restored {
        HashMap::from([(key, Some(200))])
    } else {
        HashMap::new()
    };
    assert_eq!(wire, expected);
    let route = trace
        .iter()
        .position(|(announced, withdrawn, _)| announced + withdrawn > 0)
        .expect("the row update is sent");
    let marker = sent
        .iter()
        .position(|update| update.end_of_rib.contains(&family))
        .expect("the family marker is sent");
    assert!(
        route <= marker,
        "{family:?} {case:?}: the marker follows the row update"
    );
    assert_eq!(
        sent.iter()
            .filter(|update| update.end_of_rib.contains(&family))
            .count(),
        1
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_flowspec_discard() {
    check_flowspec_family_release(
        (Afi::Ipv4, Safi::FlowSpec),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_ipv6_flowspec_discard() {
    check_flowspec_family_release(
        (Afi::Ipv6, Safi::FlowSpec),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_vpnv4_flowspec_discard() {
    check_flowspec_family_release(
        (Afi::Ipv4, Safi::FlowSpecVpn),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_vpnv6_flowspec_discard() {
    check_flowspec_family_release(
        (Afi::Ipv6, Safi::FlowSpecVpn),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_vpn_route() {
    check_typed_family_release(
        (Afi::Ipv4, Safi::MplsVpn),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_vpnv6_route() {
    check_typed_family_release(
        (Afi::Ipv6, Safi::MplsVpn),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_labeled_route() {
    check_typed_family_release(
        (Afi::Ipv4, Safi::LabeledUnicast),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_ipv6_labeled_route() {
    check_typed_family_release(
        (Afi::Ipv6, Safi::LabeledUnicast),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_private_evpn_route() {
    check_typed_family_release(EVPN, FamilyReleaseCase::ForcedRereceive);
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_bgpls_route() {
    check_bgpls_family_release(
        (Afi::BgpLs, Safi::BgpLs),
        FamilyReleaseCase::ForcedRereceive,
    );
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_bgpls_vpn_route() {
    check_bgpls_family_release(
        (Afi::BgpLs, Safi::BgpLsVpn),
        FamilyReleaseCase::ForcedRereceive,
    );
}

/// A reflected rule the receiver holds is withdrawn behind a full writer,
/// which leaves the family owed, and its iBGP source announces it again
/// from a session with another BGP identifier (`changed`) or the same one.
/// The session derives `ORIGINATOR_ID` from that identifier, so the drain
/// must announce the rule again when it changed, and only then. Red when
/// the drain compares the held rule by source peer and attributes alone:
/// the receiver keeps the obsolete `ORIGINATOR_ID`.
#[test]
fn an_owed_flowspec_drain_reannounces_a_rule_whose_source_identifier_changed() {
    let family = (Afi::Ipv4, Safi::FlowSpec);
    for changed in [true, false] {
        let mut manager = manager(64);
        let _source = up(&mut manager, peer_v4(SOURCE), vec![family]);
        let peer = peer_v4(Ipv4Addr::new(10, 0, 38, 2));
        let mut output = up_session(&mut manager, peer, 0, vec![family], 4);
        send_all(&mut output);
        let mut rule = make_flowspec_route(SOURCE);
        rule.origin_type = crate::RouteOrigin::Ibgp;
        rule.peer_router_id = Ipv4Addr::new(10, 0, 0, 1);
        rule.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(100),
        ]);
        let key = rule.selection_key();
        receive_discard_rule(&mut manager, &rule, false);
        let initial = send_all(&mut output);
        assert_eq!(
            initial
                .iter()
                .map(|update| update.flowspec_announce.len())
                .sum::<usize>(),
            1
        );

        let sender = manager.outbound_peers[&peer].clone();
        while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
        receive_discard_rule(&mut manager, &rule, true);
        assert!(manager.adj_ribs_out[&peer].get_flowspec(&key).is_some());
        assert!(manager.owes_whole(peer, OwedFamily::of(family).unwrap()));
        if changed {
            rule.peer_router_id = Ipv4Addr::new(10, 0, 0, 2);
        }
        receive_discard_rule(&mut manager, &rule, false);

        let mut sent = send_all(&mut output);
        for _ in 0..8 {
            manager.resync_dirty_peers_bounded();
            sent.extend(send_all(&mut output));
        }
        assert!(manager.owing(peer).is_none(), "changed {changed}");
        assert!(
            sent.iter()
                .all(|update| update.flowspec_withdraw.is_empty()),
            "changed {changed}: the rule is replaced, not withdrawn"
        );
        let announced: Vec<_> = sent
            .iter()
            .flat_map(|update| &update.flowspec_announce)
            .map(|route| (route.selection_key(), route.peer_router_id))
            .collect();
        assert_eq!(
            announced,
            if changed {
                vec![(key.clone(), Ipv4Addr::new(10, 0, 0, 2))]
            } else {
                vec![]
            },
            "changed {changed}"
        );
        assert_eq!(
            manager.adj_ribs_out[&peer]
                .get_flowspec(&key)
                .map(|held| held.peer_router_id),
            Some(rule.peer_router_id),
            "changed {changed}"
        );
    }
}

#[test]
fn family_release_controls_preserve_deletes_and_ordinary_recovery() {
    for case in [
        FamilyReleaseCase::OwedRereceive,
        FamilyReleaseCase::ForcedDelete,
        FamilyReleaseCase::ForcedWithoutHold,
    ] {
        for family in [
            (Afi::Ipv4, Safi::FlowSpec),
            (Afi::Ipv6, Safi::FlowSpec),
            (Afi::Ipv4, Safi::FlowSpecVpn),
            (Afi::Ipv6, Safi::FlowSpecVpn),
        ] {
            check_flowspec_family_release(family, case);
        }
        for family in [
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
            (Afi::Ipv6, Safi::LabeledUnicast),
            EVPN,
        ] {
            check_typed_family_release(family, case);
        }
        for family in [(Afi::BgpLs, Safi::BgpLs), (Afi::BgpLs, Safi::BgpLsVpn)] {
            check_bgpls_family_release(family, case);
        }
    }
}

/// A receiver can catch up for its runnable families while two families are
/// held. Releasing a typed family must wake it even when IPv4 keeps the
/// partial-caught-up state and the receiver owes no typed-family marker.
#[expect(
    clippy::too_many_lines,
    reason = "two independent gates and both recovery causes share one route-before-sibling-release transcript"
)]
fn check_mixed_family_release_wakes_caught_up_receiver(
    family: (Afi, Safi),
    forced: bool,
    staged: bool,
) {
    use crate::manager::selection_deferral::SelectionDeferralTransition;
    let families = vec![V4, family];
    let survivor = peer_v4(Ipv4Addr::new(192, 0, 2, 84));
    let mut manager = deferral_manager(families.clone(), 64);
    if staged {
        manager = manager.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)).into(),
                    families: families.clone(),
                },
                SelectionDeferralWaiterConfig {
                    peer: survivor.into(),
                    families: vec![family],
                },
            ],
        });
    }
    let _source = up(&mut manager, peer_v4(SOURCE), families.clone());
    let peer = peer_v4(Ipv4Addr::new(10, 0, 41, 2));
    let mut output = up(&mut manager, peer, families.clone());
    send_all(&mut output);
    assert!(
        !manager.eor.owes(peer, family),
        "the established receiver has no typed marker debt"
    );
    let _waiter = connect_families(&mut manager, Ipv4Addr::new(192, 0, 2, 83), families, true);
    assert!(manager.selection_deferred(V4));
    assert!(manager.selection_deferred(family));
    if staged {
        let metrics = manager.metrics.clone();
        assert_eq!(
            manager
                .selection_deferral
                .as_mut()
                .unwrap()
                .await_collision_failback_refresh(
                    survivor,
                    84,
                    false,
                    &HashSet::from([family]),
                    true,
                    &metrics
                ),
            Some(vec![])
        );
    }
    manager.owe_eor(peer, V4);
    if forced {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer,
            reply,
            done: None,
        });
        response.try_recv().unwrap().unwrap();
        assert!(manager.force_outbound_peers.contains(&peer));
    } else {
        manager.mark_outbound_dirty(peer);
        manager.resync_dirty_peers_bounded();
        assert!(manager.dirty_peers.contains(&peer));
        assert!(!manager.force_outbound_peers.contains(&peer));
    }
    assert!(
        manager.selection_partial_caught_up(peer),
        "the real resync caught up under the gates"
    );
    assert!(send_all(&mut output).is_empty());
    if family == EVPN {
        typed_received(&mut manager, family, &[(1, 0)], &[], 10);
    } else {
        let route = make_flowspec_route(SOURCE);
        receive_discard_rule(&mut manager, &route, false);
    }
    assert!(send_all(&mut output).is_empty(), "the typed row is held");
    assert!(manager.selection_partial_caught_up(peer));
    assert!(
        !manager.eor.owes(peer, family),
        "the wake must follow the family's release, not marker debt"
    );

    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)),
        session_id: 83,
        afi: family.0,
        safi: family.1,
    });
    assert!(!manager.selection_deferred(family));
    assert!(manager.selection_deferred(V4));
    assert_eq!(manager.selection_convergence_held(family), staged);
    let sent = send_all(&mut output);
    assert_eq!(
        sent.iter()
            .map(|update| update.evpn_announce.len() + update.flowspec_announce.len())
            .sum::<usize>(),
        1,
        "{family:?}, forced={forced}, staged={staged}: the typed row must leave at its own selection release"
    );
    assert!(
        sent.iter()
            .all(|update| update.evpn_withdraw.is_empty() && update.flowspec_withdraw.is_empty())
    );
    assert!(sent.iter().all(|update| !update.end_of_rib.contains(&V4)));
    assert!(
        manager.eor.owes(peer, V4),
        "the sibling marker remains held"
    );

    if staged {
        let metrics = manager.metrics.clone();
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert!(
            selection
                .begin_route_refresh(survivor, 84, family)
                .is_none()
        );
        let transition = selection
            .end_route_refresh(survivor, 84, family, &metrics)
            .unwrap();
        assert!(matches!(
            transition,
            SelectionDeferralTransition::Release {
                already_staged: true,
                ..
            }
        ));
        manager.apply_selection_deferral_transitions(
            [transition],
            "mixed-family collision refresh completes",
        );
        assert!(
            !manager.resync_pending(peer),
            "ending a staged hold must not re-arm an undriven resync"
        );
        let sent = send_all(&mut output);
        assert!(
            sent.iter().all(
                |update| update.evpn_announce.is_empty() && update.flowspec_announce.is_empty()
            ),
            "ending the staged hold must not repeat the typed table"
        );
        assert!(sent.iter().all(|update| !update.end_of_rib.contains(&V4)));
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)),
        session_id: 83,
        afi: V4.0,
        safi: V4.1,
    });
    assert!(!manager.selection_deferred(V4));
    let mut final_sent = send_all(&mut output);
    for _ in 0..4 {
        if !manager.eor.owes(peer, V4) {
            break;
        }
        manager.resync_dirty_peers_bounded();
        final_sent.extend(send_all(&mut output));
    }
    assert!(!manager.eor.owes(peer, V4));
    assert_eq!(
        final_sent
            .iter()
            .filter(|update| update.end_of_rib.contains(&V4))
            .count(),
        1
    );
}

#[test]
fn mixed_family_release_wakes_a_caught_up_forced_or_dirty_private_evpn_receiver() {
    for forced in [false, true] {
        for staged in [false, true] {
            check_mixed_family_release_wakes_caught_up_receiver(EVPN, forced, staged);
        }
    }
}

#[test]
fn mixed_family_release_wakes_a_caught_up_forced_or_dirty_flowspec_receiver() {
    for forced in [false, true] {
        for staged in [false, true] {
            check_mixed_family_release_wakes_caught_up_receiver(
                (Afi::Ipv4, Safi::FlowSpec),
                forced,
                staged,
            );
        }
    }
}

/// Grouped VPN recovery must retain the admitted OLD withdrawal proof
/// while staging the released group table. Its member has no private VPN
/// Adj-RIB-Out, so the exact wire view is the independent state witness.
fn check_grouped_vpn_forced_release(restored: bool) {
    let family = (Afi::Ipv4, Safi::MplsVpn);
    let mut manager = deferral_manager(vec![family], 64);
    manager.test_force_ungrouped = false;
    let _source = up(&mut manager, peer_v4(SOURCE), vec![family]);
    let peer = peer_v4(Ipv4Addr::new(10, 0, 42, 2));
    let mut output = up_session(&mut manager, peer, 0, vec![family], 4);
    send_all(&mut output);
    let group = manager
        .vpn_grouped_member_of(peer)
        .expect("the receiver uses the VPN group table");
    let mut wire = TypedWire::new();
    let route_key = typed_vpn_route(family.0, 1).key();
    typed_received(&mut manager, family, &[(1, 0)], &[], 0);
    assert_eq!(apply_typed_wire(&mut wire, &send_all(&mut output)), (1, 0));
    assert_eq!(manager.adj_ribs_out[&peer].vpn_len(), 0);
    assert_eq!(manager.group_ribs[&group].table.vpn_len(), 1);
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    typed_received(&mut manager, family, &[], &[(1, 0)], 0);
    assert!(manager.loc_rib.get_vpn(&route_key.nlri_key).is_none());
    assert!(manager.dirty_peers.contains(&peer));
    assert!(manager.pending_group_admitted.contains_key(&peer));
    let _waiter = connect_families(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 83),
        vec![family],
        true,
    );
    assert!(manager.selection_deferred(family));
    if restored {
        typed_received(&mut manager, family, &[(1, 0)], &[], 10);
    }
    assert!(manager.loc_rib.get_vpn(&route_key.nlri_key).is_none());
    refresh_full_receiver(&mut manager, peer);
    let sent = release_family_and_collect(&mut manager, peer, family, &mut output, true);
    let (announced, withdrawn) = apply_typed_wire(&mut wire, &sent);
    assert_eq!(
        withdrawn,
        usize::from(!restored),
        "a restored grouped VPN row must not be withdrawn"
    );
    assert_eq!(
        announced,
        usize::from(restored),
        "one release update, without a forced duplicate"
    );
    assert_eq!(wire.len(), usize::from(restored));
    assert_eq!(wire.contains_key(&(typed_key(family, 1), 0)), restored);
    let route = sent
        .iter()
        .position(|update| !update.vpn_announce.is_empty() || !update.vpn_withdraw.is_empty())
        .unwrap();
    let marker = sent
        .iter()
        .position(|update| update.end_of_rib.contains(&family))
        .unwrap();
    assert!(route <= marker);
    assert!(!manager.pending_group_admitted.contains_key(&peer));
}

#[test]
fn a_forced_family_release_keeps_a_rereceived_grouped_vpn_route() {
    check_grouped_vpn_forced_release(true);
}

#[test]
fn a_forced_family_release_withdraws_a_deleted_grouped_vpn_route() {
    check_grouped_vpn_forced_release(false);
}

#[test]
fn grouped_rtc_loss_wakes_parked_vpn_recovery() {
    check_parked_rtc_change(false);
}

#[test]
fn grouped_rtc_gain_wakes_parked_vpn_recovery() {
    check_parked_rtc_change(true);
}

fn check_parked_rtc_change(gain: bool) {
    use super::super::outbound_owing::OwedKey;
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let rtc = (Afi::Ipv4, Safi::RtConstrain);
    let mut manager = deferral_manager(vec![V4], 64);
    manager.test_force_ungrouped = false;
    let source = peer_v4(SOURCE);
    let address = Ipv4Addr::new(10, 0, 43, 2);
    let peer = peer_v4(address);
    let families = vec![V4, vpn, rtc];
    let _source = up(&mut manager, source, families.clone());
    let mut output = up_session(&mut manager, peer, 0, families, 16);
    assert!(manager.vpn_grouped_member_of(peer).is_some());
    let interest = make_rtc_rib_route(address, 100, 100);
    let change = |manager: &mut RibManager, peer, announced, withdrawn| {
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 0,
            announced,
            withdrawn,
        });
        drain_route_chunks(manager);
    };
    change(
        &mut manager,
        source,
        vec![
            make_rtc_rib_route(SOURCE, 100, 200),
            make_rtc_rib_route(SOURCE, 200, 200),
        ],
        vec![],
    );
    if !gain {
        change(&mut manager, peer, vec![interest.clone()], vec![]);
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 0,
        afi: rtc.0,
        safi: rtc.1,
    });
    send_all(&mut output);
    received(&mut manager, vec![route(0, 0)], vec![], vec![], vec![]);
    assert_eq!(rows(&send_all(&mut output)), 1);
    let first = make_vpn_rib_route_with_rts(SOURCE, 1, vec![rt(100)]);
    let other = make_vpn_rib_route_with_rts(SOURCE, 2, vec![rt(200)]);
    let target = (OwedKey::Vpn(first.key().nlri_key), 0);
    let control = (OwedKey::Vpn(other.key().nlri_key), 0);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: source,
        session_id: 0,
        announced: vec![first, other],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let mut wire = TypedWire::new();
    apply_typed_wire(&mut wire, &send_all(&mut output));
    assert_eq!(wire.contains_key(&target), !gain);
    assert!(!wire.contains_key(&control));
    let _waiter = connect_families(&mut manager, Ipv4Addr::new(192, 0, 2, 83), vec![V4], true);
    assert!(manager.selection_deferred(V4));
    let sender = manager.outbound_peers[&peer].clone();
    while sender.try_send(OutboundRouteUpdate::default()).is_ok() {}
    change(
        &mut manager,
        peer,
        vec![make_rtc_rib_route(address, 200, 100)],
        vec![],
    );
    assert!(manager.resync_pending(peer));
    apply_typed_wire(&mut wire, &send_all(&mut output));
    assert!(!wire.contains_key(&control));
    manager.resync_dirty_peers_bounded();
    apply_typed_wire(&mut wire, &send_all(&mut output));
    assert!(wire.contains_key(&control));
    assert_eq!(wire.contains_key(&target), !gain);
    assert!(manager.selection_partial_caught_up(peer));
    assert!(!manager.resync_pending(peer));
    let key = interest.key();
    assert_eq!(manager.loc_rib.get_rtc(&key).unwrap().peer, source);
    if gain {
        change(&mut manager, peer, vec![interest], vec![]);
    } else {
        change(&mut manager, peer, vec![], vec![key.clone()]);
    }
    assert_eq!(manager.loc_rib.get_rtc(&key).unwrap().peer, source);
    assert_eq!(
        manager.peer_rt_membership[&peer].matches_any(&[rt(100)]),
        gain
    );
    manager.resync_dirty_peers_bounded();
    let sent = send_all(&mut output);
    apply_typed_wire(&mut wire, &sent);
    assert_eq!(wire.contains_key(&target), gain);
    assert!(wire.contains_key(&control));
    assert!(manager.selection_deferred(V4));
    assert!(sent.iter().all(|update| !update.end_of_rib.contains(&V4)));
    assert!(manager.selection_partial_caught_up(peer));
}

/// A membership delta covers VPN output only. The pending forced resync
/// must also deliver released RTC rows while unicast remains held.
#[expect(
    clippy::too_many_lines,
    reason = "the membership publication and grouped wire proof require the complete two-gate lifecycle"
)]
fn check_rtc_release_membership_and_routes(add_interest: bool) {
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let rtc = (Afi::Ipv4, Safi::RtConstrain);
    let mut manager = deferral_manager(vec![V4, rtc], 64);
    manager.test_force_ungrouped = false;
    let _source = up(&mut manager, peer_v4(SOURCE), vec![vpn, rtc]);
    let address = Ipv4Addr::new(10, 0, 43, 2);
    let peer = peer_v4(address);
    let mut output = up(&mut manager, peer, vec![V4, vpn, rtc]);
    let group = manager
        .vpn_grouped_member_of(peer)
        .expect("RTC retains VPN group ownership");
    let interest = make_rtc_rib_route(address, 100, 100);
    if !add_interest {
        manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 0,
            announced: vec![interest.clone()],
            withdrawn: vec![],
        });
        drain_route_chunks(&mut manager);
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 0,
        afi: rtc.0,
        safi: rtc.1,
    });
    send_all(&mut output);
    let route = make_vpn_rib_route_with_rts(SOURCE, 1, vec![rt(100)]);
    let key = route.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![route],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let mut wire = TypedWire::new();
    assert_eq!(
        apply_typed_wire(&mut wire, &send_all(&mut output)),
        (usize::from(!add_interest), 0)
    );
    assert_eq!(manager.group_ribs[&group].table.vpn_len(), 1);
    assert_eq!(
        manager.peer_rt_membership[&peer].matches_any(&[rt(100)]),
        !add_interest
    );
    let _waiter = connect_families(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 83),
        vec![V4, rtc],
        true,
    );
    assert!(manager.selection_deferred(V4));
    assert!(manager.selection_deferred(rtc));
    assert!(!manager.selection_deferred(vpn));
    manager.owe_eor(peer, V4);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    response.try_recv().unwrap().unwrap();
    assert!(manager.force_outbound_peers.contains(&peer));
    assert!(
        !manager.dirty_peers.contains(&peer),
        "a force-only grouped receiver is the reachable case"
    );
    assert!(manager.selection_partial_caught_up(peer));
    apply_typed_wire(&mut wire, &send_all(&mut output));
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer,
        session_id: 0,
        announced: if add_interest {
            vec![interest.clone()]
        } else {
            vec![]
        },
        withdrawn: if add_interest {
            vec![]
        } else {
            vec![interest.key()]
        },
    });
    let sibling = make_rtc_rib_route(SOURCE, 200, 100);
    manager.handle_update(RibUpdate::RtcRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced: vec![sibling.clone()],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    assert!(
        send_all(&mut output).is_empty(),
        "RTC selection still holds the membership change and peer route"
    );
    assert_eq!(
        manager.peer_rt_membership[&peer].matches_any(&[rt(100)]),
        !add_interest
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)),
        session_id: 83,
        afi: rtc.0,
        safi: rtc.1,
    });
    assert!(!manager.selection_deferred(rtc));
    assert!(manager.selection_deferred(V4));
    assert_eq!(
        manager.peer_rt_membership[&peer].matches_any(&[rt(100)]),
        add_interest
    );
    let mut sent = send_all(&mut output);
    for _ in 0..8 {
        if !manager.resync_pending(peer) && manager.owing(peer).is_none() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        sent.extend(send_all(&mut output));
    }
    assert!(!manager.resync_pending(peer));
    assert_eq!(
        sent.iter()
            .flat_map(|update| &update.rtc_announce)
            .filter(|route| route.key() == sibling.key())
            .count(),
        1,
        "the VPN membership delta must not consume the forced replay of the released RTC route"
    );
    assert!(sent.iter().all(|update| update.rtc_withdraw.is_empty()));
    let counts = apply_typed_wire(&mut wire, &sent);
    assert_eq!(
        counts,
        (usize::from(add_interest), usize::from(!add_interest)),
        "the RTC delta and forced resync must share one VPN emission"
    );
    assert_eq!(wire.len(), usize::from(add_interest));
    assert_eq!(
        wire.contains_key(&(super::super::outbound_owing::OwedKey::Vpn(key.nlri_key), 0)),
        add_interest
    );
    assert!(sent.iter().all(|update| !update.end_of_rib.contains(&V4)));
    assert!(manager.eor.owes(peer, V4));
}

#[test]
fn rtc_selection_release_covers_routes_when_vpn_interest_is_added() {
    check_rtc_release_membership_and_routes(true);
}

#[test]
fn rtc_selection_release_covers_routes_when_vpn_interest_is_removed() {
    check_rtc_release_membership_and_routes(false);
}
