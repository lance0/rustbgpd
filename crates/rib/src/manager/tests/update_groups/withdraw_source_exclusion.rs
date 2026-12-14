//! A member that withdraws its own routes in a grouped pass rides the shared
//! emission minus those rows instead of walking every delta of the pass.
//! Every scenario checks the wire: each member's withdrawals are exactly the
//! withdrawn keys it held, never one of its own and never one it lacks.

use super::*;
use crate::adj_rib_in::AdjRibIn;
use crate::manager::slice_timing::checkpoint_count;
use crate::manager::source_departure::take_receiver_rows;
use std::collections::HashMap;

const RS_ASN: u32 = 64_512;
const MEMBER_ASN: u32 = 65_000;
/// Per-member constant of the work bound, independent of the pass size.
const K: usize = 8;

struct Member {
    peer: PeerId,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    /// Unicast keys the member holds, with the source of the held route.
    wire: HashMap<(Prefix, u32), PeerId>,
    vpn_wire: HashSet<crate::route::VpnRibRouteKey>,
}

#[derive(Clone, Copy)]
struct Shape {
    rs_control: bool,
    per_client_best: bool,
    families: &'static [(Afi, Safi)],
    capacity: usize,
}

const RS: Shape = Shape {
    rs_control: true,
    per_client_best: false,
    families: &[(Afi::Ipv4, Safi::Unicast)],
    capacity: 64,
};

fn member_peer(index: usize) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 77, 0, u8::try_from(index + 1).unwrap()))
}

fn register(manager: &mut RibManager, index: usize, shape: Shape) -> Member {
    let peer = member_peer(index);
    if shape.rs_control {
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 0,
            rs_control_asn: Some(RS_ASN),
        });
    }
    let (outbound_tx, mut rx) = mpsc::channel(shape.capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: MEMBER_ASN,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: shape.families.to_vec(),
        is_ebgp: false,
        route_reflector_client: true,
        orr_vantage: None,
        per_client_best: shape.per_client_best,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        add_path_send_max: 0,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    let eor = rx.try_recv().map(delivered).unwrap();
    assert_eq!(eor.end_of_rib, shape.families);
    Member {
        peer,
        rx,
        wire: HashMap::new(),
        vpn_wire: HashSet::new(),
    }
}

fn empty_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn register_all(manager: &mut RibManager, shapes: &[Shape]) -> Vec<Member> {
    let members: Vec<_> = shapes
        .iter()
        .enumerate()
        .map(|(index, &shape)| register(manager, index, shape))
        .collect();
    let group = manager.grouped_member_of(members[0].peer);
    assert!(group.is_some());
    for member in &members {
        assert_eq!(manager.grouped_member_of(member.peer), group);
    }
    members
}

fn fixture(shapes: &[Shape]) -> (RibManager, Vec<Member>) {
    let mut manager = empty_manager();
    let members = register_all(&mut manager, shapes);
    (manager, members)
}

fn v4_prefix(index: usize) -> Prefix {
    let index = u32::try_from(index).unwrap();
    Prefix::V4(Ipv4Prefix::new(
        Ipv4Addr::from(0xC600_0000 | (index << 8)),
        24,
    ))
}

fn v4_route(index: usize, source: PeerId) -> Route {
    let IpAddr::V4(next_hop) = source.addr() else {
        unreachable!()
    };
    let Prefix::V4(prefix) = v4_prefix(index) else {
        unreachable!()
    };
    make_route(prefix, next_hop)
}

fn v6_route(index: usize, source: PeerId) -> Route {
    let index = u16::try_from(index).unwrap();
    let mut route = make_v6_route(
        Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, index, 0, 0, 0, 0, 0), 48),
        Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1),
    );
    crate::test_support::set_peer(&mut route, source);
    route
}

fn with_communities(mut route: Route, communities: Vec<u32>) -> Route {
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(communities));
    });
    route
}

/// Install routes in their sources' Adj-RIB-In and withdraw `(source,
/// prefix)` pairs, then distribute all of it in one pass. Returns the
/// pass's checkpoints and per-member matrix rows.
fn pass(
    manager: &mut RibManager,
    install: Vec<Route>,
    withdraw: &[(PeerId, Prefix)],
) -> (usize, usize) {
    let mut affected = HashSet::new();
    for route in install {
        affected.insert(route.prefix);
        manager.register_unicast_announcer(route.peer, route.prefix);
        manager
            .ribs
            .entry(route.peer)
            .or_insert_with(|| AdjRibIn::new(route.peer))
            .insert(route);
    }
    for (source, prefix) in withdraw {
        affected.insert(*prefix);
        manager.ribs.get_mut(source).unwrap().withdraw(prefix, 0);
    }
    let changed = manager.recompute_best(&affected);
    take_receiver_rows();
    let before = checkpoint_count();
    manager.distribute_changes(&changed, &affected);
    (checkpoint_count() - before, take_receiver_rows())
}

/// One member's envelopes since the last fold, applied to its wire.
struct Folded {
    envelopes: usize,
    withdrawn: Vec<(Prefix, u32)>,
    shared: Vec<Arc<Vec<(Prefix, u32)>>>,
}

/// Fold the member's queued envelopes into its wire. Panics on an
/// own-sourced announcement, an own-key withdrawal or a withdrawal of a key
/// the member does not hold.
fn fold(member: &mut Member, own: &HashSet<Prefix>) -> Folded {
    let mut folded = Folded {
        envelopes: 0,
        withdrawn: Vec::new(),
        shared: Vec::new(),
    };
    while let Ok(update) = member.rx.try_recv().map(delivered) {
        folded.envelopes += 1;
        if let Some(shared) = update.shared_withdraw.as_shared() {
            folded.shared.push(Arc::clone(shared));
        }
        for key in update.unicast_withdrawals() {
            assert!(
                !own.contains(&key.0),
                "{} received a withdrawal of its own key {key:?}",
                member.peer
            );
            assert!(
                member.wire.remove(key).is_some(),
                "{} received a withdrawal of {key:?}, which it does not hold",
                member.peer
            );
            folded.withdrawn.push(*key);
        }
        for route in update.announce.iter() {
            if update.announce_source_exclusion == Some(route.peer) {
                continue;
            }
            assert_ne!(route.peer, member.peer, "own route announced");
            member
                .wire
                .insert((route.prefix, route.path_id), route.peer);
        }
        for key in &update.vpn_withdraw {
            assert!(
                member.vpn_wire.remove(key),
                "{} received a VPN withdrawal it does not hold",
                member.peer
            );
        }
        for route in update.vpn_announce.iter() {
            assert_ne!(route.peer, member.peer, "own VPN route announced");
            member.vpn_wire.insert(route.key());
        }
    }
    folded
}

fn fold_all(members: &mut [Member], sourced: &HashMap<PeerId, HashSet<Prefix>>) -> Vec<Folded> {
    let none = HashSet::new();
    members
        .iter_mut()
        .map(|member| {
            let own = sourced.get(&member.peer).unwrap_or(&none);
            fold(member, own)
        })
        .collect()
}

/// After a withdraw pass, no member holds any withdrawn key.
fn assert_converged(members: &[Member], withdrawn: &[(PeerId, Prefix)]) {
    for member in members {
        for (_, prefix) in withdrawn {
            assert!(
                !member.wire.contains_key(&(*prefix, 0)),
                "{} still holds withdrawn {prefix:?}",
                member.peer
            );
        }
    }
}

/// `prefixes` routes, split evenly over the first `sources` members.
fn split_routes(prefixes: usize, sources: usize) -> Vec<Route> {
    (0..prefixes)
        .map(|index| v4_route(index, member_peer(index % sources)))
        .collect()
}

fn sourced(routes: &[Route]) -> HashMap<PeerId, HashSet<Prefix>> {
    let mut sourced: HashMap<PeerId, HashSet<Prefix>> = HashMap::new();
    for route in routes {
        sourced.entry(route.peer).or_default().insert(route.prefix);
    }
    sourced
}

fn withdrawals(routes: &[Route]) -> Vec<(PeerId, Prefix)> {
    routes
        .iter()
        .map(|route| (route.peer, route.prefix))
        .collect()
}

/// M = 20 rs-control members; the first `sources` of them source `prefixes`
/// routes, then withdraw all of them in one pass. Returns the withdraw
/// pass's checkpoints and matrix rows.
fn rs_group_withdraw(sources: usize, prefixes: usize) -> (usize, usize) {
    let (mut manager, mut members) = fixture(&[RS; 20]);
    let routes = split_routes(prefixes, sources);
    let by_source = sourced(&routes);
    pass(&mut manager, routes.clone(), &[]);
    fold_all(&mut members, &by_source);
    let withdrawn = withdrawals(&routes);
    let work = pass(&mut manager, Vec::new(), &withdrawn);
    let folded = fold_all(&mut members, &by_source);
    assert_converged(&members, &withdrawn);
    let mut shared = Vec::new();
    for (index, (member, folded)) in members.iter().zip(&folded).enumerate() {
        assert_eq!(folded.envelopes, 1, "{}", member.peer);
        if index < sources {
            // The source's rows are its own copy, D - own of them.
            assert!(folded.shared.is_empty(), "{}", member.peer);
            assert_eq!(
                folded.withdrawn.len(),
                prefixes - by_source[&member.peer].len(),
                "{} must receive every withdrawal but its own",
                member.peer
            );
        } else {
            assert_eq!(folded.withdrawn.len(), prefixes);
            assert_eq!(folded.shared.len(), 1, "a non-source shares the rows");
            shared.push(Arc::clone(&folded.shared[0]));
        }
    }
    assert!(shared.iter().all(|rows| Arc::ptr_eq(rows, &shared[0])));
    work
}

/// A same-source replacement changes every other member's attributes but
/// leaves the source's slot empty. Check the actual channels, not the final
/// table: a missing replacement would leave the same set of keys installed.
#[test]
fn same_source_replacements_share_the_emission() {
    const TAG: u32 = 0xfcaa_0001;
    let matrix_rows = [8, 32].map(|sources| {
        let (mut manager, mut members) = fixture(&[RS; 32]);
        let routes = split_routes(1_024, sources);
        let by_source = sourced(&routes);
        pass(&mut manager, routes.clone(), &[]);
        fold_all(&mut members, &by_source);
        let replacements = routes
            .into_iter()
            .map(|route| with_communities(route, vec![TAG]))
            .collect();
        let (_, rows) = pass(&mut manager, replacements, &[]);
        for member in &mut members {
            let owed = &mut member.wire;
            let own = by_source.get(&member.peer).map_or(0, HashSet::len);
            assert_eq!(owed.len(), 1_024 - own);
            while let Ok(update) = member.rx.try_recv().map(delivered) {
                assert!(update.unicast_withdrawals().next().is_none());
                for route in update.announce.iter() {
                    if update.announce_source_exclusion == Some(route.peer) {
                        continue;
                    }
                    assert_eq!(
                        owed.remove(&(route.prefix, route.path_id)),
                        Some(route.peer)
                    );
                    assert!(route.communities().contains(&TAG));
                }
            }
            assert!(owed.is_empty(), "missing replacements for {}", member.peer);
        }
        rows
    });
    assert_eq!(matrix_rows, [0, 0], "matrix rows at 8 and 32 sources");
}

/// The regression: with D deltas in a pass, each withdrawing source used to
/// walk all D of them, build the full prior and dedupe every withdraw row
/// through a hashed set, all per row. Those are gone: the checkpointed work
/// is one step per own row. What remains per source is one ordered bulk copy
/// of the other sources' D - own withdrawals, which `rs_group_withdraw`
/// pins on the source's envelope.
#[test]
fn withdrawing_sources_keep_the_shared_emission() {
    for prefixes in [1_024, 4_096] {
        let (two, two_rows) = rs_group_withdraw(2, prefixes);
        let (sixteen, sixteen_rows) = rs_group_withdraw(16, prefixes);
        assert_eq!(two_rows, 0, "D = {prefixes}, N = 2");
        assert_eq!(sixteen_rows, 0, "D = {prefixes}, N = 16");
        let growth = sixteen.saturating_sub(two);
        assert!(
            growth <= 14 * K,
            "D = {prefixes}: checkpoints grew by {growth} from 2 to 16 sources \
             ({two} -> {sixteen}), more than 14 x {K}"
        );
    }
}

/// A pass that only withdraws the member's own routes and announces new
/// ones of its own leaves it nothing to receive, so it gets no envelope at
/// all: an envelope that transport would encode as nothing still changes
/// marker ordering.
#[test]
fn an_all_own_withdraw_pass_sends_the_source_no_envelope() {
    let (mut manager, mut members) = fixture(&[RS; 4]);
    let routes = split_routes(8, 1);
    pass(&mut manager, routes.clone(), &[]);
    fold_all(&mut members, &sourced(&routes));
    let fresh: Vec<_> = (50..52)
        .map(|index| v4_route(index, member_peer(0)))
        .collect();
    let mut all = routes.clone();
    all.extend(fresh.iter().cloned());
    // With nothing left to share, the source takes the per-member walk,
    // which emits nothing for its own rows.
    pass(&mut manager, fresh, &withdrawals(&routes));
    let folded = fold_all(&mut members, &sourced(&all));
    assert_eq!(folded[0].envelopes, 0, "an all-own pass is a no-op");
    for other in &folded[1..] {
        assert_eq!(other.envelopes, 1);
        assert_eq!(other.withdrawn.len(), 8);
        assert!(Arc::ptr_eq(&other.shared[0], &folded[1].shared[0]));
    }
}

/// IPv4 and IPv6 withdrawals from several sources in one pass share one
/// withdraw vector; each source still loses only its own rows.
#[test]
fn dual_stack_withdraw_sources_stay_exact() {
    let shape = Shape {
        families: &[(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        ..RS
    };
    let (mut manager, mut members) = fixture(&[shape; 6]);
    let mut routes = split_routes(12, 3);
    routes.extend((0..12).map(|index| v6_route(index, member_peer(index % 3))));
    let by_source = sourced(&routes);
    pass(&mut manager, routes.clone(), &[]);
    fold_all(&mut members, &by_source);
    let withdrawn = withdrawals(&routes);
    let (_, rows) = pass(&mut manager, Vec::new(), &withdrawn);
    assert_eq!(rows, 0);
    let folded = fold_all(&mut members, &by_source);
    assert_converged(&members, &withdrawn);
    for (index, folded) in folded.iter().enumerate() {
        let expected = if index < 3 { 24 - 8 } else { 24 };
        assert_eq!(folded.withdrawn.len(), expected, "member {index}");
        assert!(
            folded
                .withdrawn
                .iter()
                .any(|(prefix, _)| matches!(prefix, Prefix::V6(_)))
        );
    }
}

/// Members that also carry VPN (IPv4) state: the unicast withdraw pass stays
/// exact and leaves VPN alone, and the sources' later VPN withdrawals stay
/// exact. A clean unicast pass carries no VPN rows (VPN changes take their
/// own pass), so the two families never meet in one clean envelope.
#[test]
fn vpn_members_withdraw_unicast_sources_exactly() {
    use super::super::update_groups_oracle::{vpn_nlri, vpn_route};
    let shape = Shape {
        families: &[(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        ..RS
    };
    let (mut manager, mut members) = fixture(&[shape; 5]);
    assert!(manager.vpn_grouped_member_of(members[0].peer).is_some());
    let routes = split_routes(10, 2);
    let by_source = sourced(&routes);
    pass(&mut manager, routes.clone(), &[]);
    let mut vpn_keys = Vec::new();
    for source in 0..2 {
        let IpAddr::V4(addr) = member_peer(source).addr() else {
            unreachable!()
        };
        let announced: Vec<_> = (0..3)
            .map(|n| {
                let n = u8::try_from(source * 3 + n).unwrap();
                let mut route = vpn_route(vpn_nlri(n, 100), addr, 100, vec![]);
                route.origin_type = crate::RouteOrigin::Ebgp;
                route
            })
            .collect();
        vpn_keys.push((
            member_peer(source),
            announced.iter().map(VpnRibRoute::key).collect::<Vec<_>>(),
        ));
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: member_peer(source),
            session_id: 0,
            announced,
            withdrawn: vec![],
        });
        while manager.process_next_route_chunk() {}
    }
    fold_all(&mut members, &by_source);
    for (index, member) in members.iter().enumerate() {
        assert_eq!(member.vpn_wire.len(), if index < 2 { 3 } else { 6 });
    }
    let withdrawn = withdrawals(&routes);
    let (_, rows) = pass(&mut manager, Vec::new(), &withdrawn);
    assert_eq!(rows, 0);
    let folded = fold_all(&mut members, &by_source);
    assert_converged(&members, &withdrawn);
    for (index, (member, folded)) in members.iter().zip(&folded).enumerate() {
        assert_eq!(folded.withdrawn.len(), if index < 2 { 5 } else { 10 });
        assert_eq!(member.vpn_wire.len(), if index < 2 { 3 } else { 6 });
    }
    for (source, keys) in vpn_keys {
        manager.handle_update(RibUpdate::VpnRoutesReceived {
            peer: source,
            session_id: 0,
            announced: vec![],
            withdrawn: keys,
        });
        while manager.process_next_route_chunk() {}
    }
    fold_all(&mut members, &by_source);
    assert!(members.iter().all(|member| member.vpn_wire.is_empty()));
}

/// rs-control and plain members in one group. An untagged withdraw pass
/// keeps every source shared. A pass that also announces a control-tagged
/// route sends the rs-control members through the per-member walk, while
/// plain sources stay shared. A withdrawn route that was suppressed toward
/// the rs-control members is never withdrawn from them.
#[test]
fn mixed_rs_and_plain_sources_stay_exact_in_tagged_passes() {
    let plain = Shape {
        rs_control: false,
        ..RS
    };
    let shapes = [RS, plain, RS, plain, RS, plain];
    let rs_members = 3;
    let external = peer_v4(Ipv4Addr::new(192, 0, 2, 99));
    for tagged_announce in [false, true] {
        let (mut manager, mut members) = fixture(&shapes);
        register_test_peer(&mut manager, external, 0);
        // Sources 0 (rs) and 1 (plain) withdraw; the external route is
        // tagged 0:65000, suppressed toward every rs-control member.
        let mut routes = split_routes(8, 2);
        let suppressed = with_communities(v4_route(100, external), vec![MEMBER_ASN]);
        routes.push(suppressed.clone());
        let by_source = sourced(&routes);
        pass(&mut manager, routes.clone(), &[]);
        fold_all(&mut members, &by_source);
        for (member, shape) in members.iter().zip(shapes) {
            assert_eq!(
                member.wire.contains_key(&(suppressed.prefix, 0)),
                !shape.rs_control
            );
        }
        let withdrawn = withdrawals(&routes);
        // 0:65001 names no member: the route reaches everyone, tagged.
        let install = if tagged_announce {
            vec![with_communities(v4_route(101, external), vec![0xFDE9])]
        } else {
            Vec::new()
        };
        let (_, rows) = pass(&mut manager, install, &withdrawn);
        let deltas = withdrawn.len() + usize::from(tagged_announce);
        assert_eq!(
            rows,
            if tagged_announce {
                rs_members * deltas
            } else {
                0
            },
            "tagged = {tagged_announce}"
        );
        let folded = fold_all(&mut members, &by_source);
        assert_converged(&members, &withdrawn);
        for (index, (folded, shape)) in folded.iter().zip(shapes).enumerate() {
            let held = 8 + usize::from(!shape.rs_control);
            let own = if index < 2 { 4 } else { 0 };
            assert_eq!(folded.withdrawn.len(), held - own, "member {index}");
        }
    }
}

/// Per-client best: a source whose wire holds a lane substitution walks
/// the matrix and withdraws the substitution; a source with no lane
/// rides the shared emission minus its own rows.
#[test]
fn per_client_best_sources_withdraw_lane_substitutions_exactly() {
    let shape = Shape {
        per_client_best: true,
        rs_control: false,
        ..RS
    };
    let (mut manager, mut members) = fixture(&[shape; 4]);
    let external = peer_v4(Ipv4Addr::new(192, 0, 2, 98));
    register_test_peer(&mut manager, external, 0);
    let (IpAddr::V4(lane_source), IpAddr::V4(runner_up)) = (member_peer(0).addr(), external.addr())
    else {
        unreachable!()
    };
    // Member 0's route wins the lane prefix over the external runner-up, so
    // member 0 holds the external route as its substitution. Member 1
    // sources two prefixes alone.
    let lane_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24);
    let routes = vec![
        make_route_with_lp(lane_prefix, lane_source, 300),
        make_route_with_lp(lane_prefix, runner_up, 200),
        v4_route(0, member_peer(1)),
        v4_route(1, member_peer(1)),
    ];
    let mut by_source = sourced(&routes);
    by_source.remove(&external);
    pass(&mut manager, routes.clone(), &[]);
    fold_all(&mut members, &by_source);
    let lane_key = (Prefix::V4(lane_prefix), 0);
    assert_eq!(members[0].wire.get(&lane_key), Some(&external));
    // Member 0's wire holds the external substitution at its own winner's
    // key, which it must lose like any other held key.
    by_source.get_mut(&member_peer(0)).unwrap().clear();
    let withdrawn = withdrawals(&routes);
    let (_, rows) = pass(&mut manager, Vec::new(), &withdrawn);
    assert_eq!(
        rows, 4,
        "only the lane holder walks: three deltas and one lane retire"
    );
    let folded = fold_all(&mut members, &by_source);
    assert_converged(&members, &withdrawn);
    let sorted = |rows: &[(Prefix, u32)]| {
        let mut rows = rows.to_vec();
        rows.sort();
        rows
    };
    let mut all = vec![lane_key, (v4_prefix(0), 0), (v4_prefix(1), 0)];
    all.sort();
    assert_eq!(sorted(&folded[0].withdrawn), all);
    assert_eq!(folded[1].withdrawn, vec![lane_key]);
    for other in &folded[2..] {
        assert_eq!(sorted(&other.withdrawn), all);
    }
}

/// An outbound prefix limit blocked some of another source's routes toward
/// the withdrawing source; its withdrawals cover exactly what it admitted.
#[test]
fn prefix_limited_withdraw_source_stays_exact() {
    let (mut manager, mut members) = fixture(&[RS; 4]);
    manager
        .outbound_prefix_limits
        .entry(member_peer(0))
        .or_default()
        .family_mut(Afi::Ipv4)
        .unwrap()
        .limit = std::num::NonZeroU32::new(3);
    let routes = split_routes(12, 2);
    let by_source = sourced(&routes);
    pass(&mut manager, routes.clone(), &[]);
    fold_all(&mut members, &by_source);
    assert_eq!(members[0].wire.len(), 3, "the limit admitted three routes");
    let withdrawn = withdrawals(&routes);
    pass(&mut manager, Vec::new(), &withdrawn);
    let folded = fold_all(&mut members, &by_source);
    assert_converged(&members, &withdrawn);
    assert_eq!(folded[0].withdrawn.len(), 3);
    assert_eq!(folded[1].withdrawn.len(), 6);
}

/// The wire exactness scenario: rs-control member S (member 0) withdraws
/// some of its own routes in one pass with two other member sources and an
/// external source. With `suppressed`, the pass also withdraws an external
/// route tagged 0:65000, which S, an rs-control member, never held; that
/// tagged prior takes S off the precheck and onto the admitted-prior filter.
struct WireScenario {
    /// S's held unicast keys before the withdraw pass.
    before: HashSet<(Prefix, u32)>,
    /// Keys the pass withdrew, from every source.
    withdrawn: HashSet<(Prefix, u32)>,
    /// S's unicast withdrawals from the pass and any resync, in order.
    received: Vec<(Prefix, u32)>,
    /// S's held unicast keys once the pass, and any resync, completed.
    after: HashMap<(Prefix, u32), PeerId>,
    matrix_rows: usize,
}

fn wire_scenario(suppressed: bool, jammed: bool) -> WireScenario {
    let source = Shape {
        capacity: if jammed { 1 } else { 64 },
        ..RS
    };
    let (mut manager, mut members) = fixture(&[source, RS, RS, RS, RS, RS]);
    let external = peer_v4(Ipv4Addr::new(192, 0, 2, 97));
    register_test_peer(&mut manager, external, 0);
    let s = member_peer(0);
    // S sources 0..6, X 6..12, Y 12..16, the external source 16..18 (and the
    // suppressed route 18).
    let mut routes: Vec<_> = (0..6).map(|index| v4_route(index, s)).collect();
    routes.extend((6..12).map(|index| v4_route(index, member_peer(1))));
    routes.extend((12..16).map(|index| v4_route(index, member_peer(2))));
    routes.extend((16..18).map(|index| v4_route(index, external)));
    if suppressed {
        routes.push(with_communities(v4_route(18, external), vec![MEMBER_ASN]));
    }
    let by_source = sourced(&routes);
    // A jammed S keeps this envelope queued, so its channel is full.
    pass(&mut manager, routes.clone(), &[]);
    if jammed {
        fold_all(&mut members[1..], &by_source);
    } else {
        fold_all(&mut members, &by_source);
    }
    // S withdraws 0..3 and keeps 3..6, X withdraws all, Y withdraws 12..14,
    // the external source withdraws 16 and the suppressed 18.
    let withdrawn: Vec<_> = routes
        .iter()
        .enumerate()
        .filter(|(index, _)| matches!(index, 0..3 | 6..14 | 16 | 18))
        .map(|(_, route)| (route.peer, route.prefix))
        .collect();
    let (_, matrix_rows) = pass(&mut manager, Vec::new(), &withdrawn);
    let own = by_source[&s].clone();
    let mut received = Vec::new();
    let before;
    if jammed {
        assert!(
            manager.dirty_peers.contains(&s),
            "the full writer refused S"
        );
        let seed = fold(&mut members[0], &own);
        assert_eq!(seed.envelopes, 1);
        assert_eq!(seed.withdrawn, []);
        before = members[0].wire.keys().copied().collect();
        let mut rounds = 0;
        while manager.dirty_peers.contains(&s) {
            rounds += 1;
            assert!(rounds <= 8, "the resync must complete");
            manager.distribute_resync_request();
            received.extend(fold(&mut members[0], &own).withdrawn);
        }
    } else {
        before = members[0].wire.keys().copied().collect();
        received = fold(&mut members[0], &own).withdrawn;
    }
    fold_all(&mut members[1..], &by_source);
    WireScenario {
        before,
        withdrawn: withdrawn.iter().map(|(_, prefix)| (*prefix, 0)).collect(),
        received,
        after: members[0].wire.clone(),
        matrix_rows,
    }
}

/// Test A: at S's outbound channel, one pass's withdrawals are exactly the
/// withdrawn keys S held before it: none of its own, none it never held
/// (the suppressed route), and every one it is owed, once.
#[test]
fn withdraw_source_receives_exactly_its_owed_withdrawals() {
    for suppressed in [false, true] {
        let run = wire_scenario(suppressed, false);
        assert_eq!(run.matrix_rows, 0, "suppressed = {suppressed}");
        let owed: HashSet<_> = run.before.intersection(&run.withdrawn).copied().collect();
        let received: HashSet<_> = run.received.iter().copied().collect();
        assert_eq!(
            received.len(),
            run.received.len(),
            "no duplicate withdrawal"
        );
        assert_eq!(received, owed, "suppressed = {suppressed}");
        // Owed: X 6..12, Y 12..14 and the external 16; never S's 0..3 or the
        // suppressed 18.
        assert_eq!(owed.len(), 9);
        assert!(!run.before.contains(&(v4_prefix(18), 0)));
    }
}

/// Test B: the same pass with S's writer full. The resync completes, and S
/// ends on the wire exactly where the unjammed run leaves it, without ever
/// receiving one of its own keys or one it never held.
#[test]
fn withdraw_source_with_a_full_writer_recovers_to_the_same_wire() {
    for suppressed in [false, true] {
        let clean = wire_scenario(suppressed, false);
        let jammed = wire_scenario(suppressed, true);
        assert_eq!(jammed.before, clean.before, "suppressed = {suppressed}");
        assert_eq!(jammed.after, clean.after, "suppressed = {suppressed}");
        let owed: HashSet<_> = jammed
            .before
            .intersection(&jammed.withdrawn)
            .copied()
            .collect();
        let received: HashSet<_> = jammed.received.iter().copied().collect();
        assert_eq!(received, owed, "suppressed = {suppressed}");
        assert!(
            jammed
                .after
                .keys()
                .all(|key| !jammed.withdrawn.contains(key)),
            "everything withdrawn is gone"
        );
    }
}

/// Per-client best with rs-control on, in an untagged pass. A source with no
/// lane rides the shared emission minus its own rows instead of the
/// per-member rs-control walk; a source holding a lane substitution stays
/// per member through its lane retire's `emit_target`. Either way each
/// source's channel receives exactly the withdrawn keys it held.
#[test]
fn per_client_best_rs_control_sources_receive_exactly_their_owed_withdrawals() {
    let shape = Shape {
        per_client_best: true,
        ..RS
    };
    let external = peer_v4(Ipv4Addr::new(192, 0, 2, 96));
    let (IpAddr::V4(lane_source), IpAddr::V4(runner_up)) = (member_peer(0).addr(), external.addr())
    else {
        unreachable!()
    };
    let lane_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24);
    for lane in [false, true] {
        let (mut manager, mut members) = fixture(&[shape; 4]);
        register_test_peer(&mut manager, external, 0);
        let group = manager.grouped_member_of(member_peer(0)).unwrap();
        assert!(manager.group_ribs[&group].per_client_best);
        assert!(manager.peer_rs_control.contains_key(&member_peer(0)));
        // S (member 0) sources 0..2, member 1 sources 2..4 and the external
        // source 4..6. With `lane`, S's route also wins the lane prefix over
        // the external runner-up, so S holds the external route there.
        let mut routes: Vec<_> = (0..2)
            .map(|index| v4_route(index, member_peer(0)))
            .collect();
        routes.extend((2..4).map(|index| v4_route(index, member_peer(1))));
        routes.extend((4..6).map(|index| v4_route(index, external)));
        if lane {
            routes.push(make_route_with_lp(lane_prefix, lane_source, 300));
            routes.push(make_route_with_lp(lane_prefix, runner_up, 200));
        }
        let mut by_source = sourced(&routes);
        by_source.remove(&external);
        // The lane key is S's winner, but S's wire holds the substitution,
        // which it must lose like any other held key.
        by_source
            .get_mut(&member_peer(0))
            .unwrap()
            .remove(&Prefix::V4(lane_prefix));
        pass(&mut manager, routes.clone(), &[]);
        fold_all(&mut members, &by_source);
        let lane_key = (Prefix::V4(lane_prefix), 0);
        assert_eq!(
            members[0].wire.get(&lane_key),
            lane.then_some(&external),
            "lane = {lane}"
        );
        let before: Vec<HashSet<(Prefix, u32)>> = members
            .iter()
            .map(|member| member.wire.keys().copied().collect())
            .collect();
        let withdrawn = withdrawals(&routes);
        let keys: HashSet<_> = withdrawn.iter().map(|(_, prefix)| (*prefix, 0)).collect();
        let (_, rows) = pass(&mut manager, Vec::new(), &withdrawn);
        if lane {
            assert!(rows > 0, "the lane holder walks per member");
        } else {
            assert_eq!(rows, 0, "no source walks the pass");
        }
        let folded = fold_all(&mut members, &by_source);
        assert_converged(&members, &withdrawn);
        for (index, folded) in folded.iter().enumerate() {
            let owed: HashSet<_> = before[index].intersection(&keys).copied().collect();
            let received: HashSet<_> = folded.withdrawn.iter().copied().collect();
            assert_eq!(
                received.len(),
                folded.withdrawn.len(),
                "no duplicate withdrawal"
            );
            assert_eq!(received, owed, "member {index}, lane = {lane}");
        }
        assert_eq!(before[0].len(), 4 + usize::from(lane));
    }
}
