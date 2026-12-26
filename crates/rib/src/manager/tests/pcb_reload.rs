//! Count full walks, including the paced handback, and check every receiver's winner.
use super::lifecycle::{test_peer_up, test_routes_received};
use super::update_groups::{
    batch_replacements, community_chain, deny_statement, finish_paced_replacements, run_held_reload,
};
use super::*;
use rustbgpd_policy::NextHopAction;
use rustbgpd_wire::LargeCommunity;

mod comparison;
mod denials;
mod leaving_routes;
mod pages;
pub(super) use pages::encodings::LengthEncoder;
mod record_waits;

const RS: u32 = 64512;
const OLD: u32 = 0xfde8_000b;
const NEW: u32 = 0xfde8_000c;
const WIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const ALT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn prefix(i: u16) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + u32::from(i)), 32)
}

fn reload(k: u8, rows: u16, tagged: Ipv4Addr, suppress: Option<u32>) -> (usize, usize) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut members = Vec::new();
    let mut feeds = Vec::new();
    for i in 1..=k {
        let peer = peer_v4(Ipv4Addr::new(198, 51, 100, i));
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(RS),
        });
        let (out, rx) = mpsc::channel(64);
        let mut up = test_peer_up(peer, 1, out);
        let RibUpdate::PeerUp {
            export_policy,
            peer_asn,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 64600 + u32::from(i);
        *export_policy = Some(community_chain(OLD));
        *per_client_best = true;
        manager.handle_update(up);
        members.push(peer);
        feeds.push(rx);
    }
    for (src, lp) in [(WIN, 200), (ALT, 100)] {
        register_test_peer(&mut manager, peer_v4(src), 0);
        let routes = (0..rows)
            .map(|i| {
                let mut route = make_route_with_lp(prefix(i), src, lp);
                if src == tagged
                    && i % 10 < 7
                    && let Some(target) = suppress
                {
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::Communities(vec![target]));
                    });
                }
                route
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(src), routes));
        drain_route_chunks(&mut manager);
        for rx in &mut feeds {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    assert!(manager.dirty_peers.is_empty());
    let policy = community_chain(NEW);
    let (reply, mut response) = oneshot::channel();
    let command = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &policy),
        reply,
    };
    // Private corrections stop once they have added the two tables' rows.
    let targets = match suppress {
        None => 0,
        Some(RS) => members.len(),
        Some(_) => 1,
    };
    let per_client = 2 * (0..rows).filter(|i| i % 10 < 7).count();
    let exceptions = targets.saturating_sub(2 * usize::from(rows) / per_client);
    let builds = || {
        crate::manager::slice_timing::group_work()
            .get("synchronous_group_builds")
            .copied()
            .unwrap_or_default()
    };
    let before = builds();
    let ((), work) = grouped_move_work::measured(|| {
        manager.handle_update(command);
        let pending = response.try_recv().unwrap().unwrap();
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        assert_eq!(pending, members[targets - exceptions..targets]);
        finish_paced_replacements(&mut manager, pending, &policy);
    });
    assert_eq!(
        manager
            .policy_transition_stats
            .batched_authoritative_shared_members,
        members.len() - exceptions
    );
    assert!(manager.dirty_peers.is_empty());
    assert_eq!(builds() - before, 1);
    check_winners(&mut feeds, rows, if tagged == ALT { 0 } else { targets });
    (
        work.total("baseline table rows"),
        work.total("resync table rows"),
    )
}

fn check_winners(feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>], rows: u16, exceptions: usize) {
    for (ix, rx) in feeds.iter_mut().enumerate() {
        let mut received = HashMap::new();
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            for (j, route) in update.announce.iter().enumerate() {
                if update.announces(j) {
                    assert!(route.communities().contains(&NEW));
                    assert!(received.insert(route.prefix, route.peer).is_none());
                }
            }
        }
        for i in 0..rows {
            let source = if ix < exceptions && i % 10 < 7 {
                ALT
            } else {
                WIN
            };
            assert_eq!(received[&Prefix::V4(prefix(i))], peer_v4(source));
        }
        assert_eq!(received.len(), usize::from(rows));
    }
}

#[test]
fn only_suppression_targets_walk_the_table() {
    for suppress in [None, Some(64601)] {
        for rows in [1024, 4096] {
            let small = reload(8, rows, WIN, suppress);
            let large = reload(32, rows, WIN, suppress);
            eprintln!("rows={rows} suppress={suppress:?} K8={small:?} K32={large:?}");
            let bound = if suppress.is_some() {
                usize::from(rows)
            } else {
                0
            };
            assert_eq!(small, large);
            assert!(large.0 <= bound && large.1 <= bound);
        }
    }
}

#[test]
fn suppressing_every_winner_keeps_each_clients_alternate() {
    reload(8, 32, WIN, Some(RS));
}

#[test]
fn a_tagged_runner_up_walks_nobody() {
    for k in [8, 32] {
        for target in [64601, RS, 0x0001_0001] {
            let (baseline, resync) = reload(k, 1024, ALT, Some(target));
            if target == RS {
                assert_eq!(
                    (baseline, resync),
                    (usize::from(k - 1) * 1024, usize::from(k - 1) * 1024)
                );
            } else {
                assert_eq!((baseline, resync), (0, 0));
            }
        }
    }
}

type Wire = BTreeMap<(Prefix, u32), (PeerId, Arc<AttrSet>, Option<NextHopAction>)>;

/// A route server for dual-stack clients (the fifth one without control
/// communities), whose paths carry random control and informational tags.
struct Exchange {
    manager: RibManager,
    primary: mpsc::Sender<RibUpdate>,
    members: Vec<PeerId>,
    feeds: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    wire: Vec<Wire>,
}

/// Every other path is IPv6.
fn path_key(i: u16) -> Prefix {
    if i.is_multiple_of(2) {
        Prefix::V4(prefix(i))
    } else {
        let address = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i);
        Prefix::V6(Ipv6Prefix::new(address, 128))
    }
}

const PATHS: u16 = 300;

/// `source`'s path at `i`, or `None` where it has none.
fn tagged_path(seed: u32, i: u16, source: u8) -> Option<Route> {
    let mut state = (seed << 20) ^ (u32::from(i) << 4) ^ u32::from(source) ^ 0x9E37_79B9;
    let mut random = |bound: u32| {
        for _ in 0..3 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
        }
        state % bound
    };
    if random(4) == 0 {
        return None;
    }
    let mut route = make_route_with_lp(prefix(i), source_address(source), 100 + 50 * random(6));
    route.prefix = path_key(i);
    let target = 64601 + random(5);
    let (standard, large) = match random(12) {
        0 => (vec![target], vec![]),
        1 => (vec![RS], vec![]),
        2 => (vec![RS, (RS << 16) | target], vec![]),
        3 => (vec![], vec![LargeCommunity::new(RS, 0, target)]),
        4 => (
            vec![],
            vec![
                LargeCommunity::new(RS, 0, 0),
                LargeCommunity::new(RS, 1, target),
            ],
        ),
        5 => (
            vec![],
            vec![LargeCommunity::new(RS, 101 + random(3), target)],
        ),
        6 => (vec![], vec![LargeCommunity::new(RS, 102, 0)]),
        7 => (vec![(RS << 16) | 0x3E8], vec![]),
        8 => (
            vec![(65000 << 16) | 7],
            vec![LargeCommunity::new(RS, 1000, 7)],
        ),
        _ => (vec![], vec![]),
    };
    AttrSet::edit(&mut route.attributes, |attrs| {
        if !standard.is_empty() {
            attrs.push(PathAttribute::Communities(standard));
        }
        if !large.is_empty() {
            attrs.push(PathAttribute::LargeCommunities(large));
        }
    });
    Some(route)
}

/// Sources 1 and 2 are clients; the others are external.
fn source_address(source: u8) -> Ipv4Addr {
    if source <= 2 {
        Ipv4Addr::new(198, 51, 100, source)
    } else {
        Ipv4Addr::new(192, 0, 2, source)
    }
}

/// What every client negotiates, except that the fifth never uses control
/// communities.
#[derive(Clone, Copy, Debug)]
struct Profile {
    per_client_best: bool,
    control: bool,
}

const PER_CLIENT_BEST: Profile = Profile {
    per_client_best: true,
    control: true,
};

/// The session and policy of client `n`, as its peer manager sends them.
fn client_up(
    n: u8,
    session_id: u64,
    policy: &PolicyChain,
    profile: Profile,
) -> ([RibUpdate; 2], mpsc::Receiver<OutboundRouteUpdate>) {
    let peer = peer_v4(Ipv4Addr::new(198, 51, 100, n));
    let control = RibUpdate::SetPeerRsControl {
        peer,
        session_id,
        rs_control_asn: (profile.control && n != 5).then_some(RS),
    };
    let (out, rx) = mpsc::channel(4096);
    let mut up = test_peer_up(peer, session_id, out);
    let RibUpdate::PeerUp {
        export_policy,
        peer_asn,
        per_client_best,
        sendable_families,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *peer_asn = 64600 + u32::from(n);
    *export_policy = Some(policy.share());
    *per_client_best = profile.per_client_best;
    *sendable_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    ([control, up], rx)
}

impl Exchange {
    fn new(policy: &PolicyChain) -> Self {
        Self::with_clients(policy, &[1, 2, 3, 4, 5], PER_CLIENT_BEST)
    }

    fn with_clients(policy: &PolicyChain, clients: &[u8], profile: Profile) -> Self {
        let (primary, rx) = mpsc::channel(512);
        let mut exchange = Self {
            manager: RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()),
            primary,
            members: Vec::new(),
            feeds: Vec::new(),
            wire: vec![Wire::new(); clients.len()],
        };
        for &n in clients {
            let (messages, rx) = client_up(n, 0, policy, profile);
            for message in messages {
                exchange.manager.handle_update(message);
            }
            exchange
                .members
                .push(peer_v4(Ipv4Addr::new(198, 51, 100, n)));
            exchange.feeds.push(rx);
        }
        for source in 3..=5 {
            register_test_peer(&mut exchange.manager, peer_v4(source_address(source)), 0);
        }
        exchange
    }

    /// Replace the paths of every prefix `only` selects.
    fn announce(&mut self, seed: u32, only: impl Fn(u16) -> bool) {
        for source in 1..=5 {
            let peer = peer_v4(source_address(source));
            let mut update = test_routes_received(peer, vec![]);
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = &mut update
            else {
                unreachable!()
            };
            for i in (0..PATHS).filter(|&i| only(i)) {
                match tagged_path(seed, i, source) {
                    Some(route) => announced.push(route),
                    None => withdrawn.push((path_key(i), 0)),
                }
            }
            self.manager.handle_update(update);
            drain_route_chunks(&mut self.manager);
        }
        self.read();
    }

    fn read(&mut self) {
        for (rx, wire) in self.feeds.iter_mut().zip(&mut self.wire) {
            read_feed(rx, wire);
        }
    }
}

fn read_feed(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, wire: &mut Wire) {
    read_feed_with(rx, wire, |_| {});
}

fn read_feed_with(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut Wire,
    mut see: impl FnMut(&OutboundRouteUpdate),
) {
    while let Ok(update) = rx.try_recv().map(delivered) {
        see(&update);
        for key in update.unicast_withdrawals() {
            wire.remove(key);
        }
        for (i, route) in update.announce.iter().enumerate() {
            if update.announces(i) && update.announce_source_exclusion != Some(route.peer) {
                let next_hop = update.next_hop_override.get(i).cloned().flatten();
                let row = (route.peer, Arc::clone(&route.attributes), next_hop);
                wire.insert((route.prefix, route.path_id), row);
            }
        }
    }
}

/// Tag every permitted row, after denying what `deny` matches.
fn denying(tag: u32, deny: impl FnOnce(&mut rustbgpd_policy::PolicyStatement)) -> PolicyChain {
    let mut chain = community_chain(tag).policies;
    let mut entry = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    entry.prefix = None;
    deny(&mut entry);
    chain[0].policy.entries.insert(0, entry);
    PolicyChain::from_named(chain)
}

/// Every client's wire after a reload equals that of a client joining fresh
/// under the new policy, wherever control communities sit in the ranking and
/// when they come and go before the handed-back clients take their walk.
#[test]
fn a_reload_of_tagged_paths_matches_fresh_clients() {
    let mut strip = community_chain(NEW).policies;
    strip[0].policy.entries[0].modifications.communities_remove = vec![RS, 64601, 64602];
    let policies = [
        community_chain(NEW),
        PolicyChain::from_named(strip),
        // Shortens the ranked lists and never replaces a winner.
        denying(NEW, |entry| entry.match_local_pref_le = Some(200)),
        // Replaces tagged winners, so every client takes its own walk.
        denying(NEW, |entry| entry.match_local_pref_ge = Some(350)),
    ];
    let mut shared = [0; 4];
    for seed in 0..24 {
        for (policy, shared) in policies.iter().zip(&mut shared) {
            // Few or many tagged prefixes decide whether clients share.
            let rows = |i: u16| seed % 2 == 0 || i < 40;
            let mut moved = Exchange::new(&community_chain(OLD));
            moved.announce(seed, rows);
            let members = moved.members.clone();
            let (reply, mut response) = oneshot::channel();
            moved
                .manager
                .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                    replacements: batch_replacements(&members, policy),
                    reply,
                });
            moved.read();
            let pending = response.try_recv().unwrap().unwrap();
            *shared += members.len() - pending.len();
            while moved.manager.optional_destination_retirement_active() {
                moved.manager.advance_optional_destination_retirement();
            }
            let churned = |i: u16| rows(i) && i.is_multiple_of(7);
            moved.announce(seed + 100, churned);
            finish_paced_replacements(&mut moved.manager, pending, policy);
            moved.read();
            assert!(moved.manager.dirty_peers.is_empty());

            let mut fresh = Exchange::new(policy);
            fresh.announce(seed, rows);
            fresh.announce(seed + 100, churned);
            for (ix, (moved, fresh)) in moved.wire.iter().zip(&fresh.wire).enumerate() {
                for i in 0..PATHS {
                    let key = (path_key(i), 0);
                    assert_eq!(
                        moved.get(&key),
                        fresh.get(&key),
                        "seed {seed} client {ix} row {i}"
                    );
                }
            }
        }
    }
    eprintln!("shared moves by policy: {shared:?}");
    assert!(shared[..3].iter().all(|&n| n > 0), "{shared:?}");
}

/// A reload moves the client without control communities and hands the other
/// one back. Until that one follows, only the path behind a winner gains or
/// loses the tag that names it. The control index of the new group must
/// follow: the client counts the rows it was sent.
#[test]
fn a_changed_alternate_before_the_first_control_client_reaches_the_index() {
    for (tagged_first, paged) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut exchange = Exchange::with_clients(&community_chain(OLD), &[1, 5], PER_CLIENT_BEST);
        let announce =
            |exchange: &mut Exchange, source, pref, rows: std::ops::Range<u16>, tags: &[u32]| {
                let routes = rows
                    .map(|i| {
                        let mut route = make_route_with_lp(prefix(i), source_address(source), pref);
                        if !tags.is_empty() {
                            AttrSet::edit(&mut route.attributes, |attrs| {
                                attrs.push(PathAttribute::Communities(tags.to_vec()));
                            });
                        }
                        route
                    })
                    .collect();
                let update = test_routes_received(peer_v4(source_address(source)), routes);
                exchange.manager.handle_update(update);
                drain_route_chunks(&mut exchange.manager);
                exchange.read();
            };
        let tags = |tagged: bool| if tagged { &[64601][..] } else { &[] };
        // These winners name the client twice, which costs it the shared move.
        announce(&mut exchange, 3, 300, 0..8, &[RS, 64601]);
        announce(&mut exchange, 4, 100, 0..8, &[]);
        // The client's own route wins row 8, so it receives the path behind.
        announce(&mut exchange, 1, 300, 8..9, &[]);
        announce(&mut exchange, 4, 100, 8..9, tags(tagged_first));

        let (client, policy) = (exchange.members[0], community_chain(NEW));
        let (command, mut response) = pages::reload_command(&exchange.members, &policy);
        if paged {
            exchange.manager.first_group_build_min_routes = 1;
            exchange.manager.accept_authoritative_replacement(command);
            assert!(exchange.manager.first_group_build.is_some());
            while exchange.manager.first_group_build.is_some() {
                exchange.manager.advance_first_group_build();
            }
        } else {
            exchange.manager.handle_update(command);
        }
        let pending = response.try_recv().unwrap().unwrap();
        assert_eq!(pending, [client]);
        while exchange.manager.optional_destination_retirement_active() {
            exchange.manager.advance_optional_destination_retirement();
        }
        exchange.read();
        let gid = exchange
            .manager
            .grouped_member_of(exchange.members[1])
            .unwrap();
        assert!(exchange.manager.group_ribs[&gid].prestaged_rs_index_current());
        announce(&mut exchange, 4, 100, 8..9, tags(!tagged_first));

        finish_paced_replacements(&mut exchange.manager, pending, &policy);
        exchange.read();
        assert_eq!(exchange.manager.grouped_member_of(client), Some(gid));
        let received = exchange.wire[0].contains_key(&(Prefix::V4(prefix(8)), 0));
        assert_eq!(received, tagged_first);
        assert_eq!(exchange.wire[0].len(), 8 + usize::from(tagged_first));
        assert_eq!(
            exchange.manager.grouped_advertised_count(client),
            Some(exchange.wire[0].len())
        );
    }
}

/// Repro for the shared per-client-best lane equality suppression:
/// a reload admits an Add-Path candidate from the same runner-up source
/// whose pre-policy `RS:101:<winner-source>` prepend tag the new policy
/// strips, leaving the post-policy lane route equal to the old lane.
/// Prepend-only tags build no `rs_fallback`, so the shared inventory must
/// still update the winner source's wire (announce the prepended lane or
/// hand the member back to the paced path that does).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the two Add-Path candidates, policy change and receiver history together"
)]
fn reload_admitting_prepend_tagged_add_path_lane_updates_winner_source() {
    use rustbgpd_policy::{
        CommunityMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
    };

    const MEMBER_A_ASN: u32 = 65_101;
    const MEMBER_C_ASN: u32 = 65_102;
    const TAG: u32 = 0xFDE8_0042;
    const DENIED_MARK: u32 = 0xFDE8_0063;
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let a_addr = Ipv4Addr::new(10, 50, 0, 1);
    let c_addr = Ipv4Addr::new(10, 50, 0, 2);
    let b_addr = Ipv4Addr::new(192, 0, 2, 20);
    let control = LargeCommunity::new(RS, 101, MEMBER_A_ASN);

    let statement = |action, match_community, modifications| PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action,
        match_community,
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: None,
        modifications,
    };
    let modifications = RouteModifications {
        set_local_pref: Some(100),
        communities_add: vec![TAG],
        communities_remove: vec![DENIED_MARK],
        large_communities_remove: vec![control],
        ..RouteModifications::default()
    };
    let permit = statement(PolicyAction::Permit, vec![], modifications);
    let deny_marked = statement(
        PolicyAction::Deny,
        vec![CommunityMatch::Standard { value: DENIED_MARK }],
        RouteModifications::default(),
    );
    let old_policy = PolicyChain::new(vec![Policy {
        entries: vec![deny_marked, permit.clone()],
        default_action: PolicyAction::Deny,
    }]);
    let new_policy = PolicyChain::new(vec![Policy {
        entries: vec![permit],
        default_action: PolicyAction::Deny,
    }]);

    for warm_destination in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut member = |addr: Ipv4Addr, asn: u32, policy: &PolicyChain| {
            let peer = peer_v4(addr);
            manager.handle_update(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 0,
                rs_control_asn: Some(RS),
            });
            let (out, rx) = mpsc::channel(64);
            let mut up = test_peer_up(peer, 0, out);
            let RibUpdate::PeerUp {
                export_policy,
                peer_asn,
                per_client_best,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *peer_asn = asn;
            *export_policy = Some(policy.clone());
            *per_client_best = true;
            manager.handle_update(up);
            (peer, rx)
        };
        let (member_a, mut rx_a) = member(a_addr, MEMBER_A_ASN, &old_policy);
        let (member_c, mut rx_c) = member(
            c_addr,
            MEMBER_C_ASN,
            if warm_destination {
                &new_policy
            } else {
                &old_policy
            },
        );

        // Winner from member A itself; the runner-up source B holds an
        // Add-Path second path that old policy denies and new policy
        // admits with the prepend tag stripped post-policy.
        manager.handle_update(test_routes_received(
            member_a,
            vec![make_route_with_lp(prefix, a_addr, 300)],
        ));
        drain_route_chunks(&mut manager);
        register_test_peer(&mut manager, peer_v4(b_addr), 0);
        let old_lane = make_route_with_lp(prefix, b_addr, 100);
        let mut new_lane = make_route_with_lp(prefix, b_addr, 200);
        new_lane.path_id = 1;
        AttrSet::edit(&mut new_lane.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![DENIED_MARK]));
            attrs.push(PathAttribute::LargeCommunities(vec![control]));
        });
        manager.handle_update(test_routes_received(
            peer_v4(b_addr),
            vec![old_lane, new_lane],
        ));
        drain_route_chunks(&mut manager);
        assert!(manager.dirty_peers.is_empty());

        let path_copies = |route: &Route| {
            route
                .as_path()
                .into_iter()
                .flat_map(|path| path.segments.iter())
                .flat_map(|segment| match segment {
                    AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => asns.as_slice(),
                })
                .filter(|&&asn| asn == 65_001)
                .count()
        };
        let mut wire_a = HashMap::new();
        let drain = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
            std::iter::from_fn(|| rx.try_recv().map(delivered).ok())
                .collect::<Vec<OutboundRouteUpdate>>()
        };
        let apply = |updates: &[OutboundRouteUpdate], wire: &mut HashMap<(Prefix, u32), Route>| {
            for update in updates {
                for key in update.unicast_withdrawals() {
                    wire.remove(key);
                }
                for (index, route) in update.announce.iter().enumerate() {
                    if update.announces(index)
                        && update.announce_source_exclusion != Some(route.peer)
                    {
                        wire.insert((route.prefix, route.path_id), route.clone());
                    }
                }
            }
        };
        let initial_a_updates = drain(&mut rx_a);
        apply(&initial_a_updates, &mut wire_a);
        drop(drain(&mut rx_c));
        let initial_a = wire_a
            .get(&(Prefix::V4(prefix), 0))
            .expect("winner source starts with the runner-up substitution");
        assert_eq!(initial_a.peer, peer_v4(b_addr));
        assert_eq!(path_copies(initial_a), 1, "old lane is unprepended");

        let movers: Vec<PeerId> = if warm_destination {
            vec![member_a]
        } else {
            vec![member_a, member_c]
        };
        let pending = manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                &movers,
                &new_policy,
            ))
            .expect("authoritative reload commits or hands back");
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        finish_paced_replacements(&mut manager, pending, &new_policy);
        assert!(manager.dirty_peers.is_empty());

        let post_a_updates = drain(&mut rx_a);
        assert!(
            post_a_updates
                .iter()
                .all(|update| update.unicast_withdrawals().next().is_none()),
            "warm_destination={warm_destination}: replace the lane without withdrawing it"
        );
        apply(&post_a_updates, &mut wire_a);
        let final_a = wire_a
            .get(&(Prefix::V4(prefix), 0))
            .expect("winner source still advertises the lane");
        assert_eq!(
            path_copies(final_a),
            2,
            "warm_destination={warm_destination}: new lane source carries RS:101 toward its source\n\
             final route: {final_a:?}"
        );
        assert_eq!(final_a.peer, peer_v4(b_addr));
        assert!(final_a.communities().contains(&TAG));
        assert_eq!(final_a.large_communities(), []);
    }
}
