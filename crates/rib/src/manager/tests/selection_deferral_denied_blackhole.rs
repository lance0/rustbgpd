//! While a family waits, an injected blackhole takes the place of a learned
//! route, and the client may not get it. The withdrawal of the learned route
//! waits for the release. It must arrive then, also at a client whose record
//! of sent routes was refused. A second family that does not wait matters: its
//! resync brings such a client up to date before the blackhole arrives.

use rustbgpd_policy::{CommunityMatch, Policy, PolicyAction, PolicyChain};

use super::selection_deferral_dirty_rtbh::{WAITER, apply_wire, connect};
use super::update_groups::deny_statement;
use super::*;
use crate::update::OutboundRouteUpdate;

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 91);
const LATE_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
const ROUTER_AS: u32 = 65_000;
/// As a community this is `0:64996`: do not announce to AS 64996.
const BLOCKED_AS: u32 = 64_996;

const FAMILIES: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];

type Wire = HashMap<(Prefix, u32), Route>;

/// What keeps the blackhole from the client.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Denied {
    Policy,
    Otc,
    /// Only the last client, in another AS, may have it.
    Control,
    /// The policy arrives in the wait, before the blackhole.
    PolicyInTheWait,
    /// The client has the blackhole when the policy arrives.
    PolicyAfterTheBlackhole,
}

/// What happens between the blackhole and the release.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Then {
    Nothing,
    BlackholeDeleted,
    LeavesItsGroup,
    AnotherPolicy,
    /// The clients take the other policy together, as one reload.
    AnotherPolicyTogether,
    SecondWait,
}

/// The bytes that a client's record of sent routes may take.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Room {
    Enough,
    /// The record is refused, and an entry without keys is left of it.
    Entry,
    /// Not even the entry fits.
    None,
}

impl Room {
    fn limit(self, manager: &mut RibManager) {
        let bytes = match self {
            Self::Enough => crate::manager::update_groups::admitted_recovery::PEER_LIMIT_BYTES,
            Self::Entry => 300,
            Self::None => 0,
        };
        manager.pending_group_admitted.set_test_peer_limit(bytes);
    }
}

struct Case {
    family: (Afi, Safi),
    room: Room,
    denied: Denied,
    then: Then,
    timer: bool,
}

struct Bed {
    manager: RibManager,
    clients: Vec<(PeerId, mpsc::Receiver<OutboundRouteUpdate>, Wire)>,
    others: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    withdrawn: Vec<(PeerId, (Prefix, u32))>,
}

fn deny_blackholes(other: u32) -> PolicyChain {
    let entries = [rustbgpd_wire::COMMUNITY_BLACKHOLE, other]
        .map(|value| {
            let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
            deny.prefix = None;
            deny.match_community = vec![CommunityMatch::Standard { value }];
            deny
        })
        .to_vec();
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn network(family: (Afi, Safi), n: u8) -> Prefix {
    if family.0 == Afi::Ipv4 {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, n, 0), 24))
    } else {
        let address = Ipv6Addr::new(0x2001, 0xdb8, n.into(), 0, 0, 0, 0, 0);
        Prefix::V6(Ipv6Prefix::new(address, 48))
    }
}

fn learned(prefix: Prefix) -> Route {
    let mut route = match prefix {
        Prefix::V4(prefix) => make_route(prefix, SOURCE),
        Prefix::V6(prefix) => {
            make_v6_route(prefix, Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 1))
        }
    };
    set_peer(&mut route, peer_v4(SOURCE));
    route
}

fn learn(manager: &mut RibManager, announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>) {
    let mut update = super::lifecycle::test_session_routes_received(peer_v4(SOURCE), 91, announced);
    if let RibUpdate::RoutesReceived {
        withdrawn: keys, ..
    } = &mut update
    {
        *keys = withdrawn;
    }
    manager.handle_update(update);
    drain_route_chunks(manager);
}

fn end_of_rib(manager: &mut RibManager, waiter: Ipv4Addr, family: (Afi, Safi)) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(waiter),
        session_id: 12,
        afi: family.0,
        safi: family.1,
    });
}

impl Bed {
    /// `clients` of one group have `networks` learned routes. Then the wait
    /// begins.
    fn new(case: &Case, networks: u8, clients: u8) -> Self {
        let (_tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: [WAITER, LATE_WAITER]
                    .map(|waiter| SelectionDeferralWaiterConfig {
                        peer: peer_v4(waiter).into(),
                        families: vec![case.family],
                    })
                    .to_vec(),
            });
        let mut others = vec![connect(&mut manager, SOURCE, 64, false, false)];
        let addresses: Vec<_> = (1..=clients)
            .map(|n| Ipv4Addr::new(198, 51, 100, n))
            .collect();
        let mut clients = Vec::new();
        for peer in addresses.iter().copied().map(peer_v4) {
            if case.denied == Denied::Control {
                manager.handle_update(RibUpdate::SetPeerRsControl {
                    peer,
                    session_id: 92,
                    rs_control_asn: Some(ROUTER_AS),
                });
            }
            manager.handle_update(RibUpdate::SetPeerExportContext {
                peer,
                session_id: 92,
                local_role: (case.denied == Denied::Otc).then_some(rustbgpd_wire::BgpRole::Peer),
            });
            let (outbound_tx, outbound_rx) = mpsc::channel(64);
            let mut up = super::lifecycle::test_peer_up(peer, 92, outbound_tx);
            if let RibUpdate::PeerUp {
                sendable_families,
                export_policy,
                peer_asn,
                ..
            } = &mut up
            {
                if case.denied == Denied::Control {
                    let last = clients.len() + 1 == addresses.len();
                    *peer_asn = if last { 64_997 } else { BLOCKED_AS };
                }
                *export_policy = (case.denied == Denied::Policy).then(|| deny_blackholes(1));
                *sendable_families = FAMILIES.to_vec();
            }
            manager.handle_update(up);
            assert!(manager.grouped_member_of(peer).is_some());
            clients.push((peer, outbound_rx, Wire::new()));
        }
        let routes = (0..networks)
            .map(|n| learned(network(case.family, n)))
            .collect();
        learn(&mut manager, routes, vec![]);
        case.room.limit(&mut manager);
        if case.then == Then::SecondWait {
            others.push(waiter(&mut manager, WAITER, 11, case.family));
        }
        others.push(waiter(&mut manager, WAITER, 12, case.family));
        let mut bed = Self {
            manager,
            clients,
            others,
            withdrawn: vec![],
        };
        assert!(bed.manager.selection_deferred(case.family));
        bed.manager.distribute_resync_request();
        bed.read();
        for (peer, _, wire) in &bed.clients {
            assert_eq!(wire.len(), usize::from(networks));
            let records = &bed.manager.pending_group_admitted;
            assert_eq!(records.contains_record(*peer), case.room != Room::None);
            assert_eq!(records.contains_key(peer), case.room == Room::Enough);
        }
        bed
    }

    fn read(&mut self) {
        for (peer, rx, wire) in &mut self.clients {
            for update in apply_wire(rx, wire) {
                let keys = update.unicast_withdrawals().map(|key| (*peer, *key));
                self.withdrawn.extend(keys);
            }
        }
        for rx in &mut self.others {
            while rx.try_recv().is_ok() {}
        }
    }

    fn settle(&mut self) {
        for _ in 0..16 {
            self.manager.advance_unicast_release();
            self.manager.distribute_resync_request();
            self.read();
        }
    }

    fn groups(&self) -> Vec<Option<usize>> {
        let clients = self.clients.iter();
        clients
            .map(|(peer, _, _)| self.manager.grouped_member_of(*peer))
            .collect()
    }

    /// Withdrawn keys that the groups and the single clients still note.
    fn noted(&self) -> (usize, usize) {
        let groups = self.manager.group_ribs.values();
        let clients = self.manager.pending_extra_withdraws.values();
        (
            groups.map(|group| group.tombstones.len()).sum(),
            clients.map(|extras| extras.unicast.len()).sum(),
        )
    }

    fn inject(&mut self, case: &Case, n: u8) {
        let mut route = learned(network(case.family, n));
        set_peer(&mut route, crate::PeerId::LOCAL);
        route.origin_type = crate::route::RouteOrigin::Local;
        AttrSet::edit(&mut route.attributes, |attributes| {
            let mut communities = vec![rustbgpd_wire::COMMUNITY_BLACKHOLE];
            match case.denied {
                Denied::Otc => attributes.push(PathAttribute::OnlyToCustomer(64_999)),
                Denied::Control => communities.push(BLOCKED_AS),
                _ => {}
            }
            attributes.push(PathAttribute::Communities(communities));
        });
        let (reply, mut result) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::InjectRoute { route, reply });
        result.try_recv().unwrap().unwrap();
    }

    fn delete(&mut self, prefix: Prefix) {
        let (reply, mut result) = oneshot::channel();
        self.manager.handle_update(RibUpdate::WithdrawInjected {
            prefix,
            path_id: 0,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        result.try_recv().unwrap().unwrap();
    }

    fn reload(&mut self, policy: &PolicyChain) {
        for n in 0..self.clients.len() {
            let peer = self.clients[n].0;
            self.manager
                .replace_peer_export_policy_synchronously(peer, Some(policy.clone()))
                .unwrap();
        }
    }

    fn release(&mut self, case: &Case, waiter: Ipv4Addr) {
        if case.timer {
            self.manager.expire_selection_deferral();
        } else if case.then == Then::SecondWait && waiter == WAITER {
            self.manager.handle_update(RibUpdate::PeerDown {
                peer: peer_v4(WAITER),
                session_id: 12,
            });
        } else {
            end_of_rib(&mut self.manager, waiter, case.family);
        }
        assert!(!self.manager.selection_deferred(case.family));
    }
}

/// All `peers` take `policy` as one reload.
pub(super) fn reload_together(manager: &mut RibManager, peers: &[PeerId], policy: &PolicyChain) {
    let replacements: Vec<_> = (peers.iter())
        .map(|peer| crate::update::PeerExportPolicyReplacement {
            peer: *peer,
            export_policy: Some(policy.clone()),
            original_registration: None,
        })
        .collect();
    let (reply, mut outcome) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: replacements.clone(),
        reply,
    });
    super::lifecycle::finish_clean_transition(manager);
    let left = match outcome.try_recv().unwrap().unwrap() {
        crate::update::ExportPolicyCohortOutcome::Committed => vec![],
        crate::update::ExportPolicyCohortOutcome::CommittedExcept { peers, .. } => peers,
        _ => {
            let (reply, mut left) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements,
                reply,
            });
            while manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            }
            left.try_recv().unwrap().unwrap()
        }
    };
    for peer in left {
        manager
            .replace_peer_export_policy_synchronously(peer, Some(policy.clone()))
            .unwrap();
    }
}

fn waiter(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    family: (Afi, Safi),
) -> mpsc::Receiver<OutboundRouteUpdate> {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(address),
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(peer_v4(address), session_id, outbound_tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        peer_asn,
        ..
    } = &mut up
    {
        *sendable_families = vec![family];
        *peer_asn = 64_998;
    }
    manager.handle_update(up);
    outbound_rx
}

/// Plays `case` and checks the clients after the release.
fn play(case: &Case) {
    let name = format!(
        "{:?}, room {:?}, {:?}, then {:?}, timer {}",
        case.family.0, case.room, case.denied, case.then, case.timer
    );
    let mut bed = Bed::new(case, 10, 3);
    let gids = bed.groups();
    assert!(gids.iter().all(|gid| *gid == gids[0]), "{name}: one group");
    let allowed = (case.denied == Denied::Control).then_some(bed.clients[2].0);
    let gone = (network(case.family, 0), 0);
    let kept = (network(case.family, 1), 0);
    if case.denied == Denied::PolicyInTheWait {
        bed.reload(&deny_blackholes(1));
        bed.manager.distribute_resync_request();
        bed.read();
    }
    bed.inject(case, 0);
    learn(&mut bed.manager, vec![], vec![gone]);
    bed.manager.distribute_resync_request();
    bed.read();
    if case.denied == Denied::PolicyAfterTheBlackhole {
        for (peer, _, wire) in &bed.clients {
            // Without a record the client gets the blackhole at the release.
            let has = wire
                .get(&gone)
                .is_some_and(|route| route.peer == PeerId::LOCAL);
            assert_eq!(has, case.room == Room::Enough, "{name}: {peer}");
        }
        bed.reload(&deny_blackholes(1));
        bed.manager.distribute_resync_request();
        bed.read();
    } else {
        for (peer, _, wire) in &bed.clients {
            if allowed == Some(*peer) {
                continue;
            }
            let route = wire.get(&gone).expect("a learned route stays in the wait");
            assert_ne!(route.peer, PeerId::LOCAL, "{name}");
        }
    }
    let groups = bed.groups();
    match case.then {
        Then::Nothing | Then::SecondWait => {}
        Then::BlackholeDeleted => bed.delete(gone.0),
        Then::LeavesItsGroup => {
            for n in 0..bed.clients.len() {
                let peer = bed.clients[n].0;
                bed.manager.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: 92,
                    slow: true,
                });
            }
        }
        Then::AnotherPolicy => bed.reload(&deny_blackholes(2)),
        Then::AnotherPolicyTogether => {
            let peers: Vec<_> = bed.clients.iter().map(|client| client.0).collect();
            reload_together(&mut bed.manager, &peers, &deny_blackholes(2));
        }
    }
    for (now, before) in bed.groups().into_iter().zip(groups) {
        match case.then {
            Then::LeavesItsGroup => assert_eq!(now, None, "{name}"),
            Then::AnotherPolicy | Then::AnotherPolicyTogether => {
                assert!(now.is_some() && now != before, "{name}");
            }
            _ => assert_eq!(now, before, "{name}"),
        }
    }
    bed.read();
    bed.release(case, WAITER);
    if case.then == Then::SecondWait {
        let late = waiter(&mut bed.manager, LATE_WAITER, 12, case.family);
        bed.others.push(late);
        assert!(bed.manager.selection_deferred(case.family), "{name}");
        bed.read();
        bed.release(case, LATE_WAITER);
    }
    bed.settle();
    for (peer, _, wire) in &bed.clients {
        if allowed == Some(*peer)
            && matches!(
                case.then,
                Then::Nothing | Then::LeavesItsGroup | Then::SecondWait
            )
        {
            assert_eq!(wire[&gone].peer, PeerId::LOCAL, "{name}: {peer}");
            assert!(!bed.withdrawn.contains(&(*peer, gone)), "{name}: {peer}");
            continue;
        }
        assert!(!wire.contains_key(&gone), "{name}: {peer} keeps the route");
        assert!(
            wire.contains_key(&kept),
            "{name}: {peer} lost another route"
        );
    }
    assert!(bed.manager.dirty_peers.is_empty(), "{name}");
    assert_eq!(bed.noted(), (0, 0), "{name}: noted keys stay");
}

#[test]
fn a_route_behind_a_denied_blackhole_leaves_after_the_wait() {
    for family in FAMILIES {
        for room in [Room::Enough, Room::Entry, Room::None] {
            for denied in [
                Denied::Policy,
                Denied::Otc,
                Denied::Control,
                Denied::PolicyInTheWait,
                Denied::PolicyAfterTheBlackhole,
            ] {
                for (then, timer) in [
                    (Then::Nothing, false),
                    (Then::Nothing, true),
                    (Then::BlackholeDeleted, false),
                    (Then::LeavesItsGroup, false),
                    (Then::AnotherPolicy, false),
                    (Then::AnotherPolicyTogether, false),
                    (Then::SecondWait, false),
                ] {
                    play(&Case {
                        family,
                        room,
                        denied,
                        then,
                        timer,
                    });
                }
            }
        }
    }
}

/// Clients without a record share one list of the keys they still have.
#[test]
fn a_group_notes_a_frozen_withdrawal_once_for_all_its_members() {
    let case = Case {
        family: FAMILIES[0],
        room: Room::Entry,
        denied: Denied::Policy,
        then: Then::Nothing,
        timer: false,
    };
    let mut bed = Bed::new(&case, 10, 3);
    for n in 0..5 {
        bed.inject(&case, n);
    }
    let gone = (0..5).map(|n| (network(case.family, n), 0)).collect();
    learn(&mut bed.manager, vec![], gone);
    bed.read();
    assert_eq!(bed.noted(), (5, 0), "one key per route, not per client");
    for (peer, _, wire) in &bed.clients {
        assert_eq!(wire.len(), 10);
        let sent = bed.manager.grouped_advertised_unicast_lens(*peer);
        assert_eq!(
            sent,
            Some([10, 0]),
            "the count has the routes the client has"
        );
    }
    bed.release(&case, WAITER);
    bed.settle();
    for (peer, _, wire) in &bed.clients {
        assert_eq!(wire.len(), 5);
        let sent = bed.manager.grouped_advertised_unicast_lens(*peer);
        assert_eq!(sent, Some([5, 0]));
    }
    assert_eq!(bed.noted(), (0, 0));
}

/// The members of a pass bring the same key. Only the first of them notes it
/// and refreshes the gauge, which reads every group.
#[test]
fn a_withdrawal_is_noted_once_for_any_group_size() {
    let noted = || {
        let counts = crate::manager::slice_timing::checkpoints();
        counts.get("noted_withdrawal").copied().unwrap_or(0)
    };
    for clients in [8, 32, 128] {
        let case = Case {
            family: FAMILIES[0],
            room: Room::Entry,
            denied: Denied::Policy,
            then: Then::Nothing,
            timer: false,
        };
        let mut bed = Bed::new(&case, 10, clients);
        let before = noted();
        let ((), work) = super::grouped_move_work::measured(|| bed.inject(&case, 0));
        assert_eq!(bed.noted(), (1, 0));
        assert_eq!(noted() - before, 1, "{clients} clients");
        assert_eq!(work.at("residue gauge", "calls"), 1, "{clients} clients");
    }
}
