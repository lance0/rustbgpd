//! A client that fell behind during the wait asks for a released family again,
//! or its outbound limit rises, while another family still waits. A policy
//! change before that gave it a record that names its routes of the waiting
//! family, also those that the new policy denies.

use super::super::outbound_prefix_limits::{apply, fill_writer, limit_config, prepare};
use super::super::update_groups::{batch_replacements, community_chain, deny_statement};
use super::*;
use rustbgpd_policy::PolicyChain;

const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const OTHER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 5);
const WAITERS: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
const CLIENTS: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 40), Ipv4Addr::new(192, 0, 2, 41)];
const FRESH: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
const TICKS: usize = 24;
/// Routes of each family from before the wait, and of the family that is
/// released. The limit leaves some of those out.
const EARLY: u8 = 30;
const LATE: u8 = 60;
const MORE: u8 = 90;
const LIMIT: u32 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Moves {
    BeforeRelease,
    AfterRelease,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ask {
    RaiseLimit,
    RemoveLimit,
    Refresh,
    /// `refresh-out`.
    Resend,
}

/// What happens after that, still during the wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Then {
    Nothing,
    /// The client is slow and leaves its update group.
    Slow,
    /// It gets another policy, with the other client or alone.
    Policy,
    OwnPolicy,
}

#[derive(Default)]
struct Client {
    unicast: BTreeMap<Prefix, Vec<u32>>,
    vpn: BTreeMap<String, String>,
    answers: usize,
}

impl Client {
    fn read(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(update) = rx.try_recv() {
            for (prefix, _) in update.unicast_withdrawals() {
                self.unicast.remove(prefix);
            }
            for key in &update.vpn_withdraw {
                self.vpn.remove(&format!("{key:?}"));
            }
            for (index, row) in update.announce.iter().enumerate() {
                if update.announces(index) {
                    self.unicast.insert(row.prefix, row.communities().to_vec());
                }
            }
            for row in update.vpn_announce.iter() {
                let attributes = format!("{:?}", row.attributes.to_vec());
                self.vpn.insert(format!("{:?}", row.key()), attributes);
            }
            self.answers += update.refresh_markers.len() / 2;
        }
    }

    fn of(&self, family: (Afi, Safi)) -> usize {
        if family == VPN {
            return self.vpn.len();
        }
        let rows = self.unicast.keys();
        rows.filter(|key| prefix_family(key) == family).count()
    }
}

fn unicast(family: (Afi, Safi), n: u8, tag: u32) -> Route {
    let mut route = if family == V4 {
        make_indexed_route(n.into(), OTHER)
    } else {
        let address = Ipv6Addr::new(0x2001, 0xdb8, n.into(), 0, 0, 0, 0, 0);
        make_v6_route(Ipv6Prefix::new(address, 48), Ipv6Addr::LOCALHOST)
    };
    set_peer(&mut route, peer_v4(OTHER));
    let mut attributes = route.attributes.to_vec();
    attributes.push(PathAttribute::Communities(vec![tag]));
    route.attributes = AttrSet::new(attributes);
    route
}

/// It tags routes, and denies ten early routes of each family from `first` on.
fn policy(first: u8) -> PolicyChain {
    let mut chain = community_chain(first.into());
    for n in first..first + 10 {
        for prefix in [
            unicast(V4, n, 0).prefix,
            unicast(V6, n, 0).prefix,
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, n, 0), 24)),
        ] {
            let mut deny = deny_statement(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
            deny.prefix = Some(prefix);
            chain.policies[0].policy.entries.insert(0, deny);
        }
    }
    chain
}

struct Lab {
    m: RibManager,
    clients: Vec<(mpsc::Receiver<OutboundRouteUpdate>, Client)>,
    released: (Afi, Safi),
    waiting: (Afi, Safi),
    txn: u64,
}

impl Lab {
    fn settle(&mut self) {
        for _ in 0..TICKS {
            drain_unicast_release(&mut self.m);
            self.m.resync_dirty_peers_bounded();
            self.m.service_initial_member_replay();
        }
        for (rx, client) in &mut self.clients {
            client.read(rx);
        }
    }

    fn unicast(&mut self, family: (Afi, Safi), tag: u32, rows: std::ops::Range<u8>) {
        let rows = rows.map(|n| unicast(family, n, tag)).collect();
        self.m.handle_update(update(OTHER, rows));
        drain_route_chunks(&mut self.m);
    }

    fn limit(&mut self, limit: Option<u32>) {
        self.txn += 1;
        let split = |family| limit.filter(|_| self.released == family);
        let rows: Vec<_> = (limit.iter())
            .map(|_| (peer_v4(CLIENTS[0]), split(V4), split(V6)))
            .collect();
        prepare(&mut self.m, self.txn, limit_config(&rows, &[])).unwrap();
        apply(&mut self.m, self.txn, true).unwrap();
    }

    fn policy(&mut self, first: u8) {
        self.m
            .apply_export_policy_replacements_synchronously(batch_replacements(
                &CLIENTS.map(peer_v4),
                &policy(first),
            ))
            .unwrap();
    }

    fn then(&mut self, then: Then) {
        let peer = peer_v4(CLIENTS[0]);
        match then {
            Then::Nothing => {}
            Then::Slow => {
                self.m.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: 1,
                    slow: true,
                });
                while self.m.slow_handoff_runnable() {
                    self.m.advance_slow_handoff();
                }
                assert_eq!(self.m.grouped_member_of(peer), None);
            }
            Then::Policy => self.policy(20),
            Then::OwnPolicy => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    peer,
                    expected_registration: None,
                    export_policy: Some(policy(20)),
                    reply,
                });
            }
        }
        self.settle();
    }

    /// One change finds the queue of the first client full.
    fn miss_a_change(&mut self) {
        let full = fill_writer(&self.m, peer_v4(CLIENTS[0]));
        self.unicast(self.released, 9, 25..26);
        assert!(self.m.dirty_peers.contains(&peer_v4(CLIENTS[0])));
        drop(full);
    }

    fn ask(&mut self, ask: Ask) {
        let peer = peer_v4(CLIENTS[0]);
        let (afi, safi) = self.released;
        match ask {
            Ask::RaiseLimit => self.limit(Some(LIMIT * 4)),
            Ask::RemoveLimit => self.limit(None),
            Ask::Refresh => self.m.handle_update(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer,
                session_id: 1,
                afi,
                safi,
            }),
            Ask::Resend => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer,
                    reply,
                    done: None,
                });
            }
        }
    }
}

/// `spare` is the room for more records after the client has fallen behind.
/// With `own_keys`, the client notes the released routes itself, not on the
/// shared list.
/// Whether a record was then refused for lack of room.
#[expect(
    clippy::too_many_lines,
    reason = "one restart in order: a policy change, a release, the request and the next release"
)]
fn a_client_behind_asks(
    families: &[(Afi, Safi)],
    waiting: (Afi, Safi),
    moves: Moves,
    ask: Ask,
    then: Then,
    spare: usize,
    own_keys: bool,
) -> bool {
    let released = if waiting == V4 { V6 } else { V4 };
    let context = format!(
        "{families:?}, {waiting:?} waits, {moves:?}, {ask:?}, {then:?}, {spare}, {own_keys}"
    );
    let (_tx, rx) = mpsc::channel(64);
    let waiters = [(WAITERS[0], released), (WAITERS[1], waiting)];
    let waiter = |(address, family)| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![family],
    };
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: waiters.map(waiter).into(),
        });
    m.handle_update(registering_peer_up(peer_v4(OTHER), 1));
    let clients = CLIENTS.map(|client| {
        let (up, rx) = client_up(client, families);
        m.handle_update(up);
        (rx, Client::default())
    });
    let mut lab = Lab {
        m,
        clients: clients.into(),
        released,
        waiting,
        txn: 0,
    };
    lab.unicast(V4, 1, 0..EARLY);
    lab.unicast(V6, 1, 0..EARLY);
    lab.m.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(OTHER),
        session_id: 1,
        announced: (0..EARLY)
            .map(|n| make_vpn_rib_route(OTHER, n, 100, 100))
            .collect(),
        withdrawn: vec![],
    });
    lab.settle();
    assert_eq!(
        lab.clients[0].1.of(waiting),
        usize::from(EARLY),
        "{context}"
    );
    for (source, family) in waiters {
        for update in receive_only_waiter(peer_v4(source), 1, &[family]) {
            lab.m.handle_update(update);
        }
    }
    lab.unicast(released, 1, 100..100 + LATE);
    if moves != Moves::AfterRelease {
        lab.policy(3);
    }
    let limited = matches!(ask, Ask::RaiseLimit | Ask::RemoveLimit);
    if limited {
        lab.limit(Some(LIMIT));
    }
    if own_keys {
        lab.m.pending_group_admitted.fail_next_allocation_for_test();
    }
    lab.m.handle_update(end_of_rib(WAITERS[0], released));
    lab.settle();
    if moves != Moves::BeforeRelease {
        lab.policy(8);
    }
    lab.miss_a_change();
    lab.settle();
    let mut whole = usize::from(EARLY + LATE) - 10;
    let has = |lab: &Lab, family| lab.clients[0].1.of(family);
    let before = if limited { LIMIT as usize } else { whole };
    assert_eq!(has(&lab, released), before, "{context}: when it is behind");
    assert!(lab.m.selection_deferred(waiting), "{context}");

    if limited {
        // The record has not grown for these.
        lab.unicast(released, 1, 160..160 + MORE);
        lab.settle();
        whole += usize::from(MORE);
        assert_eq!(has(&lab, released), before, "{context}: at its limit");
    }
    let room = &mut lab.m.pending_group_admitted;
    room.set_test_daemon_limit(room.bytes().saturating_add(spare));
    let had_record = lab
        .m
        .pending_group_admitted
        .contains_key(&peer_v4(CLIENTS[0]));
    assert!(had_record, "{context}");
    lab.ask(ask);
    lab.settle();
    let refused = !lab
        .m
        .pending_group_admitted
        .contains_key(&peer_v4(CLIENTS[0]));
    let got = has(&lab, released);
    // Without room, the routes above the old limit can wait for the release.
    let waits = limited && spare != usize::MAX && got == before;
    assert!(got == whole || waits, "{context}: {got} during the wait");
    let client = &lab.clients[0].1;
    assert_eq!(
        client.answers,
        usize::from(ask == Ask::Refresh),
        "{context}"
    );
    assert_eq!(
        client.of(waiting),
        usize::from(EARLY),
        "{context}: it waits"
    );

    lab.then(then);
    lab.m.handle_update(end_of_rib(WAITERS[1], waiting));
    lab.settle();
    assert!(!lab.m.selection_deferred_any(), "{context}");
    assert!(lab.m.dirty_peers.is_empty(), "{context}");
    let (mut up, rx) = client_up(FRESH, families);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = Some(policy(match (then, moves) {
        (Then::Policy | Then::OwnPolicy, _) => 20,
        (_, Moves::BeforeRelease) => 3,
        _ => 8,
    }));
    lab.m.handle_update(up);
    lab.clients.push((rx, Client::default()));
    lab.settle();
    let fresh = &lab.clients[2].1;
    assert_eq!(fresh.of(lab.waiting), usize::from(EARLY) - 10, "{context}");
    let same = if then == Then::OwnPolicy { 1 } else { 2 };
    for (at, (_, client)) in lab.clients[..same].iter().enumerate() {
        let context = format!("{context}: client {at} at the end");
        assert_eq!(client.unicast, fresh.unicast, "{context}");
        assert_eq!(client.vpn, fresh.vpn, "{context}");
    }
    refused
}

const ASKS: [Ask; 4] = [Ask::RaiseLimit, Ask::RemoveLimit, Ask::Refresh, Ask::Resend];

fn every_case(thens: &[Then], spare: usize, own_keys: bool) -> usize {
    let mut refused = 0;
    for (families, waiting) in [
        (&[V4, V6][..], V6),
        (&[V4, V6], V4),
        (&[V4, V6, VPN], V6),
        (&[V4, V6, VPN], V4),
        (&[V4, V6, VPN], VPN),
        (&[V4, VPN], VPN),
    ] {
        for moves in [Moves::BeforeRelease, Moves::AfterRelease, Moves::Both] {
            for ask in ASKS {
                for &then in thens {
                    let refused_now =
                        a_client_behind_asks(families, waiting, moves, ask, then, spare, own_keys);
                    refused += usize::from(refused_now);
                }
            }
        }
    }
    refused
}

/// It gets what it asks for at once, and not only when the last family is
/// released.
#[test]
fn a_client_that_fell_behind_beside_a_hold_gets_what_it_asks_for() {
    for own_keys in [false, true] {
        assert_eq!(every_case(&[Then::Nothing], usize::MAX, own_keys), 0);
    }
}

/// The same with no room for more records of sent routes. The routes of the
/// waiting family that the new policy denies still leave at the release. A
/// client on the shared list would need no more room.
#[test]
fn a_client_behind_without_record_room_still_loses_denied_routes() {
    let thens = [Then::Nothing, Then::Slow, Then::Policy, Then::OwnPolicy];
    assert!(every_case(&thens, 200, true) > 0);
}
