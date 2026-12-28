use super::*;
use std::pin::Pin;
use std::task::{Context, Waker};

mod attributes;
mod partial_resync;

const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 54);
const FIRST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);
const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const ROWS: u32 = 1_032; // one full OLD page and a tail
const POLLS: usize = 512;
const CHANGED: u32 = 0x0001_0002;
type Output = mpsc::Receiver<OutboundRouteUpdate>;
type Wire = HashMap<(Prefix, u32), Vec<u32>>;

fn observe(
    wire: &mut Wire,
    update: &OutboundRouteUpdate,
    mut event: impl FnMut(bool, Prefix, u32),
) {
    for &(p, id) in update.unicast_withdrawals() {
        wire.remove(&(p, id));
        event(false, p, id);
    }
    for row in update
        .announce
        .iter()
        .filter(|r| Some(r.peer) != update.announce_source_exclusion)
    {
        wire.insert((row.prefix, row.path_id), row.communities().to_vec());
        event(true, row.prefix, row.path_id);
    }
}

fn input(announced: Vec<Route>, withdrawn: &[Prefix]) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 0,
        announced,
        withdrawn: withdrawn.iter().map(|&p| (p, 0)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

fn replace(manager: &mut RibManager, members: &[PeerId], policy: &PolicyChain) {
    assert_eq!(
        manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                members, policy
            ))
            .unwrap(),
        [] as [PeerId; 0]
    );
}

/// Keep each receiver draining while building the source inventory. Then read
/// both movers' actual OLD advertisements; the fleet fixture drains its setup.
fn seed(rows: u32, ipv6: bool) -> (BatchedPcbFleet, [Client; 2]) {
    let mut fleet = replacement_readiness_fleet(&deny_prefixes_chain(&[]));
    for start in (0..rows).step_by(128) {
        let announced = (start..rows.min(start + 128))
            .map(|n| {
                if ipv6 {
                    let mut route = make_v6_route(
                        Ipv6Prefix::new(
                            Ipv6Addr::from(0x2001_0db8_0010_u128 << 80 | u128::from(n)),
                            128,
                        ),
                        Ipv6Addr::LOCALHOST,
                    );
                    set_peer(&mut route, peer_v4(SOURCE));
                    route
                } else {
                    make_indexed_route(n, SOURCE)
                }
            })
            .collect();
        fleet.manager.handle_update(input(announced, &[]));
        drain_route_chunks(&mut fleet.manager);
        for rx in &mut fleet.receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    replace(&mut fleet.manager, &fleet.members, &community_chain(OLD));
    let clients: [Client; 2] = std::array::from_fn(|i| {
        let mut c = Client::default();
        c.read(&mut fleet.receivers[i]);
        assert_eq!(c.routes.len(), rows as usize + 4);
        assert!(
            c.routes
                .values()
                .all(|(source, tags)| *source == peer_v4(SOURCE) && tags == &[OLD])
        );
        c.order.clear();
        c
    });
    (fleet, clients)
}

fn allow_except(denied: Prefix) -> PolicyChain {
    let Prefix::V4(prefix) = denied else {
        unreachable!()
    };
    let mut permit = deny_statement(prefix);
    permit.prefix = None;
    permit.action = PolicyAction::Permit;
    permit.modifications.communities_add.push(NEW);
    PolicyChain::new(vec![Policy {
        entries: vec![deny_statement(prefix), permit],
        default_action: PolicyAction::Deny,
    }])
}

fn configure(fleet: &mut BatchedPcbFleet, waiters: &[(Ipv4Addr, &[(Afi, Safi)])]) {
    let (_, rx) = mpsc::channel(1);
    let empty = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    fleet.manager = std::mem::replace(&mut fleet.manager, empty).with_selection_deferral(
        crate::SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: waiters
                .iter()
                .map(|(a, families)| crate::SelectionDeferralWaiterConfig {
                    peer: peer_v4(*a).into(),
                    families: families.to_vec(),
                })
                .collect(),
        },
    );
}

fn session(
    peer: PeerId,
    id: u64,
    families: &[(Afi, Safi)],
    policy: Option<PolicyChain>,
) -> (RibUpdate, Output) {
    let (tx, rx) = mpsc::channel(64);
    let mut up = registration_with_sender(peer, id, tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        ..
    } = &mut up
    {
        *sendable_families = families.to_vec();
        *export_policy = policy;
    }
    (up, rx)
}

fn waiter(addr: Ipv4Addr, id: u64, families: &[(Afi, Safi)]) -> ([RibUpdate; 2], Output) {
    let peer = peer_v4(addr);
    let gr = RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(families.to_vec()),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    };
    let (up, rx) = session(peer, id, families, None);
    ([gr, up], rx)
}

fn eor(addr: Ipv4Addr, id: u64, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(addr),
        session_id: id,
        afi,
        safi,
    }
}

fn mailbox(manager: &mut RibManager) -> mpsc::Sender<RibUpdate> {
    let (tx, rx) = mpsc::channel(16);
    manager.rx = rx;
    tx
}

/// One poll of the ordinary actor, never of a release or retry owner.
async fn turn(actor: Pin<&mut impl Future>) {
    assert!(
        actor
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    tokio::task::yield_now().await;
}

async fn peer_state(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    mut actor: Pin<&mut impl Future>,
) -> crate::PeerOutboundState {
    let (reply, mut response) = oneshot::channel();
    tx.try_send(RibUpdate::QueryPeerOutboundState { peer, reply })
        .unwrap();
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        if let Ok(state) = response.try_recv() {
            return state;
        }
    }
    panic!("no outbound-state reply for {peer}");
}

fn fill(manager: &RibManager, peer: PeerId) {
    let writer = &manager.outbound_peers[&peer];
    while writer.try_send(OutboundRouteUpdate::default()).is_ok() {}
    assert!(manager.outbound_channel_full(peer));
    assert!(manager.dirty_peers.is_empty());
}

fn check_current(client: &Client, wanted: &HashSet<(Prefix, u32)>) {
    assert_eq!(client.markers, 1, "missing or duplicate family marker");
    assert_eq!(client.routes.len(), wanted.len());
    for k in wanted {
        assert_eq!(
            client
                .routes
                .get(k)
                .map(|(peer, tags)| (*peer, tags.as_slice())),
            Some((peer_v4(SOURCE), [NEW].as_slice())),
            "wrong final row {k:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn rostered_waiter_rearms_between_staged_and_terminal_release() {
    let (mut fleet, [mut c, _]) = seed(ROWS, false);
    let key = |n| make_indexed_route(n, SOURCE).prefix;
    let (witness, behind, ahead) = (key(0), key(1), key(ROWS - 1));
    let mut wanted: HashSet<_> = c.routes.keys().copied().collect();
    for k in [witness, behind, ahead] {
        assert!(wanted.remove(&(k, 0)));
    }
    let next = allow_except(witness);
    replace(&mut fleet.manager, &fleet.members[3..], &next);
    configure(&mut fleet, &[(FIRST, &[FAMILY]), (SECOND, &[FAMILY])]);
    let (a, _survivor) = waiter(FIRST, 11, &[FAMILY]);
    let (b, _replacement) = waiter(FIRST, 12, &[FAMILY]);
    for msg in a.into_iter().chain(b) {
        fleet.manager.handle_update(msg);
    }
    assert!(fleet.manager.selection_deferred(FAMILY));
    fleet.manager.owe_eor(fleet.members[0], FAMILY);
    replace(&mut fleet.manager, &fleet.members[..1], &next);
    c.read(&mut fleet.receivers[0]);
    assert!(c.order.iter().all(|&(_, p, _)| matches!(p, Prefix::V6(_))));
    c.order.clear();

    let tx = mailbox(&mut fleet.manager);
    let mut actor = std::pin::pin!(fleet.manager.run_actor());
    tx.try_send(RibUpdate::PeerDown {
        peer: peer_v4(FIRST),
        session_id: 12,
    })
    .unwrap();
    let state = peer_state(&tx, peer_v4(FIRST), actor.as_mut()).await;
    assert_eq!(state.selection_deferral[0].waiter_state, "awaiting_refresh");
    assert_eq!(state.selection_deferral[0].waiter_session_id, Some(11));
    // If OLD can run at Stage, its first withdrawal witnesses that the scan
    // has passed `behind` but not `ahead`. Waiting until terminal is also valid.
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        c.read(&mut fleet.receivers[0]);
        if c.order.contains(&(false, witness, 0)) {
            break;
        }
    }
    assert_eq!(c.markers, 0, "Stage is not release");
    let (messages, _second) = waiter(SECOND, 21, &[FAMILY]);
    for msg in messages {
        tx.try_send(msg).unwrap();
    }
    // Another accepted key behind the cursor stays live, but changes body.
    let mut replacement = make_indexed_route(2, SOURCE);
    let changed = (replacement.prefix, replacement.path_id);
    replacement.attributes = AttrSet::new(vec![PathAttribute::Communities(vec![CHANGED])]);
    tx.try_send(input(vec![replacement], &[behind, ahead]))
        .unwrap();
    let state = peer_state(&tx, peer_v4(SECOND), actor.as_mut()).await;
    let row = &state.selection_deferral[0];
    assert!(row.active && row.blocking_waiters > 0 && row.waiter_session_id == Some(21));
    c.read(&mut fleet.receivers[0]);
    for p in [behind, ahead] {
        assert!(
            c.routes.contains_key(&(p, 0)),
            "withdrawn during rearm: {p:?}"
        );
    }
    assert_eq!(c.markers, 0);
    assert_eq!(c.routes[&changed].1, [OLD]);
    for msg in [
        RibUpdate::BeginRouteRefresh {
            peer: peer_v4(FIRST),
            session_id: 11,
            afi: FAMILY.0,
            safi: FAMILY.1,
        },
        RibUpdate::EndRouteRefresh {
            peer: peer_v4(FIRST),
            session_id: 11,
            afi: FAMILY.0,
            safi: FAMILY.1,
        },
        eor(SECOND, 21, FAMILY),
    ] {
        tx.try_send(msg).unwrap();
    }
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        c.read(&mut fleet.receivers[0]);
        if c.markers != 0 {
            break;
        }
    }
    let (source, mut tags) = c
        .routes
        .remove(&changed)
        .expect("replacement row at marker");
    tags.sort_unstable();
    assert_eq!((source, tags), (peer_v4(SOURCE), vec![CHANGED, NEW]));
    assert!(wanted.remove(&changed));
    check_current(&c, &wanted);
}

#[tokio::test(start_paused = true)]
async fn ending_the_displaced_writer_releases_its_proof_without_canceling_the_successor() {
    let (mut fleet, [mut a, _]) = seed(0, false);
    let peer = fleet.members[0];
    let k = (Prefix::V4(fleet.shared_prefix), 0);
    let next = allow_except(k.0);
    replace(&mut fleet.manager, &fleet.members[3..], &next);
    let _waiter = arm(&mut fleet);
    replace(&mut fleet.manager, &[peer], &next);
    a.read(&mut fleet.receivers[0]);
    assert_eq!(a.routes[&k], (peer_v4(SOURCE), vec![OLD]));
    let (up, mut rx) = session(peer, 2, &[FAMILY], Some(community_chain(OLD)));
    let m = &mut fleet.manager;
    m.handle_update(up);
    assert!(m.pending_group_admitted.parked_policy_proof(peer, 0));
    let bytes = m.pending_group_admitted.bytes();
    m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 0,
    });
    assert!(!m.pending_group_admitted.parked_policy_proof(peer, 0));
    assert!(m.pending_group_admitted.bytes() < bytes);
    let tx = mailbox(m);
    let mut actor = std::pin::pin!(fleet.manager.run_actor());
    tx.try_send(eor(FIRST, 83, FAMILY)).unwrap();
    let mut b = Client::default();
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        b.read(&mut rx);
        if b.markers != 0 {
            break;
        }
    }
    let expected: HashMap<_, _> = a
        .routes
        .into_iter()
        .filter(|((p, _), _)| matches!(p, Prefix::V4(_)))
        .collect();
    assert_eq!(b.routes, expected);
    assert_eq!(b.markers, 1);
}

/// A fleet whose first member's policy writer was displaced by session 2, so
/// that its proof is parked.
fn displaced_writer() -> (BatchedPcbFleet, PeerId, Output) {
    let (mut fleet, [mut a, _]) = seed(0, false);
    let peer = fleet.members[0];
    let next = allow_except(Prefix::V4(fleet.shared_prefix));
    replace(&mut fleet.manager, &fleet.members[3..], &next);
    let _waiter = arm(&mut fleet);
    replace(&mut fleet.manager, &[peer], &next);
    a.read(&mut fleet.receivers[0]);
    let m = &mut fleet.manager;
    m.owe_eor(peer, FAMILY);
    m.pending_refresh.entry(peer).or_default().insert(FAMILY);
    m.pending_refresh_suppress_eor.insert((peer, FAMILY));
    let (up, output) = session(peer, 2, &[FAMILY], Some(community_chain(OLD)));
    m.handle_update(up);
    assert!(m.pending_group_admitted.parked_policy_proof(peer, 0));
    (fleet, peer, output)
}

/// A displaced policy writer's proof is released when its neighbor is deleted
/// or when a new session takes its ID.
#[tokio::test(start_paused = true)]
async fn a_displaced_policy_proof_ends_with_its_session() {
    for deleted in [true, false] {
        let (mut fleet, peer, _output) = displaced_writer();
        let m = &mut fleet.manager;
        let bytes = m.pending_group_admitted.bytes();
        let (reused, _new) = session(peer, 0, &[FAMILY], Some(community_chain(OLD)));
        m.handle_update(if deleted {
            RibUpdate::PeerDeleted {
                peer,
                label: None,
                keep_series: false,
            }
        } else {
            reused
        });
        assert!(!m.pending_group_admitted.parked_policy_proof(peer, 0));
        assert!(!deleted || m.pending_group_admitted.bytes() < bytes);
    }
}

/// When the session that displaced it ends, a policy writer has its owed
/// End-of-RIB and refresh back.
#[tokio::test(start_paused = true)]
async fn a_restored_policy_writer_has_its_owed_markers_back() {
    let (mut fleet, peer, _output) = displaced_writer();
    let m = &mut fleet.manager;
    m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 2,
    });
    assert!(!m.pending_group_admitted.parked_policy_proof(peer, 0));
    assert!(m.selection_deferred_refresh[&FAMILY].contains(&peer));
    assert!(m.pending_refresh_suppress_eor.contains(&(peer, FAMILY)));
    assert!(m.eor.owes(peer, FAMILY));
}

#[tokio::test(start_paused = true)]
async fn collision_survivor_receives_its_table_and_marker_after_release_on_the_other_session() {
    Box::pin(collision_failback(false, false)).await;
}

#[tokio::test(start_paused = true)]
async fn collision_survivor_loses_its_newly_denied_old_route_before_its_marker() {
    Box::pin(collision_failback(true, false)).await;
}

#[tokio::test(start_paused = true)]
async fn collision_survivor_restores_its_permitted_routes_before_its_marker() {
    Box::pin(collision_failback(true, true)).await;
}

fn apply_survivor_policy(
    manager: &mut RibManager,
    peer: PeerId,
    next: &PolicyChain,
    restore: bool,
) {
    manager.handle_update(RibUpdate::SetPeerSessionExportPolicy {
        peer,
        session_id: 0,
        export_policy: Some(next.clone()),
    });
    if restore {
        let receipts = manager
            .restore_export_policy_replacements_deferring_residual(batch_replacements(
                &[peer],
                next,
            ))
            .unwrap();
        assert_eq!(
            receipts,
            [crate::update::PeerExportPolicyRestoreReceipt::Restored {
                peer,
                original_matched: false,
            }]
        );
    } else {
        replace(manager, &[peer], next);
    }
}

async fn collision_failback(deny_old_route: bool, restore: bool) {
    let (mut fleet, [mut a, _]) = seed(0, false);
    let k = (Prefix::V4(fleet.shared_prefix), 0);
    let next = if deny_old_route {
        allow_except(k.0)
    } else {
        community_chain(NEW)
    };
    let peer = fleet.members[0];
    assert_eq!(a.routes[&k], (peer_v4(SOURCE), vec![OLD]));
    let mut wanted: HashSet<_> = a.routes.keys().copied().collect();
    replace(&mut fleet.manager, &fleet.members[3..], &next);
    let _w = arm(&mut fleet);
    fleet.manager.owe_eor(peer, FAMILY);
    // The session accepts the policy before the manager commits the outbound
    // move. A's later collision registration must use that accepted policy.
    apply_survivor_policy(&mut fleet.manager, peer, &next, restore);
    a.read(&mut fleet.receivers[0]);
    assert!(a.order.iter().all(|&(_, p, _)| matches!(p, Prefix::V6(_))));
    let tx = mailbox(&mut fleet.manager);
    let mut actor = std::pin::pin!(fleet.manager.run_actor());
    // B is concurrent, not an explicit supersession of A. B receives its
    // own IPv4 table and marker; A's registration becomes current again later.
    let (up, mut b_rx) = session(peer, 2, &[FAMILY], Some(community_chain(OLD)));
    tx.try_send(up).unwrap();
    tx.try_send(eor(FIRST, 83, FAMILY)).unwrap();
    let mut b = Client::default();
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        b.read(&mut b_rx);
        if b.markers != 0 {
            break;
        }
    }
    assert_eq!(b.markers, 1);
    assert_eq!(
        b.routes.len(),
        wanted
            .iter()
            .filter(|(p, _)| matches!(p, Prefix::V4(_)))
            .count()
    );
    for &(p, id) in &wanted {
        if matches!(p, Prefix::V4(_)) {
            assert_eq!(b.routes[&(p, id)], (peer_v4(SOURCE), vec![OLD]));
        }
    }
    a.read(&mut fleet.receivers[0]);
    assert_eq!(a.markers, 0);
    assert_eq!(a.routes[&k], (peer_v4(SOURCE), vec![OLD]));
    tx.try_send(RibUpdate::PeerDown {
        peer,
        session_id: 2,
    })
    .unwrap();
    let (reply, mut waiting) = oneshot::channel();
    tx.try_send(RibUpdate::QueryOutboundConvergence { reply })
        .unwrap();
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        a.read(&mut fleet.receivers[0]);
        if a.markers != 0 {
            break;
        }
    }
    let waiting = waiting.try_recv().unwrap();
    assert_eq!(waiting.pending_peers, 1, "A still holds its old routes");
    if deny_old_route {
        assert_eq!(a.markers, 1, "A never received its marker on failback");
        assert!(
            a.order.contains(&(false, k.0, k.1)) && !a.routes.contains_key(&k),
            "A's table at its marker still contains the denied OLD row: {:?}; delivered {:?}",
            a.routes.get(&k),
            a.order
        );
        assert!(wanted.remove(&k));
    }
    check_current(&a, &wanted);

    queue_refresh(&tx, peer, 0, FAMILY.0);
    let mut refresh = RefreshReceiver::default();
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        refresh.drain(&mut fleet.receivers[0]);
        if refresh.order.contains(&"EoRR") {
            break;
        }
    }
    assert_eq!(
        refresh.order,
        ["BoRR", "EoRR"],
        "orphaned page held the survivor's refresh"
    );
    assert_eq!(
        refresh.held.keys().copied().collect::<HashSet<_>>(),
        wanted
            .into_iter()
            .filter(|(p, _)| matches!(p, Prefix::V4(_)))
            .collect()
    );
}

#[tokio::test(start_paused = true)]
async fn a_full_ipv4_writer_cannot_clock_each_page_of_a_healthy_ipv6_release() {
    let (mut fleet, [_, mut healthy]) = seed(ROWS, true);
    let expected: HashSet<_> = healthy
        .routes
        .keys()
        .filter(|(p, _)| matches!(p, Prefix::V6(_)))
        .copied()
        .collect();
    let next = community_chain(NEW);
    replace(&mut fleet.manager, &fleet.members[3..], &next);
    configure(&mut fleet, &[(FIRST, &[FAMILY, V6])]);
    let (messages, mut waiter_rx) = waiter(FIRST, 11, &[FAMILY, V6]);
    for m in messages {
        fleet.manager.handle_update(m);
    }
    assert!(fleet.manager.selection_deferred(FAMILY) && fleet.manager.selection_deferred(V6));
    fleet.manager.owe_eor(fleet.members[1], FAMILY);
    fleet.manager.owe_eor(fleet.members[1], V6);
    replace(&mut fleet.manager, &fleet.members[..2], &next);
    healthy.read(&mut fleet.receivers[1]);
    assert_eq!(healthy.order, [] as [(bool, Prefix, u32); 0]);
    fill(&fleet.manager, fleet.members[0]);
    let tx = mailbox(&mut fleet.manager);
    let actor = tokio::spawn(fleet.manager.run_actor());
    tx.try_send(eor(FIRST, 11, FAMILY)).unwrap();
    for _ in 0..POLLS {
        tokio::task::yield_now().await;
        healthy.read(&mut fleet.receivers[1]);
        while waiter_rx.try_recv().map(delivered).is_ok() {}
        if healthy.markers != 0 {
            break;
        }
    }
    assert_eq!(
        healthy.markers, 1,
        "first release must leave only the blocked IPv4 writer"
    );
    let before = tokio::time::Instant::now();
    tx.try_send(eor(FIRST, 11, V6)).unwrap();
    let mut replayed = HashSet::new();
    let mut markers = 0;
    for _ in 0..POLLS {
        tokio::task::yield_now().await;
        while waiter_rx.try_recv().map(delivered).is_ok() {}
        while let Ok(update) = fleet.receivers[1].try_recv().map(delivered) {
            for row in &*update.announce {
                assert_eq!(markers, 0, "row after IPv6 End-of-RIB");
                assert_eq!(row.communities(), &[NEW]);
                assert_eq!(row.peer, peer_v4(SOURCE));
                replayed.insert((row.prefix, row.path_id));
            }
            assert_eq!(update.unicast_withdrawals().count(), 0);
            markers += update.end_of_rib.iter().filter(|&&f| f == V6).count();
        }
        if markers > 0 {
            break;
        }
    }
    assert_eq!(tokio::time::Instant::now(), before);
    assert_eq!(
        fleet.receivers[0].capacity(),
        0,
        "blocked writer was never drained"
    );
    assert_eq!(markers, 1, "IPv6 release stalled on the parked IPv4 writer");
    assert_eq!(replayed, expected);
    drop(tx);
    actor.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_drained_writer_retries_before_another_same_family_replay_finishes() {
    let (mut fleet, mut clients) = seed(ROWS, false);
    let witness = make_indexed_route(0, SOURCE).prefix;
    let next = allow_except(witness);
    let mut wanted: HashSet<_> = clients[0].routes.keys().copied().collect();
    assert!(wanted.remove(&(witness, 0)));
    replace(&mut fleet.manager, &fleet.members[3..], &next);
    let _waiter = arm(&mut fleet);
    for &p in &fleet.members[..2] {
        fleet.manager.owe_eor(p, FAMILY);
    }
    replace(&mut fleet.manager, &fleet.members[..2], &next);
    for (c, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
        c.read(rx);
        assert!(c.order.iter().all(|&(_, p, _)| matches!(p, Prefix::V6(_))));
        c.order.clear();
    }
    fill(&fleet.manager, fleet.members[0]);
    let tx = mailbox(&mut fleet.manager);
    let mut actor = std::pin::pin!(fleet.manager.run_actor());
    tx.try_send(eor(FIRST, 83, FAMILY)).unwrap();
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        clients[1].read(&mut fleet.receivers[1]);
        if clients[1].order.contains(&(false, witness, 0)) {
            break;
        }
    }
    assert!(
        clients[1].order.contains(&(false, witness, 0)),
        "healthy OLD page did not run"
    );
    assert_eq!(clients[1].markers, 0);
    clients[0].read(&mut fleet.receivers[0]);
    assert_eq!(clients[0].order, [] as [(bool, Prefix, u32); 0]);
    // One ordinary retry is due while the other writer still has pages.
    tokio::time::advance(DIRTY_RESYNC_INTERVAL).await;
    for _ in 0..POLLS {
        turn(actor.as_mut()).await;
        for (c, rx) in clients.iter_mut().zip(&mut fleet.receivers) {
            c.read(rx);
        }
        if clients[1].markers != 0 {
            assert!(
                clients[0].order.contains(&(false, witness, 0)),
                "the drained writer missed its retry until the healthy replay was exhausted"
            );
        }
        if clients.iter().all(|c| c.markers != 0) {
            break;
        }
    }
    for c in clients {
        check_current(&c, &wanted);
    }
}

/// OLD denies a received IPv6 row and NEW permits it during the hold; both refused successors lack it until release.
#[test]
fn refused_held_movers_receive_a_newly_permitted_ipv6_row_only_at_release() {
    let (mut fleet, [mut refused_a, mut refused_b]) = seed(0, true);
    let added = Prefix::V6(Ipv6Prefix::new("2001:db8:54::".parse().unwrap(), 48));
    let expected: HashSet<_> = refused_a.routes.keys().copied().collect();
    assert!(expected.contains(&(added, 0)));
    // OLD denies the received row outright: neither successor has it.
    replace(
        &mut fleet.manager,
        &fleet.members,
        &deny_prefixes_chain(&[added]),
    );
    refused_a.read(&mut fleet.receivers[0]);
    refused_b.read(&mut fleet.receivers[1]);
    assert!(
        !refused_a.routes.contains_key(&(added, 0)) && !refused_b.routes.contains_key(&(added, 0)),
        "OLD still carried the denied row"
    );
    // Populate NEW before the hold: its shared delta really contains `added`.
    let next = community_chain(NEW);
    replace(&mut fleet.manager, &fleet.members[3..], &next);
    configure(&mut fleet, &[(FIRST, &[V6])]);
    let (messages, _waiter_rx) = waiter(FIRST, 11, &[V6]);
    for message in messages {
        fleet.manager.handle_update(message);
    }
    assert!(fleet.manager.selection_deferred(V6));
    let m = &mut fleet.manager;
    m.pending_group_admitted.set_test_peer_limit(0);
    for &peer in &fleet.members[..2] {
        m.release_group_admitted_keys(peer);
        assert!(!m.capture_group_admitted_keys_for_send(peer));
        assert!(m.admission_proof_refused(peer));
    }
    m.pending_group_admitted
        .set_test_peer_limit(crate::manager::update_groups::admitted_recovery::PEER_LIMIT_BYTES);
    refused_a.read(&mut fleet.receivers[0]);
    refused_b.read(&mut fleet.receivers[1]);
    refused_a.order.clear();
    refused_b.order.clear();
    let deferred = m
        .apply_export_policy_replacements_deferring_residual(batch_replacements(
            &fleet.members[..3],
            &next,
        ))
        .unwrap();
    refused_a.read(&mut fleet.receivers[0]);
    refused_b.read(&mut fleet.receivers[1]);
    let assert_held = |client: &Client| {
        assert!(
            !client
                .order
                .iter()
                .any(|&(announce, p, _)| announce && matches!(p, Prefix::V6(_))),
            "ordinary IPv6 announcement before release"
        );
        assert!(!client.routes.contains_key(&(added, 0)));
    };
    assert_held(&refused_a);
    assert_held(&refused_b);
    assert_eq!(deferred.as_slice(), &fleet.members[..2]);
    let receipt = m.authoritative_transition_receipts.last().unwrap();
    assert_eq!((receipt.shared_members, receipt.deferred_members), (1, 2));
    finish_paced_replacements(m, deferred, &next);
    refused_a.read(&mut fleet.receivers[0]);
    refused_b.read(&mut fleet.receivers[1]);
    assert_held(&refused_a);
    assert_held(&refused_b);
    m.handle_update(eor(FIRST, 11, V6));
    for _ in 0..POLLS {
        refused_a.read(&mut fleet.receivers[0]);
        refused_b.read(&mut fleet.receivers[1]);
        let release = m.unicast_release_runnable();
        let late = m.next_late_release_join().is_some();
        let tick = m.resync_tick_pending();
        if !release && !late && !tick {
            break;
        }
        if release {
            m.advance_unicast_release();
        }
        if late {
            m.recover_late_release_join();
        }
        if tick {
            m.resync_dirty_peers_bounded();
        }
    }
    refused_a.read(&mut fleet.receivers[0]);
    refused_b.read(&mut fleet.receivers[1]);
    for client in [&refused_a, &refused_b] {
        assert_eq!(
            client.routes.keys().copied().collect::<HashSet<_>>(),
            expected
        );
        assert_eq!(client.routes[&(added, 0)], (peer_v4(SOURCE), vec![NEW]));
    }
}

mod retry_rotation;
