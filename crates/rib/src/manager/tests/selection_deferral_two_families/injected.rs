//! First tables in pages beside a held family that has routes already: injected
//! ones, which the hold lets pass, and ones from before the hold, which wait.

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, poll_fn};
use std::task::Poll;

use super::super::outbound_prefix_limits::{apply, limit_config, prepare};
use super::*;
use crate::manager::slice_timing::checkpoint_count;
use rustbgpd_telemetry::reason_labels::OutboundCommitRefusal;

const ROWS: u32 = 5_000;

/// IPv4 is live with `ROWS` routes. IPv6 waits and has one injected blackhole.
/// `before` arrives before the wait begins and brings `early` IPv6 routes.
fn live_beside_injected(
    rx: mpsc::Receiver<RibUpdate>,
    before: Vec<RibUpdate>,
    early: usize,
) -> RibManager {
    let mut manager = manager(rx);
    for update in before {
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
    }
    manager.initial_member_replays.min_routes = Some(1);
    for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        manager.handle_update(update);
    }
    manager.handle_update(update(SOURCE, v4_rows(ROWS)));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut manager);
    manager.handle_update(inject(blackhole(0)));
    assert!(!manager.selection_convergence_held(V4) && manager.selection_deferred(V6));
    assert_eq!(manager.loc_rib.family_lens().unicast[1], 1 + early);
    manager
}

/// The first of the waiter's own prefixes, or a prefix that only we have.
fn blackhole(n: u16) -> Route {
    let mut route = v6_blackhole();
    let third = if n == 0 { 0 } else { 0x8000 + n };
    route.prefix = Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, third, 0, 0, 0, 0, 0),
        48,
    ));
    route
}

fn ordinary(n: u16) -> Route {
    let mut route = blackhole(n);
    let mut attributes = route.attributes.to_vec();
    attributes.pop();
    route.attributes = AttrSet::new(attributes);
    route
}

fn inject(route: Route) -> RibUpdate {
    let reply = oneshot::channel().0;
    RibUpdate::InjectRoute { route, reply }
}

fn withdraw(route: &Route) -> RibUpdate {
    RibUpdate::WithdrawInjected {
        prefix: route.prefix,
        path_id: route.path_id,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply: oneshot::channel().0,
    }
}

#[derive(Default)]
struct Seen {
    rows: BTreeMap<Prefix, crate::PeerId>,
    /// The rows whose last copy had a MED.
    with_med: BTreeSet<Prefix>,
    sent: BTreeMap<Prefix, usize>,
    markers: Vec<(Afi, Safi)>,
    largest: usize,
}

impl Seen {
    fn read(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(update) = rx.try_recv() {
            self.largest = self.largest.max(update.announce.len());
            for (prefix, _) in update.unicast_withdrawals() {
                self.rows.remove(prefix);
            }
            for route in update.announce.iter() {
                self.rows.insert(route.prefix, route.peer);
                if route.med_attr().is_some() {
                    self.with_med.insert(route.prefix);
                } else {
                    self.with_med.remove(&route.prefix);
                }
                *self.sent.entry(route.prefix).or_default() += 1;
            }
            self.markers.extend(&update.end_of_rib);
        }
    }

    fn ipv6(&self) -> BTreeMap<Prefix, crate::PeerId> {
        let v6 = |prefix: &Prefix| matches!(prefix, Prefix::V6(_));
        let rows = self.rows.iter().filter(|(prefix, _)| v6(prefix));
        rows.map(|(prefix, peer)| (*prefix, *peer)).collect()
    }
}

/// What happens to the injected routes while the first client's pages run and
/// before the second client joins.
#[derive(Clone, Copy, Debug)]
enum Change {
    Nothing,
    Added,
    Withdrawn,
    /// The same prefix without the community: the hold keeps it back.
    Ordinary,
    /// More of them than one page has rows.
    Many,
}

/// Every client gets IPv4 in pages, and the injected routes before the release.
/// A learned route for the same prefix waits, even if it is better. The release
/// sends each other route once.
#[tokio::test(start_paused = true)]
async fn injected_routes_beside_a_hold_keep_first_tables_in_pages() {
    for change in [
        Change::Nothing,
        Change::Added,
        Change::Withdrawn,
        Change::Ordinary,
        Change::Many,
    ] {
        for better in [false, true] {
            let (tx, rx) = mpsc::channel(64);
            let mut manager = live_beside_injected(rx, vec![], 0);
            let metrics = manager.metrics.clone();
            let clients = [CLIENT, Ipv4Addr::new(192, 0, 2, 4)];
            let (up, first) = client_up(clients[0], &[V4, V6]);
            manager.handle_update(up);
            assert!(
                manager.is_initial_member_replay(peer_v4(clients[0])),
                "{change:?}: the IPv4 table went out in one turn"
            );
            match change {
                Change::Nothing => {}
                Change::Added => manager.handle_update(inject(blackhole(1))),
                Change::Withdrawn => manager.handle_update(withdraw(&blackhole(0))),
                Change::Ordinary => manager.handle_update(inject(ordinary(0))),
                Change::Many => {
                    for n in 1..=1_100 {
                        manager.handle_update(inject(blackhole(n)));
                    }
                }
            }
            let mut held: BTreeMap<_, _> = match change {
                Change::Nothing => 0..1,
                Change::Added => 0..2,
                Change::Withdrawn | Change::Ordinary => 0..0,
                Change::Many => 0..1_101,
            }
            .map(|n| (blackhole(n).prefix, crate::PeerId::LOCAL))
            .collect();
            let (up, second) = client_up(clients[1], &[V4, V6]);
            manager.handle_update(up);
            assert_paced_fallbacks(&metrics, &[]);

            let actor = tokio::spawn(manager.run_actor());
            let mut readers = vec![(first, Seen::default()), (second, Seen::default())];
            for stage in ["joined", "learned", "released"] {
                let released = stage == "released";
                if stage == "learned" {
                    let mut rows = v6_rows(300);
                    let mut attributes = rows[0].attributes.to_vec();
                    attributes.retain(|a| !matches!(a, PathAttribute::LocalPref(_)));
                    attributes.push(PathAttribute::LocalPref(if better { 500 } else { 1 }));
                    rows[0].attributes = AttrSet::new(attributes);
                    tx.send(update(V6_WAITER, rows)).await.unwrap();
                    let (up, third) = client_up(Ipv4Addr::new(192, 0, 2, 5), &[V4, V6]);
                    tx.send(up).await.unwrap();
                    readers.push((third, Seen::default()));
                }
                if released {
                    for row in v6_rows(300) {
                        held.entry(row.prefix).or_insert(row.peer);
                    }
                    let learned = better || matches!(change, Change::Withdrawn);
                    let winner = if learned {
                        peer_v4(V6_WAITER)
                    } else {
                        crate::PeerId::LOCAL
                    };
                    held.insert(blackhole(0).prefix, winner);
                    tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap();
                }
                // Each page waits for the reader.
                for _ in 0..200 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    for (rx, seen) in &mut readers {
                        seen.read(rx);
                    }
                }
                for (n, (_, seen)) in readers.iter().enumerate() {
                    let context = format!("{change:?} {better} {stage}, client {n}");
                    assert_eq!(seen.ipv6(), held, "{context}");
                    let markers: &[_] = if released { &[V4, V6] } else { &[V4] };
                    assert_eq!(seen.markers, markers, "{context}");
                    assert_eq!(
                        seen.rows.len() - held.len(),
                        usize::try_from(ROWS).unwrap(),
                        "{context}"
                    );
                    assert!(seen.largest <= 1_024, "{context}: {} rows", seen.largest);
                    // Only the prefix that changes its route can come again.
                    let again = seen.sent.iter().filter(|(_, sent)| **sent > 1);
                    let again: Vec<_> = again.map(|(prefix, _)| *prefix).collect();
                    assert!(
                        again.is_empty() || (released && better && again == [blackhole(0).prefix]),
                        "{context}: sent again: {again:?}"
                    );
                }
            }
            drop(tx);
            actor.await.unwrap();
            assert_paced_fallbacks(&metrics, &[]);
        }
    }
}

const NEIGHBOR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 6);
const EARLY_CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

/// `rows` IPv6 routes that only the neighbor sends, which nobody waits for.
fn neighbor_rows(rows: u16) -> Vec<Route> {
    let mut routes = v6_rows(rows);
    for (n, route) in (0..).zip(&mut routes) {
        set_peer(route, peer_v4(NEIGHBOR));
        route.prefix = blackhole(1 + n).prefix;
    }
    routes
}

/// The neighbor connects first and sends `rows` IPv6 routes.
fn neighbor_first(rows: u16) -> Vec<RibUpdate> {
    let mut updates = Vec::from(receive_only_waiter(peer_v4(NEIGHBOR), 1, &[V6]));
    updates.push(update(NEIGHBOR, neighbor_rows(rows)));
    updates
}

/// What happens to the early routes, or to a client, inside the hold.
#[derive(Clone, Copy, Debug)]
enum Inside {
    Nothing,
    /// While the first client's pages run.
    WithdrawnEarly,
    /// After the clients have their IPv4 tables.
    WithdrawnLate,
    Refresh,
    /// The clients lose their export policy, one half with each command.
    PolicyMove,
    /// The same while their pages run.
    PolicyMoveEarly,
    /// The dataset that the policy reads changes, after the pages or in them.
    Dataset,
    DatasetEarly,
    /// The waiter sends every early prefix too, as a better route.
    Replaced,
    /// The release of the held family begins while the pages run.
    ReleasedEarly,
}

/// Routes that the held family had selected before the wait began, an injected
/// one or a neighbor's, do not send joining clients back to one turn. The pages
/// skip them and the release sends each one once, whether or not the clients'
/// group had them already.
#[tokio::test(start_paused = true)]
async fn routes_from_before_the_hold_wait_for_the_release() {
    let changes = [
        Inside::Nothing,
        Inside::WithdrawnEarly,
        Inside::WithdrawnLate,
        Inside::Refresh,
        Inside::PolicyMove,
        Inside::PolicyMoveEarly,
        Inside::Dataset,
        Inside::DatasetEarly,
        Inside::Replaced,
        Inside::ReleasedEarly,
    ];
    for change in changes {
        for (neighbor, early_client) in [(false, false), (false, true), (true, false), (true, true)]
        {
            early_routes_wait(change, neighbor, early_client).await;
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one history keeps the join, the change, the release and their checks in order"
)]
async fn early_routes_wait(change: Inside, neighbor: bool, early_client: bool) {
    let context = format!("{change:?}, neighbor {neighbor}, early client {early_client}");
    let evaluates_again = matches!(
        change,
        Inside::PolicyMove | Inside::PolicyMoveEarly | Inside::Dataset | Inside::DatasetEarly
    );
    let policy =
        evaluates_again.then(|| crate::manager::tests::update_groups::community_chain(0x0002_0001));
    let client = |n: u8| {
        let (mut up, rx) = client_up(Ipv4Addr::new(192, 0, 2, n), &[V4, V6]);
        let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
            unreachable!()
        };
        export_policy.clone_from(&policy);
        (up, rx)
    };
    let (tx, rx) = mpsc::channel(64);
    let mut early = ordinary(0);
    early.prefix = blackhole(1).prefix;
    let (rows, mut before) = if neighbor {
        (2_500, neighbor_first(2_500))
    } else {
        (1, vec![inject(early.clone())])
    };
    let early_prefixes: Vec<Prefix> = (1..=rows).map(|n| blackhole(n).prefix).collect();
    let early_peer = if neighbor {
        peer_v4(NEIGHBOR)
    } else {
        crate::PeerId::LOCAL
    };
    let mut old = None;
    if early_client {
        // Its group has the early routes before the hold begins.
        let (mut up, rx) = client_up(EARLY_CLIENT, &[V4, V6]);
        let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
            unreachable!()
        };
        export_policy.clone_from(&policy);
        before.push(up);
        old = Some((rx, Seen::default()));
    }
    let mut manager = live_beside_injected(rx, before, usize::from(rows));
    let metrics = manager.metrics.clone();
    let (up, first) = client(20);
    manager.handle_update(up);
    assert!(
        manager.is_initial_member_replay(peer_v4(Ipv4Addr::new(192, 0, 2, 20))),
        "{context}: the IPv4 table went out in one turn"
    );
    let gone = || {
        if neighbor {
            let mut message = update(NEIGHBOR, vec![]);
            let RibUpdate::RoutesReceived { withdrawn, .. } = &mut message else {
                unreachable!()
            };
            withdrawn.extend(early_prefixes.iter().map(|prefix| (*prefix, 0)));
            message
        } else {
            withdraw(&early)
        }
    };
    if matches!(change, Inside::WithdrawnEarly) {
        manager.handle_update(gone());
    }
    let (up, second) = client(21);
    manager.handle_update(up);
    let actor = tokio::spawn(manager.run_actor());
    match change {
        Inside::ReleasedEarly => tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap(),
        Inside::PolicyMoveEarly => {
            for (n, paced) in [(20, false), (21, true)] {
                drop_policy(&tx, n, paced).await;
            }
        }
        Inside::DatasetEarly => change_dataset(&tx).await,
        _ => {}
    }
    let mut readers = vec![(first, Seen::default()), (second, Seen::default())];
    let mut held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
    for released in [false, true] {
        if released && !matches!(change, Inside::ReleasedEarly) {
            match change {
                Inside::WithdrawnLate => tx.send(gone()).await.unwrap(),
                Inside::Refresh => {
                    for (n, (afi, safi)) in [(20, V4), (20, V6), (21, V6)] {
                        let request = RibUpdate::RouteRefreshRequest {
                            queued: Arc::default(),
                            peer: peer_v4(Ipv4Addr::new(192, 0, 2, n)),
                            session_id: 1,
                            afi,
                            safi,
                        };
                        tx.send(request).await.unwrap();
                    }
                }
                Inside::PolicyMove => {
                    for (n, paced) in [(20, false), (21, true)] {
                        drop_policy(&tx, n, paced).await;
                    }
                }
                Inside::Dataset => change_dataset(&tx).await,
                Inside::Replaced => {
                    let mut rows = neighbor_rows(rows);
                    for row in &mut rows {
                        set_peer(row, peer_v4(V6_WAITER));
                        let mut attributes = row.attributes.to_vec();
                        attributes.retain(|a| !matches!(a, PathAttribute::LocalPref(_)));
                        attributes.push(PathAttribute::LocalPref(500));
                        row.attributes = AttrSet::new(attributes);
                    }
                    tx.send(update(V6_WAITER, rows)).await.unwrap();
                }
                _ => {}
            }
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                for (rx, seen) in &mut readers {
                    seen.read(rx);
                }
            }
            for (_, seen) in &readers {
                assert_eq!(seen.ipv6(), held, "{context}: after the change");
            }
            tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap();
        }
        let released = released || matches!(change, Inside::ReleasedEarly);
        if released && !matches!(change, Inside::WithdrawnEarly | Inside::WithdrawnLate) {
            let winner = if matches!(change, Inside::Replaced) {
                peer_v4(V6_WAITER)
            } else {
                early_peer
            };
            held.extend(early_prefixes.iter().map(|prefix| (*prefix, winner)));
        }
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            for (rx, seen) in &mut readers {
                seen.read(rx);
            }
        }
        for (n, (_, seen)) in readers.iter().enumerate() {
            let context = format!("{context}, released {released}, client {n}");
            assert_eq!(seen.ipv6(), held, "{context}");
            let v4 = seen.rows.len() - held.len();
            assert_eq!(v4, usize::try_from(ROWS).unwrap(), "{context}");
            // A refresh in the hold resends in one turn, with or without pages.
            assert!(
                seen.largest <= 1_024 || evaluates_again || matches!(change, Inside::Refresh),
                "{context}: {} rows",
                seen.largest
            );
            for family in [V4, V6] {
                let expected = released || family == V4;
                assert_eq!(seen.markers.contains(&family), expected, "{context}");
            }
            // A refresh and a new policy send routes again, and so do pages
            // that run when the release changes their keys.
            if !(evaluates_again || matches!(change, Inside::Refresh | Inside::ReleasedEarly)) {
                let again: Vec<_> = seen.sent.iter().filter(|(_, sent)| **sent > 1).collect();
                assert!(again.is_empty(), "{context}: {again:?}");
            }
        }
    }
    drop(tx);
    actor.await.unwrap();
    if let Some((mut rx, mut seen)) = old {
        seen.read(&mut rx);
        assert_eq!(seen.ipv6(), held, "{context}: the early client");
    }
    if matches!(
        change,
        Inside::Nothing | Inside::WithdrawnEarly | Inside::WithdrawnLate | Inside::Replaced
    ) {
        assert_paced_fallbacks(&metrics, &[]);
    }
}

/// Two clients share the pages, and the second one does not read. Either the
/// first one gets a whole log ahead of it, and then the second one leaves for
/// pages of its own, which skip the route from before the hold too. Or its
/// pages still run when the release begins, which gives it pages of its own.
#[tokio::test(start_paused = true)]
async fn a_client_behind_the_shared_pages_gets_the_early_route_at_the_release() {
    for ahead in [true, false] {
        let (tx, rx) = mpsc::channel(64);
        let mut early = ordinary(0);
        early.prefix = blackhole(1).prefix;
        // The group has the route already.
        let (up, _old) = client_up(EARLY_CLIENT, &[V4, V6]);
        let mut manager = live_beside_injected(rx, vec![inject(early.clone()), up], 1);
        manager.initial_member_replays.cohort_log_pages = ahead.then_some(2);
        let metrics = manager.metrics.clone();
        let mut readers = Vec::new();
        for (n, room) in [(20, 64), (21, 2)] {
            let (mut up, _) = client_up(Ipv4Addr::new(192, 0, 2, n), &[V4, V6]);
            let RibUpdate::PeerUp { outbound_tx, .. } = &mut up else {
                unreachable!()
            };
            let rx;
            (*outbound_tx, rx) = mpsc::channel(room);
            manager.handle_update(up);
            readers.push((rx, Seen::default()));
        }
        let actor = tokio::spawn(manager.run_actor());
        let mut held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
        for released in [false, true] {
            if released {
                tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap();
                held.insert(early.prefix, crate::PeerId::LOCAL);
            }
            // In the hold, the second client reads after the first one is done.
            for turn in 0..2_000 {
                if turn < 1_000 {
                    tokio::task::yield_now().await;
                } else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                let reading = if released || (ahead && turn >= 1_500) {
                    2
                } else {
                    1
                };
                for (rx, seen) in &mut readers[..reading] {
                    seen.read(rx);
                }
            }
            for (n, (_, seen)) in readers.iter().enumerate() {
                if n == 1 && !released && !ahead {
                    continue;
                }
                let context = format!("ahead {ahead}, released {released}, client {n}");
                assert_eq!(seen.ipv6(), held, "{context}");
                let markers: &[_] = if released { &[V4, V6] } else { &[V4] };
                assert_eq!(seen.markers, markers, "{context}");
                assert!(seen.largest <= 1_024, "{context}: {} rows", seen.largest);
                let v4 = seen.rows.len() - held.len();
                assert_eq!(v4, usize::try_from(ROWS).unwrap(), "{context}");
            }
        }
        drop(tx);
        actor.await.unwrap();
        let cause = if ahead {
            "cohort_lag"
        } else {
            "release_fanout"
        };
        assert_paced_fallbacks(&metrics, &[("initial_replay", cause, 1.0)]);
    }
}

/// An injected route passes the hold and is the best one, but its control
/// community keeps it from the client. A client in a group with a best route
/// per client falls back to the neighbor's route from before the hold. That one
/// waits for the release, and the first table goes out in pages.
#[tokio::test(start_paused = true)]
async fn an_injected_route_can_hide_one_that_waits() {
    for hidden_before_the_hold in [true, false] {
        let (tx, rx) = mpsc::channel(64);
        let client = |address| {
            let (mut up, rx) = client_up(address, &[V4, V6]);
            let RibUpdate::PeerUp {
                per_client_best,
                is_ebgp,
                peer_asn,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            (*per_client_best, *is_ebgp, *peer_asn) = (true, true, 65_100);
            let control = RibUpdate::SetPeerRsControl {
                peer: peer_v4(address),
                session_id: 1,
                rs_control_asn: Some(65_000),
            };
            ([control, up], rx)
        };
        let mut hidden = blackhole(1);
        let mut attributes = hidden.attributes.to_vec();
        attributes.retain(|a| !matches!(a, PathAttribute::Communities(_)));
        // 0:65100 keeps the route from the client's AS.
        let communities = vec![rustbgpd_wire::COMMUNITY_BLACKHOLE, 65_100];
        attributes.push(PathAttribute::Communities(communities));
        hidden.attributes = AttrSet::new(attributes);
        let mut before = neighbor_first(1);
        let (up, _old) = client(EARLY_CLIENT);
        before.extend(up);
        if hidden_before_the_hold {
            before.push(inject(hidden.clone()));
        }
        let mut manager = live_beside_injected(rx, before, 1);
        if !hidden_before_the_hold {
            manager.handle_update(inject(hidden));
        }
        let metrics = manager.metrics.clone();
        let (up, mut rx) = client(CLIENT);
        for update in up {
            manager.handle_update(update);
        }
        assert!(manager.is_initial_member_replay(peer_v4(CLIENT)));
        let actor = tokio::spawn(manager.run_actor());
        let mut seen = Seen::default();
        let mut held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
        for released in [false, true] {
            if released {
                tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap();
                held.insert(blackhole(1).prefix, peer_v4(NEIGHBOR));
            }
            for _ in 0..200 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                seen.read(&mut rx);
            }
            let context = format!("hidden before {hidden_before_the_hold}, released {released}");
            assert_eq!(seen.ipv6(), held, "{context}");
            let markers: &[_] = if released { &[V4, V6] } else { &[V4] };
            assert_eq!(seen.markers, markers, "{context}");
            assert!(seen.sent.values().all(|sent| *sent == 1), "{context}");
        }
        drop(tx);
        actor.await.unwrap();
        assert_paced_fallbacks(&metrics, &[]);
    }
}

/// Tags every route, but denies the upper half of our IPv6 documentation prefix.
fn upper_half_denied() -> rustbgpd_policy::PolicyChain {
    let mut chain = crate::manager::tests::update_groups::community_chain(0x0002_0001);
    let mut deny = chain.policies[0].policy.entries[0].clone();
    deny.action = rustbgpd_policy::PolicyAction::Deny;
    let upper_half = Ipv6Prefix::new("2001:db8:8000::".parse().unwrap(), 33);
    deny.prefix = Some(Prefix::V6(upper_half));
    deny.le = Some(128);
    chain.policies[0].policy.entries.insert(0, deny);
    chain
}

/// A route from before the hold that the export policy denies is not evaluated
/// for a client that joins in the hold. The release counts it.
#[tokio::test]
async fn a_denied_route_from_before_the_hold_is_not_counted_at_the_join() {
    let chain = upper_half_denied();
    let client = |address: Ipv4Addr| {
        let (mut up, rx) = client_up(address, &[V4, V6]);
        if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
            *export_policy = Some(chain.clone());
        }
        (up, rx)
    };
    let (_tx, rx) = mpsc::channel(1);
    let mut before = neighbor_first(100);
    let (up, _early) = client(EARLY_CLIENT);
    before.push(up);
    let mut manager = live_beside_injected(rx, before, 100);
    let (up, mut updates) = client(CLIENT);
    manager.handle_update(up);
    let peer = peer_v4(CLIENT);
    assert!(manager.is_initial_member_replay(peer));
    while manager.is_initial_member_replay(peer) {
        manager.advance_pending_initial_registration();
        while updates.try_recv().is_ok() {}
    }
    let counted = manager.export_policy_counters[&peer].snapshot();
    assert_eq!(counted.export_policy_routes_permitted, u64::from(ROWS) + 1);
    assert_eq!(counted.export_policy_routes_denied, 0);
    assert!(manager.recorded_denials(peer).is_empty());
}

/// The hold lets an injected blackhole or host route pass, so the policy has
/// denied it before a client joins. The client counts it whether its table
/// goes out in pages or in one turn, and the release counts the same for both.
#[tokio::test(start_paused = true)]
async fn a_denied_injected_route_is_counted_at_the_join() {
    let join = async |per_client: bool, early: bool, paged: bool, released: bool| {
        let client = |address: Ipv4Addr| {
            let (mut up, rx) = client_up(address, &[V4, V6]);
            let RibUpdate::PeerUp {
                export_policy,
                per_client_best,
                is_ebgp,
                peer_asn,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *export_policy = Some(upper_half_denied());
            if per_client {
                (*per_client_best, *is_ebgp, *peer_asn) = (true, true, 65_100);
            }
            (up, rx)
        };
        let (tx, rx) = mpsc::channel(64);
        let mut before = neighbor_first(100);
        let (up, _early) = client(EARLY_CLIENT);
        if early {
            before.push(up);
        }
        let mut manager = live_beside_injected(rx, before, 100);
        let mut host = ordinary(2);
        host.prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:8002::1".parse().unwrap(), 128));
        for denied in [host, blackhole(200), ordinary(201)] {
            manager.handle_update(inject(denied));
        }
        if !paged {
            manager.initial_member_replays.min_routes = Some(usize::MAX);
            manager.first_group_build_min_routes = usize::MAX;
        }
        let metrics = manager.metrics.clone();
        let (up, mut rx) = client(CLIENT);
        manager.handle_update(up);
        let in_pages = manager.first_group_build.is_some()
            || manager.is_initial_member_replay(peer_v4(CLIENT));
        assert_eq!(in_pages, paged);
        let actor = tokio::spawn(manager.run_actor());
        let mut seen = Seen::default();
        for release in [false, true] {
            if release && released {
                tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap();
            }
            for _ in 0..200 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                seen.read(&mut rx);
            }
        }
        drop(tx);
        let manager = actor.await.unwrap();
        let context = format!("per client {per_client}, early {early}, paged {paged}");
        assert_eq!(seen.markers.len(), 1 + usize::from(released), "{context}");
        assert_eq!(seen.rows.len(), ROWS as usize + 1, "{context}");
        let counted = manager.export_policy_counters[&peer_v4(CLIENT)].snapshot();
        assert_paced_fallbacks(&metrics, &[]);
        (
            counted.export_policy_routes_permitted,
            counted.export_policy_routes_denied,
        )
    };
    for (per_client, early) in [(true, true), (true, false), (false, true), (false, false)] {
        for released in [false, true] {
            let paged = join(per_client, early, true, released).await;
            let one_turn = join(per_client, early, false, released).await;
            let context = format!("per client {per_client}, early {early}, released {released}");
            assert_eq!(paged, one_turn, "{context}");
            if !released {
                assert_eq!(paged, (u64::from(ROWS) + 1, 2), "{context}");
            }
        }
    }
}

/// The answers of the clients' policy can be different for every route.
async fn change_dataset(tx: &mpsc::Sender<RibUpdate>) {
    let (reply, response) = oneshot::channel();
    let peers = [20, 21].map(|n| peer_v4(Ipv4Addr::new(192, 0, 2, n)));
    tx.send(RibUpdate::ReevaluatePeerExportPolicies {
        peers: peers.to_vec(),
        swaps: None,
        reply,
    })
    .await
    .unwrap();
    response.await.unwrap().unwrap();
}

async fn drop_policy(tx: &mpsc::Sender<RibUpdate>, n: u8, paced: bool) {
    let replacements = vec![crate::update::PeerExportPolicyReplacement {
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, n)),
        export_policy: None,
        original_registration: None,
    }];
    let mut pending = vec![replacements[0].peer];
    if !paced {
        let (reply, response) = oneshot::channel();
        let replacements = replacements.clone();
        tx.send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        })
        .await
        .unwrap();
        pending = response.await.unwrap().unwrap();
    }
    while !pending.is_empty() {
        let (reply, response) = oneshot::channel();
        tx.send(RibUpdate::ApplyPacedExportPolicies {
            replacements: replacements.clone(),
            cost: None,
            reply,
        })
        .await
        .unwrap();
        pending = response.await.unwrap().unwrap().pending;
    }
}

/// While the pages of four clients run, one injected route comes and goes, and
/// one comes and turns ordinary. A client can still owe itself the first
/// change when the second one is applied. It gets both in order, and its pages
/// go on.
#[tokio::test(start_paused = true)]
async fn injected_routes_that_go_during_the_pages_keep_them_going() {
    for polls in (0..40).step_by(3) {
        let (tx, rx) = mpsc::channel(64);
        let manager = live_beside_injected(rx, vec![], 0);
        let metrics = manager.metrics.clone();
        let mut readers = Vec::new();
        for n in 0..4 {
            let (up, rx) = client_up(Ipv4Addr::new(192, 0, 2, 10 + n), &[V4, V6]);
            tx.try_send(up).unwrap();
            readers.push((rx, Seen::default()));
        }
        let mut actor = Box::pin(manager.run_actor());
        for turn in 0..400 {
            if turn == polls {
                for update in [
                    inject(blackhole(1)),
                    withdraw(&blackhole(1)),
                    inject(blackhole(2)),
                    inject(ordinary(2)),
                ] {
                    tx.try_send(update).unwrap();
                }
            }
            poll_fn(|cx| {
                assert!(actor.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            for (rx, seen) in &mut readers {
                seen.read(rx);
            }
            tokio::task::yield_now().await;
        }
        let held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
        assert_paced_fallbacks(&metrics, &[]);
        for (n, (_, seen)) in readers.iter().enumerate() {
            let context = format!("changes at poll {polls}, client {n}");
            assert_eq!(seen.ipv6(), held, "{context}");
            assert_eq!(seen.markers, [V4], "{context}");
            assert!(seen.largest <= 1_024, "{context}: {} rows", seen.largest);
            assert!(seen.sent.values().all(|sent| *sent == 1), "{context}");
        }
    }
}

/// The most work and rows in one actor turn while `clients` join at once, and
/// in the release of the held family, which has `early` routes already.
async fn most_work_in_one_turn(clients: u8, early: u16) -> [(usize, usize); 2] {
    let (tx, rx) = mpsc::channel(64);
    let mut before = Vec::new();
    let mut _old = None;
    if early != 0 {
        before = neighbor_first(early);
        let (up, rx) = client_up(EARLY_CLIENT, &[V4, V6]);
        before.push(up);
        _old = Some(rx);
    }
    let mut manager = live_beside_injected(rx, before, early.into());
    // One message in each turn. Otherwise a turn takes messages for 20 ms, and
    // the count depends on the speed of the build.
    manager.flush_poll_budget = Duration::ZERO;
    let mut readers = Vec::new();
    for n in 0..clients {
        let (up, rx) = client_up(Ipv4Addr::new(192, 0, 2, 10 + n), &[V4, V6]);
        tx.try_send(up).unwrap();
        readers.push((rx, Seen::default()));
    }
    let mut actor = Box::pin(manager.run_actor());
    let mut most = [(0, 0); 2];
    let mut phase = 0;
    for _ in 0..20_000 {
        let before = checkpoint_count();
        poll_fn(|cx| {
            assert!(actor.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        let work = checkpoint_count() - before;
        let mut sent = 0;
        for (rx, seen) in &mut readers {
            let before: usize = seen.sent.values().sum();
            seen.read(rx);
            sent += seen.sent.values().sum::<usize>() - before;
        }
        let (max_work, max_rows) = &mut most[phase];
        (*max_work, *max_rows) = ((*max_work).max(work), (*max_rows).max(sent));
        if (readers.iter()).all(|(_, seen)| seen.markers.len() == phase + 1) {
            if phase == 1 {
                break;
            }
            phase = 1;
            tx.try_send(end_of_rib(V6_WAITER, V6)).unwrap();
        }
        tokio::task::yield_now().await;
    }
    for (_, seen) in &readers {
        assert_eq!(seen.markers, [V4, V6]);
        assert_eq!(seen.ipv6().len(), 1 + usize::from(early));
    }
    most
}

/// The most is 247,158 for the release. For the joins, it is 30,120 with up to
/// 3,000 early routes, in the first client's join, which builds the table of the
/// group. A later one takes about 5,000 to check the counts, and a page 14,000.
#[tokio::test(start_paused = true)]
async fn clients_joining_beside_a_held_family_add_no_work_to_a_turn() {
    // With 30,000, most pages only skip routes that wait.
    for (early, clients) in [(0, &[8, 32, 64][..]), (3_000, &[8, 32, 64]), (30_000, &[4])] {
        for &clients in clients {
            let [joins, release] = most_work_in_one_turn(clients, early).await;
            let context = format!("{clients} clients, {early}: {joins:?}, {release:?}");
            eprintln!("{context}");
            // This build also reads the table once for each join, to check the
            // counts.
            let work = (usize::try_from(ROWS).unwrap() + usize::from(early) + 1_024).max(32_768);
            assert!(joins.0 <= work && joins.1 <= 1_024, "{context}");
            // One step of a release serves up to 16 clients.
            assert!(release.0 <= 262_144 && release.1 <= 16 * 1_024, "{context}");
        }
    }
}

/// The first client's table is built in pages, without the held family's routes
/// from before the hold. The release can come at any point of the build, and
/// those routes do not change then. The client still gets each one once.
#[tokio::test(start_paused = true)]
async fn a_release_during_the_first_build_sends_the_early_routes() {
    let mut during = 0;
    for polls in 0..20 {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = live_beside_injected(rx, neighbor_first(2_500), 2_500);
        manager.first_group_build_min_routes = 1;
        let (up, mut rx) = client_up(CLIENT, &[V4, V6]);
        manager.handle_update(up);
        assert!(manager.first_group_build.is_some());
        for _ in 0..polls {
            if manager.first_group_build.is_some() {
                manager.advance_first_group_build();
            }
        }
        during += usize::from(manager.first_group_build.is_some());
        manager.handle_update(end_of_rib(V6_WAITER, V6));
        let metrics = manager.metrics.clone();
        let actor = tokio::spawn(manager.run_actor());
        let mut seen = Seen::default();
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            seen.read(&mut rx);
        }
        let context = format!("release after {polls} build turns");
        let mut held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
        held.extend(
            neighbor_rows(2_500)
                .iter()
                .map(|row| (row.prefix, row.peer)),
        );
        assert_eq!(seen.ipv6().len(), held.len(), "{context}");
        assert_eq!(seen.ipv6(), held, "{context}");
        assert_eq!(
            seen.rows.len() - held.len(),
            usize::try_from(ROWS).unwrap(),
            "{context}"
        );
        assert_eq!(seen.markers, [V4, V6], "{context}");
        assert!(seen.largest <= 1_024, "{context}: {} rows", seen.largest);
        assert!(seen.sent.values().all(|sent| *sent == 1), "{context}");
        // A release takes over the pages of a client that still has some.
        assert_paced_fallbacks_where(&metrics, |job| job != "initial_replay", &[]);
        drop(tx);
        actor.await.unwrap();
    }
    assert!((2..20).contains(&during), "{during}");
}

/// What the client that joins beside the second hold negotiated.
#[derive(Clone, Copy, Debug)]
enum Joiner {
    Plain,
    /// `FlowSpec` for both families too, without a rule.
    FlowSpec,
    PerClientBest,
    AddPath,
    /// A route filter for the held family, which the client does not send.
    Filter,
    /// Room for exactly the rows of each family.
    Limited,
}

/// Both families wait and have neighbor routes from before their waits. One is
/// released, a client joins, and then the other one is released, with its
/// marker in the middle of the client's pages or behind them. A client that
/// joined earlier, in both holds, is there too. In the second hold, one early
/// route goes and one changes. Every client ends with every route, gets each
/// one once, and gets one marker for each family.
#[tokio::test(start_paused = true)]
async fn the_second_familys_release_sends_each_early_route_once() {
    for first in [V4, V6] {
        for joiner in [
            Joiner::Plain,
            Joiner::FlowSpec,
            Joiner::PerClientBest,
            Joiner::AddPath,
            Joiner::Filter,
            Joiner::Limited,
        ] {
            for during in [false, true] {
                Box::pin(release_in_turn(first, joiner, during)).await;
            }
        }
    }
}

/// Early routes of both families: 40 of each.
fn early_of_both() -> [Vec<Route>; 2] {
    let v4 = (0..40).map(|n| {
        let mut route = make_indexed_route(0x0010_0000 + n, NEIGHBOR);
        set_peer(&mut route, peer_v4(NEIGHBOR));
        route
    });
    [v4.collect(), neighbor_rows(40)]
}

#[expect(
    clippy::too_many_lines,
    reason = "one history keeps both releases and their checks in order"
)]
async fn release_in_turn(first: (Afi, Safi), joiner: Joiner, during: bool) {
    const TABLE: u16 = 2_500;
    let context = format!("{first:?} first, {joiner:?}, during {during}");
    let second = if first == V4 { V6 } else { V4 };
    let waiter = |family| if family == V4 { SOURCE } else { V6_WAITER };
    let (tx, rx) = mpsc::channel(64);
    let waiters = [V4, V6].map(|family| SelectionDeferralWaiterConfig {
        peer: peer_v4(waiter(family)).into(),
        families: vec![family],
    });
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: waiters.to_vec(),
        });
    manager.initial_member_replays.min_routes = Some(1);
    for update in receive_only_waiter(peer_v4(NEIGHBOR), 1, &[V4, V6]) {
        manager.handle_update(update);
    }
    let early = early_of_both();
    manager.handle_update(update(NEIGHBOR, early.concat()));
    drain_route_chunks(&mut manager);
    assert_eq!(manager.loc_rib.len(), 80, "{context}");
    for family in [V4, V6] {
        for update in receive_only_waiter(peer_v4(waiter(family)), 1, &[family]) {
            manager.handle_update(update);
        }
        assert!(manager.selection_deferred(family), "{context}");
    }
    let (up, both) = client_up(EARLY_CLIENT, &[V4, V6]);
    manager.handle_update(up);
    let tables = [v4_rows(TABLE.into()), v6_rows(TABLE)];
    for (family, rows) in [V4, V6].into_iter().zip(&tables) {
        manager.handle_update(update(waiter(family), rows.clone()));
        drain_route_chunks(&mut manager);
    }
    manager.handle_update(end_of_rib(waiter(first), first));
    drain_unicast_release(&mut manager);
    assert!(!manager.selection_convergence_held(first) && manager.selection_deferred(second));

    let peer = peer_v4(CLIENT);
    let (mut up, second_rx) = client_up(CLIENT, &[V4, V6]);
    let RibUpdate::PeerUp {
        sendable_families,
        per_client_best,
        add_path_send_families,
        negotiated_orf_recv,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    match joiner {
        Joiner::Plain => {}
        Joiner::FlowSpec => {
            sendable_families.extend([(Afi::Ipv4, Safi::FlowSpec), (Afi::Ipv6, Safi::FlowSpec)]);
        }
        Joiner::PerClientBest => *per_client_best = true,
        Joiner::AddPath => *add_path_send_families = vec![(V4, 2), (V6, 2)],
        Joiner::Filter => *negotiated_orf_recv = vec![second],
        Joiner::Limited => {
            // One early route of the second family goes before its release.
            let rows = |family| Some(u32::from(TABLE) + 40 - u32::from(family == second));
            let limits = limit_config(&[(peer, rows(V4), rows(V6))], &[]);
            prepare(&mut manager, 1, limits).unwrap();
            apply(&mut manager, 1, true).unwrap();
        }
    }
    manager.handle_update(up);
    let paged = manager.is_initial_member_replay(peer);
    let one_turn = matches!(joiner, Joiner::AddPath | Joiner::Filter | Joiner::Limited);
    assert_ne!(paged, one_turn, "{context}");
    let metrics = manager.metrics.clone();

    // The first early route of the second family goes, the next one changes.
    let index = usize::from(second == V6);
    let gone = early[index][0].prefix;
    let mut changed = early[index][1].clone();
    let mut attributes = changed.attributes.to_vec();
    attributes.push(PathAttribute::Med(7));
    changed.attributes = AttrSet::new(attributes);
    let mut change = update(NEIGHBOR, vec![changed]);
    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut change {
        withdrawn.push((gone, 0));
    }
    manager.handle_update(change);
    if during {
        manager.handle_update(end_of_rib(waiter(second), second));
    }
    let actor = tokio::spawn(manager.run_actor());
    let mut readers = [(both, Seen::default()), (second_rx, Seen::default())];
    for released in [false, true] {
        if released && !during {
            tx.send(end_of_rib(waiter(second), second)).await.unwrap();
        }
        if released && matches!(joiner, Joiner::Filter) {
            // The first refresh ends the wait for the client's filter.
            tx.send(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer,
                session_id: 1,
                afi: second.0,
                safi: second.1,
            })
            .await
            .unwrap();
        }
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            for (rx, seen) in &mut readers {
                seen.read(rx);
            }
        }
        for (n, (_, seen)) in readers.iter().enumerate() {
            let context = format!("{context}, released {released}, client {n}");
            let mut expected: BTreeMap<_, _> = BTreeMap::new();
            for at in 0..2 {
                let filtered = matches!(joiner, Joiner::Filter) && n == 1 && at == index;
                if (at != index) || released || (during && !filtered) {
                    let rows = tables[at].iter().chain(&early[at]);
                    expected.extend(rows.map(|row| (row.prefix, row.peer)));
                }
            }
            expected.remove(&gone);
            assert_eq!(seen.rows.len(), expected.len(), "{context}");
            assert_eq!(seen.rows, expected, "{context}");
            let again: Vec<_> = seen.sent.iter().filter(|(_, sent)| **sent > 1).collect();
            assert!(again.is_empty(), "{context}: {} again", again.len());
            assert!(!seen.sent.contains_key(&gone), "{context}");
            let mut markers = seen.markers.clone();
            markers.retain(|family| family.1 == Safi::Unicast);
            if released {
                let mut order = [first, second];
                if during {
                    // The end of the client's pages can owe both.
                    markers.sort_by_key(|family| *family == V6);
                    order = [V4, V6];
                }
                assert_eq!(markers, order, "{context}");
                let flowspec = 2 * usize::from(matches!(joiner, Joiner::FlowSpec) && n == 1);
                assert_eq!(seen.markers.len(), 2 + flowspec, "{context}");
            }
        }
    }
    // The others join in one turn, and a release takes over a client's pages.
    let expected = |job: &str| (during || !paged) && job == "initial_replay";
    assert_paced_fallbacks_where(&metrics, |job| !expected(job), &[]);
    drop(tx);
    actor.await.unwrap();
}

/// The pages and updates that a selection hold refused, for all clients.
fn gate_refusals(metrics: &BgpMetrics) -> f64 {
    let families = metrics.registry().gather();
    let refusals = families
        .iter()
        .filter(|family| family.name() == "bgp_outbound_commit_refusals_total")
        .flat_map(|family| family.get_metric().iter());
    let gate = OutboundCommitRefusal::SelectionGate.as_str();
    refusals
        .filter(|metric| metric.get_label().iter().any(|label| label.value() == gate))
        .map(|metric| metric.get_counter().get_value())
        .sum()
}

/// The held family's routes go out for a time, because its second session went
/// away, and then a third session makes them wait again. Two clients have
/// pages through all of it, and one of them is behind. The hold refuses none
/// of their pages, and both end with every route.
#[tokio::test(start_paused = true)]
async fn a_hold_that_begins_again_refuses_no_page() {
    for pages in [0, 3] {
        for turns in [0, 1, 2, 3, 5, 8, 13, 21, 34] {
            let context = format!("{pages} pages, {turns} turns");
            let (tx, rx) = mpsc::channel(64);
            let mut before = neighbor_first(2_500);
            let (up, _early) = client_up(EARLY_CLIENT, &[V4, V6]);
            before.push(up);
            let mut manager = live_beside_injected(rx, before, 2_500);
            let mut readers = Vec::new();
            for (n, room) in [(20, 64), (21, 2)] {
                let (mut up, _) = client_up(Ipv4Addr::new(192, 0, 2, n), &[V4, V6]);
                let RibUpdate::PeerUp { outbound_tx, .. } = &mut up else {
                    unreachable!()
                };
                let rx;
                (*outbound_tx, rx) = mpsc::channel(room);
                manager.handle_update(up);
                readers.push((rx, Seen::default()));
            }
            for _ in 0..pages {
                manager.service_initial_member_replay();
            }
            for update in v6_collision() {
                manager.handle_update(update);
            }
            assert!(!manager.selection_deferred(V6) && manager.selection_convergence_held(V6));
            for _ in 0..turns {
                manager.advance_unicast_release();
                manager.wake_initial_member_replay();
                manager.service_initial_member_replay();
            }
            for update in receive_only_waiter(peer_v4(V6_WAITER), 3, &[V6]) {
                manager.handle_update(update);
            }
            assert!(manager.selection_deferred(V6), "{context}");
            let metrics = manager.metrics.clone();
            let actor = tokio::spawn(manager.run_actor());
            for released in [false, true] {
                if released {
                    let mut rows = update(V6_WAITER, v6_rows(300));
                    let mut marker = end_of_rib(V6_WAITER, V6);
                    if let RibUpdate::RoutesReceived { session_id, .. } = &mut rows {
                        *session_id = 3;
                    }
                    if let RibUpdate::EndOfRib { session_id, .. } = &mut marker {
                        *session_id = 3;
                    }
                    tx.send(rows).await.unwrap();
                    tx.send(marker).await.unwrap();
                }
                for _ in 0..200 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    for (rx, seen) in &mut readers {
                        seen.read(rx);
                    }
                }
            }
            let mut held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
            for row in neighbor_rows(2_500).iter().chain(&v6_rows(300)) {
                held.entry(row.prefix).or_insert(row.peer);
            }
            held.insert(blackhole(0).prefix, crate::PeerId::LOCAL);
            for (n, (_, seen)) in readers.iter().enumerate() {
                let context = format!("{context}, client {n}");
                assert_eq!(seen.ipv6().len(), held.len(), "{context}");
                let v4 = seen.rows.len() - held.len();
                assert_eq!(v4, usize::try_from(ROWS).unwrap(), "{context}");
                assert_eq!(seen.markers, [V4, V6], "{context}");
                // Each of the two releases can start a client's pages again.
                assert!(seen.sent.values().all(|sent| *sent <= 3), "{context}");
            }
            let refused = gate_refusals(&metrics);
            assert!(refused.abs() < f64::EPSILON, "{context}: {refused} refused");
            drop(tx);
            actor.await.unwrap();
        }
    }
}

/// Routes that a client already has change while its pages run, and their family
/// waits again before a page has sent the change. The pages pass over them, and
/// the next release still sends the client each new route. The client has the
/// change already if its writer had room for it beside the pages. Then its pages
/// go on, else they stop once. A resend that is asked for in the wait makes the
/// pages forget which routes changed.
#[tokio::test(start_paused = true)]
async fn a_change_before_a_second_hold_reaches_the_client_at_the_release() {
    for (changed, full, record) in [1, 2_499].into_iter().flat_map(|changed| {
        [(false, true), (true, true), (true, false)].map(|(full, record)| (changed, full, record))
    }) {
        for (turns, after, resend) in [0, 2, 8].into_iter().flat_map(|turns| {
            [(0, false), (2, false), (2, true)].map(|(after, resend)| (turns, after, resend))
        }) {
            let context = format!(
                "{changed} change, writer full {full}, record {record}, {turns} turns, \
                 then {after}, resend {resend}"
            );
            let (tx, rx) = mpsc::channel(64);
            let mut before = neighbor_first(2_500);
            let (up, _early) = client_up(EARLY_CLIENT, &[V4, V6]);
            before.push(up);
            let mut manager = live_beside_injected(rx, before, 2_500);
            let metrics = manager.metrics.clone();
            let (up, mut rx) = client_up(CLIENT, &[V4, V6]);
            manager.handle_update(up);
            for update in v6_collision() {
                manager.handle_update(update);
            }
            let turn = |manager: &mut RibManager| {
                manager.wake_initial_member_replay();
                manager.service_initial_member_replay();
            };
            for _ in 0..turns {
                manager.advance_unicast_release();
                turn(&mut manager);
            }
            drain_unicast_release(&mut manager);
            let mut rows = neighbor_rows(2_500).split_off(1);
            rows.truncate(changed);
            for row in &mut rows {
                let med = PathAttribute::Med(7);
                row.attributes = AttrSet::new([row.attributes.to_vec(), vec![med]].concat());
            }
            let changed: BTreeSet<_> = rows.iter().map(|row| row.prefix).collect();
            let writer = manager.outbound_peers[&peer_v4(CLIENT)].clone();
            let mut slots = Vec::new();
            while full && let Ok(slot) = writer.clone().try_reserve_owned() {
                slots.push(slot);
            }
            drop(writer);
            manager.handle_update(update(NEIGHBOR, rows));
            drain_route_chunks(&mut manager);
            drop(slots);
            for _ in 0..after {
                turn(&mut manager);
            }
            for update in receive_only_waiter(peer_v4(V6_WAITER), 3, &[V6]) {
                manager.handle_update(update);
            }
            assert!(manager.selection_deferred(V6), "{context}");
            if !record {
                manager.pending_group_admitted.set_test_peer_limit(1);
            }
            if resend {
                manager.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: peer_v4(CLIENT),
                    reply: oneshot::channel().0,
                    done: None,
                });
            }
            let actor = tokio::spawn(manager.run_actor());
            let mut seen = Seen::default();
            for released in [false, true] {
                if released {
                    let mut marker = end_of_rib(V6_WAITER, V6);
                    if let RibUpdate::EndOfRib { session_id, .. } = &mut marker {
                        *session_id = 3;
                    }
                    tx.send(marker).await.unwrap();
                }
                for _ in 0..200 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    seen.read(&mut rx);
                }
                // The pages, then a resync if they stopped, and one more at the
                // release, with a record or without.
                let v4 = |prefix: &Prefix| matches!(prefix, Prefix::V4(_));
                let copies = seen.sent.iter().filter(|(prefix, _)| v4(prefix));
                let most = copies.map(|(_, sent)| *sent).max().unwrap();
                let passes = if full { 2 + usize::from(released) } else { 1 };
                assert!(resend || most <= passes, "{context}: {most} copies");
            }
            assert_eq!(seen.markers, [V4, V6], "{context}");
            let missed = changed.difference(&seen.with_med).count();
            assert_eq!(missed, 0, "{context}: {} rows", seen.rows.len());
            if !resend {
                let mut fallbacks = vec![("initial_replay", "release_fanout", 1.0)];
                if full {
                    fallbacks.insert(0, ("initial_replay", "commit_refused", 1.0));
                }
                assert_paced_fallbacks(&metrics, &fallbacks);
            }
            drop(tx);
            actor.await.unwrap();
        }
    }
}

/// The held family's release has begun, but has not reached two clients that
/// share their pages, one of them behind. So the pages send them rows of that
/// family. Some of these rows change, and the family waits again. The pages
/// follow the hold: they send none of its rows, and the release sends each
/// client the changed ones.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one history keeps the release, the changes, the second hold and their checks in order"
)]
async fn shared_pages_follow_a_hold_that_begins_again() {
    let (mut behind, mut owed) = (0, 0);
    let cases = (10..22)
        .step_by(2)
        .flat_map(|early| [2, 8].map(|turns| (early, turns)));
    for ((early, turns), (messages, after)) in
        cases.flat_map(|case| [(0, 0), (12, 0), (12, 2)].map(|changes| (case, changes)))
    {
        let context = format!("{early} and {turns} turns, {messages} messages, then {after}");
        let (tx, rx) = mpsc::channel(64);
        let mut before = neighbor_first(2_500);
        let (up, _early) = client_up(EARLY_CLIENT, &[V4, V6]);
        before.push(up);
        let mut manager = live_beside_injected(rx, before, 2_500);
        let metrics = manager.metrics.clone();
        let mut readers = Vec::new();
        for (n, room) in [(20, 64), (21, 6)] {
            let address = Ipv4Addr::new(192, 0, 2, n);
            let (mut up, _) = client_up(address, &[V4, V6]);
            let RibUpdate::PeerUp { outbound_tx, .. } = &mut up else {
                unreachable!()
            };
            let rx;
            (*outbound_tx, rx) = mpsc::channel(room);
            manager.handle_update(up);
            readers.push((peer_v4(address), rx, Seen::default()));
        }
        // A client's next page waits until it has read the last one.
        let serve = |manager: &mut RibManager, readers: &mut [_], turns| {
            for turn in 0..turns {
                manager.wake_initial_member_replay();
                manager.service_initial_member_replay();
                if turn % 2 == 0 {
                    for (_, rx, seen) in &mut *readers {
                        Seen::read(seen, rx);
                    }
                }
            }
        };
        serve(&mut manager, &mut readers, early);
        for update in v6_collision() {
            manager.handle_update(update);
        }
        assert!(!manager.selection_deferred(V6), "{context}");
        serve(&mut manager, &mut readers[..1], turns);
        let mut rows = neighbor_rows(2_500).split_off(1);
        for row in &mut rows {
            let med = PathAttribute::Med(7);
            row.attributes = AttrSet::new([row.attributes.to_vec(), vec![med]].concat());
        }
        rows.truncate(messages * 200);
        let changed: BTreeSet<_> = rows.iter().map(|row| row.prefix).collect();
        for rows in rows.chunks(200) {
            manager.handle_update(update(NEIGHBOR, rows.to_vec()));
            drain_route_chunks(&mut manager);
        }
        serve(&mut manager, &mut readers, after);
        for update in receive_only_waiter(peer_v4(V6_WAITER), 3, &[V6]) {
            manager.handle_update(update);
        }
        assert!(manager.selection_deferred(V6), "{context}");
        let of_family = |seen: &Seen| -> usize {
            let early = |prefix: &&Prefix| {
                matches!(prefix, Prefix::V6(_)) && **prefix != blackhole(0).prefix
            };
            seen.sent
                .keys()
                .filter(early)
                .map(|prefix| seen.sent[prefix])
                .sum()
        };
        let mut before_hold = Vec::new();
        for (_, rx, seen) in &mut readers {
            seen.read(rx);
            before_hold.push(of_family(seen));
        }
        let rides = readers
            .iter()
            .all(|(peer, ..)| manager.rides_cohort_scan(*peer));
        behind += usize::from(rides && messages == 0);
        owed += usize::from(rides && messages != 0);
        serve(&mut manager, &mut readers, 6);
        let actor = tokio::spawn(manager.run_actor());
        for released in [false, true] {
            if released {
                let mut marker = end_of_rib(V6_WAITER, V6);
                if let RibUpdate::EndOfRib { session_id, .. } = &mut marker {
                    *session_id = 3;
                }
                tx.send(marker).await.unwrap();
            }
            for _ in 0..200 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                for (_, rx, seen) in &mut readers {
                    seen.read(rx);
                }
            }
            if !released {
                let sent: Vec<_> = readers.iter().map(|(.., seen)| of_family(seen)).collect();
                assert_eq!(sent, before_hold, "{context}: sent in the hold");
                // Without a change, the hold stops no client's pages.
                let stopped = crate::manager::tests::counter_metric_value(
                    &metrics,
                    "bgp_rib_paced_fallback_total",
                    &[("job", "initial_replay"), ("cause", "already_dirty")],
                );
                assert!(messages > 0 || stopped.abs() < f64::EPSILON, "{context}");
            }
        }
        for (peer, _, seen) in &readers {
            assert_eq!(seen.ipv6().len(), 2_501, "{context}, {peer}");
            assert_eq!(seen.markers, [V4, V6], "{context}, {peer}");
            let missed = changed.difference(&seen.with_med).count();
            assert_eq!(missed, 0, "{context}, {peer}");
        }
        let refused = gate_refusals(&metrics);
        assert!(refused.abs() < f64::EPSILON, "{context}: {refused} refused");
        drop(tx);
        actor.await.unwrap();
    }
    assert!(
        behind > 0 && owed > 0,
        "{behind} and {owed} holds met the pages"
    );
}

/// The record of what a client was sent runs out of room while its pages skip
/// the held family's early routes. Sent routes and an early one then go. The
/// client still loses the routes that went, and the release sends it the rest.
#[tokio::test(start_paused = true)]
async fn a_full_record_beside_early_routes_loses_nothing() {
    for pages in [0, 1, 3, 6, 9] {
        for daemon in [false, true] {
            let context = format!("{pages} pages, daemon limit {daemon}");
            let (tx, rx) = mpsc::channel(64);
            let mut before = neighbor_first(2_500);
            let (up, _early) = client_up(EARLY_CLIENT, &[V4, V6]);
            before.push(up);
            let mut manager = live_beside_injected(rx, before, 2_500);
            let (up, mut rx) = client_up(CLIENT, &[V4, V6]);
            manager.handle_update(up);
            for _ in 0..pages {
                manager.wake_initial_member_replay();
                manager.service_initial_member_replay();
            }
            if daemon {
                manager.pending_group_admitted.set_test_daemon_limit(1);
            } else {
                manager.pending_group_admitted.set_test_peer_limit(1);
            }
            let mut left = update(SOURCE, vec![]);
            if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut left {
                withdrawn.extend(v4_rows(100).iter().map(|row| (row.prefix, 0)));
            }
            manager.handle_update(left);
            let mut left = update(NEIGHBOR, vec![]);
            if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut left {
                withdrawn.push((blackhole(1).prefix, 0));
            }
            manager.handle_update(left);
            let actor = tokio::spawn(manager.run_actor());
            let mut seen = Seen::default();
            let mut held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
            for released in [false, true] {
                if released {
                    tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap();
                    let rest = neighbor_rows(2_500).split_off(1);
                    held.extend(rest.iter().map(|row| (row.prefix, row.peer)));
                }
                for _ in 0..200 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    seen.read(&mut rx);
                }
                let context = format!("{context}, released {released}");
                assert_eq!(seen.ipv6().len(), held.len(), "{context}");
                assert_eq!(seen.ipv6(), held, "{context}");
                let v4 = seen.rows.len() - held.len();
                assert_eq!(v4, usize::try_from(ROWS).unwrap() - 100, "{context}");
                let markers: &[_] = if released { &[V4, V6] } else { &[V4] };
                assert_eq!(seen.markers, markers, "{context}");
            }
            drop(tx);
            actor.await.unwrap();
        }
    }
}

/// How the pages of a client end while IPv4 changes without a pause.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    /// Extra turns send the last changes and the marker.
    CatchUp,
    /// Too many of them pass, and a resync takes over.
    Lag,
}

/// IPv4 routes and an injected route change without a pause while clients join
/// beside early IPv6 routes. Extra turns bring each client its IPv4
/// End-of-RIB, and its record still names the routes that wait: the release
/// sends each one once.
#[tokio::test(start_paused = true)]
async fn constant_changes_end_a_first_table_beside_early_routes() {
    const HOT: u32 = 4_096;
    for (clients, end) in [
        (1, End::CatchUp),
        (4, End::CatchUp),
        (1, End::Lag),
        (4, End::Lag),
    ] {
        let context = format!("{clients} clients, {end:?}");
        let (tx, rx) = mpsc::channel(64);
        let mut before = neighbor_first(2_500);
        let (up, _early) = client_up(EARLY_CLIENT, &[V4, V6]);
        before.push(up);
        let mut manager = live_beside_injected(rx, before, 2_500);
        manager.flush_poll_budget = Duration::MAX;
        let mut readers: Vec<_> = (0..clients)
            .map(|n| {
                let address = Ipv4Addr::new(192, 0, 2, 10 + n);
                let (up, rx) = client_up(address, &[V4, V6]);
                manager.handle_update(up);
                (peer_v4(address), rx, Seen::default())
            })
            .collect();
        let catch_ups = || {
            let work = crate::manager::slice_timing::group_work();
            work.get("initial_replay_catch_ups").copied().unwrap_or(0)
        };
        let before = catch_ups();
        let mut sent = 0;
        while readers.iter().any(|(.., seen)| seen.markers.is_empty()) {
            assert!(sent < 400, "{context}: {sent} messages");
            if !manager.catch_up_unfinished() && !manager.process_next_route_chunk() {
                let mut rows = v4_rows(HOT);
                for row in &mut rows {
                    let med = PathAttribute::Med(sent);
                    row.attributes = AttrSet::new([row.attributes.to_vec(), vec![med]].concat());
                }
                manager.handle_update(update(SOURCE, rows.split_off(HOT as usize / 2)));
                manager.handle_update(if sent % 2 == 0 {
                    inject(blackhole(1))
                } else {
                    withdraw(&blackhole(1))
                });
                sent += 1;
            }
            manager.wake_initial_member_replay();
            manager.service_initial_member_replay();
            for (peer, rx, seen) in &mut readers {
                seen.read(rx);
                if end == End::Lag && seen.rows.len() > 3_000 {
                    let cause = crate::manager::initial_member_replay::PacedFallbackCause::Lag;
                    manager.recover_initial_member_replay(*peer, cause);
                }
            }
            manager.resync_dirty_peers_bounded();
        }
        assert!(catch_ups() != before || end == End::Lag, "{context}");
        manager.handle_update(withdraw(&blackhole(1)));
        for (peer, ..) in &readers {
            assert!(manager.retain_initial_group_admitted(*peer), "{context}");
        }
        let actor = tokio::spawn(manager.run_actor());
        let mut held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
        for released in [false, true] {
            if released {
                tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap();
                let rest = neighbor_rows(2_500);
                held.extend(rest.iter().map(|row| (row.prefix, row.peer)));
            }
            for _ in 0..200 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                for (_, rx, seen) in &mut readers {
                    seen.read(rx);
                }
            }
            for (_, _, seen) in &readers {
                let context = format!("{context}, released {released}");
                assert!(seen.ipv6() == held, "{context}: {}", seen.ipv6().len());
                let v4 = seen.rows.len() - held.len();
                assert_eq!(v4, usize::try_from(ROWS).unwrap(), "{context}");
                let markers: &[_] = if released { &[V4, V6] } else { &[V4] };
                assert_eq!(seen.markers, markers, "{context}");
                // The injected route took the place of the first of them.
                let waited = neighbor_rows(2_500).split_off(1);
                let once = waited.iter().all(|row| {
                    seen.sent.get(&row.prefix).copied().unwrap_or_default() == usize::from(released)
                });
                assert!(once, "{context}");
            }
        }
        drop(tx);
        actor.await.unwrap();
    }
}

/// A client whose pages passed over early IPv6 routes gets limits. While its
/// writer is full, IPv4 routes go and others come, and both limits are raised.
/// The client is never above a limit, and the release fills the IPv6 one.
#[tokio::test(start_paused = true)]
async fn raised_limits_beside_early_routes_wait_for_owed_withdrawals() {
    const NEW: u32 = 50;
    for pages in [0, 3, 40] {
        for raise in [10, NEW - 20] {
            let context = format!("{pages} pages, raised by {raise}");
            let (tx, rx) = mpsc::channel(64);
            let mut before = neighbor_first(2_500);
            let (up, _early) = client_up(EARLY_CLIENT, &[V4, V6]);
            before.push(up);
            let mut manager = live_beside_injected(rx, before, 2_500);
            let (mut up, _) = client_up(CLIENT, &[V4, V6]);
            let RibUpdate::PeerUp { outbound_tx, .. } = &mut up else {
                unreachable!()
            };
            let (sender, mut rx) = mpsc::channel(8);
            *outbound_tx = sender.clone();
            manager.handle_update(up);
            let mut seen = Seen::default();
            for _ in 0..pages {
                manager.wake_initial_member_replay();
                manager.service_initial_member_replay();
                seen.read(&mut rx);
            }
            let mut limits = [ROWS, 1];
            let client = peer_v4(CLIENT);
            let set = |manager: &mut RibManager, txn, [v4, v6]: [u32; 2]| {
                let config = limit_config(&[(client, Some(v4), Some(v6))], &[]);
                prepare(manager, txn, config).unwrap();
                apply(manager, txn, true).unwrap();
            };
            set(&mut manager, 1, limits);
            // The writer has no room for the withdrawals.
            let mut full = Vec::new();
            while let Ok(permit) = sender.clone().try_reserve_owned() {
                full.push(permit);
            }
            let mut left = update(SOURCE, vec![]);
            let mut rows = v4_rows(ROWS + NEW);
            if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut left {
                withdrawn.extend(rows[..20].iter().map(|row| (row.prefix, 0)));
            }
            manager.handle_update(left);
            manager.handle_update(update(SOURCE, rows.split_off(ROWS as usize)));
            drain_route_chunks(&mut manager);
            limits = [ROWS + raise, 1_000];
            set(&mut manager, 2, limits);
            drop(full);
            drop(sender);
            let actor = tokio::spawn(manager.run_actor());
            for released in [false, true] {
                if released {
                    tx.send(end_of_rib(V6_WAITER, V6)).await.unwrap();
                }
                for _ in 0..300 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    while let Ok(update) = rx.try_recv() {
                        let (one, mut only) = mpsc::channel(1);
                        one.try_send(update).unwrap();
                        seen.read(&mut only);
                        let v6 = seen.ipv6().len();
                        let v4 = seen.rows.len() - v6;
                        let above = v4 > limits[0] as usize || v6 > limits[1] as usize;
                        assert!(!above, "{context}: {v4} and {v6}");
                    }
                }
                let v6 = seen.ipv6().len();
                let v4 = seen.rows.len() - v6;
                let context = format!("{context}, released {released}");
                let all = limits[0] as usize;
                assert_eq!(v4, all, "{context}");
                assert_eq!(v6, if released { 1_000 } else { 1 }, "{context}");
                assert!(seen.rows.contains_key(&blackhole(0).prefix), "{context}");
                let markers: &[_] = if released { &[V4, V6] } else { &[V4] };
                assert_eq!(seen.markers, markers, "{context}");
            }
            drop(tx);
            actor.await.unwrap();
        }
    }
}
