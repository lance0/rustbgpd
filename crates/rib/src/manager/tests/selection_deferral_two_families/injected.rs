//! First tables in pages beside a held family that has injected routes, which
//! the hold lets pass.

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::task::Poll;

use super::*;
use crate::manager::slice_timing::checkpoint_count;

const ROWS: u32 = 5_000;

/// IPv4 is live with `ROWS` routes. IPv6 waits and has one injected blackhole.
/// `before` was selected before the wait began.
fn live_beside_injected(rx: mpsc::Receiver<RibUpdate>, before: Option<Route>) -> RibManager {
    let mut manager = manager(rx);
    let early = usize::from(before.is_some());
    if let Some(route) = before {
        manager.handle_update(inject(route));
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

fn ordinary() -> Route {
    let mut route = blackhole(0);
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
            let mut manager = live_beside_injected(rx, None);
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
                Change::Ordinary => manager.handle_update(inject(ordinary())),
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

/// The hold keeps back an ordinary route that was selected before it began, and
/// pages do not. So the first table goes out in one turn, without that route.
#[tokio::test(start_paused = true)]
async fn a_route_from_before_the_hold_keeps_the_first_table_in_one_turn() {
    let (_tx, rx) = mpsc::channel(64);
    let mut early = ordinary();
    early.prefix = blackhole(1).prefix;
    let mut manager = live_beside_injected(rx, Some(early));
    let (up, mut client) = client_up(CLIENT, &[V4, V6]);
    manager.handle_update(up);
    assert!(!manager.is_initial_member_replay(peer_v4(CLIENT)));
    let mut seen = Seen::default();
    seen.read(&mut client);
    let mut held = BTreeMap::from([(blackhole(0).prefix, crate::PeerId::LOCAL)]);
    assert_eq!(seen.ipv6(), held);
    assert_eq!(seen.markers, [V4]);
    manager.handle_update(end_of_rib(V6_WAITER, V6));
    drain_unicast_release(&mut manager);
    seen.read(&mut client);
    held.insert(blackhole(1).prefix, crate::PeerId::LOCAL);
    assert_eq!(seen.ipv6(), held);
    assert_eq!(seen.markers, [V4, V6]);
    assert!(seen.sent.values().all(|sent| *sent == 1));
}

/// The most work and rows in one actor turn while `clients` join at once.
async fn most_work_in_one_turn(clients: u8) -> (usize, usize) {
    let (tx, rx) = mpsc::channel(64);
    let manager = live_beside_injected(rx, None);
    let mut readers = Vec::new();
    for n in 0..clients {
        let (up, rx) = client_up(Ipv4Addr::new(192, 0, 2, 10 + n), &[V4, V6]);
        tx.try_send(up).unwrap();
        readers.push((rx, Seen::default()));
    }
    let mut actor = Box::pin(manager.run_actor());
    let (mut work, mut rows) = (0, 0);
    let done = |(_, seen): &(_, Seen)| seen.markers == [V4];
    for _ in 0..20_000 {
        let before = checkpoint_count();
        poll_fn(|cx| {
            assert!(actor.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        work = work.max(checkpoint_count() - before);
        let mut sent = 0;
        for (rx, seen) in &mut readers {
            let before: usize = seen.sent.values().sum();
            seen.read(rx);
            sent += seen.sent.values().sum::<usize>() - before;
        }
        rows = rows.max(sent);
        if readers.iter().all(done) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(readers.iter().all(done));
    (work, rows)
}

#[tokio::test(start_paused = true)]
async fn clients_joining_beside_injected_routes_add_no_work_to_a_turn() {
    let few = most_work_in_one_turn(8).await;
    let many = most_work_in_one_turn(32).await;
    assert!(
        many.0 <= few.0 + 1_024 && few.1 <= 1_024 && many.1 <= 1_024,
        "8 clients: {few:?}, 32 clients: {many:?}"
    );
}
