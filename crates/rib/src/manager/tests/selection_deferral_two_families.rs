//! A startup hold on one unicast family beside the other family's sessions.

mod early_clients;

use super::*;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const V6_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn update(peer: Ipv4Addr, announced: Vec<Route>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: peer_v4(peer),
        session_id: 1,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

fn end_of_rib(peer: Ipv4Addr, (afi, safi): (Afi, Safi)) -> RibUpdate {
    RibUpdate::EndOfRib {
        peer: peer_v4(peer),
        session_id: 1,
        afi,
        safi,
    }
}

fn client_up(
    address: Ipv4Addr,
    families: &[(Afi, Safi)],
) -> (RibUpdate, mpsc::Receiver<OutboundRouteUpdate>) {
    let (tx, rx) = mpsc::channel(4096);
    let mut up = registration_with_sender(peer_v4(address), 1, tx);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = families.to_vec();
    (up, rx)
}

/// Both families wait for one session each. The IPv4 one is up.
fn manager(rx: mpsc::Receiver<RibUpdate>) -> RibManager {
    let waiter = |address, family| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![family],
    };
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: vec![waiter(SOURCE, V4), waiter(V6_WAITER, V6)],
        });
    for update in receive_only_waiter(peer_v4(SOURCE), 1, &[V4]) {
        manager.handle_update(update);
    }
    manager
}

/// Rows and End-of-RIB markers in arrival order. A marker must follow every
/// row of its family.
#[derive(Default)]
struct Wire {
    rows: BTreeSet<Prefix>,
    markers: Vec<(Afi, Safi)>,
    repeats: usize,
    largest: usize,
}

impl Wire {
    fn take(&mut self, update: &OutboundRouteUpdate) {
        assert_eq!(update.unicast_withdrawals().count(), 0);
        self.largest = self.largest.max(update.announce.len());
        for route in update.announce.iter() {
            if !self.rows.insert(route.prefix) {
                self.repeats += 1;
                continue;
            }
            assert!(
                !self
                    .markers
                    .contains(&crate::manager::helpers::prefix_family(&route.prefix)),
                "a row followed its family's End-of-RIB"
            );
        }
        self.markers.extend(&update.end_of_rib);
    }
}

fn v4_rows(rows: u32) -> Vec<Route> {
    (0..rows).map(|n| make_indexed_route(n, SOURCE)).collect()
}

/// The first IPv6 session arms the IPv6 hold after the IPv4 clients have
/// registered. Those clients have nothing to record for it: a record would
/// be searched and sorted again on every page of their IPv4 release.
#[test]
fn a_second_family_hold_adds_no_work_to_the_first_familys_release() {
    for rows in [2_000, 8_000] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = manager(rx);
        let mut clients: Vec<_> = (0..4)
            .map(|n| {
                let address = Ipv4Addr::new(192, 0, 2, 10 + n);
                let (up, rx) = client_up(address, &[V4]);
                manager.handle_update(up);
                assert!(manager.grouped_member_of(peer_v4(address)).is_some());
                (rx, Wire::default())
            })
            .collect();
        for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
            manager.handle_update(update);
        }
        assert!(manager.selection_deferred(V4) && manager.selection_deferred(V6));

        manager.handle_update(update(SOURCE, v4_rows(rows)));
        drain_route_chunks(&mut manager);
        let visits = || {
            crate::manager::slice_timing::group_work()
                .get("admitted_proof_visits")
                .copied()
                .unwrap_or(0)
        };
        let before = visits();
        manager.handle_update(end_of_rib(SOURCE, V4));
        drain_unicast_release(&mut manager);
        assert!(!manager.selection_convergence_held(V4) && manager.selection_deferred(V6));
        assert_eq!(visits() - before, 0, "record visits for {rows} rows");
        for (rx, wire) in &mut clients {
            while let Ok(update) = rx.try_recv() {
                wire.take(&update);
            }
            assert_eq!(wire.rows.len(), usize::try_from(rows).unwrap());
            assert_eq!((wire.markers.as_slice(), wire.repeats), (&[V4][..], 0));
        }
    }
}

const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);

fn v6_rows(rows: u16) -> Vec<Route> {
    (0..rows)
        .map(|n| {
            let mut route = make_v6_route(
                Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 0), 48),
                Ipv6Addr::LOCALHOST,
            );
            set_peer(&mut route, peer_v4(V6_WAITER));
            route
        })
        .collect()
}

#[derive(Clone, Copy, Debug)]
enum V6Release {
    After,
    During,
    /// A second session of the IPv6 source replaced the first and dropped, so
    /// only a refresh finishes the family.
    Collision,
    /// An injected blackhole, which the hold lets through, comes first.
    Blackhole,
}

/// The first session of the IPv6 source outlives a second one. Its own
/// End-of-RIB does not finish the family.
fn v6_collision() -> Vec<RibUpdate> {
    let mut updates = Vec::from(receive_only_waiter(peer_v4(V6_WAITER), 2, &[V6]));
    updates.push(RibUpdate::PeerDown {
        peer: peer_v4(V6_WAITER),
        session_id: 2,
    });
    updates.push(end_of_rib(V6_WAITER, V6));
    updates
}

fn v6_refresh() -> Vec<RibUpdate> {
    let (peer, session_id, (afi, safi)) = (peer_v4(V6_WAITER), 1, V6);
    vec![
        RibUpdate::BeginRouteRefresh {
            peer,
            session_id,
            afi,
            safi,
        },
        update(V6_WAITER, v6_rows(300)),
        RibUpdate::EndRouteRefresh {
            peer,
            session_id,
            afi,
            safi,
        },
    ]
}

fn v6_blackhole() -> Route {
    let mut route = make_v6_route(
        Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1), 128),
        Ipv6Addr::LOCALHOST,
    );
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]),
    ]);
    route
}

/// A client with both families joins while only IPv6 is held. Its IPv4 table
/// goes out in pages with the IPv4 marker, and the IPv6 release sends the rest.
#[tokio::test(start_paused = true)]
async fn a_client_with_a_held_family_gets_the_live_familys_table_in_pages() {
    const ROWS: u32 = 5_000;
    for release in [
        V6Release::After,
        V6Release::During,
        V6Release::Collision,
        V6Release::Blackhole,
    ] {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = manager(rx);
        manager.initial_member_replays.min_routes = Some(1);
        let metrics = manager.metrics.clone();
        for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
            manager.handle_update(update);
        }
        manager.handle_update(update(SOURCE, v4_rows(ROWS)));
        drain_route_chunks(&mut manager);
        manager.handle_update(end_of_rib(SOURCE, V4));
        drain_unicast_release(&mut manager);
        assert!(!manager.selection_convergence_held(V4) && manager.selection_deferred(V6));

        let (up, mut client) = client_up(CLIENT, &[V4, V6]);
        let mut wire = Wire::default();
        manager.handle_update(up);
        assert!(
            manager.is_initial_member_replay(peer_v4(CLIENT)),
            "{release:?}: the IPv4 table went out in one turn"
        );
        let actor = tokio::spawn(manager.run_actor());
        let mut v6 = vec![update(V6_WAITER, v6_rows(300)), end_of_rib(V6_WAITER, V6)];
        let blackhole = usize::from(matches!(release, V6Release::Blackhole));
        if blackhole != 0 {
            let route = v6_blackhole();
            let reply = oneshot::channel().0;
            v6.insert(0, RibUpdate::InjectRoute { route, reply });
        }
        if matches!(release, V6Release::Collision) {
            v6.splice(1.., v6_collision());
        }
        tokio::time::timeout(Duration::from_secs(20), async {
            if matches!(release, V6Release::After) {
                while wire.markers.is_empty() {
                    wire.take(&client.recv().await.unwrap());
                }
                assert_eq!(wire.markers, [V4]);
                assert_eq!(wire.rows.len(), usize::try_from(ROWS).unwrap());
            }
            for update in v6 {
                tx.send(update).await.unwrap();
            }
            if matches!(release, V6Release::Collision) {
                while wire.markers.is_empty() {
                    wire.take(&client.recv().await.unwrap());
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
                while let Ok(update) = client.try_recv() {
                    wire.take(&update);
                }
                assert_eq!(wire.markers, [V4], "the survivor owes a refresh");
                for update in v6_refresh() {
                    tx.send(update).await.unwrap();
                }
            }
            while wire.markers.len() < 2 {
                wire.take(&client.recv().await.unwrap());
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{release:?}: markers {:?}", wire.markers));
        drop(tx);
        let manager = actor.await.unwrap();
        while let Ok(update) = client.try_recv() {
            wire.take(&update);
        }
        assert_eq!(wire.markers.len(), 2, "{release:?}: {:?}", wire.markers);
        assert!(wire.markers.contains(&V4) && wire.markers.contains(&V6));
        assert_eq!(
            wire.rows.len(),
            usize::try_from(ROWS).unwrap() + 300 + blackhole,
            "{release:?}"
        );
        assert!(wire.largest <= 1024, "{release:?}: {} rows", wire.largest);
        assert!(!manager.dirty_peers.contains(&peer_v4(CLIENT)));
        // A release that meets the running table starts it again, in pages.
        match release {
            V6Release::After => {
                assert_eq!(wire.repeats, 0);
                assert_paced_fallbacks(&metrics, &[]);
            }
            // So does the withdrawal of the replaced session's rows.
            V6Release::Collision => assert_paced_fallbacks(
                &metrics,
                &[
                    ("initial_replay", "release_fanout", 1.0),
                    ("source_departure", "ineligible_shape", 1.0),
                ],
            ),
            V6Release::During | V6Release::Blackhole => {
                assert_paced_fallbacks(&metrics, &[("initial_replay", "release_fanout", 1.0)]);
            }
        }
    }
}

/// The release of a held family meets a client whose other family's table is
/// still going out in pages, and its record of sent routes has no room for the
/// released rows. The record alone names a paged row that has left since, so
/// it must last until the resync has withdrawn that row.
#[test]
fn a_release_without_record_room_still_withdraws_a_paged_route() {
    const ROWS: u32 = 5_000;
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = manager(rx);
    manager.initial_member_replays.min_routes = Some(1);
    let metrics = manager.metrics.clone();
    for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        manager.handle_update(update);
    }
    manager.handle_update(update(SOURCE, v4_rows(ROWS)));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut manager);
    let (up, mut client) = client_up(CLIENT, &[V4, V6]);
    manager.handle_update(up);
    let mut rows = BTreeSet::new();
    let mut read = |rows: &mut BTreeSet<Prefix>| {
        while let Ok(update) = client.try_recv() {
            for (prefix, _) in update.unicast_withdrawals() {
                rows.remove(prefix);
            }
            rows.extend(update.announce.iter().map(|route| route.prefix));
        }
    };
    while rows.is_empty() {
        assert!(manager.service_initial_member_replay());
        read(&mut rows);
    }
    let left = *rows.first().unwrap();
    assert!(rows.len() < ROWS as usize && manager.is_initial_member_replay(peer_v4(CLIENT)));

    let mut withdrawal = update(SOURCE, vec![]);
    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut withdrawal else {
        unreachable!()
    };
    withdrawn.push((left, 0));
    manager.handle_update(withdrawal);
    let used = manager.pending_group_admitted.bytes();
    manager.pending_group_admitted.set_test_peer_limit(used);
    manager.handle_update(update(V6_WAITER, v6_rows(300)));
    manager.handle_update(end_of_rib(V6_WAITER, V6));
    drain_route_chunks(&mut manager);
    drain_unicast_release(&mut manager);
    for _ in 0..64 {
        manager.service_initial_member_replay();
        drain_resync_ticks(&mut manager);
    }
    read(&mut rows);

    let refused = counter_metric_value(
        &metrics,
        "bgp_update_group_recovery_fallback_total",
        &[("cause", "peer_limit")],
    );
    assert!(refused > 0.0, "the record had room");
    assert!(
        !rows.contains(&left),
        "{left} left the RIB but not the client"
    );
    assert_eq!(rows.len(), ROWS as usize - 1 + 300);
    assert!(!manager.dirty_peers.contains(&peer_v4(CLIENT)));
}

mod live_work;
mod one_sender;
mod random;
mod shared_list;
