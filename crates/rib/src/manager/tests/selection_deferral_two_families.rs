//! A startup hold on one unicast family beside the other family's sessions.

mod behind_client;
mod early_clients;
mod late_joiners;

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
    manager_waiting_for(rx, &[(SOURCE, V4), (V6_WAITER, V6)])
}

fn manager_waiting_for(
    rx: mpsc::Receiver<RibUpdate>,
    waiters: &[(Ipv4Addr, (Afi, Safi))],
) -> RibManager {
    let waiter = |&(address, family)| SelectionDeferralWaiterConfig {
        peer: peer_v4(address).into(),
        families: vec![family],
    };
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(2),
            waiters: waiters.iter().map(waiter).collect(),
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

/// A client that is up to date but for a held family.
#[derive(Clone, Copy, Debug, PartialEq)]
enum UpToDate {
    /// It asked for its table again, and its record of sent routes then ran
    /// out of room.
    ResentWithoutRecord,
    ResentWithRecord,
    /// The same without an update group.
    ResentAlone,
    /// It got every route as it came. Its record then ran out of room.
    WithoutRecord,
}

/// A deleted blackhole reaches the client before the release. Only a client
/// whose own resend cannot name it waits for the next resync.
fn a_blackhole_deleted_in_a_hold_leaves(state: UpToDate) {
    let alone = state == UpToDate::ResentAlone;
    let record = state == UpToDate::ResentWithRecord;
    let resent = state != UpToDate::WithoutRecord;
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = manager(rx);
    manager.test_force_ungrouped = alone;
    let inject = |route: Route| RibUpdate::InjectRoute {
        route,
        reply: oneshot::channel().0,
    };
    let client = peer_v4(CLIENT);
    let (first, mut second) = (v6_blackhole(), v6_blackhole());
    second.prefix = Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 2),
        128,
    ));
    manager.handle_update(update(SOURCE, v4_rows(10)));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut manager);
    manager.handle_update(inject(first.clone()));
    let (up, mut outbound) = client_up(CLIENT, &[V4, V6]);
    manager.handle_update(up);
    assert_eq!(manager.grouped_member_of(client).is_none(), alone);
    for update in receive_only_waiter(peer_v4(V6_WAITER), 1, &[V6]) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(V6));
    let mut rows = BTreeSet::new();
    let mut read = || {
        while let Ok(update) = outbound.try_recv() {
            for (prefix, _) in update.unicast_withdrawals() {
                rows.remove(prefix);
            }
            rows.extend(update.announce.iter().map(|route| route.prefix));
        }
        rows.clone()
    };
    assert_eq!(read().len(), 11);

    if resent {
        manager.handle_update(RibUpdate::RefreshPeerOutbound {
            peer: client,
            reply: oneshot::channel().0,
            done: None,
        });
    }
    manager.service_initial_member_replay();
    manager.resync_dirty_peers_bounded();
    read();
    if !record {
        manager.pending_group_admitted.set_test_peer_limit(1);
    }
    manager.handle_update(inject(second));
    assert!(manager.selection_partial_caught_up(client), "{state:?}");
    assert_eq!(manager.force_outbound_peers.contains(&client), resent);
    assert!(!manager.dirty_peers.contains(&client), "{state:?}");
    assert_eq!(manager.pending_group_admitted.contains_key(&client), record);
    assert_eq!(read().len(), 12, "{state:?}");

    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: first.prefix,
        path_id: first.path_id,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply: oneshot::channel().0,
    });
    let waits = state == UpToDate::ResentWithoutRecord;
    assert_eq!(read().contains(&first.prefix), waits, "{state:?}");
    manager.resync_dirty_peers_bounded();
    assert!(manager.selection_deferred(V6));
    let rows = read();
    assert_eq!(rows.len(), 11, "{state:?}");
    assert!(!rows.contains(&first.prefix), "{state:?}");
}

#[tokio::test(start_paused = true)]
async fn a_blackhole_deleted_in_a_hold_reaches_a_client_that_is_up_to_date() {
    for state in [
        UpToDate::ResentWithoutRecord,
        UpToDate::ResentWithRecord,
        UpToDate::ResentAlone,
        UpToDate::WithoutRecord,
    ] {
        a_blackhole_deleted_in_a_hold_leaves(state);
    }
}

/// What ends the pages of a client's table.
#[derive(Clone, Copy, Debug)]
enum Stop {
    PeerLimit,
    DaemonLimit,
    Allocation,
    /// The table changes faster than the pages follow.
    Lag,
}

/// Why the rows that leave stay with the clients until the pages stop. Else a
/// client whose pages go over the table again gets a change beside them.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kept {
    /// The clients' writers are full whenever routes change.
    FullWriter,
    /// The pages have lost track of a change, so they send every row again,
    /// and changes wait for them.
    Rescan,
}

/// What else happens to the clients while IPv6 is held again.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Then {
    Resync,
    /// They get a table of their own before this resync (0 is the first).
    Slow(usize),
    /// No IPv6 route is left, so a reload and the loss of the IPv4 source go
    /// in pages beside the hold.
    ReloadAndLoss,
    /// They reach an outbound limit after the resync, and it is lifted.
    LiftedLimit,
}

fn reload_and_lose_ipv4(manager: &mut RibManager, clients: &[PeerId]) {
    assert!(manager.live_family_beside_empty_hold(V6).is_some());
    manager.first_group_build_min_routes = 1;
    let export_policy = Some(super::update_groups::community_chain(0x0001_0001));
    let replacements = clients
        .iter()
        .map(|peer| crate::update::PeerExportPolicyReplacement {
            peer: *peer,
            export_policy: export_policy.clone(),
            original_registration: None,
        })
        .collect();
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements,
        reply,
    });
    assert!(manager.accepted_reload_build());
    while manager.first_group_build.is_some() {
        manager.advance_first_group_build();
    }
    // A client with a resync to run is not moved in pages.
    let mut left = response.try_recv().unwrap().unwrap();
    left.sort_unstable();
    assert_eq!(left, clients);
    for peer in left {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer,
            expected_registration: None,
            export_policy: export_policy.clone(),
            reply,
        });
        response.try_recv().unwrap().unwrap();
    }
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 1,
    });
    assert!(manager.source_departure.is_some());
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
    }
}

/// Both families of each client go out in pages. One row of IPv4 and
/// `leaving_v6` rows of IPv6 leave again, then the pages stop. Before the
/// resync runs, another IPv6 neighbor reconnects, which holds IPv6 again. The
/// record alone names the rows that left and has no room for the resync, so
/// it must not go before they are withdrawn. An IPv6 row also changes, whose
/// key the release had sent.
#[expect(
    clippy::too_many_lines,
    reason = "one restart in order: two holds, two releases and what each client was sent"
)]
fn stopped_tables_held_again(stop: Stop, kept: Kept, leaving_v6: usize, clients: u8, then: Then) {
    const ROWS: u32 = 5_000;
    const RECONNECTS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 4);
    let context =
        format!("{stop:?}, {kept:?}, {leaving_v6} IPv6 rows leave, {clients} clients, {then:?}");
    let (_tx, rx) = mpsc::channel(64);
    let mut manager = manager_waiting_for(rx, &[(SOURCE, V4), (V6_WAITER, V6), (RECONNECTS, V6)]);
    manager.initial_member_replays.min_routes = Some(1);
    let metrics = manager.metrics.clone();
    for waiter in [V6_WAITER, RECONNECTS] {
        for update in receive_only_waiter(peer_v4(waiter), 1, &[V6]) {
            manager.handle_update(update);
        }
    }
    manager.handle_update(end_of_rib(RECONNECTS, V6));
    manager.handle_update(update(SOURCE, v4_rows(ROWS)));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(SOURCE, V4));
    drain_unicast_release(&mut manager);
    let mut clients: Vec<_> = (0..clients)
        .map(|n| {
            let address = Ipv4Addr::new(192, 0, 2, 10 + n);
            let (up, client) = client_up(address, &[V4, V6]);
            manager.handle_update(up);
            assert!(manager.is_initial_member_replay(peer_v4(address)));
            (peer_v4(address), client, BTreeSet::new())
        })
        .collect();
    let beside = then == Then::ReloadAndLoss;
    let v6 = v6_rows(if beside {
        leaving_v6.try_into().unwrap()
    } else {
        1_300
    });
    let mut changed = v6[v6.len() - 1].clone();
    changed.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Incomplete)]);
    let mut has_change = BTreeSet::new();
    let mut read = |clients: &mut Vec<(PeerId, mpsc::Receiver<_>, BTreeSet<Prefix>)>| {
        for (peer, client, rows) in clients {
            while let Ok(update) = client.try_recv() {
                let update: OutboundRouteUpdate = update;
                for (prefix, _) in update.unicast_withdrawals() {
                    rows.remove(prefix);
                }
                rows.extend(update.announce.iter().map(|route| route.prefix));
                if update.announce.iter().any(|route| {
                    let origin = PathAttribute::Origin(Origin::Incomplete);
                    route.prefix == changed.prefix && route.attributes.contains(&origin)
                }) {
                    has_change.insert(*peer);
                }
            }
        }
    };
    let in_v6 = |rows: &BTreeSet<Prefix>| {
        rows.iter()
            .filter(|row| matches!(row, Prefix::V6(_)))
            .count()
    };

    // The IPv6 source needs a refresh after a collision. Its rows are
    // selected before that ends.
    for update in v6_collision() {
        manager.handle_update(update);
    }
    manager.handle_update(v6_refresh().swap_remove(0));
    manager.handle_update(update(V6_WAITER, v6.clone()));
    drain_route_chunks(&mut manager);
    drain_unicast_release(&mut manager);
    while clients
        .iter()
        .any(|(.., rows)| in_v6(rows) < v6.len() || in_v6(rows) == rows.len())
    {
        assert!(manager.service_initial_member_replay(), "{context}");
        read(&mut clients);
    }
    assert!(!manager.selection_deferred(V6));
    if kept == Kept::Rescan {
        for (peer, ..) in &clients {
            let cause =
                crate::manager::initial_member_replay::PacedFallbackCause::ChangeOutsideScan;
            assert!(manager.recover_initial_member_replay(*peer, cause));
        }
    }

    let sent_v4 = |rows: &BTreeSet<Prefix>| -> BTreeSet<Prefix> {
        let v4 = |row: &&Prefix| matches!(row, Prefix::V4(_));
        rows.iter().filter(v4).copied().collect()
    };
    let common = clients
        .iter()
        .map(|(.., rows)| sent_v4(rows))
        .reduce(|left, right| &left & &right);
    let v4_left = *common.unwrap().first().unwrap();
    let peers: Vec<_> = clients.iter().map(|(peer, ..)| *peer).collect();
    let v6_left = v6[..leaving_v6].iter().map(|route| (route.prefix, 0));
    let change = |manager: &mut RibManager, message| {
        let mut full = Vec::new();
        if kept == Kept::FullWriter {
            for sender in peers.iter().map(|peer| &manager.outbound_peers[peer]) {
                full.extend(std::iter::from_fn(|| {
                    sender.clone().try_reserve_owned().ok()
                }));
            }
        }
        manager.handle_update(message);
        drain_route_chunks(manager);
    };
    for (source, left) in [(SOURCE, vec![(v4_left, 0)]), (V6_WAITER, v6_left.collect())] {
        let mut withdrawal = update(source, vec![]);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut withdrawal else {
            unreachable!()
        };
        *withdrawn = left;
        change(&mut manager, withdrawal);
    }
    match stop {
        // The resync still has room, but not the lifted limit.
        Stop::Lag if then == Then::LiftedLimit => {}
        Stop::PeerLimit | Stop::Lag => manager.pending_group_admitted.set_test_peer_limit(1),
        Stop::DaemonLimit => manager.pending_group_admitted.set_test_daemon_limit(1),
        Stop::Allocation => {}
    }
    let mut last = ROWS;
    while clients
        .iter()
        .any(|(peer, ..)| manager.is_initial_member_replay(*peer))
    {
        assert!(last < 40_000, "{context}: the pages did not stop");
        let more = (last..last + 500).map(|n| make_indexed_route(n, SOURCE));
        change(&mut manager, update(SOURCE, more.collect()));
        last += 500;
        for peer in &peers {
            if matches!(stop, Stop::Lag) {
                let lag = crate::manager::initial_member_replay::PacedFallbackCause::Lag;
                manager.recover_initial_member_replay(*peer, lag);
                continue;
            }
            if matches!(stop, Stop::Allocation) {
                let records = &mut manager.pending_group_admitted;
                records.fail_next_allocation_for_test();
            }
            manager.service_initial_member_replay();
        }
        read(&mut clients);
    }
    for (peer, _, rows) in &clients {
        assert!(manager.dirty_peers.contains(peer), "{context}");
        assert!(
            rows.contains(&v4_left) && rows.contains(&v6[0].prefix),
            "{context}"
        );
    }

    for update in receive_only_waiter(peer_v4(RECONNECTS), 2, &[V6]) {
        manager.handle_update(update);
    }
    assert!(manager.selection_deferred(V6));
    if beside {
        reload_and_lose_ipv4(&mut manager, &peers);
    } else {
        manager.handle_update(update(V6_WAITER, vec![changed.clone()]));
        drain_route_chunks(&mut manager);
    }
    let keys_read = || {
        let work = crate::manager::slice_timing::group_work();
        work.get("owed_record_keys").copied().unwrap_or(0)
    };
    let before = keys_read();
    let recorded: usize = clients
        .iter()
        .map(|(.., rows)| rows.iter().filter(|row| **row != v4_left).count())
        .sum();
    for resync in 0..4 * clients.len() {
        for (peer, ..) in clients.iter().filter(|_| then == Then::Slow(resync)) {
            manager.handle_update(RibUpdate::PeerSlowState {
                peer: *peer,
                session_id: 1,
                slow: true,
            });
            assert!(manager.grouped_member_of(*peer).is_none(), "{context}");
        }
        if matches!(stop, Stop::Allocation) {
            let records = &mut manager.pending_group_admitted;
            records.fail_next_allocation_for_test();
        }
        manager.resync_dirty_peers_bounded();
        read(&mut clients);
    }
    let keys_read = keys_read() - before;
    if then == Then::LiftedLimit {
        use super::outbound_prefix_limits::{apply, limit_config, prepare};
        for (txn, (peer, _, rows)) in (1..).zip(&clients) {
            let limit = u32::try_from(sent_v4(rows).len()).unwrap();
            let limit = limit_config(&[(*peer, Some(limit), None)], &[]);
            prepare(&mut manager, 2 * txn, limit).unwrap();
            apply(&mut manager, 2 * txn, true).unwrap();
            // The record makes room for each of these, but not for all.
            for _ in 0..3 {
                let more = (last..last + ROWS).map(|n| make_indexed_route(n, SOURCE));
                manager.handle_update(update(SOURCE, more.collect()));
                drain_route_chunks(&mut manager);
                last += ROWS;
            }
            assert!(manager.selection_partial_caught_up(*peer), "{context}");
            let records = &mut manager.pending_group_admitted;
            assert!(records.initial_replay_sparse_len(*peer).is_some());
            records.set_test_peer_limit(1);
            prepare(&mut manager, 2 * txn + 1, limit_config(&[], &[])).unwrap();
            apply(&mut manager, 2 * txn + 1, true).unwrap();
        }
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            read(&mut clients);
        }
        for (peer, _, rows) in &clients {
            let kept = manager.pending_group_admitted.contains_key(peer);
            assert_eq!(kept, leaving_v6 > crate::loc_rib::REGISTRATION_PAGE_SIZE);
            let missing = last as usize - 1 - sent_v4(rows).len();
            assert_eq!(
                missing,
                if kept { 3 * ROWS as usize } else { 0 },
                "{context}"
            );
        }
    }
    // The record goes, unless it names more than a page of owed rows. A client
    // that turned slow has noted them all.
    for (peer, ..) in clients.iter().filter(|_| then == Then::Resync) {
        assert_eq!(
            manager.pending_group_admitted.contains_key(peer),
            leaving_v6 > crate::loc_rib::REGISTRATION_PAGE_SIZE,
            "{context}"
        );
    }
    let held: Vec<_> = clients.iter().map(|(.., rows)| rows.clone()).collect();

    if beside {
        manager.handle_update(update(V6_WAITER, vec![changed.clone()]));
        drain_route_chunks(&mut manager);
    }
    manager.handle_update(v6_refresh().pop().unwrap());
    let (peer, (afi, safi)) = (peer_v4(RECONNECTS), V6);
    manager.handle_update(RibUpdate::EndOfRib {
        peer,
        session_id: 2,
        afi,
        safi,
    });
    drain_unicast_release(&mut manager);
    for _ in 0..8 * clients.len() {
        manager.service_initial_member_replay();
        manager.resync_dirty_peers_bounded();
        read(&mut clients);
    }
    let refused = ["peer_limit", "daemon_limit", "allocation_failure"].map(|cause| {
        counter_metric_value(
            &metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", cause)],
        )
    });
    assert!(
        refused.iter().sum::<f64>() > 0.0,
        "{context}: the record had room"
    );
    let expected: BTreeSet<_> = (0..if beside { 0 } else { last })
        .map(|n| make_indexed_route(n, SOURCE).prefix)
        .filter(|prefix| *prefix != v4_left)
        .chain(v6[leaving_v6..].iter().map(|route| route.prefix))
        .chain([changed.prefix])
        .collect();
    for (peer, _, rows) in &clients {
        let stale: Vec<_> = rows.difference(&expected).collect();
        assert!(
            stale.is_empty(),
            "{context}: {} stale routes, as {}",
            stale.len(),
            stale[0]
        );
        assert_eq!(rows.len(), expected.len(), "{context}");
        assert!(!manager.dirty_peers.contains(peer), "{context}");
    }
    assert_eq!(has_change.len(), clients.len(), "{context}: old attributes");
    for rows in &held {
        assert!(!rows.contains(&v4_left), "{context}: withdrawn late");
        assert_eq!(in_v6(rows), v6.len(), "{context}: held rows stay");
    }
    if leaving_v6 == 1 && then == Then::Resync {
        // A record that goes is read once, whatever else the hold brings.
        assert_eq!(keys_read, recorded, "{context}");
        // Then the IPv4 table goes out, though IPv6 is still held.
        for rows in &held {
            assert_eq!(sent_v4(rows).len(), last as usize - 1, "{context}");
        }
    }
}

#[test]
fn a_stopped_table_held_again_still_withdraws_its_paged_routes() {
    for stop in [
        Stop::PeerLimit,
        Stop::DaemonLimit,
        Stop::Allocation,
        Stop::Lag,
    ] {
        stopped_tables_held_again(stop, Kept::FullWriter, 1, 1, Then::Resync);
    }
    // More than a page of owed withdrawals keeps the record instead.
    stopped_tables_held_again(Stop::Lag, Kept::FullWriter, 1_024, 1, Then::Resync);
    stopped_tables_held_again(Stop::Lag, Kept::FullWriter, 1_025, 1, Then::Resync);
}

#[test]
fn rows_that_leave_during_a_rescan_are_still_withdrawn() {
    for stop in [
        Stop::PeerLimit,
        Stop::DaemonLimit,
        Stop::Allocation,
        Stop::Lag,
    ] {
        for then in [Then::Resync, Then::Slow(0)] {
            stopped_tables_held_again(stop, Kept::Rescan, 1, 1, then);
        }
    }
}

#[test]
fn a_client_that_turns_slow_still_withdraws_its_paged_routes() {
    for stop in [
        Stop::PeerLimit,
        Stop::DaemonLimit,
        Stop::Allocation,
        Stop::Lag,
    ] {
        stopped_tables_held_again(stop, Kept::FullWriter, 1, 1, Then::Slow(0));
    }
    // Before the first resync, and after one that kept the record.
    for slow_at in [0, 2] {
        stopped_tables_held_again(Stop::Lag, Kept::FullWriter, 1_100, 1, Then::Slow(slow_at));
    }
}

/// The client has caught up on IPv4, and only its record still names the IPv6
/// rows that left. More IPv4 routes then find no room in that record.
#[test]
fn a_lifted_limit_beside_a_hold_still_withdraws_paged_routes() {
    for leaving_v6 in [1, 1_024, 1_025] {
        for kept in [Kept::FullWriter, Kept::Rescan] {
            stopped_tables_held_again(Stop::Lag, kept, leaving_v6, 1, Then::LiftedLimit);
        }
    }
}

#[test]
fn a_full_record_is_read_once_per_client() {
    stopped_tables_held_again(Stop::Lag, Kept::FullWriter, 1, 8, Then::Resync);
    stopped_tables_held_again(Stop::Lag, Kept::FullWriter, 1, 32, Then::Resync);
}

#[test]
fn a_reload_and_a_loss_beside_an_empty_hold_still_withdraw_paged_routes() {
    for stop in [
        Stop::PeerLimit,
        Stop::DaemonLimit,
        Stop::Allocation,
        Stop::Lag,
    ] {
        stopped_tables_held_again(stop, Kept::FullWriter, 5, 2, Then::ReloadAndLoss);
    }
    for leaving_v6 in [1_024, 1_025] {
        stopped_tables_held_again(
            Stop::Lag,
            Kept::FullWriter,
            leaving_v6,
            1,
            Then::ReloadAndLoss,
        );
    }
}

mod injected;
mod live_work;
mod one_sender;
mod random;
mod refused_record;
mod shared_list;
