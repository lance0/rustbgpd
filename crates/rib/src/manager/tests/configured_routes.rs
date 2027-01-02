//! Own prefixes of the configuration: the RIB stores, replaces and withdraws
//! exactly what a message lists.

use super::lifecycle::test_peer_up;
use super::*;
use crate::PeerId;
use crate::route::CONFIGURED_PATH_ID;
use crate::test_support::{make_v6_route, peer_v4};
use crate::update::InjectOutcome;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const TARGET: PeerId = peer_v4(Ipv4Addr::new(192, 0, 2, 70));
const WAITER: PeerId = peer_v4(Ipv4Addr::new(192, 0, 2, 1));

fn manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(1);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn v4(octet: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, octet, 0, 0), 16))
}

fn v6(group: u16) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::new(0x2001, 0xdb8, group, 0, 0, 0, 0, 0),
        48,
    ))
}

fn local(prefix: Prefix, path_id: u32, med: u32) -> Route {
    let mut route = match prefix {
        Prefix::V4(prefix) => make_route(prefix, Ipv4Addr::UNSPECIFIED),
        Prefix::V6(prefix) => make_v6_route(prefix, Ipv6Addr::UNSPECIFIED),
    };
    route.peer = LOCAL_PEER;
    route.origin_type = crate::route::RouteOrigin::Local;
    route.peer_router_id = Ipv4Addr::UNSPECIFIED;
    route.path_id = path_id;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::Med(med),
    ]);
    route
}

/// Make `rows` the whole list.
fn configure(manager: &mut RibManager, rows: &[(Prefix, u32)]) {
    let withdrawn = manager
        .ribs
        .get(&LOCAL_PEER)
        .into_iter()
        .flat_map(AdjRibIn::iter)
        .filter(|route| route.is_configured())
        .map(|route| route.prefix)
        .filter(|prefix| rows.iter().all(|(listed, _)| listed != prefix))
        .collect();
    let routes = rows
        .iter()
        .map(|&(prefix, med)| local(prefix, CONFIGURED_PATH_ID, med))
        .collect();
    manager.handle_update(RibUpdate::UpdateConfiguredRoutes { routes, withdrawn });
}

fn inject(manager: &mut RibManager, prefix: Prefix, med: u32) -> InjectOutcome {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute {
        route: local(prefix, 0, med),
        reply,
    });
    response.try_recv().unwrap().unwrap()
}

fn join(manager: &mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, rx) = mpsc::channel(64);
    let mut up = test_peer_up(TARGET, 1, outbound_tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![V4, V6];
    }
    manager.handle_update(up);
    rx
}

/// Announced `(prefix, MED)`, withdrawn prefixes and End-of-RIB families.
type Sent = (Vec<(Prefix, u32)>, Vec<Prefix>, Vec<(Afi, Safi)>);

fn sent(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Sent {
    let mut sent = Sent::default();
    while let Ok(update) = rx.try_recv() {
        for route in update.announce.iter() {
            let family = match route.prefix {
                Prefix::V4(_) => V4,
                Prefix::V6(_) => V6,
            };
            assert!(
                !sent.2.contains(&family),
                "{} follows the End-of-RIB of its family",
                route.prefix
            );
        }
        sent.0.extend(
            update
                .announce
                .iter()
                .map(|route| (route.prefix, route.med())),
        );
        sent.1
            .extend(update.unicast_withdrawals().map(|(prefix, _)| *prefix));
        sent.2.extend(update.end_of_rib.iter().copied());
    }
    sent.0.sort();
    sent.1.sort();
    sent.2.sort_by_key(|(afi, safi)| (*afi as u16, *safi as u8));
    sent
}

#[test]
fn first_table_has_the_networks_before_end_of_rib() {
    let mut manager = manager();
    configure(&mut manager, &[(v4(1), 1), (v6(1), 2)]);
    let mut rx = join(&mut manager);
    assert_eq!(
        sent(&mut rx),
        (vec![(v4(1), 1), (v6(1), 2)], vec![], vec![V4, V6])
    );
}

#[test]
fn a_new_list_sends_only_the_difference() {
    let mut manager = manager();
    configure(
        &mut manager,
        &[(v4(1), 1), (v4(2), 1), (v4(3), 1), (v6(1), 1), (v6(2), 1)],
    );
    let mut rx = join(&mut manager);
    sent(&mut rx);

    // One added, one changed, one removed in each family where it fits; the
    // row that stays the same is not sent again.
    configure(
        &mut manager,
        &[(v4(1), 1), (v4(2), 9), (v4(4), 1), (v6(2), 9), (v6(3), 1)],
    );
    assert_eq!(
        sent(&mut rx),
        (
            vec![(v4(2), 9), (v4(4), 1), (v6(2), 9), (v6(3), 1)],
            vec![v4(3), v6(1)],
            vec![]
        )
    );

    // The same list again changes nothing and sends nothing.
    let version = manager.route_page_table_version;
    configure(
        &mut manager,
        &[(v6(3), 1), (v4(4), 1), (v4(1), 1), (v4(2), 9), (v6(2), 9)],
    );
    assert_eq!(sent(&mut rx), Sent::default());
    assert_eq!(manager.route_page_table_version, version);

    configure(&mut manager, &[]);
    assert_eq!(
        sent(&mut rx),
        (vec![], vec![v4(1), v4(2), v4(4), v6(2), v6(3)], vec![])
    );
    assert!(manager.ribs[&LOCAL_PEER].is_empty());
    assert_eq!(manager.loc_rib.iter().count(), 0);
}

/// An injected route and an own prefix live side by side: neither replaces or
/// removes the other, and losing one uncovers the other without a withdrawal.
#[test]
fn injected_route_for_a_configured_network_coexists() {
    let mut manager = manager();
    configure(&mut manager, &[(v4(1), 5), (v6(1), 5)]);
    let mut rx = join(&mut manager);
    sent(&mut rx);

    for prefix in [v4(1), v6(1)] {
        // An equally good injected route wins the tie; its MED is what differs
        // on the wire below, so give it a better one.
        assert_eq!(inject(&mut manager, prefix, 3), InjectOutcome::Created);
        assert_eq!(sent(&mut rx), (vec![(prefix, 3)], vec![], vec![]));

        // The configuration changes its own row only.
        configure(&mut manager, &[(v4(1), 7), (v6(1), 7)]);
        assert!(
            sent(&mut rx).0.iter().all(|(sent, _)| *sent != prefix),
            "the injected route still wins"
        );

        // Deleting the injected key leaves the configured one.
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix,
            path_id: 0,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        assert!(response.try_recv().unwrap().unwrap().removed);
        assert_eq!(sent(&mut rx), (vec![(prefix, 7)], vec![], vec![]));
        assert!(manager.loc_rib.get(&prefix).unwrap().is_configured());
    }

    // Removing it from the configuration leaves an injected one.
    assert_eq!(inject(&mut manager, v4(1), 7), InjectOutcome::Created);
    assert_eq!(
        manager.loc_rib.get(&v4(1)).unwrap().path_id,
        0,
        "the injected route wins an exact tie"
    );
    sent(&mut rx);
    configure(&mut manager, &[]);
    assert_eq!(sent(&mut rx), (vec![], vec![v6(1)], vec![]));
    assert_eq!(manager.loc_rib.get(&v4(1)).unwrap().path_id, 0);
}

/// The list decides between local and received routes: for a listed prefix even
/// a poor injected route wins over a better received one, in both orders of
/// arrival, and no longer once the prefix leaves the list.
#[test]
fn local_routes_win_over_received_ones_while_the_prefix_is_listed() {
    let source = peer_v4(Ipv4Addr::new(192, 0, 2, 9));
    let best = |manager: &RibManager| {
        let route = manager.loc_rib.get(&v4(1)).unwrap();
        (route.peer == LOCAL_PEER).then_some(route.path_id)
    };
    for injected_first in [false, true] {
        let mut manager = manager();
        let (tx, _rx) = mpsc::channel(64);
        manager.handle_update(test_peer_up(source, 1, tx));
        let Prefix::V4(prefix) = v4(1) else {
            unreachable!()
        };
        let mut received = make_route(prefix, Ipv4Addr::new(192, 0, 2, 9));
        received.peer = source;
        let receive = |manager: &mut RibManager, local_pref| {
            let mut route = received.clone();
            route.attributes = AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                PathAttribute::LocalPref(local_pref),
            ]);
            manager.handle_update(lifecycle::test_session_routes_received(
                source,
                1,
                vec![route],
            ));
            drain_route_chunks(manager);
        };
        receive(&mut manager, 200);
        if injected_first {
            inject(&mut manager, v4(1), 3);
            assert_eq!(best(&manager), None, "not listed");
        }
        configure(&mut manager, &[(v4(1), 5)]);
        if !injected_first {
            assert_eq!(best(&manager), Some(CONFIGURED_PATH_ID));
            inject(&mut manager, v4(1), 3);
        }
        assert_eq!(best(&manager), Some(0), "the better of the two local ones");
        receive(&mut manager, 300);
        assert_eq!(best(&manager), Some(0), "a later and better received route");
        configure(&mut manager, &[(v4(1), 2)]);
        assert_eq!(best(&manager), Some(CONFIGURED_PATH_ID));
        configure(&mut manager, &[]);
        assert_eq!(best(&manager), None, "no longer listed");
    }
}

/// Inside the RFC 4724 hold an own prefix waits like an injected one. The
/// release sends it ahead of the End-of-RIB, including an edit made meanwhile.
#[test]
fn networks_leave_the_selection_hold_before_end_of_rib() {
    let mut manager = manager().with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_mins(2),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: WAITER.into(),
            families: vec![V4, V6],
        }],
    });
    arm_selection_waiter(&mut manager, WAITER, &[V4, V6]);
    configure(&mut manager, &[(v4(1), 1), (v4(2), 1), (v6(1), 1)]);
    let mut rx = join(&mut manager);
    configure(&mut manager, &[(v4(1), 4), (v4(3), 1), (v6(1), 1)]);
    assert_eq!(sent(&mut rx), Sent::default(), "held");

    let releases: Vec<_> = [V4, V6]
        .into_iter()
        .filter_map(|family| manager.selection_deferral_end_of_rib(WAITER, 77, family))
        .collect();
    manager.apply_selection_deferral_transitions(releases, "test");
    drain_unicast_release(&mut manager);
    manager.resync_dirty_peers_bounded();
    assert_eq!(
        sent(&mut rx),
        (
            vec![(v4(1), 4), (v4(3), 1), (v6(1), 1)],
            vec![],
            vec![V4, V6]
        )
    );
}

/// A change ends the page walks of operators and the reports of routes that
/// could not be encoded for a neighbor.
#[test]
fn a_change_advances_pages_and_retires_refusals() {
    let mut manager = manager();
    configure(&mut manager, &[(v4(1), 1), (v4(2), 1)]);
    let refused = |octet| ExactExportKey::Unicast(v4(octet), 0);
    manager
        .peer_unexportable
        .insert(TARGET, HashSet::from([refused(1), refused(2)]));
    let version = manager.route_page_table_version;
    configure(&mut manager, &[(v4(2), 1)]);
    assert_ne!(manager.route_page_table_version, version);
    assert_eq!(
        manager.peer_unexportable[&TARGET],
        HashSet::from([refused(2)])
    );
}
