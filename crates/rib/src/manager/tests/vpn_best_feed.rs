//! Incremental selected-VPN feed: subscriber keys, exact lookup, bounded
//! slab-slot paging, lag recovery, sparse changes and the no-subscriber cost.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use super::*;
use crate::attr_set::AttrSet;
use crate::route::{VpnRibRoute, VpnRibRouteKey};
use crate::test_support::peer_v4;
use rustbgpd_wire::{
    Afi, MplsLabelEntry, Origin, PathAttribute, RouteDistinguisher, Safi, VpnNlri, VpnPrefix,
    VpnRouteKey,
};

fn vpn_route(peer: Ipv4Addr, prefix_index: u16, label: u32, local_pref: u32) -> VpnRibRoute {
    let addr = Ipv4Addr::new(
        10,
        u8::try_from(prefix_index >> 8).unwrap(),
        u8::try_from(prefix_index & 0xff).unwrap(),
        0,
    );
    let nlri = VpnNlri {
        labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
        route_distinguisher: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]),
        prefix: VpnPrefix::v4(addr, 24).unwrap(),
    };
    VpnRibRoute {
        nlri,
        next_hop: IpAddr::V4(peer),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: peer_v4(peer),
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::LocalPref(local_pref),
        ]),
        received_at: Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: peer,
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
    }
}

fn register_vpn_peer(
    manager: &mut RibManager,
    peer: Ipv4Addr,
    families: &[(Afi, Safi)],
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    let mut up = registering_peer_up(peer_v4(peer), 0);
    if let RibUpdate::PeerUp {
        outbound_tx: field,
        sendable_families,
        ..
    } = &mut up
    {
        *field = outbound_tx;
        sendable_families.extend_from_slice(families);
    }
    manager.handle_update(up);
    outbound_rx
}

fn announce_vpn(
    manager: &mut RibManager,
    peer: Ipv4Addr,
    announced: Vec<VpnRibRoute>,
    withdrawn: Vec<VpnRouteKey>,
) {
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(peer),
        session_id: 0,
        announced,
        withdrawn: withdrawn
            .into_iter()
            .map(|nlri_key| VpnRibRouteKey {
                nlri_key,
                path_id: 0,
            })
            .collect(),
    });
}

fn subscribe_vpn(manager: &mut RibManager) -> broadcast::Receiver<VpnRouteKey> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::SubscribeVpnChanges { reply });
    response.try_recv().expect("subscribe replies")
}

fn drain_keys(rx: &mut broadcast::Receiver<VpnRouteKey>) -> (u64, Vec<VpnRouteKey>) {
    let mut lagged = 0;
    let mut keys = Vec::new();
    loop {
        match rx.try_recv() {
            Ok(key) => keys.push(key),
            Err(broadcast::error::TryRecvError::Lagged(skipped)) => lagged += skipped,
            Err(_) => break,
        }
    }
    (lagged, keys)
}

fn query_vpn_best(manager: &mut RibManager, keys: Vec<VpnRouteKey>) -> Vec<VpnRibRoute> {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryVpnBest { keys, reply });
    response.try_recv().expect("VPN best query replies")
}

fn vpn_best_page(
    manager: &mut RibManager,
    after: Option<usize>,
) -> (Vec<VpnRibRoute>, Option<usize>) {
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryVpnBestPage { after, reply });
    response.try_recv().expect("VPN best page replies")
}

fn keys_of(routes: &[VpnRibRoute]) -> Vec<VpnRouteKey> {
    routes.iter().map(|route| route.nlri.key()).collect()
}

#[test]
fn vpn_best_feed_reports_insert_update_and_withdraw_keys() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 1);
    let target = Ipv4Addr::new(192, 0, 2, 2);
    let _source_rx = register_vpn_peer(&mut manager, source, &[]);
    let _target_rx = register_vpn_peer(&mut manager, target, &[(Afi::Ipv4, Safi::MplsVpn)]);
    assert!(manager.vpn_best_changes_tx.is_none());

    let mut changes = subscribe_vpn(&mut manager);
    assert!(manager.vpn_best_changes_tx.is_some());

    let first = vpn_route(source, 1, 100, 100);
    let second = vpn_route(source, 2, 101, 100);
    let (first_key, second_key) = (first.nlri.key(), second.nlri.key());
    announce_vpn(&mut manager, source, vec![first, second], vec![]);
    let (lagged, keys) = drain_keys(&mut changes);
    assert_eq!(lagged, 0);
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&first_key) && keys.contains(&second_key));

    let absent_key = vpn_route(source, 99, 199, 100).nlri.key();
    let present = query_vpn_best(&mut manager, vec![second_key, absent_key, first_key]);
    assert_eq!(keys_of(&present), vec![second_key, first_key]);

    let updated = vpn_route(source, 1, 200, 200);
    announce_vpn(&mut manager, source, vec![updated.clone()], vec![]);
    let (lagged, keys) = drain_keys(&mut changes);
    assert_eq!(lagged, 0);
    assert_eq!(keys, vec![first_key]);
    let got = query_vpn_best(&mut manager, vec![first_key]);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].nlri.labels, updated.nlri.labels);
    assert_eq!(got[0].attributes, updated.attributes);

    announce_vpn(&mut manager, source, vec![], vec![second_key]);
    let (lagged, keys) = drain_keys(&mut changes);
    assert_eq!(lagged, 0);
    assert_eq!(keys, vec![second_key]);
    assert!(query_vpn_best(&mut manager, vec![second_key]).is_empty());
}

#[test]
fn vpn_best_feed_emits_only_sparse_changed_keys() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 10);
    let _source_rx = register_vpn_peer(&mut manager, source, &[]);
    let routes: Vec<_> = (0..32)
        .map(|i| vpn_route(source, i, 100 + u32::from(i), 100))
        .collect();
    announce_vpn(&mut manager, source, routes.clone(), vec![]);
    let mut changes = subscribe_vpn(&mut manager);

    let winner = vpn_route(source, 7, 777, 250);
    announce_vpn(&mut manager, source, vec![winner.clone()], vec![]);
    assert_eq!(drain_keys(&mut changes), (0, vec![winner.nlri.key()]));

    // Re-announcing the identical winner changes no selected route.
    announce_vpn(&mut manager, source, vec![winner.clone()], vec![]);
    assert_eq!(drain_keys(&mut changes), (0, vec![]));

    let withdrawn = routes[19].nlri.key();
    announce_vpn(&mut manager, source, vec![], vec![withdrawn]);
    assert_eq!(drain_keys(&mut changes), (0, vec![withdrawn]));
    assert!(manager.loc_rib.get_vpn(&withdrawn).is_none());
    assert_eq!(manager.loc_rib.vpn_len(), 31);
}

#[test]
fn vpn_best_exact_and_page_limit_rows_and_bound_slot_scan() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = Ipv4Addr::new(192, 0, 2, 20);
    let routes: Vec<_> = (0..1005)
        .map(|i| vpn_route(peer, i, 100 + u32::from(i), 100))
        .collect();
    for route in &routes {
        manager.loc_rib.insert_vpn(route.clone());
    }
    let expected = keys_of(&routes);
    assert_eq!(query_vpn_best(&mut manager, expected.clone()).len(), 1000);

    let mut after = None;
    let mut scanned = Vec::new();
    let mut pages = 0;
    loop {
        let (page, next) = vpn_best_page(&mut manager, after);
        assert!(page.len() <= 1000);
        scanned.extend(keys_of(&page));
        pages += 1;
        match next {
            Some(cursor) => {
                assert_ne!(Some(cursor), after);
                after = Some(cursor);
            }
            None => break,
        }
    }
    assert_eq!(pages, 2);
    assert_eq!(scanned, expected);

    let (_tx, rx) = mpsc::channel(8);
    let mut sparse = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let sparse_routes: Vec<_> = (0..6)
        .map(|i| vpn_route(peer, i, 100 + u32::from(i), 100))
        .collect();
    for route in &sparse_routes {
        sparse.loc_rib.insert_vpn(route.clone());
    }
    for index in [1usize, 3, 4] {
        assert!(sparse.loc_rib.remove_vpn(&sparse_routes[index].nlri.key()));
    }
    let reused = vpn_route(peer, 7, 107, 100);
    sparse.loc_rib.insert_vpn(reused.clone());

    let mut after = None;
    let mut seen = Vec::new();
    let mut pages = 0;
    loop {
        let (page, next) = sparse.loc_rib.vpn_best_page(after, 1, 2);
        assert!(page.len() <= 1);
        seen.extend(keys_of(&page));
        pages += 1;
        match next {
            Some(cursor) => {
                let start = after.map_or(0, |slot| slot + 1);
                assert!(
                    (start..=start + 1).contains(&cursor),
                    "at most two slot visits"
                );
                after = Some(cursor);
            }
            None => break,
        }
    }
    assert_eq!(pages, 4);
    assert_eq!(
        seen,
        vec![
            sparse_routes[0].nlri.key(),
            sparse_routes[2].nlri.key(),
            reused.nlri.key(),
            sparse_routes[5].nlri.key(),
        ]
    );
}

#[test]
fn vpn_best_feed_overrun_reports_lag_and_page_scan_recovers() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 30);
    let _source_rx = register_vpn_peer(&mut manager, source, &[]);
    manager.vpn_best_changes_tx = Some(broadcast::channel(4).0);
    let mut changes = subscribe_vpn(&mut manager);

    let routes: Vec<_> = (0..6)
        .map(|i| vpn_route(source, i, 100 + u32::from(i), 100))
        .collect();
    let expected: HashSet<_> = routes.iter().map(|route| route.nlri.key()).collect();
    announce_vpn(&mut manager, source, routes, vec![]);
    let (lagged, retained) = drain_keys(&mut changes);
    assert_eq!(lagged, 2);
    assert_eq!(retained.len(), 4);

    let mut after = None;
    let mut recovered = HashSet::new();
    loop {
        let (page, next) = vpn_best_page(&mut manager, after);
        recovered.extend(page.iter().map(|route| route.nlri.key()));
        match next {
            Some(cursor) => after = Some(cursor),
            None => break,
        }
    }
    assert_eq!(recovered, expected);

    let updated = vpn_route(source, 0, 999, 200);
    let updated_key = updated.nlri.key();
    announce_vpn(&mut manager, source, vec![updated], vec![]);
    assert_eq!(drain_keys(&mut changes), (0, vec![updated_key]));
}

#[test]
fn vpn_best_feed_costs_nothing_without_subscribers_and_disables_on_drop() {
    use crate::manager::slice_timing::group_work;

    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let source = Ipv4Addr::new(192, 0, 2, 40);
    let target = Ipv4Addr::new(192, 0, 2, 41);
    let _source_rx = register_vpn_peer(&mut manager, source, &[]);
    let _target_rx = register_vpn_peer(&mut manager, target, &[(Afi::Ipv4, Safi::MplsVpn)]);
    let work = || {
        group_work()
            .get("vpn_best_change_keys")
            .copied()
            .unwrap_or(0)
    };
    let before = work();

    let first = vpn_route(source, 1, 100, 100);
    let second = vpn_route(source, 2, 101, 100);
    announce_vpn(&mut manager, source, vec![first.clone(), second], vec![]);
    assert_eq!(manager.loc_rib.vpn_len(), 2);
    assert_eq!(
        work(),
        before,
        "reflector path sends no key without a subscriber"
    );
    assert!(manager.vpn_best_changes_tx.is_none());

    let mut changes = subscribe_vpn(&mut manager);
    assert!(manager.vpn_best_changes_tx.is_some());
    announce_vpn(&mut manager, source, vec![], vec![first.nlri.key()]);
    let (lagged, keys) = drain_keys(&mut changes);
    assert_eq!(lagged, 0);
    assert_eq!(keys, vec![first.nlri.key()]);
    let after_subscribed = work();
    assert!(after_subscribed > before);

    drop(changes);
    let third = vpn_route(source, 3, 102, 100);
    announce_vpn(&mut manager, source, vec![third.clone()], vec![]);
    assert_eq!(work(), after_subscribed);
    assert!(
        manager.vpn_best_changes_tx.is_none(),
        "dropped receiver disables the feed"
    );

    let (reply, response) = oneshot::channel();
    drop(response);
    manager.handle_update(RibUpdate::SubscribeVpnChanges { reply });
    assert!(manager.vpn_best_changes_tx.is_none());

    let mut changes = subscribe_vpn(&mut manager);
    assert!(manager.vpn_best_changes_tx.is_some());
    let fourth = vpn_route(source, 4, 103, 100);
    announce_vpn(&mut manager, source, vec![fourth.clone()], vec![]);
    assert_eq!(drain_keys(&mut changes), (0, vec![fourth.nlri.key()]));
}

#[tokio::test]
async fn last_importer_releases_idle_vpn_feed_without_another_publication() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let first = subscribe_vpn(&mut manager);
    let last = first.resubscribe();
    let ring = manager.vpn_best_changes_tx.as_ref().unwrap().downgrade();
    let task = tokio::spawn(manager.run_actor());
    drop(first);
    tokio::task::yield_now().await;
    assert!(ring.upgrade().is_some());
    drop(last);
    // No messages or shutdown to wake the idle actor.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while ring.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("idle VPN feed retained its ring");
    drop(tx);
    assert!(task.await.unwrap().vpn_best_changes_tx.is_none());
}

/// Two RDs for one customer prefix, one path each. When the preferred RD's
/// next hop goes down, only its rank changes; the feed still names that key
/// so the VRF importer re-reads both, and BMP, events, age and the stored
/// route payload stay untouched.
#[test]
fn vpn_best_feed_names_a_route_whose_rank_changed() {
    let (bmp_tx, mut bmp_rx) = mpsc::channel(16);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager =
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_bmp_tx(bmp_tx);
    let (a, b) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
    let _a = register_vpn_peer(&mut manager, a, &[]);
    let _b = register_vpn_peer(&mut manager, b, &[]);
    let first = vpn_route(a, 1, 100, 200);
    let mut second = vpn_route(b, 1, 200, 100);
    second.nlri.route_distinguisher = RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 2]);
    let keys = vec![first.nlri.key(), second.nlri.key()];
    announce_vpn(&mut manager, a, vec![first], vec![]);
    announce_vpn(&mut manager, b, vec![second], vec![]);
    while bmp_rx.try_recv().is_ok() {}
    let winner = |manager: &mut RibManager| {
        let rows = query_vpn_best(manager, keys.clone());
        rows.iter()
            .min_by(|x, y| crate::loc_rib::vpn_tiebreak(x, y))
            .unwrap()
            .next_hop
    };
    assert_eq!(winner(&mut manager), IpAddr::V4(a));
    let before = manager.loc_rib.get_vpn(&keys[0]).unwrap().clone();
    let installed = manager.loc_rib.vpn_install_time(&keys[0]);
    let events = manager.route_event_history.len();
    let mut changes = subscribe_vpn(&mut manager);

    manager.set_down_next_hops([IpAddr::V4(a)]);
    assert_eq!(winner(&mut manager), IpAddr::V4(b), "a new reader takes B");
    assert_eq!(
        drain_keys(&mut changes),
        (0, vec![keys[0]]),
        "a live reader is told"
    );
    let after = manager.loc_rib.get_vpn(&keys[0]).unwrap();
    assert_eq!(after.received_at, before.received_at);
    assert_eq!(manager.loc_rib.vpn_install_time(&keys[0]), installed);
    assert_eq!(after.attributes, before.attributes);
    assert_eq!(after.nlri, before.nlri);
    assert!(after.status.next_hop_down());
    assert_eq!(manager.route_event_history.len(), events);
    assert!(
        bmp_rx.try_recv().is_err(),
        "a rank-only change emits no BMP"
    );

    // Repeating the same snapshot changes no bit and names nothing.
    manager.set_down_next_hops([IpAddr::V4(a)]);
    assert_eq!(drain_keys(&mut changes), (0, vec![]));
    assert!(bmp_rx.try_recv().is_err());

    // The reverse rank change also names the key, with the same guarantees.
    manager.set_down_next_hops([]);
    assert_eq!(winner(&mut manager), IpAddr::V4(a));
    assert_eq!(drain_keys(&mut changes), (0, vec![keys[0]]));
    assert_eq!(manager.loc_rib.vpn_install_time(&keys[0]), installed);
    assert_eq!(manager.route_event_history.len(), events);
    assert!(bmp_rx.try_recv().is_err());
}

/// A first touch before the walk reaches a key refreshes its siblings and its
/// stored winner; a rank-only change there names the key too.
#[test]
fn vpn_best_feed_names_a_rank_change_on_first_touch() {
    struct RestorePage(usize);
    impl Drop for RestorePage {
        fn drop(&mut self) {
            crate::loc_rib::TEST_PAGE_ROWS.set(self.0);
        }
    }
    let _restore = RestorePage(crate::loc_rib::TEST_PAGE_ROWS.replace(1));

    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let (a, b) = (Ipv4Addr::new(192, 0, 2, 11), Ipv4Addr::new(192, 0, 2, 12));
    let _a = register_vpn_peer(&mut manager, a, &[]);
    let _b = register_vpn_peer(&mut manager, b, &[]);
    let mut filler = vpn_route(a, 50, 150, 100);
    filler.next_hop = IpAddr::V4(b);
    let target = vpn_route(a, 1, 100, 200);
    let mut other = vpn_route(b, 1, 200, 100);
    other.nlri.route_distinguisher = RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 2]);
    let keys = vec![target.nlri.key(), other.nlri.key()];
    announce_vpn(&mut manager, a, vec![filler, target.clone()], vec![]);
    announce_vpn(&mut manager, b, vec![other], vec![]);
    let winner = |manager: &mut RibManager| {
        let rows = query_vpn_best(manager, keys.clone());
        rows.iter()
            .min_by(|x, y| crate::loc_rib::vpn_tiebreak(x, y))
            .unwrap()
            .next_hop
    };
    assert_eq!(winner(&mut manager), IpAddr::V4(a));
    let before = manager.loc_rib.get_vpn(&keys[0]).unwrap().clone();
    let installed = manager.loc_rib.vpn_install_time(&keys[0]);
    let mut changes = subscribe_vpn(&mut manager);

    manager.handle_update(RibUpdate::NextHopSnapshot {
        down: std::sync::Arc::new([IpAddr::V4(a)].into()),
    });
    assert!(manager.validation_walk.is_some(), "walk is mid-page");
    assert_eq!(drain_keys(&mut changes), (0, vec![]));
    assert!(!before.status.next_hop_down());

    // Repeating the selected route touches its key while the walk is pending.
    let mut repeated = target;
    repeated.received_at = before.received_at + std::time::Duration::from_secs(5);
    announce_vpn(&mut manager, a, vec![repeated], vec![]);
    assert_eq!(drain_keys(&mut changes), (0, vec![keys[0]]));
    assert_eq!(winner(&mut manager), IpAddr::V4(b), "a new reader takes B");
    let after = manager.loc_rib.get_vpn(&keys[0]).unwrap();
    assert_eq!(after.received_at, before.received_at);
    assert_eq!(manager.loc_rib.vpn_install_time(&keys[0]), installed);
    assert!(after.status.next_hop_down());
    while manager.advance_validation_walk() {}
}

#[test]
fn next_hop_vpn_pages_bound_sparse_source_probes_and_receiver_keys() {
    use crate::manager::vrp_validation::EMPTY_PROBES_PER_PAGE;
    let count = || {
        crate::manager::slice_timing::group_work()
            .get("next_hop_vpn_sources")
            .copied()
            .unwrap_or(0)
    };
    for (sources, most_pages) in [(8_u32, 3), (32, 3), (250, 11)] {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let mut keep = vec![register_vpn_peer(&mut manager, a, &[])];
        let rows: Vec<_> = (0..256).map(|i| vpn_route(a, i, 100, 200)).collect();
        let key = rows[255].nlri.key();
        announce_vpn(&mut manager, a, rows, vec![]);
        for n in 1..sources {
            let peer = Ipv4Addr::from(0x0a63_0000 + n);
            let mut row = vpn_route(peer, 1, 300, 50);
            row.nlri.route_distinguisher.0[4..].copy_from_slice(&(n + 100).to_be_bytes());
            keep.push(register_vpn_peer(&mut manager, peer, &[]));
            announce_vpn(&mut manager, peer, vec![row], vec![]);
        }
        let width = manager.vpn_departure_page_rows();
        let n = manager.ribs.len();
        assert_eq!(n, usize::try_from(sources).unwrap());
        let before = count();
        manager.handle_update(RibUpdate::NextHopSnapshot {
            down: std::sync::Arc::new([IpAddr::V4(a)].into()),
        });
        let mut peak = count() - before;
        let mut pages = 1;
        while manager.validation_walk.is_some() {
            let start = count();
            assert!(manager.advance_validation_walk());
            pages += 1;
            peak = peak.max(count() - start);
        }
        assert!(
            manager
                .loc_rib
                .get_vpn(&key)
                .unwrap()
                .status
                .next_hop_down()
        );
        assert_eq!(count() - before, 256 * n);
        assert!(
            peak <= EMPTY_PROBES_PER_PAGE && peak <= width * n,
            "{n} sources: {peak}"
        );
        // Each page is one more UPDATE for every client.
        assert!(pages <= most_pages, "{sources} sources: {pages} pages");
    }
}
