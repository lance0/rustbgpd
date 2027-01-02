use crate::PeerId;
use crate::test_support::peer_v4;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::Duration;

use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_telemetry::reason_labels::OutboundCommitRefusal;
use rustbgpd_wire::{Afi, Ipv4Prefix, RouteRefreshSubtype, Safi};
use tokio::sync::{mpsc, oneshot};

use super::{
    drain_resync_ticks, drain_route_chunks, drain_unicast_release, dummy_query_rx,
    gauge_metric_value, make_bgpls_route, make_evpn_imet, make_flowspec_route, make_indexed_route,
    make_labeled_rib_route, make_route_with_lp, make_rtc_rib_route, make_vpn_rib_route, preserved,
    query_best_routes,
};
use crate::manager::distribution::{OutboundCommitBatch, OutboundCommitFailure};
use crate::manager::selection_deferral::SelectionDeferralTransition;
use crate::{
    PeerOutboundState, RibManager, RibUpdate, SelectionDeferralConfig,
    SelectionDeferralWaiterConfig,
};

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const READY_FAMILY: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

fn selection_refresh_families(manager: &RibManager, peer: PeerId) -> HashSet<(Afi, Safi)> {
    manager
        .selection_deferred_refresh
        .iter()
        .filter_map(|(&family, peers)| peers.contains(&peer).then_some(family))
        .collect()
}

#[test]
fn deferred_registration_failback_rearms_exact_live_survivor() {
    let a = peer(1);
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[a]));
    manager.initial_dump_defer_min_routes = 0;
    let (reply, _queued_query) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    let deadline = manager.next_selection_deferral_deadline();
    let (old_tx, _old_rx) = mpsc::channel(8);
    let (current_tx, _current_rx) = mpsc::channel(8);
    for (session_id, outbound_tx) in [(11, old_tx), (22, current_tx)] {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: a,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([FAMILY]),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        manager.handle_update(peer_up(a, session_id, outbound_tx));
        assert!(!manager.outbound_session_ids.contains_key(&a));
        assert!(manager.pending_initial_registrations.contains(&a));
    }
    assert_eq!(manager.live_sessions[&a].len(), 2);
    manager.handle_update(RibUpdate::PeerDown {
        peer: a,
        session_id: 22,
    });
    let state = manager
        .selection_deferral
        .as_ref()
        .unwrap()
        .peer_snapshot(a);
    assert_eq!(state[0].waiter_state, "awaiting_refresh");
    assert_eq!(state[0].waiter_session_id, Some(11));
    assert_eq!(manager.next_selection_deferral_deadline(), deadline);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: a,
        session_id: 22,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer: a,
        session_id: 22,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert!(manager.selection_convergence_held(FAMILY));
    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer: a,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    manager.handle_update(RibUpdate::EndRouteRefresh {
        peer: a,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert!(!manager.selection_convergence_held(FAMILY));
    assert!(manager.next_selection_deferral_deadline().is_none());
}

#[tokio::test]
async fn dormant_observers_plain_refresh_retains_its_completion_marker() {
    let a = peer(1);
    let observer = peer(3);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[a]));
    let handle = tokio::spawn(manager.run());
    let (observer_tx, mut observer_rx) = mpsc::channel(8);
    stage_gr_context_plain_refresh(&tx, observer, 33).await;
    tx.send(peer_up(observer, 33, observer_tx)).await.unwrap();
    let _ = query_state(&tx, observer).await;
    assert_eq!(observer_rx.try_recv().unwrap().end_of_rib, vec![FAMILY]);
    let (a_tx, mut a_rx) = mpsc::channel(8);
    stage_gr_context(&tx, a, 11).await;
    tx.send(peer_up(a, 11, a_tx)).await.unwrap();
    tx.send(RibUpdate::RouteRefreshRequest {
        queued: std::sync::Arc::default(),
        peer: observer,
        session_id: 33,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    assert!(query_state(&tx, a).await.selection_deferral[0].active);
    assert!(observer_rx.try_recv().is_err());
    tx.send(RibUpdate::EndOfRib {
        peer: a,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    assert!(!query_state(&tx, a).await.selection_deferral[0].active);
    assert_eq!(a_rx.try_recv().unwrap().end_of_rib, vec![FAMILY]);
    let response = observer_rx.recv().await.unwrap();
    assert_eq!(
        response.end_of_rib,
        vec![FAMILY],
        "a deferred plain refresh still terminates"
    );
    assert!(observer_rx.try_recv().is_err());
    drop(tx);
    handle.await.unwrap();
}

#[test]
fn new_established_waiter_reholds_collision_staged_selection() {
    for unclassified in [false, true] {
        let metrics = BgpMetrics::new();
        let (_tx, rx) = mpsc::channel(8);
        let a = peer(1);
        let b = peer(2);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
            .with_selection_deferral(config(Duration::from_mins(1), &[a, b]));
        let selection = manager.selection_deferral.as_mut().unwrap();
        let families = HashSet::from([FAMILY]);
        assert_eq!(
            selection.classify_session(a, 11, false, &families, &metrics),
            []
        );
        selection.session_down(a, 11, &metrics);
        assert_eq!(
            selection.await_collision_failback_refresh(a, 11, false, &families, true, &metrics),
            Some(vec![SelectionDeferralTransition::Stage { family: FAMILY }])
        );
        assert!(!selection.selection_deferred(FAMILY));
        if unclassified {
            selection.unclassified_session(b, 22, &metrics);
        } else {
            assert_eq!(
                selection.classify_session(b, 22, false, &families, &metrics),
                []
            );
        }
        assert!(
            selection.selection_deferred(FAMILY),
            "the new session still owes its table"
        );
        assert!(selection.end_of_rib(b, 21, FAMILY, &metrics).is_none());
        assert!(selection.selection_deferred(FAMILY));
        if unclassified {
            assert!(selection.end_of_rib(b, 22, FAMILY, &metrics).is_none());
            assert_eq!(
                selection.classify_session(b, 22, false, &families, &metrics),
                []
            );
        }
        assert_eq!(
            selection.end_of_rib(b, 22, FAMILY, &metrics),
            Some(SelectionDeferralTransition::Stage { family: FAMILY })
        );
        assert!(!selection.selection_deferred(FAMILY));
        assert!(selection.begin_route_refresh(a, 11, FAMILY).is_none());
        let release = selection
            .end_route_refresh(a, 11, FAMILY, &metrics)
            .unwrap();
        manager.apply_selection_deferral_transitions([release], "all current sessions completed");
        assert!(!manager.selection_convergence_held(FAMILY));
    }
}

#[tokio::test]
async fn never_up_neighbor_does_not_hold_established_peers_selection() {
    let a = peer(1);
    let never_up = peer(2);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[a, never_up]));
    let handle = tokio::spawn(manager.run());
    let dormant = query_state(&tx, never_up).await;
    assert!(!dormant.selection_deferral[0].active);
    assert_eq!(dormant.selection_deferral[0].blocking_waiters, 0);
    let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
    stage_gr_context(&tx, a, 11).await;
    tx.send(peer_up(a, 11, outbound_tx)).await.unwrap();
    assert_eq!(
        query_state(&tx, a).await.selection_deferral[0].blocking_waiters,
        1
    );
    tx.send(RibUpdate::EndOfRib {
        peer: a,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    let released = query_state(&tx, never_up).await;
    assert!(!released.selection_deferral[0].active);
    assert_eq!(released.selection_deferral[0].release_reason, "all_eor");
    assert_eq!(outbound_rx.try_recv().unwrap().end_of_rib, vec![FAMILY]);

    // A session arriving after this cohort completed does not re-arm it.
    let (late_tx, _late_rx) = mpsc::channel(8);
    stage_gr_context(&tx, never_up, 22).await;
    tx.send(peer_up(never_up, 22, late_tx)).await.unwrap();
    assert!(!query_state(&tx, never_up).await.selection_deferral[0].active);
    assert!(outbound_rx.try_recv().is_err());
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn reestablished_missing_eor_holds_until_original_startup_bound() {
    let a = peer(1);
    let b = peer(2);
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(Duration::from_secs(5), &[a, b]));
    let handle = tokio::spawn(manager.run());
    let _ = query_state(&tx, a).await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let (a_tx, mut a_rx) = mpsc::channel(8);
    stage_gr_context(&tx, a, 11).await;
    tx.send(peer_up(a, 11, a_tx)).await.unwrap();
    assert!(query_state(&tx, a).await.selection_deferral[0].active);
    tokio::time::advance(Duration::from_secs(2)).await;
    let (b_tx, mut b_rx) = mpsc::channel(8);
    stage_gr_context(&tx, b, 22).await;
    tx.send(peer_up(b, 22, b_tx)).await.unwrap();
    let held = query_state(&tx, b).await;
    assert!(held.selection_deferral[0].active);
    assert_eq!(held.selection_deferral[0].blocking_waiters, 2);
    assert_eq!(held.selection_deferral[0].remaining_millis, 1000);
    let family = rustbgpd_wire::family_label(FAMILY.0, FAMILY.1).unwrap();
    assert_eq!(
        gauge_metric_value(
            &metrics,
            "bgp_selection_deferral_active",
            &[("family", family)]
        ),
        1.0
    );
    assert_eq!(
        gauge_metric_value(
            &metrics,
            "bgp_selection_deferral_waiters",
            &[("family", family)]
        ),
        2.0
    );
    tx.send(RibUpdate::EndOfRib {
        peer: a,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    assert_eq!(
        query_state(&tx, b).await.selection_deferral[0].blocking_waiters,
        1
    );
    assert_eq!(
        gauge_metric_value(
            &metrics,
            "bgp_selection_deferral_waiters",
            &[("family", family)]
        ),
        1.0
    );
    assert!(a_rx.try_recv().is_err());
    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(query_state(&tx, b).await.selection_deferral[0].active);
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    let ended = query_state(&tx, b).await;
    assert!(!ended.selection_deferral[0].active);
    assert_eq!(ended.selection_deferral[0].release_reason, "timer");
    assert_eq!(
        gauge_metric_value(
            &metrics,
            "bgp_selection_deferral_active",
            &[("family", family)]
        ),
        0.0
    );
    assert_eq!(
        gauge_metric_value(
            &metrics,
            "bgp_selection_deferral_waiters",
            &[("family", family)]
        ),
        0.0
    );
    for receiver in [&mut a_rx, &mut b_rx] {
        assert_eq!(receiver.try_recv().unwrap().end_of_rib, vec![FAMILY]);
        assert!(receiver.try_recv().is_err());
    }
    assert_counter_value(&metrics, "bgp_selection_deferral_timeouts_total", 1.0);
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn departing_established_waiter_releases_after_plain_or_gr_teardown() {
    for graceful in [false, true] {
        let a = peer(1);
        let never_up = peer(2);
        let observer = peer(3);
        let (tx, rx) = mpsc::channel(32);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(config(Duration::from_mins(1), &[a, never_up]));
        let handle = tokio::spawn(manager.run());
        let (a_tx, _a_rx) = mpsc::channel(8);
        stage_gr_context(&tx, a, 11).await;
        tx.send(peer_up(a, 11, a_tx)).await.unwrap();
        let (observer_tx, mut observer_rx) = mpsc::channel(8);
        tx.send(peer_up(observer, 33, observer_tx)).await.unwrap();
        assert!(query_state(&tx, a).await.selection_deferral[0].active);
        assert!(observer_rx.try_recv().is_err());
        let down = if graceful {
            RibUpdate::PeerGracefulRestart {
                peer: a,
                session_id: 11,
                restart_time: 60,
                stale_routes_time: 60,
                gr_families: vec![FAMILY],
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            }
        } else {
            RibUpdate::PeerDown {
                peer: a,
                session_id: 11,
            }
        };
        tx.send(down).await.unwrap();
        let ended = query_state(&tx, never_up).await;
        assert!(!ended.selection_deferral[0].active, "graceful={graceful}");
        assert_eq!(observer_rx.try_recv().unwrap().end_of_rib, vec![FAMILY]);
        assert!(observer_rx.try_recv().is_err());
        drop(tx);
        handle.await.unwrap();
    }
}

#[test]
fn departing_waiter_releases_grouped_routes_while_flowspec_delivery_is_pending() {
    use super::lifecycle::test_session_routes_received;
    use crate::update::ExactExportKey;
    use rustbgpd_wire::{FlowSpecComponent, FlowSpecPrefix};

    // Same unicast selection with and without enough unrelated keys to
    // page the departing waiter's fanout. Only client 2 supplied the rows.
    for rules in [0, 20] {
        let waiter = peer(1);
        let (_, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(config(Duration::from_mins(1), &[waiter]));
        manager.handle_update(gr_context(waiter, 1, false, Some(vec![FAMILY])));
        let (tx, _rx) = mpsc::channel(32);
        let families = vec![FAMILY, (Afi::Ipv4, Safi::FlowSpec)];
        manager.handle_update(peer_up_with_families(waiter, 1, tx, families));
        let routes: Vec<_> = (1..=3)
            .map(|i| make_indexed_route(i, Ipv4Addr::new(10, 0, 0, 2)))
            .collect();
        let refused = ExactExportKey::Unicast(routes[0].prefix, 0);
        let allowed = [routes[1].prefix, routes[2].prefix];
        let mut clients = Vec::new();
        for client in (2..=17).map(peer) {
            let encoder = super::exportability::MockExactExportEncoder::accepting(1);
            encoder.set_profile(1, [refused.clone()]);
            manager.handle_update(RibUpdate::SetPeerExportEncoder {
                peer: client,
                session_id: 2,
                encoder,
            });
            let (tx, rx) = mpsc::channel(8);
            manager.handle_update(peer_up(client, 2, tx));
            clients.push((client, rx));
        }
        manager.handle_update(test_session_routes_received(peer(2), 2, routes));
        if rules != 0 {
            let mut input = test_session_routes_received(waiter, 1, Vec::new());
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = &mut input
            else {
                unreachable!()
            };
            for i in 0..rules {
                let mut rule = make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
                let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, i), 32);
                rule.rule.components = vec![FlowSpecComponent::DestinationPrefix(
                    FlowSpecPrefix::V4(prefix),
                )];
                flowspec_announced.push(rule);
            }
            manager.handle_update(input);
        }
        drain_route_chunks(&mut manager);
        assert!(manager.selection_convergence_held(FAMILY));
        assert!(clients.iter().all(|(_, rx)| rx.is_empty()));
        manager.handle_update(RibUpdate::PeerDown {
            peer: waiter,
            session_id: 1,
        });
        assert_eq!(manager.source_departure.is_some(), rules != 0);
        assert!(!manager.selection_convergence_held(FAMILY));
        let gid = manager.grouped_member_of(peer(2)).unwrap();
        for &mut (client, ref mut rx) in &mut clients {
            assert_eq!(manager.grouped_member_of(client), Some(gid));
            let mut seen = Vec::new();
            let mut markers = Vec::new();
            while let Ok(update) = rx.try_recv() {
                assert!(markers.is_empty(), "output after End-of-RIB");
                assert_eq!(update.withdraw, []);
                for (i, route) in update.announce.iter().enumerate() {
                    if update.announces(i) {
                        seen.push(route.prefix);
                    }
                }
                markers.extend(update.end_of_rib.iter().copied());
            }
            let expected: &[_] = if client == peer(2) { &[] } else { &allowed };
            seen.sort_unstable();
            assert_eq!(seen, expected);
            assert_eq!(markers, [FAMILY]);
            assert_eq!(
                manager.grouped_advertised_count(client),
                Some(expected.len())
            );
            assert!(!manager.dirty_peers.contains(&client));
        }
        super::drain_source_departure(&mut manager);
        assert!(clients.iter().all(|(_, rx)| rx.is_empty()));
    }
}

#[tokio::test]
async fn dormant_observer_does_not_get_duplicate_eor_after_later_hold() {
    let a = peer(1);
    let observer = peer(3);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[a]));
    let handle = tokio::spawn(manager.run());
    let (observer_tx, mut observer_rx) = mpsc::channel(8);
    tx.send(peer_up(observer, 33, observer_tx)).await.unwrap();
    assert!(!query_state(&tx, a).await.selection_deferral[0].active);
    assert_eq!(observer_rx.try_recv().unwrap().end_of_rib, vec![FAMILY]);
    let (a_tx, mut a_rx) = mpsc::channel(8);
    stage_gr_context(&tx, a, 11).await;
    tx.send(peer_up(a, 11, a_tx)).await.unwrap();
    assert!(query_state(&tx, a).await.selection_deferral[0].active);
    tx.send(RibUpdate::EndOfRib {
        peer: a,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    assert!(!query_state(&tx, a).await.selection_deferral[0].active);
    assert_eq!(a_rx.try_recv().unwrap().end_of_rib, vec![FAMILY]);
    assert!(
        observer_rx.try_recv().is_err(),
        "initial EoR was already sent before arming"
    );
    drop(tx);
    handle.await.unwrap();
}

fn counter_value(metrics: &BgpMetrics, name: &str) -> f64 {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .map_or(0.0, |family| {
            family
                .get_metric()
                .iter()
                .map(|metric| metric.get_counter().get_value())
                .sum()
        })
}

fn assert_counter_value(metrics: &BgpMetrics, name: &str, expected: f64) {
    let actual = counter_value(metrics, name);
    assert!(
        (actual - expected).abs() < f64::EPSILON,
        "expected {name}={expected}, got {actual}"
    );
}

fn counter_values_by_label(
    metrics: &BgpMetrics,
    name: &str,
    label_name: &str,
) -> HashMap<String, f64> {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .map_or_else(HashMap::new, |family| {
            family
                .get_metric()
                .iter()
                .map(|metric| {
                    let label = metric
                        .get_label()
                        .iter()
                        .find(|label| label.name() == label_name)
                        .unwrap_or_else(|| panic!("{name} sample lacks {label_name}"));
                    (label.value().to_string(), metric.get_counter().get_value())
                })
                .collect()
        })
}

fn peer(octet: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 0, 0, octet))
}

fn peer_up(
    peer: PeerId,
    session_id: u64,
    outbound_tx: mpsc::Sender<crate::OutboundRouteUpdate>,
) -> RibUpdate {
    peer_up_with_families(peer, session_id, outbound_tx, vec![FAMILY])
}

fn peer_up_with_families(
    peer: PeerId,
    session_id: u64,
    outbound_tx: mpsc::Sender<crate::OutboundRouteUpdate>,
    sendable_families: Vec<(Afi, Safi)>,
) -> RibUpdate {
    RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 254),
        outbound_tx,
        export_policy: None,
        sendable_families,
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    }
}

async fn stage_gr_context(tx: &mpsc::Sender<RibUpdate>, peer: PeerId, session_id: u64) {
    stage_gr_context_with(tx, peer, session_id, false, vec![FAMILY]).await;
}

async fn stage_gr_context_with(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
    peer_restart_state: bool,
    peer_gr_families: Vec<(Afi, Safi)>,
) {
    tx.send(gr_context(
        peer,
        session_id,
        peer_restart_state,
        Some(peer_gr_families),
    ))
    .await
    .unwrap();
}

fn gr_context(
    peer: PeerId,
    session_id: u64,
    peer_restart_state: bool,
    peer_gr_families: Option<Vec<(Afi, Safi)>>,
) -> RibUpdate {
    RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state,
        peer_gr_helper: peer_gr_families.is_some(),
        peer_restart_time: 120,
        peer_gr_families: preserved(peer_gr_families.unwrap_or_default()),
        peer_enhanced_refresh: true,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    }
}

/// Stage a GR-capable OPEN context whose session negotiated only plain
/// RFC 2918 route refresh (no RFC 7313 enhanced route refresh).
async fn stage_gr_context_plain_refresh(
    tx: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
) {
    tx.send(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: false,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    })
    .await
    .unwrap();
}

async fn query_state(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> PeerOutboundState {
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::QueryPeerOutboundState { peer, reply })
        .await
        .unwrap();
    rx.await.unwrap()
}

async fn advertised_count(tx: &mpsc::Sender<RibUpdate>, peer: PeerId) -> usize {
    let (reply, rx) = oneshot::channel();
    tx.send(RibUpdate::QueryAdvertisedCount { peer, reply })
        .await
        .unwrap();
    rx.await.unwrap()
}

async fn assert_table_before_eor(rx: &mut mpsc::Receiver<crate::OutboundRouteUpdate>) {
    let mut saw_table = false;
    loop {
        let update = rx.recv().await.unwrap();
        if update.end_of_rib.contains(&FAMILY) {
            assert!(saw_table, "EoR overtook the released initial table");
            return;
        }
        saw_table |= !update.announce.is_empty();
    }
}

fn config(timeout: Duration, peers: &[PeerId]) -> SelectionDeferralConfig {
    SelectionDeferralConfig {
        timeout,
        waiters: peers
            .iter()
            .copied()
            .map(|peer| SelectionDeferralWaiterConfig {
                peer: peer.into(),
                families: vec![FAMILY],
            })
            .collect(),
    }
}

#[test]
fn registration_with_a_deferred_family_uses_the_authoritative_group_build() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[peer(1)]));
    manager.first_group_build_min_routes = 0;

    let (dual_tx, _dual_rx) = mpsc::channel(8);
    manager.handle_update(peer_up_with_families(
        peer(2),
        1,
        dual_tx,
        vec![READY_FAMILY, FAMILY],
    ));
    assert!(manager.grouped_member_of(peer(2)).is_some());

    let (v6_tx, _v6_rx) = mpsc::channel(8);
    manager.handle_update(peer_up_with_families(peer(3), 1, v6_tx, vec![READY_FAMILY]));
    assert!(manager.pending_initial_registrations.contains(&peer(3)));
    assert!(manager.first_group_build.is_some());
}

/// Load-bearing proof: deleting the failure-series initialization from
/// `SelectionDeferral::new` leaves both maps empty in this fresh registry.
#[test]
fn selection_deferral_construction_materializes_failure_counter_children() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let selection_config = SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer(1).into(),
            families: vec![FAMILY, READY_FAMILY],
        }],
    };

    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(selection_config);
    assert!(manager.selection_deferral.is_some());

    let expected = HashMap::from([
        ("ipv4_unicast".to_string(), 0.0),
        ("ipv6_unicast".to_string(), 0.0),
    ]);
    assert_eq!(
        counter_values_by_label(&metrics, "bgp_selection_deferral_timeouts_total", "family"),
        expected
    );
    assert_eq!(
        counter_values_by_label(
            &metrics,
            "bgp_selection_deferral_ledger_overflows_total",
            "family"
        ),
        expected
    );
}

fn commit_control_markers(
    manager: &mut RibManager,
    peer: PeerId,
    end_of_rib: Vec<(Afi, Safi)>,
    refresh_markers: Vec<(Afi, Safi, RouteRefreshSubtype)>,
) -> bool {
    manager
        .try_send_and_commit_outbound_update(
            peer,
            OutboundCommitBatch {
                end_of_rib,
                refresh_markers,
                ..OutboundCommitBatch::default()
            },
        )
        .is_ok()
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one adversarial scenario pins the complete replacement and release ordering"
)]
async fn frozen_roster_rearms_satisfied_peer_on_session_replacement() {
    let a = peer(1);
    let b = peer(2);
    let observer = peer(3);
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(config(Duration::from_mins(1), &[a, b]));
    let handle = tokio::spawn(manager.run());

    let (a1_tx, mut a1_rx) = mpsc::channel(16);
    stage_gr_context(&tx, a, 1).await;
    tx.send(peer_up(a, 1, a1_tx)).await.unwrap();
    let (b_tx, mut b_rx) = mpsc::channel(16);
    stage_gr_context(&tx, b, 2).await;
    tx.send(peer_up(b, 2, b_tx)).await.unwrap();
    let (observer_tx, mut observer_rx) = mpsc::channel(16);
    tx.send(peer_up(observer, 7, observer_tx)).await.unwrap();

    tokio::task::yield_now().await;
    assert!(a1_rx.try_recv().is_err());
    assert!(b_rx.try_recv().is_err());
    assert!(observer_rx.try_recv().is_err());

    let route = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(10, 0, 0, 2),
        100,
    );
    tx.send(RibUpdate::RoutesReceived {
        peer: b,
        session_id: 2,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    })
    .await
    .unwrap();
    assert!(query_best_routes(&tx).await.is_empty());

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: std::sync::Arc::default(),
        peer: observer,
        session_id: 7,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    tokio::task::yield_now().await;
    assert!(
        observer_rx.try_recv().is_err(),
        "route refresh leaked a gated family"
    );

    tx.send(RibUpdate::EndOfRib {
        peer: a,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();

    let (a3_tx, _a3_rx) = mpsc::channel(16);
    tx.send(peer_up(a, 3, a3_tx)).await.unwrap();
    tx.send(RibUpdate::EndOfRib {
        peer: b,
        session_id: 2,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();

    let state = query_state(&tx, a).await;
    assert_eq!(state.selection_deferral.len(), 1);
    assert!(state.selection_deferral[0].active);
    assert_eq!(state.selection_deferral[0].waiter_state, "awaiting_session");
    assert_eq!(state.selection_deferral[0].waiter_session_id, Some(3));
    assert_eq!(state.selection_deferral[0].blocking_waiters, 1);
    assert!(query_best_routes(&tx).await.is_empty());

    // Missing staged OPEN context fails closed. A later fully stamped
    // replacement binds the immutable roster entry to its new session.
    let (a4_tx, mut a4_rx) = mpsc::channel(16);
    stage_gr_context(&tx, a, 4).await;
    tx.send(peer_up(a, 4, a4_tx)).await.unwrap();
    let rebound = query_state(&tx, a).await;
    assert!(rebound.selection_deferral[0].active);
    assert!(
        !rebound.update_group.is_empty(),
        "GR selection deferral holds routes, not outbound registration"
    );
    assert_eq!(rebound.selection_deferral[0].waiter_state, "awaiting_eor");
    assert_eq!(rebound.selection_deferral[0].waiter_session_id, Some(4));

    tx.send(RibUpdate::EndOfRib {
        peer: a,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    assert!(query_state(&tx, a).await.selection_deferral[0].active);

    tx.send(RibUpdate::EndOfRib {
        peer: a,
        session_id: 4,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    let released = query_state(&tx, a).await;
    assert!(!released.selection_deferral[0].active);
    assert_eq!(released.selection_deferral[0].release_reason, "all_eor");
    assert_eq!(query_best_routes(&tx).await.len(), 1);
    assert_eq!(advertised_count(&tx, a).await, 1);
    assert_eq!(advertised_count(&tx, observer).await, 1);

    assert_table_before_eor(&mut observer_rx).await;
    assert_table_before_eor(&mut a4_rx).await;
    assert_eq!(b_rx.recv().await.unwrap().end_of_rib, vec![FAMILY]);
    let refresh = observer_rx.recv().await.unwrap();
    assert_eq!(refresh.announce.len(), 1);
    assert_eq!(
        refresh.refresh_markers,
        vec![
            (FAMILY.0, FAMILY.1, rustbgpd_wire::RouteRefreshSubtype::BoRR,),
            (FAMILY.0, FAMILY.1, rustbgpd_wire::RouteRefreshSubtype::EoRR,),
        ]
    );

    drop(a1_rx);
    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn restart_state_and_non_gr_sessions_are_excluded_without_waiting_for_eor() {
    for (restart, families) in [
        (true, Some(vec![FAMILY])),
        (true, Some(vec![])),
        (false, None),
    ] {
        let a = peer(1);
        let (tx, rx) = mpsc::channel(16);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(config(Duration::from_mins(1), &[a]));
        let handle = tokio::spawn(manager.run());
        let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
        tx.send(gr_context(a, 11, restart, families)).await.unwrap();
        tx.send(peer_up(a, 11, outbound_tx)).await.unwrap();
        let state = query_state(&tx, a).await;
        assert!(!state.selection_deferral[0].active);
        assert_eq!(state.selection_deferral[0].waiter_state, "excluded");
        assert_eq!(state.selection_deferral[0].release_reason, "all_excluded");
        assert_eq!(outbound_rx.try_recv().unwrap().end_of_rib, vec![FAMILY]);
        drop(tx);
        handle.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_two_restart_tables_release_on_last_eor_or_remaining_window() {
    for final_eor in [true, false] {
        let (tx, rx) = mpsc::channel(32);
        let remaining = Duration::from_secs(120 - 20);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(config(remaining, &[peer(1), peer(2)]));
        let handle = tokio::spawn(manager.run());
        let mut receivers = Vec::new();
        for n in [1, 2] {
            let (out, receiver) = mpsc::channel(8);
            receivers.push(receiver);
            stage_gr_context(&tx, peer(n), u64::from(n)).await;
            tx.send(peer_up(peer(n), u64::from(n), out)).await.unwrap();
        }
        assert_eq!(
            query_state(&tx, peer(1)).await.selection_deferral[0].blocking_waiters,
            2
        );
        let eor = |n| RibUpdate::EndOfRib {
            peer: peer(n),
            session_id: u64::from(n),
            afi: FAMILY.0,
            safi: FAMILY.1,
        };
        for n in [1, 2] {
            tokio::time::advance(Duration::from_secs(45)).await;
            tx.send(RibUpdate::RoutesReceived {
                peer: peer(n),
                session_id: u64::from(n),
                announced: vec![make_indexed_route(u32::from(n), Ipv4Addr::new(10, 0, 0, n))],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
            if n == 1 {
                tx.send(eor(1)).await.unwrap();
            }
            assert!(query_best_routes(&tx).await.is_empty());
        }
        let reason = if final_eor {
            tx.send(eor(2)).await.unwrap();
            "all_eor"
        } else {
            tokio::time::advance(Duration::from_secs(9)).await;
            assert!(query_best_routes(&tx).await.is_empty());
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            "timer"
        };
        let state = query_state(&tx, peer(2)).await;
        assert_eq!(state.selection_deferral[0].release_reason, reason);
        let selected = query_best_routes(&tx).await;
        assert_eq!(selected.len(), 2);
        for n in [1, 2] {
            assert!(selected.iter().any(|row| row.peer == peer(n)));
        }
        drop(tx);
        handle.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn duplicate_address_roster_fails_closed_until_timer() {
    let a = peer(1);
    let (tx, rx) = mpsc::channel(16);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_secs(5), &[a, a]));
    let handle = tokio::spawn(manager.run());

    let (outbound_tx, mut outbound_rx) = mpsc::channel(8);
    stage_gr_context(&tx, a, 1).await;
    tx.send(peer_up(a, 1, outbound_tx)).await.unwrap();
    let blocked = query_state(&tx, a).await;
    assert!(blocked.selection_deferral[0].active);
    assert_eq!(
        blocked.selection_deferral[0].waiter_state,
        "awaiting_session"
    );
    assert!(outbound_rx.try_recv().is_err());

    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    let released = query_state(&tx, a).await;
    assert!(!released.selection_deferral[0].active);
    assert_eq!(released.selection_deferral[0].release_reason, "timer");
    assert_eq!(outbound_rx.recv().await.unwrap().end_of_rib, vec![FAMILY]);

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn collision_failback_stages_then_waits_for_refresh_completion() {
    let survivor = peer(1);
    let remaining = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(Duration::from_mins(1), &[survivor, remaining]));
    let gr_families = HashSet::from([FAMILY]);
    let selection = manager.selection_deferral.as_mut().unwrap();

    assert_eq!(
        selection
            .classify_session(survivor, 11, false, &gr_families, &metrics)
            .len(),
        0
    );
    assert_eq!(
        selection.classify_session(remaining, 21, false, &gr_families, &metrics),
        []
    );
    assert!(
        selection
            .end_of_rib(survivor, 11, FAMILY, &metrics)
            .is_none()
    );
    selection.session_down(survivor, 11, &metrics);
    assert_eq!(
        selection.await_collision_failback_refresh(
            survivor,
            11,
            false,
            &gr_families,
            true,
            &metrics
        ),
        Some(Vec::new()),
        "the exact re-armed survivor must wait for a post-failback refresh"
    );

    let survivor_row = selection.peer_snapshot(survivor).remove(0);
    assert!(survivor_row.active);
    assert_eq!(survivor_row.waiter_state, "awaiting_refresh");
    assert_eq!(survivor_row.waiter_session_id, Some(11));
    assert_eq!(survivor_row.blocking_waiters, 2);
    assert!(
        selection
            .end_of_rib(survivor, 12, FAMILY, &metrics)
            .is_none(),
        "an unrelated session must not satisfy the refresh waiter"
    );

    assert_eq!(
        selection.end_of_rib(remaining, 21, FAMILY, &metrics),
        Some(SelectionDeferralTransition::Stage { family: FAMILY })
    );
    let staged = selection.peer_snapshot(survivor).remove(0);
    assert!(staged.active);
    assert_eq!(staged.waiter_state, "awaiting_refresh");
    assert_eq!(staged.blocking_waiters, 1);
    assert!(
        selection
            .begin_route_refresh(survivor, 11, FAMILY)
            .is_none()
    );
    let release = selection
        .end_route_refresh(survivor, 11, FAMILY, &metrics)
        .unwrap();
    assert!(matches!(
        release,
        SelectionDeferralTransition::Release {
            family: FAMILY,
            already_staged: true,
            ..
        }
    ));
    manager.apply_selection_deferral_transitions([release], "test refresh completion");
    let released = manager
        .selection_deferral
        .as_ref()
        .unwrap()
        .peer_snapshot(survivor)
        .remove(0);
    assert!(!released.active);
    assert_eq!(released.release_reason, "collision_refresh");
}

#[test]
fn multiple_failback_survivors_release_only_after_every_waiter_converges() {
    let first_survivor = peer(1);
    let second_survivor = peer(2);
    let ordinary = peer(3);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(
            Duration::from_mins(1),
            &[first_survivor, second_survivor, ordinary],
        ));
    let gr_families = HashSet::from([FAMILY]);
    let selection = manager.selection_deferral.as_mut().unwrap();

    for (peer, session_id) in [(first_survivor, 11), (second_survivor, 21), (ordinary, 31)] {
        assert_eq!(
            selection.classify_session(peer, session_id, false, &gr_families, &metrics),
            []
        );
    }
    for (peer, session_id) in [(first_survivor, 11), (second_survivor, 21)] {
        assert!(
            selection
                .end_of_rib(peer, session_id, FAMILY, &metrics)
                .is_none()
        );
        selection.session_down(peer, session_id, &metrics);
        assert_eq!(
            selection.await_collision_failback_refresh(
                peer,
                session_id,
                false,
                &gr_families,
                true,
                &metrics
            ),
            Some(Vec::new())
        );
        let waiting = selection.peer_snapshot(peer).remove(0);
        assert!(waiting.active);
        assert_eq!(waiting.waiter_state, "awaiting_refresh");
    }
    assert_eq!(
        selection
            .classify_session(ordinary, 31, false, &gr_families, &metrics)
            .len(),
        0
    );

    assert!(
        selection
            .begin_route_refresh(first_survivor, 11, FAMILY)
            .is_none()
    );
    assert!(
        selection
            .end_route_refresh(first_survivor, 11, FAMILY, &metrics)
            .is_none(),
        "one survivor EoRR cannot release while another survivor and an ordinary waiter remain"
    );
    assert!(selection.peer_snapshot(ordinary)[0].active);

    assert!(
        selection
            .begin_route_refresh(second_survivor, 21, FAMILY)
            .is_none()
    );
    assert!(
        selection
            .end_route_refresh(second_survivor, 21, FAMILY, &metrics)
            .is_none(),
        "every survivor can finish refresh while the ordinary waiter still blocks selection"
    );
    let waiting = selection.peer_snapshot(ordinary).remove(0);
    assert!(waiting.active);
    assert_eq!(waiting.waiter_state, "awaiting_eor");
    assert_eq!(waiting.blocking_waiters, 1);

    let release = selection
        .end_of_rib(ordinary, 31, FAMILY, &metrics)
        .unwrap();
    assert!(
        matches!(
            release,
            SelectionDeferralTransition::Release {
                family: FAMILY,
                already_staged: false,
                ..
            }
        ),
        "the last ordinary EoR must perform the one full release recompute"
    );
    manager.apply_selection_deferral_transitions([release], "test ordinary completion");
    let released = manager
        .selection_deferral
        .as_ref()
        .unwrap()
        .peer_snapshot(ordinary)
        .remove(0);
    assert!(!released.active);
    assert_eq!(released.release_reason, "all_eor");
}

#[test]
fn staged_selection_rejects_eor_and_refresh_marker_commits() {
    let source = peer(1);
    let target = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    let gr_families = HashSet::from([FAMILY]);
    let transitions = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert_eq!(
            selection
                .classify_session(source, 11, false, &gr_families, &metrics)
                .len(),
            0
        );
        selection.session_down(source, 11, &metrics);
        selection
            .await_collision_failback_refresh(source, 11, false, &gr_families, true, &metrics)
            .unwrap()
    };
    assert_eq!(
        transitions,
        vec![SelectionDeferralTransition::Stage { family: FAMILY }]
    );
    manager.apply_selection_deferral_transitions(transitions, "test collision failback stage");
    assert!(manager.selection_convergence_held(FAMILY));
    assert!(!manager.selection_deferred(FAMILY));

    let (outbound_tx, mut outbound_rx) = mpsc::channel(4);
    manager.outbound_peers.insert(target, outbound_tx);
    assert!(
        !commit_control_markers(&mut manager, target, vec![FAMILY], Vec::new()),
        "staged selection must still reject a family EoR commit"
    );
    assert!(
        !commit_control_markers(
            &mut manager,
            target,
            Vec::new(),
            vec![
                (FAMILY.0, FAMILY.1, RouteRefreshSubtype::BoRR),
                (FAMILY.0, FAMILY.1, RouteRefreshSubtype::EoRR),
            ],
        ),
        "staged selection must still reject route-refresh marker commits"
    );
    assert!(outbound_rx.try_recv().is_err());
}

#[test]
fn deferred_selection_rejects_route_commit_until_release() {
    let source = peer(1);
    let target = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    super::arm_selection_waiter(&mut manager, source, &[FAMILY]);
    assert!(manager.selection_deferred(FAMILY));

    let (outbound_tx, mut outbound_rx) = mpsc::channel(4);
    manager.outbound_peers.insert(target, outbound_tx);
    manager.peer_export_encoders.insert(
        target,
        crate::manager::permissive_test_exact_export_encoder(),
    );
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let commit = |manager: &mut RibManager| {
        manager.try_send_and_commit_outbound_update(
            target,
            OutboundCommitBatch::with_unicast(
                vec![make_route_with_lp(prefix, Ipv4Addr::new(10, 0, 0, 2), 100)].into(),
                vec![None].into(),
            ),
        )
    };
    assert_eq!(
        commit(&mut manager),
        Err(OutboundCommitFailure::Refused(
            OutboundCommitRefusal::SelectionGate
        )),
        "active selection deferral must fail a route-bearing commit closed"
    );
    assert!(outbound_rx.try_recv().is_err());
    // An expected RFC 4724 refusal is not writer-channel loss.
    let selection_gate_refusals = super::counter_metric_value(
        &metrics,
        "bgp_outbound_commit_refusals_total",
        &[("reason", OutboundCommitRefusal::SelectionGate.as_str())],
    );
    assert!((selection_gate_refusals - 1.0).abs() < f64::EPSILON);
    assert_counter_value(&metrics, "bgp_outbound_route_drops_total", 0.0);

    manager.expire_selection_deferral();
    assert!(manager.selection_deferral.is_some());
    assert!(!manager.selection_deferred(FAMILY));
    assert!(
        commit(&mut manager).is_ok(),
        "a released deferral must let the same route commit through"
    );
    assert!(outbound_rx.try_recv().is_ok());
}

#[test]
fn deferred_unicast_commit_accepts_local_updates_and_rejects_mixed_sources() {
    let source = peer(1);
    let target = peer(2);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    super::arm_selection_waiter(&mut manager, source, &[FAMILY]);
    let (outbound_tx, mut outbound_rx) = mpsc::channel(4);
    manager.outbound_peers.insert(target, outbound_tx);
    manager.peer_export_encoders.insert(
        target,
        crate::manager::permissive_test_exact_export_encoder(),
    );
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 42), 32);
    let received = make_route_with_lp(prefix, Ipv4Addr::new(10, 0, 0, 1), 200);
    let mut local = received.clone();
    local.peer = crate::manager::helpers::LOCAL_PEER;
    local.origin_type = crate::route::RouteOrigin::Local;
    manager
        .ribs
        .entry(local.peer)
        .or_insert_with(|| crate::adj_rib_in::AdjRibIn::new(local.peer))
        .insert(local.clone());
    assert_eq!(
        manager.try_send_and_commit_outbound_update(
            target,
            OutboundCommitBatch::with_unicast(
                vec![local.clone(), received].into(),
                vec![None, None].into(),
            ),
        ),
        Err(OutboundCommitFailure::Refused(
            OutboundCommitRefusal::SelectionGate
        ))
    );
    assert!(outbound_rx.try_recv().is_err());
    assert!(
        manager
            .adj_ribs_out
            .get(&target)
            .and_then(|rib| rib.get(&local.prefix, 0))
            .is_none()
    );

    let mut local_batch =
        OutboundCommitBatch::with_unicast(vec![local.clone()].into(), vec![None].into());
    local_batch.local_sources.insert(
        (local.prefix, local.path_id),
        crate::adj_rib_out::LocalExportSource::from_route(&local).unwrap(),
    );
    manager
        .try_send_and_commit_outbound_update(target, local_batch)
        .unwrap();
    let update = outbound_rx.try_recv().unwrap();
    assert_eq!(update.announce.len(), 1);
    assert_eq!(
        (
            update.announce[0].prefix,
            update.announce[0].peer,
            update.announce[0].path_id
        ),
        (local.prefix, local.peer, local.path_id)
    );
    assert_eq!(update.announce[0].attributes, local.attributes);
    assert_eq!(update.end_of_rib, Vec::new());

    let mut withdrawal = OutboundCommitBatch::with_unicast(Vec::new().into(), Vec::new().into());
    withdrawal.withdraw.push((local.prefix, 0));
    manager
        .try_send_and_commit_outbound_update(target, withdrawal)
        .unwrap();
    let update = outbound_rx.try_recv().unwrap();
    assert_eq!(
        update.unicast_withdrawals().copied().collect::<Vec<_>>(),
        vec![(local.prefix, 0)]
    );
    assert!(update.announce.is_empty());

    let mut marker = OutboundCommitBatch::with_unicast(Vec::new().into(), Vec::new().into());
    marker.end_of_rib.push(FAMILY);
    assert_eq!(
        manager.try_send_and_commit_outbound_update(target, marker),
        Err(OutboundCommitFailure::Refused(
            OutboundCommitRefusal::SelectionGate
        ))
    );
    assert!(outbound_rx.try_recv().is_err());
}

#[test]
fn staged_selection_classifies_refresh_response_as_convergence_deferred() {
    let source = peer(1);
    let target = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    let gr_families = HashSet::from([FAMILY]);
    let transitions = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert_eq!(
            selection
                .classify_session(source, 11, false, &gr_families, &metrics)
                .len(),
            0
        );
        selection.session_down(source, 11, &metrics);
        selection
            .await_collision_failback_refresh(source, 11, false, &gr_families, true, &metrics)
            .unwrap()
    };
    manager.apply_selection_deferral_transitions(transitions, "test collision failback stage");
    let (outbound_tx, mut outbound_rx) = mpsc::channel(4);
    manager.outbound_peers.insert(target, outbound_tx);

    manager.send_route_refresh_response(target, FAMILY.0, FAMILY.1);

    assert_eq!(
        selection_refresh_families(&manager, target),
        HashSet::from([FAMILY])
    );
    assert!(!manager.pending_refresh.contains_key(&target));
    assert!(outbound_rx.try_recv().is_err());
}

#[test]
fn dirty_resync_sends_ready_eor_and_retains_held_family() {
    let source = peer(1);
    let target = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        metrics.clone(),
    )
    .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    let gr_families = HashSet::from([FAMILY]);
    let transitions = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert_eq!(
            selection
                .classify_session(source, 11, false, &gr_families, &metrics)
                .len(),
            0
        );
        selection.session_down(source, 11, &metrics);
        selection
            .await_collision_failback_refresh(source, 11, false, &gr_families, true, &metrics)
            .unwrap()
    };
    manager.apply_selection_deferral_transitions(transitions, "test collision failback stage");

    let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
    manager.handle_update(peer_up_with_families(
        target,
        21,
        outbound_tx,
        vec![FAMILY, READY_FAMILY],
    ));
    let initial_ready_eor = outbound_rx.try_recv().unwrap();
    assert_eq!(initial_ready_eor.end_of_rib, vec![READY_FAMILY]);

    let route = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        Ipv4Addr::new(10, 0, 0, 1),
        100,
    );
    manager.enqueue_routes_received(
        source,
        vec![route],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        None,
    );
    while manager.process_next_route_chunk() {}
    assert!(!outbound_rx.try_recv().unwrap().announce.is_empty());

    manager.owe_eor(target, READY_FAMILY);
    manager.mark_outbound_dirty(target);
    manager.distribute_resync_request();

    let resync = outbound_rx.try_recv().unwrap();
    assert!(
        !resync.announce.is_empty(),
        "dirty resync omitted route payload"
    );
    assert_eq!(resync.end_of_rib, vec![READY_FAMILY]);
    assert_eq!(
        manager.eor_pending(target),
        HashSet::from([FAMILY]),
        "successful mixed-family resync must retain only the convergence-held EoR"
    );

    let release = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert!(selection.begin_route_refresh(source, 11, FAMILY).is_none());
        selection
            .end_route_refresh(source, 11, FAMILY, &metrics)
            .unwrap()
    };
    manager.apply_selection_deferral_transitions([release], "test refresh completion");
    assert_eq!(outbound_rx.try_recv().unwrap().end_of_rib, vec![FAMILY]);
}

/// A withheld family's empty `EoR` obeys our own RFC 4724 convergence hold
/// like a sendable family's: queued at registration while the family is
/// gated, sent when selection releases, with no route for that family.
#[test]
fn withheld_family_eor_waits_for_selection_release() {
    let source = peer(1);
    let target = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        metrics.clone(),
    )
    .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    let gr_families = HashSet::from([FAMILY]);
    let transitions = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert_eq!(
            selection
                .classify_session(source, 11, false, &gr_families, &metrics)
                .len(),
            0
        );
        selection.session_down(source, 11, &metrics);
        selection
            .await_collision_failback_refresh(source, 11, false, &gr_families, true, &metrics)
            .unwrap()
    };
    manager.apply_selection_deferral_transitions(transitions, "test collision failback stage");

    // FAMILY is negotiated but withheld; only READY_FAMILY is sendable.
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer: target,
        session_id: 21,
        families: vec![(
            FAMILY,
            crate::update::ExactExportErrorCode::MissingIpv6NextHop,
        )],
    });
    let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
    manager.handle_update(peer_up_with_families(
        target,
        21,
        outbound_tx,
        vec![READY_FAMILY],
    ));
    assert_eq!(
        outbound_rx.try_recv().unwrap().end_of_rib,
        vec![READY_FAMILY],
        "the held withheld family's EoR must not go out yet"
    );
    assert!(outbound_rx.try_recv().is_err());
    assert_eq!(manager.eor_pending(target), HashSet::from([FAMILY]));

    let route = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        Ipv4Addr::new(10, 0, 0, 1),
        100,
    );
    manager.enqueue_routes_received(
        source,
        vec![route],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        None,
    );
    while manager.process_next_route_chunk() {}
    let release = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert!(selection.begin_route_refresh(source, 11, FAMILY).is_none());
        selection
            .end_route_refresh(source, 11, FAMILY, &metrics)
            .unwrap()
    };
    manager.apply_selection_deferral_transitions([release], "test refresh completion");

    let updates: Vec<_> = std::iter::from_fn(|| outbound_rx.try_recv().ok()).collect();
    assert!(
        updates.iter().all(|u| u.announce.is_empty()),
        "a withheld family exports no route"
    );
    let eor: Vec<_> = updates.iter().flat_map(|u| u.end_of_rib.clone()).collect();
    assert_eq!(eor, vec![FAMILY], "released once, after selection");
    assert_eq!(manager.peer_sendable_families[&target], vec![READY_FAMILY]);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one production-shaped transcript pins dirty resync, EoR, and refresh ordering"
)]
fn dirty_observer_emits_convergence_eor_before_deferred_refresh() {
    let survivor = peer(1);
    let route_source = peer(2);
    let observer = peer(3);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let (_tx, rx) = mpsc::channel(32);
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(config(Duration::from_mins(1), &[survivor]));

    let (survivor_tx, _survivor_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: survivor,
        session_id: 11,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    });
    manager.handle_update(peer_up(survivor, 11, survivor_tx));
    let (replacement_tx, _replacement_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: survivor,
        session_id: 12,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    });
    manager.handle_update(peer_up(survivor, 12, replacement_tx));

    let (source_tx, _source_rx) = mpsc::channel(16);
    manager.handle_update(peer_up(route_source, 21, source_tx));
    let (observer_tx, mut observer_rx) = mpsc::channel(16);
    manager.handle_update(peer_up(observer, 31, observer_tx));
    manager.enqueue_routes_received(
        route_source,
        vec![make_route_with_lp(prefix, Ipv4Addr::new(10, 0, 0, 2), 100)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        None,
    );
    while manager.process_next_route_chunk() {}
    assert!(
        manager
            .loc_rib
            .get(&rustbgpd_wire::Prefix::V4(prefix))
            .is_none()
    );
    assert!(observer_rx.try_recv().is_err());

    manager.handle_update(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    });
    let staged = observer_rx.try_recv().unwrap();
    assert!(
        staged
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(prefix))
    );
    assert!(!staged.end_of_rib.contains(&FAMILY));
    while observer_rx.try_recv().is_ok() {}

    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: std::sync::Arc::default(),
        peer: observer,
        session_id: 31,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert_eq!(
        selection_refresh_families(&manager, observer),
        HashSet::from([FAMILY])
    );
    assert!(observer_rx.try_recv().is_err());

    manager.handle_update(RibUpdate::BeginRouteRefresh {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    // Preserve the production EoRR ordering while injecting the dirty state
    // at the release boundary: the ordinary refresh finisher runs first, then
    // the selection transition consumes the peer EoRR.
    manager.handle_end_route_refresh(survivor, FAMILY.0, FAMILY.1);
    manager.mark_outbound_dirty(observer);
    let release = manager
        .selection_deferral_end_route_refresh(survivor, 11, FAMILY)
        .unwrap();
    manager.apply_selection_deferral_transitions([release], "test survivor EoRR completion");
    assert!(!manager.selection_convergence_held(FAMILY));
    assert!(manager.dirty_peers.contains(&observer));
    assert!(
        observer_rx.try_recv().is_err(),
        "dirty observer emitted deferred BoRR/routes/EoRR before convergence resync/EoR"
    );
    assert_eq!(manager.eor_pending(observer), HashSet::from([FAMILY]));
    assert_eq!(
        manager.pending_refresh.get(&observer),
        Some(&HashSet::from([FAMILY]))
    );

    manager.distribute_resync_request();

    let convergence = observer_rx.try_recv().unwrap();
    assert_eq!(convergence.end_of_rib, vec![FAMILY]);
    assert_eq!(convergence.refresh_markers.len(), 0);
    assert!(
        convergence
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(prefix))
    );

    let refresh = observer_rx.try_recv().unwrap();
    assert_eq!(
        refresh.refresh_markers,
        vec![
            (FAMILY.0, FAMILY.1, RouteRefreshSubtype::BoRR),
            (FAMILY.0, FAMILY.1, RouteRefreshSubtype::EoRR),
        ]
    );
    assert!(
        refresh
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(prefix))
    );
    assert!(observer_rx.try_recv().is_err());
    assert!(
        !manager.pending_refresh.contains_key(&observer),
        "a successful retry leaves no entry: {:?}",
        manager.pending_refresh.get(&observer)
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one transcript pins the full-channel no-diff retry ordering"
)]
fn no_diff_dirty_resync_keeps_refresh_behind_failed_convergence_eor() {
    let survivor = peer(1);
    let observer = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(Duration::from_mins(1), &[survivor]));
    let gr_families = HashSet::from([FAMILY]);
    let transitions = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert_eq!(
            selection
                .classify_session(survivor, 11, false, &gr_families, &metrics)
                .len(),
            0
        );
        selection.session_down(survivor, 11, &metrics);
        selection
            .await_collision_failback_refresh(survivor, 11, false, &gr_families, true, &metrics)
            .unwrap()
    };
    manager.apply_selection_deferral_transitions(transitions, "test collision failback stage");

    let (observer_tx, mut observer_rx) = mpsc::channel(2);
    let fill_tx = observer_tx.clone();
    manager.handle_update(peer_up(observer, 21, observer_tx));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    manager.enqueue_routes_received(
        observer,
        vec![make_route_with_lp(prefix, Ipv4Addr::new(10, 0, 0, 2), 100)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        None,
    );
    while manager.process_next_route_chunk() {}
    assert!(
        manager
            .loc_rib
            .get(&rustbgpd_wire::Prefix::V4(prefix))
            .is_some()
    );
    assert!(observer_rx.try_recv().is_err());
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: std::sync::Arc::default(),
        peer: observer,
        session_id: 21,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert_eq!(
        selection_refresh_families(&manager, observer),
        HashSet::from([FAMILY])
    );

    assert!(
        manager
            .selection_deferral_begin_route_refresh(survivor, 11, FAMILY)
            .is_none()
    );
    manager.mark_outbound_dirty(observer);
    let release = manager
        .selection_deferral_end_route_refresh(survivor, 11, FAMILY)
        .unwrap();
    manager.apply_selection_deferral_transitions([release], "test survivor EoRR completion");
    assert_eq!(manager.eor_pending(observer), HashSet::from([FAMILY]));
    assert_eq!(
        manager.pending_refresh.get(&observer),
        Some(&HashSet::from([FAMILY]))
    );
    assert!(observer_rx.try_recv().is_err());

    fill_tx
        .try_send(crate::OutboundRouteUpdate::default())
        .unwrap();
    fill_tx
        .try_send(crate::OutboundRouteUpdate::default())
        .unwrap();
    assert_eq!(fill_tx.capacity(), 0);
    manager.distribute_resync_request();

    assert_counter_value(&metrics, "bgp_outbound_route_drops_total", 0.0);
    assert!(
        manager.dirty_peers.contains(&observer),
        "pending_eor={:?} pending_refresh={:?} channel_capacity={}",
        manager.eor_pending(observer),
        manager.pending_refresh.get(&observer),
        fill_tx.capacity()
    );
    assert_eq!(manager.eor_pending(observer), HashSet::from([FAMILY]));
    assert_eq!(
        manager.pending_refresh.get(&observer),
        Some(&HashSet::from([FAMILY]))
    );
    let _ = observer_rx.try_recv().unwrap();
    let _ = observer_rx.try_recv().unwrap();
    manager.distribute_resync_request();

    let convergence = observer_rx.try_recv().unwrap();
    assert_eq!(convergence.end_of_rib, vec![FAMILY]);
    assert_eq!(convergence.refresh_markers.len(), 0);
    let refresh = observer_rx.try_recv().unwrap();
    assert_eq!(
        refresh.refresh_markers,
        vec![
            (FAMILY.0, FAMILY.1, RouteRefreshSubtype::BoRR),
            (FAMILY.0, FAMILY.1, RouteRefreshSubtype::EoRR),
        ]
    );
    assert!(observer_rx.try_recv().is_err());
}

#[test]
fn unstamped_or_ambiguous_collision_failback_stays_timer_bound() {
    let unstamped = peer(1);
    let duplicate = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager =
        RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone()).with_selection_deferral(
            config(Duration::from_mins(1), &[unstamped, duplicate, duplicate]),
        );
    let gr_families = HashSet::from([FAMILY]);
    let selection = manager.selection_deferral.as_mut().unwrap();

    assert_eq!(
        selection.await_collision_failback_refresh(
            unstamped,
            0,
            false,
            &gr_families,
            true,
            &metrics
        ),
        None
    );
    assert_eq!(
        selection.await_collision_failback_refresh(
            duplicate,
            22,
            false,
            &gr_families,
            true,
            &metrics
        ),
        None
    );
    for peer in [unstamped, duplicate] {
        let row = selection.peer_snapshot(peer).remove(0);
        assert!(row.active);
        assert_eq!(row.waiter_state, "awaiting_session");
        assert_eq!(row.blocking_waiters, 2);
    }
}

#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one protocol transcript pins collision failback staging and convergence ordering"
)]
async fn collision_failback_withholds_eor_until_survivor_refresh_converges() {
    let survivor = peer(1);
    let remaining = peer(2);
    let observer = peer(3);
    let survivor_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let remaining_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(config(Duration::from_mins(1), &[survivor, remaining]));
    let handle = tokio::spawn(manager.run());

    let (survivor_tx, mut survivor_rx) = mpsc::channel(16);
    stage_gr_context(&tx, survivor, 11).await;
    tx.send(peer_up(survivor, 11, survivor_tx)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: survivor,
        session_id: 11,
        announced: vec![make_route_with_lp(
            survivor_prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            100,
        )],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    let (remaining_tx, _remaining_rx) = mpsc::channel(8);
    stage_gr_context(&tx, remaining, 21).await;
    tx.send(peer_up(remaining, 21, remaining_tx)).await.unwrap();
    tx.send(RibUpdate::EndOfRib {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();

    let (replacement_tx, _replacement_rx) = mpsc::channel(8);
    stage_gr_context(&tx, survivor, 12).await;
    tx.send(peer_up(survivor, 12, replacement_tx))
        .await
        .unwrap();
    tx.send(RibUpdate::EndOfRib {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();

    tx.send(RibUpdate::RoutesReceived {
        peer: remaining,
        session_id: 21,
        announced: vec![make_route_with_lp(
            remaining_prefix,
            Ipv4Addr::new(10, 0, 0, 2),
            100,
        )],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndOfRib {
        peer: remaining,
        session_id: 21,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();

    let (observer_tx, mut observer_rx) = mpsc::channel(16);
    tx.send(peer_up(observer, 31, observer_tx)).await.unwrap();
    assert!(query_state(&tx, survivor).await.selection_deferral[0].active);

    tx.send(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    })
    .await
    .unwrap();

    let state = query_state(&tx, survivor).await;
    assert!(
        state.selection_deferral[0].active,
        "collision failback declared convergence before the survivor replayed its routes"
    );
    assert_eq!(state.selection_deferral[0].waiter_state, "awaiting_refresh");
    assert_eq!(state.selection_deferral[0].waiter_session_id, Some(11));
    assert_eq!(state.selection_deferral[0].release_reason.len(), 0);
    assert_eq!(query_best_routes(&tx).await.len(), 1);

    let mut survivor_saw_remaining = false;
    let mut survivor_saw_refresh_request = false;
    while let Ok(update) = survivor_rx.try_recv() {
        assert!(!update.end_of_rib.contains(&FAMILY));
        survivor_saw_remaining |= update
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(remaining_prefix));
        survivor_saw_refresh_request |= update.request_refresh_all_negotiated;
    }
    assert!(
        survivor_saw_remaining,
        "fast stage omitted the remaining route"
    );
    assert!(
        survivor_saw_refresh_request,
        "failback omitted the inbound refresh request"
    );
    let mut observer_saw_remaining = false;
    while let Ok(update) = observer_rx.try_recv() {
        assert!(!update.end_of_rib.contains(&FAMILY));
        observer_saw_remaining |= update
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(remaining_prefix));
    }
    assert!(observer_saw_remaining, "observer missed the fast stage");

    // Re-register the observer after staging. Its initial table is allowed,
    // but its EoR must stay pending. Force one full-channel failure so the
    // dirty-resync path settles the owed markers while convergence is held.
    let (observer_retry_tx, mut observer_retry_rx) = mpsc::channel(2);
    let observer_fill_tx = observer_retry_tx.clone();
    tx.send(peer_up(observer, 32, observer_retry_tx))
        .await
        .unwrap();
    let _ = query_state(&tx, observer).await;
    observer_fill_tx
        .try_send(crate::OutboundRouteUpdate::default())
        .unwrap();
    let (reply, result) = oneshot::channel();
    tx.send(RibUpdate::RefreshPeerOutbound {
        peer: observer,
        reply,
        done: None,
    })
    .await
    .unwrap();
    assert_eq!(result.await.unwrap(), Ok(()));
    let mut retry_saw_remaining = false;
    while let Ok(update) = observer_retry_rx.try_recv() {
        assert!(!update.end_of_rib.contains(&FAMILY));
        retry_saw_remaining |= update
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(remaining_prefix));
    }
    assert!(
        retry_saw_remaining,
        "observer retry missed the staged table"
    );

    // Let the actor arm dirty resync before advancing the paused clock.
    let _ = query_state(&tx, observer).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let resync_at = tokio::time::Instant::now();
    let first = tokio::time::timeout(Duration::from_secs(1), observer_retry_rx.recv())
        .await
        .expect("dirty resync must send its staged route")
        .expect("observer stays registered");
    assert_eq!(
        tokio::time::Instant::now(),
        resync_at,
        "dirty resync must run at the already-advanced deadline"
    );
    let mut resync_saw_remaining = false;
    for update in
        std::iter::once(first).chain(std::iter::from_fn(|| observer_retry_rx.try_recv().ok()))
    {
        assert!(
            !update.end_of_rib.contains(&FAMILY),
            "dirty resync flushed EoR before collision-failback convergence"
        );
        resync_saw_remaining |= update
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(remaining_prefix));
    }
    assert!(resync_saw_remaining, "observer dirty resync did not run");
    observer_rx = observer_retry_rx;

    tx.send(RibUpdate::RouteRefreshRequest {
        queued: std::sync::Arc::default(),
        peer: observer,
        session_id: 32,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    let _ = query_state(&tx, observer).await;
    assert!(
        observer_rx.try_recv().is_err(),
        "route-refresh response escaped before collision-failback convergence"
    );

    // A late ordinary EoR from the survivor cannot prove that the requested
    // replay completed, and an EoRR without a post-failback BoRR is stray.
    tx.send(RibUpdate::EndOfRib {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndRouteRefresh {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    assert!(query_state(&tx, survivor).await.selection_deferral[0].active);

    tx.send(RibUpdate::BeginRouteRefresh {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: survivor,
        session_id: 11,
        announced: vec![make_route_with_lp(
            survivor_prefix,
            Ipv4Addr::new(10, 0, 0, 1),
            100,
        )],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    let best_before_eorr = query_best_routes(&tx).await;
    assert_eq!(best_before_eorr.len(), 2);
    assert!(query_state(&tx, survivor).await.selection_deferral[0].active);
    assert!(survivor_rx.try_recv().is_err());
    let mut observer_saw_survivor = false;
    while let Ok(update) = observer_rx.try_recv() {
        assert!(!update.end_of_rib.contains(&FAMILY));
        assert_eq!(update.refresh_markers.len(), 0);
        observer_saw_survivor |= update
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(survivor_prefix));
    }
    assert!(observer_saw_survivor, "observer missed the survivor replay");

    tx.send(RibUpdate::EndRouteRefresh {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    let released = query_state(&tx, survivor).await;
    assert!(!released.selection_deferral[0].active);
    assert_eq!(
        released.selection_deferral[0].release_reason,
        "collision_refresh"
    );
    assert_eq!(query_best_routes(&tx).await.len(), 2);
    assert_eq!(survivor_rx.recv().await.unwrap().end_of_rib, vec![FAMILY]);

    let mut observer_saw_convergence_eor = false;
    let mut observer_saw_deferred_refresh = false;
    while !observer_saw_convergence_eor || !observer_saw_deferred_refresh {
        let update = observer_rx.recv().await.unwrap();
        if update.end_of_rib.contains(&FAMILY) && update.refresh_markers.is_empty() {
            assert!(
                observer_saw_survivor,
                "convergence EoR overtook the survivor's replayed route"
            );
            observer_saw_convergence_eor = true;
        }
        if !update.refresh_markers.is_empty() {
            assert!(
                observer_saw_convergence_eor,
                "deferred route-refresh response overtook convergence EoR"
            );
            observer_saw_deferred_refresh = true;
        }
        observer_saw_survivor |= update
            .announce
            .iter()
            .any(|route| route.prefix == rustbgpd_wire::Prefix::V4(survivor_prefix));
    }

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn collision_failback_keeps_the_original_selection_deadline() {
    let survivor = peer(1);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_secs(5), &[survivor]));
    let handle = tokio::spawn(manager.run());

    let (survivor_tx, mut survivor_rx) = mpsc::channel(16);
    stage_gr_context(&tx, survivor, 11).await;
    tx.send(peer_up(survivor, 11, survivor_tx)).await.unwrap();
    let (replacement_tx, _replacement_rx) = mpsc::channel(8);
    stage_gr_context(&tx, survivor, 12).await;
    tx.send(peer_up(survivor, 12, replacement_tx))
        .await
        .unwrap();
    assert!(query_state(&tx, survivor).await.selection_deferral[0].active);

    tokio::time::advance(Duration::from_secs(4)).await;
    tx.send(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    })
    .await
    .unwrap();
    let staged = query_state(&tx, survivor).await;
    assert!(staged.selection_deferral[0].active);
    assert_eq!(
        staged.selection_deferral[0].waiter_state,
        "awaiting_refresh"
    );
    assert!(staged.selection_deferral[0].remaining_millis <= 1_000);

    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let released = query_state(&tx, survivor).await;
    assert!(!released.selection_deferral[0].active);
    assert_eq!(released.selection_deferral[0].release_reason, "timer");
    let mut saw_eor = false;
    while let Ok(update) = survivor_rx.try_recv() {
        saw_eor |= update.end_of_rib.contains(&FAMILY);
    }
    assert!(
        saw_eor,
        "the original timer must remain a bounded EoR fallback"
    );

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn synthetic_refresh_timeout_cannot_complete_collision_failback() {
    let survivor = peer(1);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[survivor]));
    let handle = tokio::spawn(manager.run());

    let (survivor_tx, mut survivor_rx) = mpsc::channel(16);
    stage_gr_context(&tx, survivor, 11).await;
    tx.send(peer_up(survivor, 11, survivor_tx)).await.unwrap();
    let (replacement_tx, _replacement_rx) = mpsc::channel(8);
    stage_gr_context(&tx, survivor, 12).await;
    tx.send(peer_up(survivor, 12, replacement_tx))
        .await
        .unwrap();
    tx.send(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    })
    .await
    .unwrap();
    assert!(query_state(&tx, survivor).await.selection_deferral[0].active);
    while let Ok(update) = survivor_rx.try_recv() {
        assert!(!update.end_of_rib.contains(&FAMILY));
    }

    tx.send(RibUpdate::BeginRouteRefresh {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::RouteRefreshTimeout {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    let held = query_state(&tx, survivor).await;
    assert!(held.selection_deferral[0].active);
    assert_eq!(held.selection_deferral[0].waiter_state, "awaiting_refresh");
    assert!(survivor_rx.try_recv().is_err());

    // The independent post-failback BoRR receipt survives the local sweep, so
    // a later real peer EoRR can still prove convergence.
    tx.send(RibUpdate::EndRouteRefresh {
        peer: survivor,
        session_id: 11,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    let released = query_state(&tx, survivor).await;
    assert!(!released.selection_deferral[0].active);
    assert_eq!(
        released.selection_deferral[0].release_reason,
        "collision_refresh"
    );
    assert_eq!(survivor_rx.recv().await.unwrap().end_of_rib, vec![FAMILY]);

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn unavailable_survivor_channel_keeps_convergence_timer_bound() {
    for channel_closed in [false, true] {
        let survivor = peer(1);
        let metrics = BgpMetrics::new();
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics)
            .with_selection_deferral(config(Duration::from_mins(1), &[survivor]));
        let (survivor_tx, mut survivor_rx) = mpsc::channel(1);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: survivor,
            session_id: 11,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([FAMILY]),
            peer_enhanced_refresh: true,
            peer_llgr_families: Vec::new(),
            local_llgr_stale_time: 0,
        });
        manager.handle_update(peer_up(survivor, 11, survivor_tx.clone()));
        let (replacement_tx, _replacement_rx) = mpsc::channel(1);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: survivor,
            session_id: 12,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([FAMILY]),
            peer_enhanced_refresh: true,
            peer_llgr_families: Vec::new(),
            local_llgr_stale_time: 0,
        });
        manager.handle_update(peer_up(survivor, 12, replacement_tx));

        if channel_closed {
            survivor_rx.close();
        } else {
            survivor_tx
                .try_send(crate::OutboundRouteUpdate::default())
                .unwrap();
        }
        manager.handle_update(RibUpdate::PeerDown {
            peer: survivor,
            session_id: 12,
        });

        let row = manager
            .selection_deferral
            .as_ref()
            .unwrap()
            .peer_snapshot(survivor)
            .remove(0);
        assert!(row.active);
        assert_eq!(row.waiter_state, "awaiting_refresh");
        assert_eq!(row.release_reason.len(), 0);
        if !channel_closed {
            let queued = survivor_rx.try_recv().unwrap();
            assert!(!queued.request_refresh_all_negotiated);
            assert!(survivor_rx.try_recv().is_err());
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one parameterized overflow receipt pins admission, complete sweep, and release ordering"
)]
fn collision_failback_overflow_receipt(
    identity_cap: usize,
    logical_byte_cap: usize,
    expect_retained_identity: bool,
) {
    let source = peer(1);
    let observer = peer(2);
    let (_tx, rx) = mpsc::channel(32);
    let metrics = BgpMetrics::new();
    let mut manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        metrics.clone(),
    );

    let (observer_tx, mut observer_rx) = mpsc::channel(16);
    manager.handle_update(peer_up(observer, 7, observer_tx));
    while observer_rx.try_recv().is_ok() {}

    let route_a = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        Ipv4Addr::new(10, 0, 0, 1),
        100,
    );
    let route_b = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        Ipv4Addr::new(10, 0, 0, 1),
        100,
    );
    let prefix_a = route_a.prefix;
    let prefix_b = route_b.prefix;
    manager.enqueue_routes_received(
        source,
        vec![route_a, route_b],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        None,
    );
    while manager.process_next_route_chunk() {}
    assert!(manager.loc_rib.get(&prefix_a).is_some());
    assert!(manager.loc_rib.get(&prefix_b).is_some());
    while observer_rx.try_recv().is_ok() {}

    // Model routes restored before the planned-restart gate is installed.
    // Either admission cap marks the family overflowed; the receipt below
    // distinguishes whether one identity fit before overflow. Release must use
    // the full frozen Loc-RIB union as the fail-safe identity source.
    manager = manager.with_selection_deferral(config(Duration::from_mins(1), &[source]));
    super::arm_selection_waiter(&mut manager, source, &[FAMILY]);
    manager.owe_eor(observer, FAMILY);
    manager.set_deferred_selection_limits_for_test(identity_cap, logical_byte_cap);
    manager.record_deferred_unicast(&HashSet::from([prefix_a, prefix_b]));
    assert_counter_value(
        &metrics,
        "bgp_selection_deferral_ledger_overflows_total",
        1.0,
    );
    let (retained_bytes, overflowed) = manager.deferred_selection_ledger_state_for_test(FAMILY);
    assert!(overflowed, "the selected admission cap must overflow");
    assert_eq!(
        retained_bytes > 0,
        expect_retained_identity,
        "the receipt must distinguish identity-cap overflow after one admission from logical-byte overflow before admission"
    );
    manager.enqueue_routes_received(
        source,
        Vec::new(),
        vec![(prefix_a, 0), (prefix_b, 0)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        None,
    );
    while manager.process_next_route_chunk() {}
    assert!(manager.loc_rib.get(&prefix_a).is_some());
    assert!(manager.loc_rib.get(&prefix_b).is_some());

    let peer_gr_families = HashSet::from([FAMILY]);
    let released = manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .classify_session(source, 8, false, &peer_gr_families, &metrics);
    assert_eq!(released.len(), 0);
    manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .session_down(source, 8, &metrics);
    let transitions = manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .await_collision_failback_refresh(source, 8, false, &peer_gr_families, true, &metrics)
        .unwrap();
    assert_eq!(
        transitions,
        vec![SelectionDeferralTransition::Stage { family: FAMILY }]
    );
    manager.apply_selection_deferral_transitions(transitions, "test collision failback stage");

    assert!(manager.loc_rib.get(&prefix_a).is_none());
    assert!(manager.loc_rib.get(&prefix_b).is_none());
    assert_eq!(manager.adj_ribs_out.get(&observer).unwrap().len(), 0);
    let mut withdrawn = HashSet::new();
    while let Ok(update) = observer_rx.try_recv() {
        assert!(
            !update.end_of_rib.contains(&FAMILY),
            "staging must not declare convergence"
        );
        withdrawn.extend(update.unicast_withdrawals().map(|(prefix, _)| *prefix));
    }
    assert_eq!(withdrawn, HashSet::from([prefix_a, prefix_b]));

    assert!(
        manager
            .selection_deferral
            .as_mut()
            .unwrap()
            .begin_route_refresh(source, 8, FAMILY)
            .is_none()
    );
    let completed = manager
        .selection_deferral
        .as_mut()
        .unwrap()
        .end_route_refresh(source, 8, FAMILY, &metrics)
        .into_iter();
    manager.apply_selection_deferral_transitions(completed, "test refresh completion");
    let released = manager
        .selection_deferral
        .as_ref()
        .unwrap()
        .peer_snapshot(source)
        .into_iter()
        .find(|row| (row.afi, row.safi) == FAMILY)
        .expect("the IPv4-unicast selection-deferral row must remain observable");
    assert!(!released.active, "the complete family gate must release");
    assert_eq!(released.release_reason, "collision_refresh");
    loop {
        let update = observer_rx.try_recv().unwrap();
        if update.end_of_rib.contains(&FAMILY) {
            break;
        }
    }
    assert_counter_value(
        &metrics,
        "bgp_selection_deferral_ledger_overflows_total",
        1.0,
    );
    assert_eq!(
        manager.deferred_selection_ledger_state_for_test(FAMILY),
        (0, false),
        "complete release must reclaim retained bytes and sticky overflow state"
    );
}

/// A timer can restart a staged walk once between its selection polls. With
/// a full deferred ledger, each disappeared route has only its frozen best
/// left to identify the withdrawal owed to a previously advertised peer.
#[test]
fn timer_restarting_overflowed_stage_preserves_frozen_only_withdrawals() {
    let source = peer(1);
    let observer = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let (out_tx, mut out_rx) = mpsc::channel(32);
    manager.handle_update(peer_up(observer, 7, out_tx));
    while out_rx.try_recv().is_ok() {}
    let routes: Vec<_> = (0..600)
        .map(|n| make_indexed_route(n, Ipv4Addr::new(10, 0, 0, 1)))
        .collect();
    let expected: HashSet<_> = routes.iter().map(|route| route.prefix).collect();
    manager.enqueue_routes_received(source, routes, vec![], vec![], vec![], vec![], vec![], None);
    drain_route_chunks(&mut manager);
    let mut advertised = HashSet::new();
    while let Ok(update) = out_rx.try_recv() {
        advertised.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert_eq!(advertised, expected);

    manager = manager.with_selection_deferral(config(Duration::from_mins(1), &[source]));
    super::arm_selection_waiter(&mut manager, source, &[FAMILY]);
    manager.owe_eor(observer, FAMILY);
    manager.set_deferred_selection_limits_for_test(0, 0);
    manager.enqueue_routes_received(
        source,
        vec![],
        expected.iter().map(|&key| (key, 0)).collect(),
        vec![],
        vec![],
        vec![],
        vec![],
        None,
    );
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.deferred_selection_ledger_state_for_test(FAMILY),
        (0, true)
    );
    assert_eq!(manager.loc_rib.len(), expected.len());
    let selection = manager.selection_deferral.as_mut().unwrap();
    selection.session_down(source, 77, &metrics);
    let transitions = selection
        .await_collision_failback_refresh(
            source,
            77,
            false,
            &HashSet::from([FAMILY]),
            true,
            &metrics,
        )
        .unwrap();
    assert_eq!(
        transitions,
        [SelectionDeferralTransition::Stage { family: FAMILY }]
    );
    manager.apply_selection_deferral_transitions(transitions, "test staged selection");
    while manager.loc_rib.len() == expected.len() || manager.release_delivery_pending() {
        assert!(manager.unicast_release_runnable());
        manager.advance_unicast_release();
    }
    assert!(!manager.loc_rib.is_empty(), "timer fires during the walk");

    manager.expire_selection_deferral();
    drain_unicast_release(&mut manager);
    drain_resync_ticks(&mut manager);
    let mut markers = 0;
    while let Ok(update) = out_rx.try_recv() {
        for &(key, _) in update.unicast_withdrawals() {
            assert!(advertised.remove(&key), "duplicate withdrawal of {key}");
        }
        if update.end_of_rib.contains(&FAMILY) {
            assert!(
                advertised.is_empty(),
                "{} frozen routes still advertised at EoR",
                advertised.len()
            );
            markers += 1;
        }
    }
    assert_eq!(markers, 1);
    assert!(advertised.is_empty());
}

/// The same frozen-only withdrawal still reaches its receiver before
/// End-of-RIB when the walk finishes the prefix over budget.
#[test]
fn over_budget_frozen_withdrawal_reaches_its_receiver_before_end_of_rib() {
    use crate::manager::initial_member_replay::MAX_REARMS;
    use crate::manager::selection_deferral::UnicastReleases;

    let source = peer(1);
    let observer = peer(2);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let (out_tx, mut out_rx) = mpsc::channel(32);
    manager.handle_update(peer_up(observer, 7, out_tx));
    while out_rx.try_recv().is_ok() {}
    let route = make_indexed_route(0, Ipv4Addr::new(10, 0, 0, 1));
    let key = route.prefix;
    manager.enqueue_routes_received(
        source,
        vec![route],
        vec![],
        vec![],
        vec![],
        vec![],
        vec![],
        None,
    );
    drain_route_chunks(&mut manager);
    assert!(
        out_rx
            .try_recv()
            .unwrap()
            .announce
            .iter()
            .any(|row| row.prefix == key)
    );
    // Index entries without a path each still charge a step.
    for n in 1..=1_100 {
        manager.register_unicast_announcer(peer_v4(Ipv4Addr::from(0x0B00_0000_u32 + n)), key);
    }

    manager = manager.with_selection_deferral(config(Duration::from_mins(1), &[source]));
    super::arm_selection_waiter(&mut manager, source, &[FAMILY]);
    manager.owe_eor(observer, FAMILY);
    manager.set_deferred_selection_limits_for_test(0, 0);
    manager.enqueue_routes_received(
        source,
        vec![],
        vec![(key, 0)],
        vec![],
        vec![],
        vec![],
        vec![],
        None,
    );
    drain_route_chunks(&mut manager);
    assert_eq!(
        manager.deferred_selection_ledger_state_for_test(FAMILY),
        (0, true)
    );
    manager.expire_selection_deferral();
    // The inventory reads every announcer before it can name the prefix.
    let first_page = (0..16)
        .find_map(|_| {
            UnicastReleases::start_step_capture();
            manager.advance_unicast_release();
            Some(UnicastReleases::take_step_capture()).filter(|steps| *steps != [0])
        })
        .expect("selection starts");
    assert_eq!(first_page, [1_024]);
    manager
        .unicast_release
        .seed_walk_discards(FAMILY.0, MAX_REARMS - 1);
    UnicastReleases::take_discards();
    manager.record_deferred_unicast(&HashSet::from([key]));
    assert_eq!(UnicastReleases::take_discards(), 1);
    assert!(manager.loc_rib.get(&key).is_some());
    assert!(out_rx.try_recv().is_err());

    UnicastReleases::start_step_capture();
    drain_unicast_release(&mut manager);
    drain_resync_ticks(&mut manager);
    let mut steps = UnicastReleases::take_step_capture();
    steps.retain(|&steps| steps != 0);
    // 1,101 stale index entries, counting the source's, and the commit.
    assert_eq!(steps, [1_102]);
    super::assert_paced_fallbacks(&manager.metrics, &[("release_selection", "lag", 1.0)]);
    let mut withdrawn = 0;
    let mut markers = 0;
    while let Ok(update) = out_rx.try_recv() {
        for row in update.unicast_withdrawals() {
            assert_eq!(*row, (key, 0));
            withdrawn += 1;
        }
        if update.end_of_rib.contains(&FAMILY) {
            assert_eq!(withdrawn, 1, "the withdrawal precedes End-of-RIB");
            markers += 1;
        }
    }
    assert_eq!((withdrawn, markers), (1, 1));
}

#[test]
fn collision_failback_identity_cap_sweeps_full_unicast_union_before_release_eor() {
    collision_failback_overflow_receipt(1, usize::MAX, true);
}

#[test]
fn collision_failback_logical_byte_cap_sweeps_full_unicast_union_before_release_eor() {
    collision_failback_overflow_receipt(usize::MAX, 0, false);
}

#[test]
fn bgpls_rejected_sendability_scan_services_readiness_per_key() {
    use std::sync::{Arc, Mutex};

    const KEYS: u8 = 32;
    let run = |with_unicast_peer| {
        let (_tx, rx) = mpsc::channel(1);
        let (readiness_tx, readiness_rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_readiness_queries(readiness_rx);
        manager.flush_poll_budget = Duration::ZERO;
        let mut affected = HashSet::new();
        for index in 0..KEYS {
            let route = make_bgpls_route(Ipv4Addr::new(10, 0, 0, 1), index, 100);
            affected.insert(route.key());
            manager.loc_rib.insert_bgpls(route);
        }
        let (outbound_tx, mut outbound_rx) = mpsc::channel(1);
        if with_unicast_peer {
            manager.outbound_peers.insert(peer(2), outbound_tx);
            manager.peer_sendable_families.insert(peer(2), vec![FAMILY]);
        }

        let pending = Arc::new(Mutex::new(
            None::<oneshot::Receiver<Result<usize, crate::RibReadinessError>>>,
        ));
        let replies = Arc::new(Mutex::new(0_usize));
        let previous = Mutex::new(usize::from(KEYS));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let pending = Arc::clone(&pending);
            let replies = Arc::clone(&replies);
            move |stage| {
                if stage != "selection_bgpls" {
                    return;
                }
                if let Some(mut response) = pending.lock().unwrap().take() {
                    // Inventory and staging leave the count unchanged. Each
                    // completed withdrawal between scan points removes one.
                    let count = response.try_recv().unwrap().unwrap();
                    let mut previous = previous.lock().unwrap();
                    assert!(count == *previous || count + 1 == *previous);
                    *previous = count;
                    *replies.lock().unwrap() += 1;
                }
                let (reply, response) = oneshot::channel();
                readiness_tx
                    .try_send(crate::RibReadinessQuery::LocRibCount {
                        reply,
                        enqueued: std::time::Instant::now(),
                    })
                    .unwrap();
                *pending.lock().unwrap() = Some(response);
            }
        }));
        manager.with_selection_readiness(|manager| {
            manager.recompute_and_distribute_bgpls(&affected);
        });
        assert_eq!(
            pending
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .try_recv()
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(manager.loc_rib.bgpls_len(), 0);
        let completed = *replies.lock().unwrap() + 1;
        assert!(outbound_rx.try_recv().is_err());
        completed
    };

    // Both runs do identical inventory, selection and retirement work. The
    // IPv4-only peer must inspect every changed BGP-LS key before rejecting
    // the family; these visits must add interior readiness opportunities.
    let without_peer = run(false);
    let with_rejecting_peer = run(true);
    assert!(
        with_rejecting_peer >= without_peer + usize::from(KEYS),
        "rejected-key scan must service readiness per key: baseline={without_peer}, \
         with rejecting peer={with_rejecting_peer}"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "all typed stores share one release while readiness observes completed selections and other lanes remain fenced"
)]
fn overflow_fallback_sweeps_every_typed_loc_rib_store() {
    use std::sync::{Arc, Mutex};
    let (tx, rx) = mpsc::channel(8);
    let (query_tx, query_rx) = mpsc::channel(1);
    let (readiness_tx, readiness_rx) = mpsc::channel(1);
    let (summary_tx, summary_rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_readiness_queries(readiness_rx)
        .with_summary_queries(summary_rx);
    manager.flush_poll_budget = Duration::ZERO;
    let route_peer = Ipv4Addr::new(10, 0, 0, 1);

    let unicast = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        route_peer,
        100,
    );
    let unicast_key = unicast.prefix;
    assert!(
        manager
            .loc_rib
            .recompute(unicast_key, std::iter::once(&unicast))
    );

    let mut second_unicast = unicast.clone();
    second_unicast.prefix =
        rustbgpd_wire::Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    assert!(
        manager
            .loc_rib
            .recompute(second_unicast.prefix, std::iter::once(&second_unicast))
    );

    let flowspec = make_flowspec_route(route_peer);
    let flowspec_key = flowspec.selection_key();
    assert!(
        manager
            .loc_rib
            .recompute_flowspec(flowspec_key.clone(), std::iter::once(&flowspec))
    );

    let evpn = make_evpn_imet(route_peer, 101);
    let evpn_key = evpn.key();
    assert!(
        manager
            .loc_rib
            .recompute_evpn(evpn_key, std::iter::once(&evpn))
    );
    // Seeding the Loc-RIB directly bypasses the distribution seam that
    // counts dataplane rows (IMET is one); keep the count consistent so the
    // sweep's withdrawal does not underflow it.
    manager.evpn_dataplane_route_count += 1;

    let vpn = make_vpn_rib_route(route_peer, 31, 100, 100);
    let vpn_key = vpn.nlri.key();
    manager.loc_rib.insert_vpn(vpn);

    let labeled = make_labeled_rib_route(route_peer, 32, 100, 100);
    let labeled_key = labeled.nlri.key();
    manager.loc_rib.insert_labeled(labeled);

    let bgpls = make_bgpls_route(route_peer, 33, 100);
    let bgpls_key = bgpls.key();
    let bgpls_family = bgpls.family.to_afi_safi();
    manager.loc_rib.insert_bgpls(bgpls);

    let rtc = make_rtc_rib_route(route_peer, 34, 100);
    let rtc_key = rtc.key();
    manager.loc_rib.insert_rtc(rtc);

    let families = [
        FAMILY,
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        bgpls_family,
        crate::route::RtcRibRouteKey::afi_safi(),
    ];
    // The timer releases every family of an armed gate through the
    // production transition.
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 77));
    manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: families.to_vec(),
        }],
    });
    super::arm_selection_waiter(&mut manager, waiter, &families);
    for family in families {
        manager.mark_deferred_selection_overflow_for_test(family);
    }
    let (reply, general) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    let general = Arc::new(Mutex::new(general));
    let (reply, summary) = oneshot::channel();
    summary_tx
        .try_send(crate::RibSummaryQuery::NeighborRibSnapshots {
            peers: Vec::new(),
            comparison: None,
            reply,
            include_retained: crate::RetainedRows::None,
        })
        .unwrap();
    let summary = Arc::new(Mutex::new(summary));
    let (reply, mutation) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    let mutation = Arc::new(Mutex::new(mutation));
    let pending = Arc::new(Mutex::new(
        None::<(
            &'static str,
            oneshot::Receiver<Result<usize, crate::RibReadinessError>>,
        )>,
    ));
    let observed = Arc::new(Mutex::new(Vec::new()));
    manager.replacement_readiness_test_hook = Some(Arc::new({
        let pending = Arc::clone(&pending);
        let observed = Arc::clone(&observed);
        let general = Arc::clone(&general);
        let mutation = Arc::clone(&mutation);
        let summary = Arc::clone(&summary);
        move |stage| {
            assert!(matches!(
                summary.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                general.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert!(matches!(
                mutation.lock().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            if let Some((previous, mut response)) = pending.lock().unwrap().take() {
                observed.lock().unwrap().push((
                    previous,
                    response
                        .try_recv()
                        .expect("preceding checkpoint must serve readiness")
                        .unwrap(),
                ));
            }
            let (reply, response) = oneshot::channel();
            readiness_tx
                .try_send(crate::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: std::time::Instant::now(),
                })
                .unwrap();
            *pending.lock().unwrap() = Some((stage, response));
        }
    }));
    manager.expire_selection_deferral();
    manager.replacement_readiness_test_hook = None;
    let (stage, mut response) = pending.lock().unwrap().take().unwrap();
    observed
        .lock()
        .unwrap()
        .push((stage, response.try_recv().unwrap().unwrap()));
    let observed = observed.lock().unwrap();
    // The timer can choose any order. Each typed withdrawal decrements by
    // one, except the two unicast rows which seal as a single step.
    let mut counts = vec![8];
    counts.extend(
        observed
            .iter()
            .filter_map(|(stage, count)| (*stage == "selection_recompute").then_some(*count)),
    );
    counts.dedup();
    let mut drops: Vec<_> = counts.windows(2).map(|pair| pair[0] - pair[1]).collect();
    drops.sort_unstable();
    assert_eq!(drops, [1, 1, 1, 1, 1, 1, 2], "{counts:?}");
    for stage in [
        "selection_inventory",
        "selection_flowspec",
        "selection_evpn",
        "selection_vpn",
        "selection_labeled",
        "selection_bgpls",
        "selection_rtc",
    ] {
        assert!(
            observed.iter().any(|(seen, _)| *seen == stage),
            "missing interior readiness stage {stage}"
        );
    }
    manager.drain_queries(1);
    assert_eq!(general.lock().unwrap().try_recv().unwrap(), 0);
    assert!(matches!(
        mutation.lock().unwrap().try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    assert!(manager.loc_rib.get(&unicast_key).is_none());
    assert!(manager.loc_rib.get(&second_unicast.prefix).is_none());
    assert!(manager.loc_rib.get_flowspec(&flowspec_key).is_none());
    assert!(manager.loc_rib.get_evpn(&evpn_key).is_none());
    assert!(manager.loc_rib.get_vpn(&vpn_key).is_none());
    assert!(manager.loc_rib.get_labeled(&labeled_key).is_none());
    assert!(manager.loc_rib.get_bgpls(&bgpls_key).is_none());
    assert!(manager.loc_rib.get_rtc(&rtc_key).is_none());
}

#[test]
fn zero_byte_limit_overflows_all_real_recorders_once_per_family() {
    let route_peer = Ipv4Addr::new(10, 0, 0, 1);
    let bgpls_route = make_bgpls_route(route_peer, 33, 100);
    let families = vec![
        FAMILY,
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        bgpls_route.family.to_afi_safi(),
        crate::route::RtcRibRouteKey::afi_safi(),
    ];
    let selection_config = SelectionDeferralConfig {
        timeout: Duration::from_mins(1),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer(1).into(),
            families: families.clone(),
        }],
    };
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(selection_config);
    super::arm_selection_waiter(&mut manager, peer(1), &families);
    manager.set_deferred_selection_limits_for_test(1_000_000, 0);

    let unicast = HashSet::from([make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
        route_peer,
        100,
    )
    .prefix]);
    let flowspec = HashSet::from([make_flowspec_route(route_peer).selection_key()]);
    let evpn = HashSet::from([make_evpn_imet(route_peer, 101).key()]);
    let vpn = HashSet::from([make_vpn_rib_route(route_peer, 31, 100, 100).key()]);
    let labeled = HashSet::from([make_labeled_rib_route(route_peer, 32, 100, 100).key()]);
    let bgpls = HashSet::from([bgpls_route.key()]);
    let rtc = HashSet::from([make_rtc_rib_route(route_peer, 34, 100).key()]);

    for _ in 0..2 {
        manager.record_deferred_unicast(&unicast);
        manager.record_deferred_flowspec(&flowspec);
        manager.record_deferred_evpn(&evpn);
        manager.record_deferred_vpn(&vpn);
        manager.record_deferred_labeled(&labeled);
        manager.record_deferred_bgpls(&bgpls);
        manager.record_deferred_rtc(&rtc);
    }

    let overflow = metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_selection_deferral_ledger_overflows_total")
        .expect("all seven recorders should publish overflow metrics");
    assert_eq!(
        overflow.get_metric().len(),
        7,
        "each gated family should have one metric series"
    );
    assert!(
        overflow
            .get_metric()
            .iter()
            .all(|metric| (metric.get_counter().get_value() - 1.0).abs() < f64::EPSILON),
        "sticky overflow must increment each family exactly once"
    );
}

#[test]
fn inactive_selection_gate_skips_identity_tracking_before_and_after_release() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let prefix = rustbgpd_wire::Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    let affected = HashSet::from([prefix]);

    manager.record_deferred_unicast_with_test_limit(&affected, 0);
    assert_counter_value(
        &metrics,
        "bgp_selection_deferral_ledger_overflows_total",
        0.0,
    );

    manager = manager.with_selection_deferral(config(Duration::from_secs(1), &[peer(1)]));
    manager.expire_selection_deferral();
    manager.record_deferred_unicast_with_test_limit(&affected, 0);
    assert_counter_value(
        &metrics,
        "bgp_selection_deferral_ledger_overflows_total",
        0.0,
    );
}

#[test]
fn peer_deleted_discards_unconsumed_gr_context() {
    let a = peer(1);
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: a,
        session_id: 9,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    });
    assert!(manager.pending_peer_gr_context.contains_key(&(a, 9)));
    manager.handle_update(RibUpdate::PeerDeleted {
        peer: a,
        label: None,
        keep_series: false,
    });
    assert!(!manager.pending_peer_gr_context.contains_key(&(a, 9)));
}

#[tokio::test(start_paused = true)]
async fn queued_route_is_applied_before_simultaneous_eor_and_timer_release() {
    const ROUTE_COUNT: usize = 3 * crate::manager::ROUTES_RECEIVED_CHUNK_SIZE;
    let source = peer(1);
    let observer = peer(2);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(config(Duration::from_secs(5), &[source]));
    let handle = tokio::spawn(manager.run());

    let (source_tx, mut source_rx) = mpsc::channel(8);
    let (observer_tx, mut observer_rx) = mpsc::channel(8);
    tx.try_send(RibUpdate::SetPeerGracefulRestartContext {
        peer: source,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: Vec::new(),
        local_llgr_stale_time: 0,
    })
    .unwrap();
    tx.try_send(peer_up(source, 1, source_tx)).unwrap();
    tx.try_send(peer_up(observer, 2, observer_tx)).unwrap();
    tx.try_send(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 1,
        announced: (0..ROUTE_COUNT)
            .map(|index| {
                make_route_with_lp(
                    Ipv4Prefix::new(
                        Ipv4Addr::from(0xC633_0000 + u32::try_from(index).unwrap()),
                        32,
                    ),
                    Ipv4Addr::new(10, 0, 0, 1),
                    100,
                )
            })
            .collect(),
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .unwrap();
    tx.try_send(RibUpdate::EndOfRib {
        peer: source,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .unwrap();

    // The actor first runs with the channel batch and timer both ready.
    tokio::time::advance(Duration::from_secs(5)).await;
    let state = query_state(&tx, source).await;
    assert_eq!(state.selection_deferral[0].release_reason, "all_eor");
    assert_eq!(query_best_routes(&tx).await.len(), ROUTE_COUNT);
    let mut announced = 0;
    loop {
        let update = observer_rx.recv().await.unwrap();
        announced += update.announce.len();
        if update.end_of_rib.contains(&FAMILY) {
            break;
        }
    }
    assert_eq!(
        announced, ROUTE_COUNT,
        "EoR overtook an earlier route chunk"
    );
    assert_eq!(source_rx.recv().await.unwrap().end_of_rib, vec![FAMILY]);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn full_outbound_channel_retries_only_the_marker_after_the_released_table() {
    let source = peer(1);
    let observer = peer(2);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    let handle = tokio::spawn(manager.run());

    let (source_tx, mut source_rx) = mpsc::channel(8);
    stage_gr_context(&tx, source, 1).await;
    tx.send(peer_up(source, 1, source_tx)).await.unwrap();
    let (observer_tx, mut observer_rx) = mpsc::channel(1);
    tx.send(peer_up(observer, 2, observer_tx)).await.unwrap();
    tx.send(RibUpdate::RoutesReceived {
        peer: source,
        session_id: 1,
        announced: vec![make_route_with_lp(
            Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
            Ipv4Addr::new(10, 0, 0, 1),
            100,
        )],
        withdrawn: Vec::new(),
        flowspec_announced: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::EndOfRib {
        peer: source,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();

    let table = observer_rx.recv().await.unwrap();
    assert_eq!(table.announce.len(), 1);
    assert_eq!(table.end_of_rib.len(), 0);
    assert_eq!(source_rx.recv().await.unwrap().end_of_rib, vec![FAMILY]);

    // The one-slot writer refused the marker after it admitted the full table.
    tokio::time::advance(Duration::from_secs(1)).await;
    let marker = observer_rx.recv().await.unwrap();
    assert!(marker.announce.is_empty());
    assert_eq!(marker.end_of_rib, vec![FAMILY]);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn dormant_roster_expires_without_claiming_a_selection_timeout() {
    let a = peer(1);
    let metrics = BgpMetrics::new();
    let (tx, rx) = mpsc::channel(16);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(Duration::from_secs(5), &[a]));
    let handle = tokio::spawn(manager.run());

    let dormant = query_state(&tx, a).await;
    assert!(!dormant.selection_deferral[0].active);
    assert_eq!(dormant.selection_deferral[0].blocking_waiters, 0);
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    let state = query_state(&tx, a).await;
    assert_eq!(state.selection_deferral[0].release_reason, "all_excluded");
    assert!(!state.selection_deferral[0].active);

    let families = metrics.registry().gather();
    let timeout = families
        .iter()
        .find(|family| family.name() == "bgp_selection_deferral_timeouts_total")
        .unwrap();
    assert!(timeout.get_metric()[0].get_counter().get_value().abs() < f64::EPSILON);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn deleted_peer_waiter_releases_family_when_remaining_waiters_satisfy() {
    let a = peer(1);
    let b = peer(2);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 0, 0, 254)),
        BgpMetrics::new(),
    )
    .with_selection_deferral(config(Duration::from_mins(1), &[a, b]));
    let handle = tokio::spawn(manager.run());

    let (a_tx, mut a_rx) = mpsc::channel(16);
    stage_gr_context(&tx, a, 1).await;
    tx.send(peer_up(a, 1, a_tx)).await.unwrap();
    let (b_tx, _b_rx) = mpsc::channel(16);
    stage_gr_context(&tx, b, 2).await;
    tx.send(peer_up(b, 2, b_tx)).await.unwrap();

    // Deleting b from configuration removes its waiter outright, but cannot
    // release the family while a still owes its End-of-RIB.
    tx.send(RibUpdate::PeerDeleted {
        peer: b,
        label: None,
        keep_series: false,
    })
    .await
    .unwrap();
    let held = query_state(&tx, a).await;
    assert!(held.selection_deferral[0].active);
    assert_eq!(held.selection_deferral[0].waiter_state, "awaiting_eor");
    assert_eq!(held.selection_deferral[0].blocking_waiters, 1);
    assert_eq!(
        query_state(&tx, b).await.selection_deferral[0].waiter_state,
        "not_in_roster"
    );

    // The remaining waiter's EoR must release the family without waiting
    // for the Selection_Deferral_Timer.
    tx.send(RibUpdate::EndOfRib {
        peer: a,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
    })
    .await
    .unwrap();
    let released = query_state(&tx, a).await;
    assert!(
        !released.selection_deferral[0].active,
        "family stayed gated after every remaining waiter satisfied"
    );
    assert_eq!(released.selection_deferral[0].release_reason, "all_eor");
    assert_eq!(a_rx.recv().await.unwrap().end_of_rib, vec![FAMILY]);

    drop(tx);
    handle.await.unwrap();
}

#[tokio::test]
async fn failback_survivor_without_enhanced_refresh_is_not_left_awaiting_refresh() {
    let survivor = peer(1);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[survivor]));
    let handle = tokio::spawn(manager.run());

    let (survivor_tx, mut survivor_rx) = mpsc::channel(16);
    stage_gr_context_plain_refresh(&tx, survivor, 11).await;
    tx.send(peer_up(survivor, 11, survivor_tx)).await.unwrap();
    let (replacement_tx, _replacement_rx) = mpsc::channel(8);
    stage_gr_context_plain_refresh(&tx, survivor, 12).await;
    tx.send(peer_up(survivor, 12, replacement_tx))
        .await
        .unwrap();
    tx.send(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    })
    .await
    .unwrap();

    // A survivor that never negotiated RFC 7313 cannot produce the
    // post-failback BoRR/EoRR pair: it must be excluded, not parked in an
    // unfulfillable awaiting_refresh that holds the family all window.
    let released = query_state(&tx, survivor).await;
    assert_ne!(
        released.selection_deferral[0].waiter_state,
        "awaiting_refresh"
    );
    assert_eq!(released.selection_deferral[0].waiter_state, "excluded");
    assert!(
        !released.selection_deferral[0].active,
        "plain-refresh survivor convergence-held the family"
    );
    assert_eq!(
        released.selection_deferral[0].release_reason,
        "all_excluded"
    );
    let mut saw_eor = false;
    while let Ok(update) = survivor_rx.try_recv() {
        saw_eor |= update.end_of_rib.contains(&FAMILY);
    }
    assert!(
        saw_eor,
        "release must deliver the family EoR to the survivor"
    );

    drop(tx);
    handle.await.unwrap();
}

/// Transport never asks a peer to refresh IPv4 VPN `FlowSpec` (received
/// rules are discarded), so a failback survivor never produces the family's
/// `BoRR`/`EoRR` pair. The family is excluded at failback and its End-of-RIB
/// released at once, not held until the deferral timer.
#[tokio::test]
async fn failback_excludes_a_family_transport_never_refreshes() {
    const VPN_FLOWSPEC: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpecVpn);
    let survivor = peer(1);
    let (tx, rx) = mpsc::channel(32);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(1),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: survivor.into(),
                families: vec![VPN_FLOWSPEC],
            }],
        });
    let handle = tokio::spawn(manager.run());

    let (survivor_tx, mut survivor_rx) = mpsc::channel(16);
    stage_gr_context_with(&tx, survivor, 11, false, vec![VPN_FLOWSPEC]).await;
    tx.send(peer_up_with_families(
        survivor,
        11,
        survivor_tx,
        vec![VPN_FLOWSPEC],
    ))
    .await
    .unwrap();
    let (replacement_tx, _replacement_rx) = mpsc::channel(8);
    stage_gr_context_with(&tx, survivor, 12, false, vec![VPN_FLOWSPEC]).await;
    tx.send(peer_up_with_families(
        survivor,
        12,
        replacement_tx,
        vec![VPN_FLOWSPEC],
    ))
    .await
    .unwrap();
    tx.send(RibUpdate::PeerDown {
        peer: survivor,
        session_id: 12,
    })
    .await
    .unwrap();

    let released = query_state(&tx, survivor).await;
    assert_eq!(released.selection_deferral[0].waiter_state, "excluded");
    assert!(
        !released.selection_deferral[0].active,
        "an unrefreshable family convergence-held the gate"
    );
    let mut saw_eor = false;
    while let Ok(update) = survivor_rx.try_recv() {
        saw_eor |= update.end_of_rib.contains(&VPN_FLOWSPEC);
    }
    assert!(
        saw_eor,
        "release must deliver the family EoR to the survivor"
    );

    drop(tx);
    handle.await.unwrap();
}

#[test]
fn release_sends_single_eor_to_refresh_deferred_peer() {
    let source = peer(1);
    let target = peer(2);
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone())
        .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    let gr_families = HashSet::from([FAMILY]);
    let transitions = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert_eq!(
            selection
                .classify_session(source, 11, false, &gr_families, &metrics)
                .len(),
            0
        );
        selection.session_down(source, 11, &metrics);
        selection
            .await_collision_failback_refresh(source, 11, false, &gr_families, true, &metrics)
            .unwrap()
    };
    manager.apply_selection_deferral_transitions(transitions, "test collision failback stage");

    let (outbound_tx, mut outbound_rx) = mpsc::channel(16);
    manager.handle_update(peer_up(target, 21, outbound_tx));
    while outbound_rx.try_recv().is_ok() {}
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: std::sync::Arc::default(),
        peer: target,
        session_id: 21,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert_eq!(
        selection_refresh_families(&manager, target),
        HashSet::from([FAMILY])
    );
    assert!(outbound_rx.try_recv().is_err());

    let release = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        assert!(selection.begin_route_refresh(source, 11, FAMILY).is_none());
        selection
            .end_route_refresh(source, 11, FAMILY, &metrics)
            .unwrap()
    };
    manager.apply_selection_deferral_transitions([release], "test refresh completion");
    super::drain_unicast_release(&mut manager);
    manager.resync_dirty_peers_bounded();

    let mut eor_updates = 0;
    let mut saw_refresh_markers = false;
    while let Ok(update) = outbound_rx.try_recv() {
        if update.end_of_rib.contains(&FAMILY) {
            eor_updates += 1;
        }
        if !update.refresh_markers.is_empty() {
            assert!(
                update.end_of_rib.is_empty(),
                "deferred refresh response duplicated the convergence EoR"
            );
            saw_refresh_markers = true;
        }
    }
    assert_eq!(
        eor_updates, 1,
        "release must deliver exactly one genuine EoR to a refresh-deferred peer"
    );
    assert!(saw_refresh_markers);
}

/// A refresh asked for during registration waits behind the selection hold.
#[test]
fn a_refresh_from_registration_waits_behind_a_selection_hold() {
    let source = peer(1);
    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(config(Duration::from_mins(1), &[source]));
    super::arm_selection_waiter(&mut manager, source, &[FAMILY]);
    manager.resume_registration_unicast_refresh(target, [true, false]);
    assert!(manager.selection_deferred_refresh[&FAMILY].contains(&target));
    assert!(!manager.pending_refresh.contains_key(&target));
}
