use super::*;
use crate::update::OutboundRouteUpdate;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 81);
const OBSERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 82);
pub(super) const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);

pub(super) fn connect(
    manager: &mut RibManager,
    address: Ipv4Addr,
    capacity: usize,
    waiter: bool,
    private: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let session_id = u64::from(address.octets()[3]);
    connect_session(
        manager, address, session_id, capacity, waiter, false, private,
    )
}

/// [`connect`] on session `session_id`, with the peer's restart flag set
/// when `restarting`. `waiter` peers list GR families.
pub(super) fn connect_session(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    capacity: usize,
    waiter: bool,
    restarting: bool,
    private: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    connect_session_mode(
        manager,
        address,
        session_id,
        capacity,
        waiter,
        restarting,
        if private {
            ExportMode::Private
        } else {
            ExportMode::SingleBest
        },
    )
}

#[derive(Clone, Copy)]
enum ExportMode {
    Private,
    SingleBest,
    PerClientBest,
}

/// [`connect_session`] in either outbound best-path mode. Per-client-best
/// groups stage the exception lane, so a regression must cover both.
fn connect_session_mode(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    capacity: usize,
    waiter: bool,
    restarting: bool,
    mode: ExportMode,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    let export_policy = matches!(mode, ExportMode::Private).then(|| {
        let mut chain =
            deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
        let entry = &mut chain.policies[0].policy.entries[0];
        entry.prefix = None;
        entry.match_neighbor_set = Some(
            rustbgpd_policy::NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![u32::MAX],
                peer_groups: vec![],
            }
            .into(),
        );
        rustbgpd_policy::PolicyChain::from_named(chain.policies)
    });
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: restarting,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: if waiter { preserved([FAMILY]) } else { vec![] },
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(capacity);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65000,
        peer_router_id: address,
        outbound_tx,
        export_policy,
        sendable_families: vec![FAMILY],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: matches!(mode, ExportMode::PerClientBest),
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

pub(super) fn inject_host(manager: &mut RibManager, host: Ipv4Prefix) {
    let mut route = make_route(host, SOURCE);
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ]);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
}

#[expect(
    clippy::too_many_lines,
    reason = "one transcript preserves an actually admitted pre-hold route across a real failed RTBH admission and dirty retry"
)]
fn assert_rtbh_dirty_recovery_preserves_frozen_ordinary(grouped: bool, regroup: bool) {
    let observer = peer_v4(OBSERVER);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY],
            }],
        });
    let _source_rx = connect(&mut manager, SOURCE, 64, false, false);
    let mut observer_rx = connect(&mut manager, OBSERVER, 1, false, !grouped);
    assert_eq!(manager.grouped_member_of(observer).is_some(), grouped);
    let initial = observer_rx.try_recv().map(delivered).unwrap();
    assert_eq!(initial.end_of_rib, vec![FAMILY]);
    assert!(initial.announce.is_empty());
    let ordinary = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![make_route_with_lp(ordinary, SOURCE, 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let admitted = observer_rx
        .try_recv()
        .map(delivered)
        .expect("ordinary row is admitted before any waiter reconnects");
    assert_eq!(admitted.announce.len(), 1);
    assert_eq!(admitted.announce[0].prefix, Prefix::V4(ordinary));
    assert_eq!(admitted.end_of_rib, [] as [(Afi, Safi); 0]);
    let mut wire = std::collections::HashMap::from([(
        (Prefix::V4(ordinary), 0),
        admitted.announce[0].clone(),
    )]);
    assert!(!manager.dirty_peers.contains(&observer));

    let _waiter_rx = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let first = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_host(&mut manager, first);
    assert_eq!(manager.outbound_peers[&observer].capacity(), 0);
    assert!(!manager.dirty_peers.contains(&observer));
    inject_host(&mut manager, second);
    // Private full-channel admission records owed keys; this fixture
    // specifically exercises the dirty recovery path.
    manager.mark_outbound_dirty(observer);
    assert!(
        manager.dirty_peers.contains(&observer),
        "dirty recovery is required for the missed RTBH admission"
    );
    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(second)).unwrap().peer,
        crate::PeerId::LOCAL
    );
    assert_eq!(
        manager.loc_rib.get(&Prefix::V4(ordinary)).unwrap().peer,
        peer_v4(SOURCE)
    );
    let first_admitted = observer_rx.try_recv().map(delivered).unwrap();
    assert_eq!(first_admitted.end_of_rib, [] as [(Afi, Safi); 0]);
    assert_eq!(first_admitted.announce.len(), 1);
    assert_eq!(first_admitted.announce[0].prefix, Prefix::V4(first));
    wire.insert((Prefix::V4(first), 0), first_admitted.announce[0].clone());

    manager.distribute_resync_request();
    let mut recovered_second = false;
    let mut updates = 0;
    while let Ok(update) = observer_rx.try_recv().map(delivered) {
        updates += 1;
        assert!(
            update.end_of_rib.is_empty(),
            "the observer's initial EoR was sent before the hold"
        );
        assert_eq!(
            update.refresh_markers,
            [] as [(Afi, Safi, rustbgpd_wire::RouteRefreshSubtype); 0]
        );
        for &(prefix, path_id) in update.unicast_withdrawals() {
            assert_ne!(
                prefix,
                Prefix::V4(ordinary),
                "dirty recovery must preserve the pre-hold ordinary advertisement"
            );
            assert!(
                wire.remove(&(prefix, path_id)).is_some(),
                "no unknown withdrawals"
            );
        }
        for route in update.announce.iter() {
            recovered_second |= route.prefix == Prefix::V4(second);
            wire.insert((route.prefix, route.path_id), route.clone());
        }
    }
    eprintln!(
        "grouped={grouped}: retry updates={updates} dirty={} proof={}",
        manager.dirty_peers.contains(&observer),
        manager.pending_group_admitted.contains_record(observer),
    );
    assert!(
        recovered_second,
        "available capacity must export the missed RTBH before deferral ends"
    );
    assert!(manager.selection_deferred(FAMILY));
    assert!(
        manager.dirty_peers.contains(&observer),
        "held ordinary recovery remains owned until release"
    );
    if grouped {
        assert!(manager.pending_group_admitted.contains_record(observer));
    }
    manager.distribute_resync_request();
    let empty_retry = apply_wire(&mut observer_rx, &mut wire);
    assert!(
        empty_retry
            .iter()
            .all(|update| update.announce.is_empty()
                && update.unicast_withdrawals().next().is_none()),
        "a caught-up partial recovery must park frozen work instead of replaying admitted RTBH"
    );
    assert!(manager.dirty_peers.contains(&observer));
    if grouped {
        assert!(manager.selection_partial_caught_up(observer));
        assert!(!manager.peer_otc_blocked.contains_key(&observer));
        assert!(!manager.pending_otc_blocked.contains_key(&observer));
        let admitted = manager
            .pending_group_admitted
            .get(&observer)
            .unwrap()
            .iter()
            .collect::<Vec<_>>();
        assert!(admitted.contains(&crate::update::ExactExportKey::Unicast(
            Prefix::V4(ordinary),
            0,
        )));
        let frozen_attributes = wire[&(Prefix::V4(ordinary), 0)].attributes.clone();
        let before = manager.adj_rib_out_commit_stats;
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: u64::from(SOURCE.octets()[3]),
            announced: vec![make_route_with_lp(ordinary, SOURCE, 200)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        assert_eq!(
            manager.ribs[&peer_v4(SOURCE)]
                .get(&Prefix::V4(ordinary), 0)
                .unwrap()
                .local_pref(),
            200
        );
        assert_eq!(
            manager
                .loc_rib
                .get(&Prefix::V4(ordinary))
                .unwrap()
                .local_pref(),
            100
        );
        assert!(
            apply_wire(&mut observer_rx, &mut wire).is_empty(),
            "a held received update must not replay the caught-up member's frozen view"
        );
        assert_eq!(
            wire[&(Prefix::V4(ordinary), 0)].attributes,
            frozen_attributes
        );
        assert_eq!(
            manager
                .adj_rib_out_commit_stats
                .pristine_otc_reconcile_candidates,
            before.pristine_otc_reconcile_candidates,
            "an unchanged group view must not enter member reconciliation for retained recovery proof"
        );
        assert_eq!(
            manager.adj_rib_out_commit_stats.successful_enqueues,
            before.successful_enqueues
        );
        assert_eq!(
            manager.adj_rib_out_commit_stats.successful_commits,
            before.successful_commits
        );
        assert!(manager.selection_partial_caught_up(observer));
        assert!(manager.dirty_peers.contains(&observer));
        assert_eq!(
            manager
                .pending_group_admitted
                .get(&observer)
                .unwrap()
                .iter()
                .collect::<Vec<_>>(),
            admitted
        );
    }
    let (reply, mut count) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount {
        peer: observer,
        reply,
    });
    assert_eq!(count.try_recv().unwrap(), 3);
    assert_eq!(wire.len(), 3);
    for prefix in [Prefix::V4(ordinary), Prefix::V4(first), Prefix::V4(second)] {
        assert!(wire.contains_key(&(prefix, 0)));
    }
    if regroup {
        let policy = private_policy(None);
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: observer,
            export_policy: Some(policy),
            reply,
        });
        response.try_recv().unwrap().unwrap();
        apply_wire(&mut observer_rx, &mut wire);
        assert!(manager.grouped_member_of(observer).is_none());
        assert_eq!(
            manager.adj_ribs_out[&observer].len(),
            2,
            "keys-only handoff cannot invent the frozen body"
        );
        let (reply, mut count) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryAdvertisedCount {
            peer: observer,
            reply,
        });
        assert_eq!(count.try_recv().unwrap(), 3);
        assert_eq!(manager.neighbor_rib_snapshot(observer).advertised_count, 3);
        assert_eq!(manager.outbound_family_usage(observer, Afi::Ipv4, false), 3);
        let violation = super::outbound_prefix_limits::prepare(
            &mut manager,
            1,
            super::outbound_prefix_limits::limit_config(&[(observer, Some(2), None)], &[]),
        )
        .unwrap_err();
        assert_eq!(violation[0].usage, 3);
        super::outbound_prefix_limits::prepare(
            &mut manager,
            2,
            super::outbound_prefix_limits::limit_config(&[(observer, Some(3), None)], &[]),
        )
        .unwrap();
        super::outbound_prefix_limits::apply(&mut manager, 2, true).unwrap();
        let limited = manager
            .outbound_prefix_limit_rows(observer)
            .into_iter()
            .find(|row| row.family == "ipv4_unicast")
            .unwrap();
        assert_eq!((limited.usage, limited.headroom), (3, Some(0)));
        assert!(
            (gauge_metric_value(
                &manager.metrics,
                "bgp_rib_adj_out_prefixes",
                &[
                    ("peer", observer.label().as_str()),
                    ("family", "ipv4_unicast")
                ]
            ) - 3.0)
                .abs()
                < f64::EPSILON
        );
        let (reply, mut stats) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryBmpPeerStats { reply });
        let stats = stats.try_recv().unwrap();
        assert_eq!(
            stats.adj_rib_out_post[&observer]
                .iter()
                .find(|(family, _)| *family == FAMILY)
                .unwrap()
                .1,
            3
        );
        let (reply, mut page) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope: crate::update::RouteQueryScope::Advertised { peer: observer },
            filter: None,
            after: None,
            expected_version: None,
            page_size: 16,
            reply,
        });
        assert!(matches!(
            page.try_recv().unwrap(),
            Err(crate::update::RoutePageError::ResyncInProgress)
        ));
        assert_eq!(wire.len(), 3);
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    manager.distribute_resync_request();
    while let Ok(update) = observer_rx.try_recv().map(delivered) {
        assert_eq!(update.end_of_rib, [] as [(Afi, Safi); 0]);
        for key in update.unicast_withdrawals() {
            assert!(wire.remove(key).is_some());
        }
        for route in update.announce.iter() {
            wire.insert((route.prefix, route.path_id), route.clone());
        }
    }
    assert!(!manager.selection_deferred(FAMILY));
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert_eq!(wire.len(), 3);
    for prefix in [Prefix::V4(ordinary), Prefix::V4(first), Prefix::V4(second)] {
        assert!(wire.contains_key(&(prefix, 0)));
    }
    assert_eq!(
        wire[&(Prefix::V4(ordinary), 0)].local_pref(),
        if grouped { 200 } else { 100 },
        "release must advertise the latest received ordinary route"
    );
    assert_eq!(manager.ribs.values().map(AdjRibIn::len).sum::<usize>(), 3);
    assert!(
        manager
            .ribs
            .values()
            .flat_map(AdjRibIn::iter)
            .all(|route| !route.is_stale && !route.status.is_llgr_stale())
    );
}

#[test]
fn grouped_dirty_resync_exports_rtbh_beside_a_frozen_ordinary_advertisement() {
    assert_rtbh_dirty_recovery_preserves_frozen_ordinary(true, false);
}

#[test]
fn private_dirty_resync_exports_rtbh_without_withdrawing_a_frozen_ordinary_advertisement() {
    assert_rtbh_dirty_recovery_preserves_frozen_ordinary(false, false);
}

fn target_with_policy(
    manager: &mut RibManager,
    policy: rustbgpd_policy::PolicyChain,
    per_client: bool,
    add_path_max: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(OBSERVER);
    let session_id = u64::from(OBSERVER.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![],
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(1);
    let mut up = super::lifecycle::test_peer_up(peer, session_id, tx);
    if let RibUpdate::PeerUp {
        export_policy,
        per_client_best,
        add_path_send_families,
        sendable_families,
        ..
    } = &mut up
    {
        *export_policy = Some(policy);
        *per_client_best = per_client;
        *sendable_families = vec![FAMILY];
        if add_path_max != 0 {
            *add_path_send_families = add_path_limits([FAMILY], add_path_max);
        }
    }
    manager.handle_update(up);
    rx
}

pub(super) fn manager_with_dormant_waiter() -> RibManager {
    let (_tx, rx) = mpsc::channel(16);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_selection_deferral(
        SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY],
            }],
        },
    )
}

pub(super) fn inject_aggregate(
    manager: &mut RibManager,
    prefix: Ipv4Prefix,
    path_id: u32,
    tagged: bool,
) {
    let mut route = make_route_with_lp(prefix, SOURCE, 50);
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.path_id = path_id;
    if tagged {
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_BLACKHOLE,
            ]));
        });
    }
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
}

pub(super) fn apply_wire(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut std::collections::HashMap<(Prefix, u32), Route>,
) -> Vec<OutboundRouteUpdate> {
    let updates: Vec<_> = std::iter::from_fn(|| rx.try_recv().map(delivered).ok()).collect();
    for update in &updates {
        for key in update.unicast_withdrawals() {
            assert!(wire.remove(key).is_some(), "no unknown withdrawal");
        }
        for route in update.announce.iter() {
            wire.insert((route.prefix, route.path_id), route.clone());
        }
    }
    updates
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one transcript checks target-specific frozen intent and exact local delete identity in three selection modes"
)]
fn dirty_recovery_preserves_target_ordinary_choice_when_global_rtbh_is_denied() {
    for mode in 0..3 {
        for old_local in [false, true] {
            let mut manager = manager_with_dormant_waiter();
            let _source_rx = connect(&mut manager, SOURCE, 64, false, false);
            let mut policy =
                deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
            let entry = &mut policy.policies[0].policy.entries[0];
            entry.prefix = None;
            entry.match_community = vec![rustbgpd_policy::CommunityMatch::Standard {
                value: rustbgpd_wire::COMMUNITY_BLACKHOLE,
            }];
            if mode == 1 {
                let mut private = entry.clone();
                private.match_community.clear();
                private.match_neighbor_set = Some(
                    rustbgpd_policy::NeighborSetMatch {
                        addresses: vec![],
                        remote_asns: vec![u32::MAX],
                        peer_groups: vec![],
                    }
                    .into(),
                );
                policy.policies[0].policy.entries.push(private);
            }
            let mut rx = target_with_policy(
                &mut manager,
                rustbgpd_policy::PolicyChain::from_named(policy.policies),
                mode != 2,
                if mode == 2 { 4 } else { 0 },
            );
            let _initial = rx.try_recv().map(delivered).unwrap();
            assert_eq!(
                manager.grouped_member_of(peer_v4(OBSERVER)).is_some(),
                mode == 0
            );
            let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
            if old_local {
                inject_aggregate(&mut manager, prefix, 42, false);
            } else {
                manager.handle_update(RibUpdate::RoutesReceived {
                    peer: peer_v4(SOURCE),
                    session_id: u64::from(SOURCE.octets()[3]),
                    announced: vec![make_route_with_lp(prefix, SOURCE, 100)],
                    withdrawn: vec![],
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                });
                drain_route_chunks(&mut manager);
            }
            let mut wire = std::collections::HashMap::new();
            apply_wire(&mut rx, &mut wire);
            assert_eq!(wire.len(), 1);
            let original = wire.values().next().unwrap().clone();
            let _waiter = connect(&mut manager, WAITER, 64, true, false);
            inject_aggregate(&mut manager, prefix, 99, true);
            assert_eq!(
                manager.loc_rib.get(&Prefix::V4(prefix)).unwrap().path_id,
                99
            );
            let suppressed = apply_wire(&mut rx, &mut wire);
            assert!(
                suppressed
                    .iter()
                    .all(|update| update.unicast_withdrawals().next().is_none()
                        && update.announce.is_empty())
            );
            assert_eq!(wire.values().next().unwrap().peer, original.peer);
            let first = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
            let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
            inject_host(&mut manager, first);
            inject_host(&mut manager, second);
            // Keep this a dirty-resync fixture even when the private
            // admission gate records the miss as owed keys.
            manager.mark_outbound_dirty(peer_v4(OBSERVER));
            assert!(manager.dirty_peers.contains(&peer_v4(OBSERVER)));
            apply_wire(&mut rx, &mut wire);
            manager.distribute_resync_request();
            let recovery = apply_wire(&mut rx, &mut wire);
            assert!(recovery.iter().all(|update| update.end_of_rib.is_empty()));
            assert_eq!(wire.len(), 3, "mode={mode}, old_local={old_local}");
            assert_eq!(
                wire.values()
                    .find(|route| route.prefix == Prefix::V4(prefix))
                    .unwrap()
                    .peer,
                original.peer
            );
            let (reply, mut count) = oneshot::channel();
            manager.handle_update(RibUpdate::QueryAdvertisedCount {
                peer: peer_v4(OBSERVER),
                reply,
            });
            assert_eq!(count.try_recv().unwrap(), 3);
            if old_local {
                let (reply, mut result) = oneshot::channel();
                manager.handle_update(RibUpdate::WithdrawInjected {
                    prefix: Prefix::V4(prefix),
                    path_id: 42,
                    allow_missing: false,
                    owner: String::new(),
                    override_owner: false,
                    reply,
                });
                result.try_recv().unwrap().unwrap();
                // A local source change reopens the caught-up member's
                // resync; the withdrawal's pass leaves it to the tick.
                drain_resync_ticks(&mut manager);
                let removed = apply_wire(&mut rx, &mut wire);
                assert!(
                    removed
                        .iter()
                        .flat_map(crate::update::OutboundRouteUpdate::unicast_withdrawals)
                        .any(|(key, _)| *key == Prefix::V4(prefix))
                );
                assert_eq!(wire.len(), 2);
            }
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(WAITER),
                session_id: u64::from(WAITER.octets()[3]),
                afi: FAMILY.0,
                safi: FAMILY.1,
            });
            apply_wire(&mut rx, &mut wire);
            manager.distribute_resync_request();
            apply_wire(&mut rx, &mut wire);
            assert!(!manager.dirty_peers.contains(&peer_v4(OBSERVER)));
            assert!(
                !manager
                    .pending_group_admitted
                    .contains_record(peer_v4(OBSERVER))
            );
            assert_eq!(wire.len(), if old_local { 2 } else { 3 });
            assert!(
                manager
                    .ribs
                    .values()
                    .flat_map(AdjRibIn::iter)
                    .all(|route| !route.is_stale && !route.status.is_llgr_stale())
            );
        }
    }
}

#[test]
fn policy_stripped_blackhole_removal_withdraws_original_rtbh_intent() {
    for dormant_reclassification in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        let _source_rx = connect(&mut manager, SOURCE, 64, false, false);
        let mut policy =
            deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
        let entry = &mut policy.policies[0].policy.entries[0];
        entry.prefix = None;
        entry.action = rustbgpd_policy::PolicyAction::Permit;
        entry.modifications.communities_remove = vec![rustbgpd_wire::COMMUNITY_BLACKHOLE];
        let mut rx = target_with_policy(
            &mut manager,
            rustbgpd_policy::PolicyChain::from_named(policy.policies),
            true,
            0,
        );
        let _initial = rx.try_recv().map(delivered).unwrap();
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let mut wire = std::collections::HashMap::new();
        if dormant_reclassification {
            inject_aggregate(&mut manager, prefix, 17, false);
            apply_wire(&mut rx, &mut wire);
        }
        inject_aggregate(&mut manager, prefix, 17, true);
        apply_wire(&mut rx, &mut wire);
        assert_eq!(wire.len(), 1);
        assert!(wire.values().all(|route| {
            !route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
        }));
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        inject_aggregate(&mut manager, prefix, 17, false);
        let updates = apply_wire(&mut rx, &mut wire);
        assert_eq!(
            updates
                .iter()
                .map(|update| update.unicast_withdrawals().count())
                .sum::<usize>(),
            1
        );
        assert!(updates.iter().all(|update| update.end_of_rib.is_empty()));
        assert_eq!(wire.len(), 0);
        assert!(manager.loc_rib.get(&Prefix::V4(prefix)).is_none());
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one encoder-refusal transcript checks frozen OLD, capacity, overlay and release ownership at the final commit seam"
)]
fn final_encoder_refusal_keeps_frozen_ordinary_capacity_and_recovery_owned() {
    let mut manager = manager_with_dormant_waiter();
    let observer = peer_v4(OBSERVER);
    let _source_rx = connect(&mut manager, SOURCE, 64, false, false);
    let encoder = super::exportability::MockExactExportEncoder::accepting(1);
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer: observer,
        session_id: u64::from(OBSERVER.octets()[3]),
        encoder: encoder.clone(),
    });
    let mut policy = deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
    let entry = &mut policy.policies[0].policy.entries[0];
    entry.prefix = None;
    entry.match_neighbor_set = Some(
        rustbgpd_policy::NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![u32::MAX],
            peer_groups: vec![],
        }
        .into(),
    );
    let mut rx = target_with_policy(
        &mut manager,
        rustbgpd_policy::PolicyChain::from_named(policy.policies),
        true,
        0,
    );
    let _initial = rx.try_recv().map(delivered).unwrap();
    super::outbound_prefix_limits::prepare(
        &mut manager,
        1,
        super::outbound_prefix_limits::limit_config(&[(observer, Some(1), None)], &[]),
    )
    .unwrap();
    super::outbound_prefix_limits::apply(&mut manager, 1, true).unwrap();
    while rx.try_recv().map(delivered).is_ok() {}
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![make_route_with_lp(prefix, SOURCE, 100)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 1);
    let old = wire.values().next().unwrap().clone();
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let key = crate::update::ExactExportKey::Unicast(Prefix::V4(prefix), 0);
    encoder.set_profile(2, [key.clone()]);
    inject_aggregate(&mut manager, prefix, 99, true);
    let refused = apply_wire(&mut rx, &mut wire);
    assert!(
        refused
            .iter()
            .all(|update| update.unicast_withdrawals().next().is_none()
                && update.announce.is_empty()
                && update.end_of_rib.is_empty())
    );
    assert_eq!(wire.len(), 1);
    assert_eq!(wire.values().next().unwrap().peer, old.peer);
    assert!(
        encoder.probed().contains(&key),
        "candidate really reached exact-export refusal"
    );
    assert!(
        manager.selection_resync_held(observer),
        "late backstop retains current-session recovery ownership"
    );
    assert!(manager.dirty_peers.contains(&observer));
    assert!(
        !manager
            .peer_unexportable
            .get(&observer)
            .is_some_and(|overlay| overlay.contains(&key)),
        "a rejected replacement does not erase the old admitted row's truth"
    );
    let state = manager
        .outbound_prefix_limit_rows(observer)
        .into_iter()
        .find(|state| state.family == "ipv4_unicast")
        .unwrap();
    assert_eq!((state.usage, state.headroom), (1, Some(0)));
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    inject_host(&mut manager, host);
    apply_wire(&mut rx, &mut wire);
    assert_eq!(
        wire.len(),
        1,
        "a frozen prefix still occupies the one-prefix budget"
    );
    assert!(!wire.keys().any(|(prefix, _)| *prefix == Prefix::V4(host)));
    encoder.set_profile(3, []);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    apply_wire(&mut rx, &mut wire);
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    assert!(!manager.selection_deferred(FAMILY));
    assert!(!manager.selection_resync_held(observer));
    assert!(!manager.dirty_peers.contains(&observer));
    assert_eq!(wire.len(), 1);
    assert!(
        wire.values()
            .all(|route| !route.is_stale && !route.status.is_llgr_stale())
    );
}

pub(super) fn private_policy(strip_blackhole: Option<u32>) -> rustbgpd_policy::PolicyChain {
    let mut policy = deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
    let mut private = policy.policies[0].policy.entries[0].clone();
    private.prefix = None;
    private.match_neighbor_set = Some(
        rustbgpd_policy::NeighborSetMatch {
            addresses: vec![],
            remote_asns: vec![u32::MAX],
            peer_groups: vec![],
        }
        .into(),
    );
    policy.policies[0].policy.entries = vec![private];
    if let Some(blackhole) = strip_blackhole {
        let mut permit = policy.policies[0].policy.entries[0].clone();
        permit.match_neighbor_set = None;
        permit.action = rustbgpd_policy::PolicyAction::Permit;
        permit.modifications.communities_remove = vec![blackhole];
        policy.policies[0].policy.entries.push(permit);
    }
    rustbgpd_policy::PolicyChain::from_named(policy.policies)
}

#[test]
fn limited_dirty_private_handoff_without_proof_settles_after_hold() {
    use super::outbound_prefix_limits::{
        advertised_prefixes, apply, fill_writer, limit_config, prepare,
    };
    for late in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        manager.pending_group_admitted =
            crate::manager::update_groups::admitted_recovery::AdmittedRecovery::with_test_limits(
                0,
                512 * 1024 * 1024,
            );
        let _source = connect(&mut manager, SOURCE, 64, false, false);
        manager.handle_update(super::lifecycle::test_session_routes_received(
            peer_v4(SOURCE),
            81,
            vec![make_route(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
                SOURCE,
            )],
        ));
        drain_route_chunks(&mut manager);
        let peer = peer_v4(OBSERVER);
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        let preflight = |manager: &mut RibManager| {
            prepare(manager, 1, limit_config(&[(peer, Some(2), None)], &[])).unwrap();
        };
        if late {
            preflight(&mut manager);
        }
        let mut rx = connect(&mut manager, OBSERVER, 8, false, false);
        let mut wire = BTreeSet::new();
        let hosts = (1..=9)
            .map(|n| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, n), 32))
            .collect::<Vec<_>>();
        super::outbound_limit_install::replay_wire(&mut rx, &mut wire);
        inject_host(&mut manager, hosts[0]);
        super::outbound_limit_install::replay_wire(&mut rx, &mut wire);
        let occupied = fill_writer(&manager, peer);
        inject_host(&mut manager, hosts[1]);
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer,
            export_policy: Some(private_policy(None)),
            reply,
        });
        result.try_recv().unwrap().unwrap();
        assert!(manager.grouped_member_of(peer).is_none() && manager.dirty_peers.contains(&peer));
        super::outbound_limit_install::replay_wire(&mut rx, &mut wire);
        assert_eq!(wire, BTreeSet::from([Prefix::V4(hosts[0])]));
        if !late {
            preflight(&mut manager);
        }
        apply(&mut manager, 1, true).unwrap();
        for &host in &hosts[2..] {
            inject_host(&mut manager, host);
        }
        drop(occupied);
        for release in [false, true] {
            if release {
                manager.handle_update(RibUpdate::EndOfRib {
                    peer: peer_v4(WAITER),
                    session_id: 83,
                    afi: FAMILY.0,
                    safi: FAMILY.1,
                });
            }
            for _ in 0..8 {
                manager.distribute_resync_request();
                manager.resync_dirty_peers_bounded();
                super::outbound_limit_install::replay_wire(&mut rx, &mut wire);
            }
            assert_eq!(
                wire.len(),
                2,
                "late={late} release={release}, wire={wire:?}"
            );
            assert!(wire.contains(&Prefix::V4(hosts[0])));
            if release {
                assert!(!manager.dirty_peers.contains(&peer));
                assert_eq!(
                    wire,
                    advertised_prefixes(&mut manager, peer)
                        .into_iter()
                        .collect()
                );
            }
        }
    }
}

#[test]
fn dirty_group_to_private_keeps_actual_counts_and_refuses_incomplete_listing() {
    assert_rtbh_dirty_recovery_preserves_frozen_ordinary(true, true);
}

#[test]
fn clean_group_to_private_preserves_original_local_source_provenance() {
    for rtbh in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        let observer = peer_v4(OBSERVER);
        let _source = connect(&mut manager, SOURCE, 64, false, false);
        let blackhole = rustbgpd_wire::COMMUNITY_BLACKHOLE;
        let mut policy =
            deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
        let entry = &mut policy.policies[0].policy.entries[0];
        entry.prefix = None;
        entry.action = rustbgpd_policy::PolicyAction::Permit;
        entry.modifications.communities_remove = vec![blackhole];
        let mut rx = target_with_policy(
            &mut manager,
            rustbgpd_policy::PolicyChain::from_named(policy.policies),
            true,
            0,
        );
        let _initial = rx.try_recv().map(delivered).unwrap();
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        let original_id = if rtbh { 0 } else { 17 };
        inject_aggregate(&mut manager, prefix, original_id, rtbh);
        let mut wire = std::collections::HashMap::new();
        apply_wire(&mut rx, &mut wire);
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
        inject_host(&mut manager, host);
        assert!(!manager.dirty_peers.contains(&observer));
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: observer,
            export_policy: Some(private_policy(Some(blackhole))),
            reply,
        });
        response.try_recv().unwrap().unwrap();
        assert!(manager.grouped_member_of(observer).is_none());
        assert!(manager.dirty_peers.contains(&observer));
        apply_wire(&mut rx, &mut wire);
        if rtbh {
            inject_aggregate(&mut manager, prefix, original_id, false);
        } else {
            manager.distribute_resync_request();
        }
        apply_wire(&mut rx, &mut wire);
        assert_eq!(
            wire.contains_key(&(Prefix::V4(prefix), 0)),
            !rtbh,
            "regroup keeps the old original local path ID and pre-policy eligibility"
        );
        assert!(manager.selection_deferred(FAMILY));
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: u64::from(WAITER.octets()[3]),
            afi: FAMILY.0,
            safi: FAMILY.1,
        });
        apply_wire(&mut rx, &mut wire);
        manager.distribute_resync_request();
        apply_wire(&mut rx, &mut wire);
        assert!(!manager.dirty_peers.contains(&observer));
        assert_eq!(wire.len(), 2);
    }
}

#[test]
fn ipv6_selection_hold_does_not_keep_ipv4_only_recovery_or_initial_eor_pending() {
    let v6 = (Afi::Ipv6, Safi::Unicast);
    let (_tx, input) = mpsc::channel(16);
    let mut manager = RibManager::new(input, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![v6],
            }],
        });
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let mut rx = connect(&mut manager, OBSERVER, 1, false, false);
    rx.try_recv().map(delivered).unwrap();
    let waiter = peer_v4(WAITER);
    let session_id = u64::from(WAITER.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([v6]),
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, _waiter) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(waiter, session_id, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![v6];
    }
    manager.handle_update(up);
    assert!(manager.selection_deferred(v6));
    assert!(!manager.selection_deferred(FAMILY));
    let first = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_host(&mut manager, first);
    inject_host(&mut manager, second);
    assert!(manager.dirty_peers.contains(&peer_v4(OBSERVER)));
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 2);
    assert!(!manager.dirty_peers.contains(&peer_v4(OBSERVER)));
    assert!(
        !manager
            .pending_group_admitted
            .contains_record(peer_v4(OBSERVER))
    );
    assert!(manager.selection_deferred(v6));
    let late_addr = Ipv4Addr::new(192, 0, 2, 84);
    let mut late = connect(&mut manager, late_addr, 1, false, false);
    let data = late.try_recv().map(delivered).unwrap();
    assert_eq!(data.announce.len(), 2);
    assert_eq!(data.end_of_rib, [] as [(Afi, Safi); 0]);
    manager.distribute_resync_request();
    let recovery = late.try_recv().map(delivered).unwrap();
    assert_eq!(recovery.end_of_rib, vec![FAMILY]);
    assert!(!manager.dirty_peers.contains(&peer_v4(late_addr)));
    assert!(manager.selection_deferred(v6));
}

#[test]
fn replacement_channel_drops_old_frozen_source_and_count_state() {
    let mut manager = manager_with_dormant_waiter();
    let observer = peer_v4(OBSERVER);
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let mut old = connect(&mut manager, OBSERVER, 1, false, false);
    old.try_recv().map(delivered).unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    inject_aggregate(&mut manager, prefix, 17, false);
    old.try_recv().map(delivered).unwrap();
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    inject_host(&mut manager, host);
    old.try_recv().map(delivered).unwrap();
    assert_eq!(manager.actual_unicast_advertised_count(observer), 2);
    manager.handle_update(RibUpdate::PeerDown {
        peer: observer,
        session_id: u64::from(OBSERVER.octets()[3]),
    });
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert!(!manager.adj_ribs_out.contains_key(&observer));
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: observer,
        session_id: 182,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![],
        peer_enhanced_refresh: false,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, mut fresh) = mpsc::channel(8);
    manager.handle_update(super::lifecycle::test_peer_up(observer, 182, tx));
    let data = fresh.try_recv().map(delivered).unwrap();
    assert_eq!(
        data.announce
            .iter()
            .map(|route| route.prefix)
            .collect::<Vec<_>>(),
        vec![Prefix::V4(host)]
    );
    assert_eq!(data.end_of_rib, [] as [(Afi, Safi); 0]);
    assert_eq!(manager.actual_unicast_advertised_count(observer), 1);
    assert!(
        manager.adj_ribs_out[&observer]
            .local_export_source(&Prefix::V4(prefix), 0)
            .is_none()
    );
    assert_eq!(
        manager.live_sessions[&observer]
            .last()
            .unwrap()
            .selection_partial_pending,
        [false; 4]
    );
    manager.handle_update(RibUpdate::PeerDown {
        peer: observer,
        session_id: u64::from(OBSERVER.octets()[3]),
    });
    assert_eq!(manager.outbound_session_ids[&observer], 182);
    assert_eq!(manager.actual_unicast_advertised_count(observer), 1);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one mixed-family transcript follows actual pre-hold VPN admission through a failed RTBH send, partial recovery and release"
)]
fn held_group_vpn_inventory_does_not_block_unicast_rtbh_recovery() {
    let vpn_family = (Afi::Ipv4, Safi::MplsVpn);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY, vpn_family],
            }],
        });
    let mut source_rx = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (tx, mut rx) = mpsc::channel(1);
    let mut up = super::lifecycle::test_peer_up(observer, 82, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, vpn_family];
    }
    manager.handle_update(up);
    rx.try_recv().map(delivered).unwrap();
    let old_vpn = make_vpn_rib_route(SOURCE, 31, 100, 100);
    let key = old_vpn.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![old_vpn.clone()],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let old = rx.try_recv().map(delivered).unwrap();
    assert_eq!(old.vpn_announce.len(), 1);
    assert_eq!(old.vpn_announce[0].key(), key);
    while source_rx.try_recv().map(delivered).is_ok() {}
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(WAITER),
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY, vpn_family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, _waiter) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(peer_v4(WAITER), 83, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, vpn_family];
    }
    manager.handle_update(up);
    assert!(manager.selection_deferred(vpn_family));
    assert!(manager.grouped_member_of(observer).is_some());
    let first = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_host(&mut manager, first);
    inject_host(&mut manager, second);
    assert!(manager.dirty_peers.contains(&observer));
    let first_update = rx.try_recv().map(delivered).unwrap();
    assert_eq!(first_update.announce[0].prefix, Prefix::V4(first));
    assert!(first_update.vpn_announce.is_empty() && first_update.vpn_withdraw.is_empty());
    manager.distribute_resync_request();
    let updates: Vec<_> = std::iter::from_fn(|| rx.try_recv().map(delivered).ok()).collect();
    assert!(
        updates
            .iter()
            .flat_map(|update| update.announce.iter())
            .any(|route| route.prefix == Prefix::V4(second)),
        "held VPN must not block the missed RTBH"
    );
    assert!(
        updates
            .iter()
            .all(|update| update.vpn_announce.is_empty() && update.vpn_withdraw.is_empty())
    );
    assert_eq!(
        manager.initial_group_admitted_counts(observer).unwrap()[2],
        1
    );
    assert!(manager.dirty_peers.contains(&observer));
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![],
        withdrawn: vec![key.clone()],
    });
    drain_route_chunks(&mut manager);
    let updates: Vec<_> = std::iter::from_fn(|| rx.try_recv().map(delivered).ok()).collect();
    assert!(
        updates
            .iter()
            .all(|update| update.vpn_announce.is_empty() && update.vpn_withdraw.is_empty())
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    while rx.try_recv().map(delivered).is_ok() {}
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: vpn_family.0,
        safi: vpn_family.1,
    });
    let updates: Vec<_> = std::iter::from_fn(|| rx.try_recv().map(delivered).ok()).collect();
    assert_eq!(
        updates
            .iter()
            .flat_map(|update| update.vpn_withdraw.iter())
            .filter(|withdraw| **withdraw == key)
            .count(),
        1
    );
    while rx.try_recv().map(delivered).is_ok() {}
    manager.distribute_resync_request();
    while rx.try_recv().map(delivered).is_ok() {}
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert_eq!(manager.actual_unicast_advertised_count(observer), 2);
}

#[test]
fn held_add_path_prefix_keeps_capacity_until_its_last_actual_path_leaves() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (tx, mut rx) = mpsc::channel(1);
    let mut registration = super::lifecycle::test_peer_up(observer, 82, tx);
    if let RibUpdate::PeerUp {
        per_client_best,
        add_path_send_families,
        ..
    } = &mut registration
    {
        *per_client_best = true;
        *add_path_send_families = add_path_limits([FAMILY], 2);
    }
    manager.handle_update(registration);
    rx.try_recv().map(delivered).unwrap();
    super::outbound_prefix_limits::prepare(
        &mut manager,
        1,
        super::outbound_prefix_limits::limit_config(&[(observer, Some(1), None)], &[]),
    )
    .unwrap();
    super::outbound_prefix_limits::apply(&mut manager, 1, true).unwrap();
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut wire = std::collections::HashMap::new();
    inject_aggregate(&mut manager, prefix, 17, false);
    apply_wire(&mut rx, &mut wire);
    inject_aggregate(&mut manager, prefix, 23, false);
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 2);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    apply_wire(&mut rx, &mut wire);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: Prefix::V4(prefix),
        path_id: 17,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    result.try_recv().unwrap().unwrap();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(
        wire.len(),
        1,
        "only the removed original source's actual path leaves"
    );
    assert_eq!(manager.actual_unicast_advertised_count(observer), 1);
    let rows = manager.outbound_prefix_limit_rows(observer);
    let usage = rows
        .iter()
        .find(|row| row.family == "ipv4_unicast")
        .unwrap();
    assert_eq!(
        (usage.usage, usage.headroom),
        (1, Some(0)),
        "one actual path still consumes its prefix slot"
    );
    inject_host(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 100), 32),
    );
    apply_wire(&mut rx, &mut wire);
    assert_eq!(
        wire.len(),
        1,
        "another prefix cannot take a still-advertised Add-Path slot"
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    apply_wire(&mut rx, &mut wire);
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert_eq!(wire.len(), 1);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one dual-stack transcript verifies the released family's omitted data and one terminal while another family remains held"
)]
fn partial_family_release_wakes_omitted_data_before_its_initial_eor() {
    let v6 = (Afi::Ipv6, Safi::Unicast);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY, v6],
            }],
        });
    let (tx, mut source_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(peer_v4(SOURCE), 81, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, v6];
    }
    manager.handle_update(up);
    source_rx.try_recv().map(delivered).unwrap();
    let ordinary = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![make_route(ordinary, SOURCE)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(WAITER),
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY, v6]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, _waiter_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(peer_v4(WAITER), 83, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, v6];
    }
    manager.handle_update(up);
    let observer = peer_v4(Ipv4Addr::new(192, 0, 2, 84));
    let (tx, mut rx) = mpsc::channel(1);
    let mut up = super::lifecycle::test_peer_up(observer, 84, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, v6];
    }
    manager.handle_update(up);
    assert!(rx.try_recv().map(delivered).is_err());
    let mut wire = std::collections::HashMap::new();
    inject_host(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
    );
    inject_host(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
    );
    apply_wire(&mut rx, &mut wire);
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 2);
    assert!(manager.selection_partial_caught_up(observer));
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    let mut updates = apply_wire(&mut rx, &mut wire);
    manager.distribute_resync_request();
    updates.extend(apply_wire(&mut rx, &mut wire));
    assert!(
        wire.contains_key(&(Prefix::V4(ordinary), 0)),
        "releasing IPv4 wakes its omitted data while IPv6 remains held"
    );
    assert_eq!(
        updates
            .iter()
            .flat_map(|update| &update.end_of_rib)
            .filter(|family| **family == FAMILY)
            .count(),
        1
    );
    assert_eq!(
        updates
            .iter()
            .flat_map(|update| &update.end_of_rib)
            .filter(|family| **family == v6)
            .count(),
        0
    );
    let ordinary_admission = updates
        .iter()
        .position(|update| {
            update
                .announce
                .iter()
                .any(|row| row.prefix == Prefix::V4(ordinary))
        })
        .unwrap();
    let ipv4_marker = updates
        .iter()
        .position(|update| update.end_of_rib.contains(&FAMILY))
        .unwrap();
    assert!(ordinary_admission <= ipv4_marker);
    assert!(manager.selection_deferred(v6));
    assert!(manager.dirty_peers.contains(&observer));
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: v6.0,
        safi: v6.1,
    });
    let mut updates = apply_wire(&mut rx, &mut wire);
    // Dirty recovery can admit its table on the first post-seal tick.
    // Once that table is admitted, a full channel can defer only the marker.
    manager.resync_dirty_peers_bounded();
    updates.extend(apply_wire(&mut rx, &mut wire));
    assert!(
        updates
            .iter()
            .filter(|update| !update.announce.is_empty())
            .count()
            <= 1
    );
    manager.resync_dirty_peers_bounded();
    let retried = apply_wire(&mut rx, &mut wire);
    assert!(retried.iter().all(|update| update.announce.is_empty()));
    updates.extend(retried);
    assert_eq!(
        updates
            .iter()
            .flat_map(|update| &update.end_of_rib)
            .filter(|family| **family == v6)
            .count(),
        1
    );
    assert_eq!(
        updates
            .iter()
            .flat_map(|update| &update.end_of_rib)
            .filter(|family| **family == FAMILY)
            .count(),
        0
    );
    let ipv6_marker = updates
        .iter()
        .position(|update| update.end_of_rib.contains(&v6))
        .unwrap();
    assert!(
        updates[ipv6_marker + 1..]
            .iter()
            .all(|update| update.announce.is_empty())
    );
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert_eq!(wire.len(), 3);
}

#[test]
fn refused_partial_admission_proof_keeps_actual_inventory_and_counts_until_release() {
    for received_length in [24, 32] {
        check_refused_host_inventory(received_length);
    }
}

fn check_refused_host_inventory(received_length: u8) {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let mut rx = connect(&mut manager, OBSERVER, 1, false, false);
    rx.try_recv().map(delivered).unwrap();
    let ordinary = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), received_length);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![make_route(ordinary, SOURCE)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let first = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_host(&mut manager, first);
    inject_host(&mut manager, second);
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 2);
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.distribute_scoped_resync([observer], HashMap::new(), false);
    assert!(
        manager.pending_group_admitted.get(&observer).is_none(),
        "the actual proof reservation was refused"
    );
    assert!(manager.group_recovery_fallback(observer).is_some());
    apply_wire(&mut rx, &mut wire);
    // A received host makes a missing local key ambiguous. A received
    // aggregate occupies no host key, so the second host can be counted now.
    let proven = received_length != 32;
    let expected = 2 + usize::from(proven);
    assert_eq!(wire.len(), expected);
    assert_eq!(manager.actual_unicast_advertised_count(observer), expected);
    assert_eq!(
        manager.neighbor_rib_snapshot(observer).advertised_count,
        expected
    );
    assert_cached_actual_surfaces(&mut manager, observer, u32::try_from(expected).unwrap());
    assert!(manager.dirty_peers.contains(&observer));
    assert!(wire.contains_key(&(Prefix::V4(ordinary), 0)));
    assert_eq!(wire.contains_key(&(Prefix::V4(second), 0)), proven);
    if proven {
        // The same source and output key can change attributes behind a
        // full writer. Presence proves a count-neutral replacement, not
        // that the peer already has its new body.
        let permit = manager.outbound_peers[&observer]
            .clone()
            .try_reserve_owned()
            .unwrap();
        inject_aggregate(&mut manager, first, 0, true);
        assert!(apply_wire(&mut rx, &mut wire).is_empty());
        let residue_before =
            gauge_metric_value(&manager.metrics, "bgp_update_group_residue_entries", &[]);
        drop(permit);
        manager.distribute_resync_request();
        apply_wire(&mut rx, &mut wire);
        let residue_after =
            gauge_metric_value(&manager.metrics, "bgp_update_group_residue_entries", &[]);
        assert!(
            (residue_before - residue_after - 1.0).abs() < f64::EPSILON,
            "admitting the changed body retires exactly its replay candidate"
        );
        assert!(
            wire[&(Prefix::V4(first), 0)]
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
        );
        assert_eq!(
            manager.actual_unicast_advertised_count(observer),
            wire.len()
        );
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    apply_wire(&mut rx, &mut wire);
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 3);
    assert_eq!(manager.actual_unicast_advertised_count(observer), 3);
    assert_cached_actual_surfaces(&mut manager, observer, 3);
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
}

/// Even when the proof survives the retry, the changed body must retire
/// its candidate at admission, not when the selection hold ends.
#[test]
fn proved_held_receiver_keeps_no_replay_candidate_or_residue() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let mut rx = connect(&mut manager, OBSERVER, 1, false, false);
    rx.try_recv().map(delivered).unwrap();
    let ordinary = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![make_route(ordinary, SOURCE)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let first = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    let second = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_host(&mut manager, first);
    inject_host(&mut manager, second);
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 2);
    // This held receiver's proof is admitted, not refused.
    manager.distribute_scoped_resync([observer], HashMap::new(), false);
    apply_wire(&mut rx, &mut wire);
    assert!(manager.selection_resync_held(observer));
    assert!(!manager.held_admission_proof_refused(observer));
    assert!(manager.initial_group_admitted(observer).is_some());
    let residue_before =
        gauge_metric_value(&manager.metrics, "bgp_update_group_residue_entries", &[]);
    // Block the writer and replace the proven key's body in place.
    let permit = manager.outbound_peers[&observer]
        .clone()
        .try_reserve_owned()
        .unwrap();
    inject_aggregate(&mut manager, first, 0, true);
    assert!(apply_wire(&mut rx, &mut wire).is_empty());
    drop(permit);
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    assert!(
        !manager.pending_extra_withdraws.contains_key(&observer),
        "a proved held receiver must not carry a phantom replay candidate"
    );
    assert_eq!(
        gauge_metric_value(&manager.metrics, "bgp_update_group_residue_entries", &[],),
        residue_before,
        "a proved held receiver must not inflate the residue gauge"
    );
    assert!(
        wire[&(Prefix::V4(first), 0)]
            .communities()
            .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE),
        "the changed body still reaches the proved writer"
    );
}

fn assert_cached_actual_surfaces(manager: &mut RibManager, peer: PeerId, expected: u32) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBmpPeerStats { reply });
    let stats = result.try_recv().unwrap();
    assert_eq!(
        stats.adj_rib_out_post[&peer]
            .iter()
            .find(|(family, _)| *family == FAMILY)
            .unwrap()
            .1,
        u64::from(expected)
    );
    for metric in ["bgp_rib_adj_out_prefixes", "bgp_outbound_prefix_usage"] {
        let actual = gauge_metric_value(
            &manager.metrics,
            metric,
            &[("peer", peer.label().as_str()), ("family", "ipv4_unicast")],
        );
        assert!(
            (actual - f64::from(expected)).abs() < f64::EPSILON,
            "{metric}: {actual} instead of {expected}"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one VPN-only frozen handoff follows a real writer miss through private ownership, proof refusal and exact release recovery"
)]
fn private_vpn_only_handoff_refuses_unproved_unicast_admission() {
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![vpn],
            }],
        });
    let register = |manager: &mut RibManager, address: Ipv4Addr, capacity| {
        let (tx, rx) = mpsc::channel(capacity);
        let mut up =
            super::lifecycle::test_peer_up(peer_v4(address), u64::from(address.octets()[3]), tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vec![FAMILY, vpn];
        }
        manager.handle_update(up);
        rx
    };
    let _source = register(&mut manager, SOURCE, 64);
    let observer = peer_v4(OBSERVER);
    let mut rx = register(&mut manager, OBSERVER, 1);
    rx.try_recv().map(delivered).unwrap();
    let route = make_vpn_rib_route(SOURCE, 31, 100, 100);
    let vpn_key = route.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![route],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    assert_eq!(rx.try_recv().map(delivered).unwrap().vpn_announce.len(), 1);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(WAITER),
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([vpn]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let _waiter = register(&mut manager, WAITER, 64);
    assert!(manager.selection_deferred(vpn));
    assert!(!manager.selection_deferred(FAMILY));
    // A real empty IPv4 refresh occupies the writer without adding a prefix.
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        peer: observer,
        session_id: 82,
        afi: FAMILY.0,
        safi: FAMILY.1,
        queued: Arc::default(),
    });
    assert_eq!(manager.outbound_peers[&observer].capacity(), 0);
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    inject_host(&mut manager, host);
    assert!(manager.dirty_peers.contains(&observer));
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: observer,
        export_policy: Some(private_policy(None)),
        reply,
    });
    result.try_recv().unwrap().unwrap();
    assert!(manager.grouped_member_of(observer).is_none());
    assert_eq!(manager.adj_ribs_out[&observer].len(), 0);
    assert_eq!(manager.adj_ribs_out[&observer].vpn_len(), 0);
    assert_eq!(
        manager.initial_group_admitted_counts(observer).unwrap()[..4],
        [0, 0, 1, 0]
    );
    let marker = rx.try_recv().map(delivered).unwrap();
    assert_eq!(marker.end_of_rib, vec![FAMILY]);
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.distribute_scoped_resync([observer], HashMap::new(), false);
    assert!(manager.pending_group_admitted.get(&observer).is_none());
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(
        wire.len(),
        0,
        "a private VPN-only keys handoff must reserve before admitting new unicast"
    );
    assert_eq!(manager.actual_unicast_advertised_count(observer), 0);
    let (reply, mut page) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryVpnRoutesPage {
        scope: crate::update::RouteQueryScope::Advertised { peer: observer },
        filter: None,
        after: None,
        expected_version: None,
        page_size: 16,
        reply,
    });
    assert!(matches!(
        page.try_recv().unwrap(),
        Err(crate::update::RoutePageError::ResyncInProgress)
    ));
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: vpn.0,
        safi: vpn.1,
    });
    let mut updates = apply_wire(&mut rx, &mut wire);
    manager.distribute_resync_request();
    updates.extend(apply_wire(&mut rx, &mut wire));
    assert_eq!(wire.len(), 1);
    assert!(updates.iter().all(|update| update.vpn_withdraw.is_empty()));
    assert!(manager.adj_ribs_out[&observer].get_vpn(&vpn_key).is_some());
    assert_eq!(manager.actual_unicast_advertised_count(observer), 1);
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one mixed UC/VPN private handoff verifies actual OLD withdrawals after proof refusal, held source removal and release"
)]
fn refused_private_handoff_withdraws_removed_old_unicast_and_vpn_at_release() {
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY, vpn],
            }],
        });
    let register = |manager: &mut RibManager, address: Ipv4Addr, capacity| {
        let (tx, rx) = mpsc::channel(capacity);
        let mut up =
            super::lifecycle::test_peer_up(peer_v4(address), u64::from(address.octets()[3]), tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vec![FAMILY, vpn];
        }
        manager.handle_update(up);
        rx
    };
    let _source = register(&mut manager, SOURCE, 64);
    let observer = peer_v4(OBSERVER);
    let mut rx = register(&mut manager, OBSERVER, 1);
    rx.try_recv().map(delivered).unwrap();
    let old = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut wire = std::collections::HashMap::new();
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![make_route(old, SOURCE)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    apply_wire(&mut rx, &mut wire);
    let route = make_vpn_rib_route(SOURCE, 31, 100, 100);
    let old_vpn = route.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![route],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    assert_eq!(
        rx.try_recv().map(delivered).unwrap().vpn_announce[0].key(),
        old_vpn
    );
    let mut vpn_wire = HashSet::from([old_vpn.clone()]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(WAITER),
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY, vpn]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let _waiter = register(&mut manager, WAITER, 64);
    let hosts = [1, 2, 3].map(|n| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, n), 32));
    for host in hosts {
        inject_host(&mut manager, host);
    }
    assert!(manager.dirty_peers.contains(&observer));
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: observer,
        export_policy: Some(private_policy(None)),
        reply,
    });
    result.try_recv().unwrap().unwrap();
    assert!(manager.grouped_member_of(observer).is_none());
    assert_eq!(manager.adj_ribs_out[&observer].len(), 0);
    assert_eq!(manager.adj_ribs_out[&observer].vpn_len(), 0);
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 2);
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.distribute_scoped_resync([observer], HashMap::new(), false);
    assert!(
        manager.pending_group_admitted.get(&observer).is_none(),
        "proof reservation must really refuse"
    );
    apply_wire(&mut rx, &mut wire);
    assert_eq!(
        wire.len(),
        4,
        "three proven hosts beside the frozen aggregate"
    );
    assert_eq!(
        manager.actual_unicast_advertised_count(observer),
        wire.len()
    );
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(old), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![],
        withdrawn: vec![old_vpn.clone()],
    });
    drain_route_chunks(&mut manager);
    let held = apply_wire(&mut rx, &mut wire);
    assert!(held.iter().all(|update| update.vpn_withdraw.is_empty()));
    assert!(wire.contains_key(&(Prefix::V4(old), 0)));
    for family in [FAMILY, vpn] {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: 83,
            afi: family.0,
            safi: family.1,
        });
        for update in apply_wire(&mut rx, &mut wire) {
            assert_eq!(update.end_of_rib, [] as [(Afi, Safi); 0]);
            for key in update.vpn_withdraw {
                assert!(vpn_wire.remove(&key), "no unknown VPN withdrawals");
            }
            for route in update.vpn_announce.iter() {
                vpn_wire.insert(route.key());
            }
        }
    }
    manager.distribute_resync_request();
    for update in apply_wire(&mut rx, &mut wire) {
        assert_eq!(update.end_of_rib, [] as [(Afi, Safi); 0]);
        for key in update.vpn_withdraw {
            assert!(vpn_wire.remove(&key), "no unknown VPN withdrawals");
        }
        for route in update.vpn_announce.iter() {
            vpn_wire.insert(route.key());
        }
    }
    assert!(
        !wire.contains_key(&(Prefix::V4(old), 0)),
        "removed frozen OLD unicast must not survive proof refusal and release"
    );
    assert_eq!(
        vpn_wire.len(),
        0,
        "removed frozen OLD VPN must not survive proof refusal and release"
    );
    assert_eq!(wire.len(), 3);
    for host in hosts {
        assert!(wire.contains_key(&(Prefix::V4(host), 0)));
    }
    assert_eq!(manager.actual_unicast_advertised_count(observer), 3);
    assert_cached_actual_surfaces(&mut manager, observer, 3);
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert!(!manager.pending_extra_withdraws.contains_key(&observer));
}

#[derive(Clone, Copy)]
enum RefusedRtbhRemoval {
    Delete,
    Expire,
    Demote,
    PolicyDeny,
    PolicyRollback,
}

#[expect(
    clippy::too_many_lines,
    reason = "one dual-stack failure transcript verifies local removal, actual wire, refusal duties, counts and release"
)]
async fn assert_removed_rtbh_after_proof_refusal(
    ipv6: bool,
    removal: RefusedRtbhRemoval,
    writer_full: bool,
) {
    let family = (if ipv6 { Afi::Ipv6 } else { Afi::Ipv4 }, Safi::Unicast);
    let prefix = |last: u16, host: bool| {
        if ipv6 {
            Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, last, 0, 0, 0, 0, 1),
                if host { 128 } else { 64 },
            ))
        } else {
            Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::new(198, 51, u8::try_from(last).unwrap(), 1),
                if host { 32 } else { 24 },
            ))
        }
    };
    let ordinary = prefix(1, false);
    let first = prefix(2, !matches!(removal, RefusedRtbhRemoval::Demote));
    let second = prefix(3, true);
    let route = |prefix| {
        let mut route = match prefix {
            Prefix::V4(prefix) => make_route(prefix, SOURCE),
            Prefix::V6(prefix) => make_v6_route(prefix, "2001:db8::81".parse().unwrap()),
        };
        set_peer(&mut route, peer_v4(SOURCE));
        route
    };
    let local = |prefix, tagged| {
        let mut route = route(prefix);
        set_peer(&mut route, LOCAL_PEER);
        route.origin_type = crate::route::RouteOrigin::Local;
        route.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::Communities(if tagged {
                vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]
            } else {
                vec![]
            }),
        ]);
        route
    };
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![family],
            }],
        });
    let connect = |manager: &mut RibManager, address: Ipv4Addr, capacity, waiter| {
        let peer = peer_v4(address);
        let session_id = u64::from(address.octets()[3]);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: if waiter { preserved([family]) } else { vec![] },
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (tx, rx) = mpsc::channel(capacity);
        let mut up = super::lifecycle::test_peer_up(peer, session_id, tx);
        if let RibUpdate::PeerUp {
            sendable_families,
            is_ebgp,
            ..
        } = &mut up
        {
            *sendable_families = vec![family];
            *is_ebgp = true;
        }
        manager.handle_update(up);
        rx
    };
    let _source = connect(&mut manager, SOURCE, 64, false);
    let observer = peer_v4(OBSERVER);
    let mut rx = connect(&mut manager, OBSERVER, 1, false);
    rx.try_recv().map(delivered).unwrap();
    let limits = if ipv6 {
        (None, Some(3))
    } else {
        (Some(3), None)
    };
    super::outbound_prefix_limits::prepare(
        &mut manager,
        1,
        super::outbound_prefix_limits::limit_config(&[(observer, limits.0, limits.1)], &[]),
    )
    .unwrap();
    super::outbound_prefix_limits::apply(&mut manager, 1, true).unwrap();
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![route(ordinary)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    let _waiter = connect(&mut manager, WAITER, 64, true);
    let generation = if matches!(removal, RefusedRtbhRemoval::Expire) {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectLeasedRoute {
            route: local(first, false),
            owner: "refusal-expiry".to_string(),
            lease_seconds: 5,
            reply,
        });
        Some(result.try_recv().unwrap().unwrap().1)
    } else {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute {
            route: local(first, matches!(removal, RefusedRtbhRemoval::Demote)),
            reply,
        });
        result.try_recv().unwrap().unwrap();
        None
    };
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute {
        route: local(second, false),
        reply,
    });
    result.try_recv().unwrap().unwrap();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 2);
    assert!(wire.contains_key(&(first, 0)));
    assert!(!wire.contains_key(&(second, 0)));
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.distribute_scoped_resync([observer], HashMap::new(), false);
    assert!(manager.pending_group_admitted.get(&observer).is_none());
    assert!(manager.group_recovery_fallback(observer).is_some());
    apply_wire(&mut rx, &mut wire);
    assert!(wire.contains_key(&(second, 0)));
    assert_eq!(manager.actual_unicast_advertised_count(observer), 3);
    let occupied = writer_full.then(|| {
        manager.outbound_peers[&observer]
            .clone()
            .try_reserve_owned()
            .unwrap()
    });
    match removal {
        RefusedRtbhRemoval::Delete => {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::WithdrawInjected {
                prefix: first,
                path_id: 0,
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
                reply,
            });
            assert!(result.try_recv().unwrap().unwrap().removed);
        }
        RefusedRtbhRemoval::Expire => {
            tokio::time::advance(Duration::from_secs(6)).await;
            let (leases, _) = manager.injection_leases().take_expired();
            assert_eq!(leases.len(), 1);
            assert_eq!(Some(leases[0].generation), generation);
            manager.handle_update(RibUpdate::ExpireInjectionLeases { leases });
        }
        RefusedRtbhRemoval::Demote => {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::InjectRoute {
                route: local(first, false),
                reply,
            });
            assert_eq!(
                result.try_recv().unwrap().unwrap(),
                crate::update::InjectOutcome::Replaced
            );
        }
        RefusedRtbhRemoval::PolicyDeny | RefusedRtbhRemoval::PolicyRollback => {
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: observer,
                export_policy: Some(deny_prefixes_chain(&[first])),
                reply,
            });
            result.try_recv().unwrap().unwrap();
        }
    }
    if let Some(occupied) = occupied {
        assert_eq!(manager.actual_unicast_advertised_count(observer), 3);
        assert!(
            manager.adj_ribs_out[&observer]
                .local_export_source(&first, 0)
                .is_some()
        );
        assert!(apply_wire(&mut rx, &mut wire).is_empty());
        drop(occupied);
        manager.distribute_resync_request();
    } else {
        // The removal's pass leaves the dirty member to the resync tick.
        drain_resync_ticks(&mut manager);
    }
    // A grouped dirty resync re-announces already-admitted exempt rows in
    // the same envelope as its withdrawals (their prior is desired, not
    // wire). Count-neutral re-announcements of retained rows are allowed;
    // the removed key and any new row are not, and no key may both be
    // announced and withdrawn.
    let retained: std::collections::HashSet<_> = wire
        .keys()
        .copied()
        .filter(|key| *key != (first, 0))
        .collect();
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(manager.selection_deferred(family));
    let only_survivor = |u: &OutboundRouteUpdate| {
        u.end_of_rib.is_empty()
            && u.announce.iter().all(|r| {
                let key = (r.prefix, r.path_id);
                retained.contains(&key)
                    && !u.unicast_withdrawals().any(|withdrawn| withdrawn == &key)
            })
    };
    assert!(
        updates.iter().all(only_survivor),
        "only retained admitted rows may be re-announced beside the withdrawal"
    );
    assert_eq!(
        updates
            .iter()
            .flat_map(crate::update::OutboundRouteUpdate::unicast_withdrawals)
            .copied()
            .collect::<Vec<_>>(),
        [(first, 0)]
    );
    assert!(
        wire.contains_key(&(ordinary, 0)),
        "received OLD remains frozen"
    );
    assert!(
        !wire.contains_key(&(first, 0)),
        "removed RTBH must withdraw despite proof refusal"
    );
    assert!(
        wire.contains_key(&(second, 0)),
        "removing a different source must not lose the admitted host"
    );
    assert_eq!(manager.actual_unicast_advertised_count(observer), 2);
    assert_eq!(manager.neighbor_rib_snapshot(observer).advertised_count, 2);
    let rows = manager.outbound_prefix_limit_rows(observer);
    let row = rows
        .iter()
        .find(|row| row.family == if ipv6 { "ipv6_unicast" } else { "ipv4_unicast" })
        .unwrap();
    assert_eq!((row.usage, row.headroom), (2, Some(1)));
    assert!(manager.dirty_peers.contains(&observer));
    assert!(manager.group_recovery_fallback(observer).is_some());
    manager.distribute_resync_request();
    assert!(
        apply_wire(&mut rx, &mut wire).is_empty(),
        "held retry must not debit or withdraw twice"
    );
    assert_eq!(manager.actual_unicast_advertised_count(observer), 2);
    if matches!(removal, RefusedRtbhRemoval::PolicyRollback) {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::RestorePacedExportPolicies {
            replacements: vec![crate::update::PeerExportPolicyReplacement {
                peer: observer,
                export_policy: None,
                original_registration: None,
            }],
            cost: None,
            reply,
        });
        assert_eq!(result.try_recv().unwrap().unwrap().applied, 1);
        drain_resync_ticks(&mut manager);
        let restored = apply_wire(&mut rx, &mut wire);
        assert!(manager.selection_deferred(family));
        assert!(restored.iter().all(|u| u.end_of_rib.is_empty()));
        assert!(wire.contains_key(&(first, 0)));
        assert_eq!(wire.len(), 3);
        assert_eq!(
            manager.actual_unicast_advertised_count(observer),
            wire.len()
        );
    }
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: family.0,
        safi: family.1,
    });
    manager.distribute_resync_request();
    while let Ok(update) = rx.try_recv().map(delivered) {
        assert_eq!(update.end_of_rib, []);
        for key in update.unicast_withdrawals().copied().collect::<Vec<_>>() {
            assert!(
                wire.remove(&key).is_some() || key == (first, 0),
                "only known obsolete RTBH may receive a conservative repeated withdrawal"
            );
        }
        for route in update.announce.iter() {
            wire.insert((route.prefix, route.path_id), route.clone());
        }
    }
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    let expected = if matches!(
        removal,
        RefusedRtbhRemoval::Demote | RefusedRtbhRemoval::PolicyRollback
    ) {
        3
    } else {
        2
    };
    assert_eq!(wire.len(), expected);
    assert!(wire.contains_key(&(ordinary, 0)) && wire.contains_key(&(second, 0)));
    assert_eq!(manager.actual_unicast_advertised_count(observer), expected);
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_deleted_ipv4_rtbh() {
    assert_removed_rtbh_after_proof_refusal(false, RefusedRtbhRemoval::Delete, false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_deleted_ipv6_rtbh() {
    assert_removed_rtbh_after_proof_refusal(true, RefusedRtbhRemoval::Delete, false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_expired_ipv4_rtbh() {
    assert_removed_rtbh_after_proof_refusal(false, RefusedRtbhRemoval::Expire, false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_expired_ipv6_rtbh() {
    assert_removed_rtbh_after_proof_refusal(true, RefusedRtbhRemoval::Expire, false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_demoted_ipv4_rtbh() {
    assert_removed_rtbh_after_proof_refusal(false, RefusedRtbhRemoval::Demote, false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_demoted_ipv6_rtbh() {
    assert_removed_rtbh_after_proof_refusal(true, RefusedRtbhRemoval::Demote, false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_policy_denied_ipv4_rtbh() {
    assert_removed_rtbh_after_proof_refusal(false, RefusedRtbhRemoval::PolicyDeny, false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_policy_denied_ipv6_rtbh() {
    assert_removed_rtbh_after_proof_refusal(true, RefusedRtbhRemoval::PolicyDeny, false).await;
}

#[tokio::test(start_paused = true)]
async fn refused_proof_still_withdraws_only_after_writer_admission() {
    assert_removed_rtbh_after_proof_refusal(false, RefusedRtbhRemoval::Delete, true).await;
}

#[tokio::test(start_paused = true)]
async fn rollback_after_proof_refusal_restores_the_denied_host_during_the_hold() {
    assert_removed_rtbh_after_proof_refusal(false, RefusedRtbhRemoval::PolicyRollback, false).await;
}

fn assert_late_waiter_advertised_truth(
    manager: &mut RibManager,
    observer: crate::PeerId,
    expected: usize,
    stage: &str,
) {
    let (reply, mut count) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount {
        peer: observer,
        reply,
    });
    let count = count.try_recv().unwrap();
    let (reply, mut neighbors) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryNeighborRibSnapshots {
        peers: vec![observer],
        comparison: None,
        include_retained: crate::RetainedRows::None,
        reply,
    });
    let neighbors = neighbors.try_recv().unwrap();
    let neighbor_count = neighbors.snapshots[0].advertised_count;
    let (reply, mut bmp) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryBmpPeerStats { reply });
    let bmp = bmp.try_recv().unwrap();
    let bmp_count: u64 = bmp.adj_rib_out_post[&observer]
        .iter()
        .filter(|(family, _)| family.1 == Safi::Unicast)
        .map(|(_, count)| count)
        .sum();
    let (reply, mut listing) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope: crate::update::RouteQueryScope::Advertised { peer: observer },
        filter: None,
        after: None,
        expected_version: None,
        page_size: 16,
        reply,
    });
    let listing = listing.try_recv().unwrap();
    eprintln!(
        "{stage}: wire={expected} advertised={count} neighbor={neighbor_count} bmp={bmp_count} listing={listing:?}"
    );
    assert_eq!(
        (count, neighbor_count, bmp_count),
        (expected, expected, u64::try_from(expected).unwrap()),
        "{stage}: public advertised counts must describe actual writer admission"
    );
    match listing {
        Ok(page) => {
            assert_eq!(
                page.total,
                u64::try_from(expected).unwrap(),
                "{stage}: successful listing total"
            );
            assert_eq!(
                page.routes.len(),
                expected,
                "{stage}: successful listing bodies"
            );
        }
        Err(crate::update::RoutePageError::ResyncInProgress) => {}
        Err(error) => panic!("{stage}: unexpected advertised listing error: {error:?}"),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one production-driven late-waiter transcript checks wire admission and public counts through the hold"
)]
fn assert_late_waiter_private_counts(ipv6: bool, refuse_capture: bool, fresh_channel: bool) {
    let family = (if ipv6 { Afi::Ipv6 } else { Afi::Ipv4 }, Safi::Unicast);
    let mut manager =
        manager_with_dormant_waiter().with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![family],
            }],
        });
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (tx, mut rx) = mpsc::channel(64);
    let registration = |outbound_tx| {
        let mut up = super::lifecycle::test_peer_up(observer, 82, outbound_tx);
        if let RibUpdate::PeerUp {
            sendable_families,
            per_client_best,
            add_path_send_families,
            ..
        } = &mut up
        {
            *sendable_families = vec![family];
            *per_client_best = true;
            *add_path_send_families = add_path_limits([family], 2);
        }
        up
    };
    manager.handle_update(registration(tx.clone()));
    let initial = rx.try_recv().map(delivered).unwrap();
    assert_eq!(initial.end_of_rib, [family]);
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    let ordinary = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let mut wire = std::collections::HashMap::new();
    let route_in_family = |mut route: Route| {
        if ipv6 {
            route.prefix = Prefix::V6(if route.prefix == Prefix::V4(host) {
                Ipv6Prefix::new("2001:db8:1::1".parse().unwrap(), 128)
            } else {
                Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 64)
            });
            route.next_hop = "2001:db8::81".parse().unwrap();
        }
        route
    };
    let mut local = route_in_family(make_route_with_lp(host, SOURCE, 50));
    set_peer(&mut local, LOCAL_PEER);
    local.origin_type = crate::route::RouteOrigin::Local;
    local.path_id = 17;
    let local_prefix = local.prefix;
    let (reply, mut injected) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute {
        route: local,
        reply,
    });
    injected.try_recv().unwrap().unwrap();
    apply_wire(&mut rx, &mut wire);
    let mut sibling = route_in_family(make_route_with_lp(host, SOURCE, 10));
    sibling.path_id = 11;
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![sibling, route_in_family(make_route(ordinary, SOURCE))],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 3);
    assert_late_waiter_advertised_truth(&mut manager, observer, wire.len(), "before hold");
    let before = wire.clone();
    if refuse_capture {
        assert!(
            ipv6,
            "the source has no IPv6 export and consumes no capture allocation"
        );
        manager
            .pending_group_admitted
            .fail_next_allocation_for_test();
    }
    let waiter = peer_v4(WAITER);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (waiter_tx, _waiter_rx) = mpsc::channel(64);
    let mut waiter_up = super::lifecycle::test_peer_up(waiter, 83, waiter_tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut waiter_up
    {
        *sendable_families = vec![family];
    }
    manager.handle_update(waiter_up);
    if refuse_capture {
        assert!(manager.pending_group_admitted.get(&observer).is_none());
        assert!(manager.group_recovery_fallback(observer).is_some());
    }
    assert!(manager.selection_deferred(family));
    assert_eq!(manager.outbound_session_ids[&observer], 82);
    assert!(manager.outbound_peers[&observer].same_channel(&tx));
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(updates.iter().all(|update| update.end_of_rib.is_empty()));
    assert_eq!(wire.keys().collect::<HashSet<_>>(), before.keys().collect());
    assert_late_waiter_advertised_truth(&mut manager, observer, wire.len(), "after hold arms");
    if fresh_channel {
        let (fresh_tx, mut fresh_rx) = mpsc::channel(64);
        manager.handle_update(registration(fresh_tx));
        let mut fresh_wire = std::collections::HashMap::new();
        let updates = apply_wire(&mut fresh_rx, &mut fresh_wire);
        assert!(
            updates
                .iter()
                .all(|update| update.unicast_withdrawals().next().is_none()
                    && update.end_of_rib.is_empty())
        );
        assert_eq!(fresh_wire.len(), 1);
        assert_late_waiter_advertised_truth(&mut manager, observer, 1, "fresh channel while held");
        assert!(rx.try_recv().map(delivered).is_err());
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: 83,
            afi: family.0,
            safi: family.1,
        });
        drain_resync_ticks(&mut manager);
        let updates = apply_wire(&mut fresh_rx, &mut fresh_wire);
        assert_eq!(
            updates
                .iter()
                .flat_map(|update| &update.end_of_rib)
                .filter(|marker| **marker == family)
                .count(),
            1
        );
        assert_eq!(fresh_wire.len(), 3);
        assert_late_waiter_advertised_truth(
            &mut manager,
            observer,
            3,
            "fresh channel after release",
        );
        assert!(!manager.pending_group_admitted.contains_record(observer));
        return;
    }
    if refuse_capture {
        let mut ban = route_in_family(make_route_with_lp(host, SOURCE, 50));
        ban.prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:3::1".parse().unwrap(), 128));
        ban.path_id = 29;
        set_peer(&mut ban, LOCAL_PEER);
        ban.origin_type = crate::route::RouteOrigin::Local;
        let ban_prefix = ban.prefix;
        let (reply, mut injected) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute { route: ban, reply });
        injected.try_recv().unwrap().unwrap();
        let updates = apply_wire(&mut rx, &mut wire);
        assert!(
            updates
                .iter()
                .all(|update| update.unicast_withdrawals().next().is_none()
                    && update.end_of_rib.is_empty())
        );
        assert_eq!(
            wire.len(),
            4,
            "complete actual bodies permit RTBH without a key ledger"
        );
        assert_late_waiter_advertised_truth(
            &mut manager,
            observer,
            4,
            "retained body after RTBH add",
        );
        let (reply, mut removed) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: ban_prefix,
            path_id: 29,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        removed.try_recv().unwrap().unwrap();
        let updates = apply_wire(&mut rx, &mut wire);
        assert!(
            updates
                .iter()
                .all(|update| update.announce.is_empty() && update.end_of_rib.is_empty())
        );
        assert_eq!(wire.len(), 3);
        assert_late_waiter_advertised_truth(
            &mut manager,
            observer,
            3,
            "retained body after RTBH delete",
        );
    }
    if !refuse_capture {
        let (reply, mut removed) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: local_prefix,
            path_id: 17,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        removed.try_recv().unwrap().unwrap();
        let updates = apply_wire(&mut rx, &mut wire);
        assert!(
            updates
                .iter()
                .all(|update| update.announce.is_empty() && update.end_of_rib.is_empty())
        );
        assert_eq!(wire.len(), 2);
        assert_late_waiter_advertised_truth(
            &mut manager,
            observer,
            wire.len(),
            "after RTBH delete",
        );
    }
    let removed_prefix = route_in_family(make_route(ordinary, SOURCE)).prefix;
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![],
        withdrawn: vec![(removed_prefix, 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(updates.iter().all(|update| update.announce.is_empty()
        && update.unicast_withdrawals().next().is_none()
        && update.end_of_rib.is_empty()));
    assert_late_waiter_advertised_truth(
        &mut manager,
        observer,
        wire.len(),
        "after frozen source withdrawal",
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: family.0,
        safi: family.1,
    });
    apply_wire(&mut rx, &mut wire);
    manager.distribute_resync_request();
    drain_resync_ticks(&mut manager);
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), if refuse_capture { 2 } else { 1 });
    assert!(!wire.keys().any(|key| key.0 == removed_prefix));
    assert_late_waiter_advertised_truth(&mut manager, observer, wire.len(), "after release");
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_group_admitted.contains_record(observer));
    assert!(!manager.pending_extra_withdraws.contains_key(&observer));
}

#[test]
fn late_waiter_private_keeps_actual_advertised_counts() {
    assert_late_waiter_private_counts(false, false, false);
}

#[test]
fn late_waiter_private_ipv6_keeps_actual_advertised_counts() {
    assert_late_waiter_private_counts(true, false, false);
}

#[test]
fn late_waiter_private_refused_capture_keeps_actual_advertised_counts() {
    assert_late_waiter_private_counts(true, true, false);
}

#[test]
fn late_waiter_private_fresh_channel_does_not_inherit_actual_admission() {
    assert_late_waiter_private_counts(true, true, true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    reason = "the real private capture is paused at two checkpoints to prove readiness service and fence queued queries and mutations"
)]
async fn late_waiter_private_capture_services_readiness_before_completion() {
    let family = (Afi::Ipv6, Safi::Unicast);
    let (tx, rx) = mpsc::channel(8);
    let (query_tx, query_rx) = mpsc::channel(8);
    let (readiness_tx, readiness_rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_readiness_queries(readiness_rx)
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![family],
            }],
        });
    let _source_rx = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (outbound_tx, mut outbound_rx) = mpsc::channel(1024);
    let mut up = super::lifecycle::test_peer_up(observer, 82, outbound_tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        per_client_best,
        ..
    } = &mut up
    {
        *sendable_families = vec![family];
        *per_client_best = true;
    }
    manager.handle_update(up);
    outbound_rx.try_recv().map(delivered).unwrap();
    let received = (0_u128..128)
        .map(|index| {
            let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24), SOURCE);
            route.prefix = Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::from(0x2001_0db8_0000_0000_0000_0000_0000_0000 + index),
                128,
            ));
            route.next_hop = "2001:db8::81".parse().unwrap();
            route
        })
        .collect();
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: received,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut outbound_rx, &mut wire);
    assert_eq!(wire.len(), 128);
    let waiter = peer_v4(WAITER);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (waiter_tx, _waiter_rx) = mpsc::channel(1024);
    let mut waiter_up = super::lifecycle::test_peer_up(waiter, 83, waiter_tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut waiter_up
    {
        *sendable_families = vec![family];
    }
    let (entered_tx, mut entered_rx) = mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = std::sync::Mutex::new(release_rx);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    manager.replacement_readiness_test_hook = Some(Arc::new(move |stage| {
        if stage == "common_capture" {
            let call = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if call < 2 {
                entered_tx.send(call).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }));
    let capture = tokio::spawn(async move {
        let update = manager.rx.recv().await.unwrap();
        manager.handle_update(update);
        manager
    });
    tx.send(waiter_up).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap(),
        Some(0)
    );
    let (reply, mut readiness) = oneshot::channel();
    readiness_tx
        .try_send(crate::update::RibReadinessQuery::LocRibCount {
            reply,
            enqueued: std::time::Instant::now(),
        })
        .unwrap();
    let (reply, mut general) = oneshot::channel();
    query_tx
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .unwrap();
    tx.try_send(RibUpdate::PeerDown {
        peer: peer_v4(SOURCE),
        session_id: 81,
    })
    .unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), entered_rx.recv())
            .await
            .unwrap(),
        Some(1)
    );
    let interior_reply = readiness.try_recv();
    let general_held = matches!(general.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    let mutation_held = tx.capacity() == 7;
    release_tx.send(()).unwrap();
    let mut manager = capture.await.unwrap();
    manager.replacement_readiness_test_hook = None;
    assert_eq!(interior_reply, Ok(Ok(128)));
    assert!(general_held && mutation_held);
    assert_eq!(
        manager.pending_group_admitted.get(&observer).unwrap().len(),
        128
    );
    assert_eq!(wire.len(), 128);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one actual limited Add-Path transcript checks retained complete bodies, sibling capacity and the queued headroom recovery"
)]
fn late_waiter_private_refused_capture_keeps_known_capacity_and_recovers_intent() {
    let family = (Afi::Ipv6, Safi::Unicast);
    let mut manager =
        manager_with_dormant_waiter().with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![family],
            }],
        });
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (tx, mut rx) = mpsc::channel(64);
    let registration = |outbound_tx| {
        let mut up = super::lifecycle::test_peer_up(observer, 82, outbound_tx);
        if let RibUpdate::PeerUp {
            sendable_families,
            per_client_best,
            add_path_send_families,
            ..
        } = &mut up
        {
            *sendable_families = vec![family];
            *per_client_best = true;
            *add_path_send_families = add_path_limits([family], 2);
        }
        up
    };
    manager.handle_update(registration(tx.clone()));
    assert_eq!(rx.try_recv().map(delivered).unwrap().end_of_rib, [family]);
    super::outbound_prefix_limits::prepare(
        &mut manager,
        1,
        super::outbound_prefix_limits::limit_config(&[(observer, None, Some(2))], &[]),
    )
    .unwrap();
    super::outbound_prefix_limits::apply(&mut manager, 1, true).unwrap();
    let host = Ipv6Prefix::new("2001:db8:1::1".parse().unwrap(), 128);
    let ordinary = Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 64);
    let blocked = Ipv6Prefix::new("2001:db8:3::1".parse().unwrap(), 128);
    let local_route = |prefix, path_id| {
        let mut route = make_route_with_lp(
            Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
            SOURCE,
            50,
        );
        route.prefix = Prefix::V6(prefix);
        route.next_hop = "2001:db8::81".parse().unwrap();
        route.path_id = path_id;
        set_peer(&mut route, LOCAL_PEER);
        route.origin_type = crate::route::RouteOrigin::Local;
        route
    };
    let inject = |manager: &mut RibManager, route| {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute { route, reply });
        result.try_recv().unwrap().unwrap();
    };
    let capacity = |manager: &RibManager| {
        let row = manager
            .outbound_prefix_limit_rows(observer)
            .into_iter()
            .find(|row| row.family == "ipv6_unicast")
            .unwrap();
        assert_ne!(
            row.usage,
            u64::MAX,
            "complete private bodies retain known prefix usage"
        );
        (row.usage, row.headroom)
    };
    inject(&mut manager, local_route(host, 17));
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    let mut sibling = make_route_with_lp(
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
        SOURCE,
        10,
    );
    sibling.prefix = Prefix::V6(host);
    sibling.next_hop = "2001:db8::81".parse().unwrap();
    sibling.path_id = 11;
    let mut received = sibling.clone();
    received.prefix = Prefix::V6(ordinary);
    received.path_id = 0;
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![sibling, received],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 3);
    assert_eq!(capacity(&manager), (2, Some(0)));
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    let waiter = peer_v4(WAITER);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (waiter_tx, _waiter_rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(waiter, 83, waiter_tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![family];
    }
    manager.handle_update(up);
    assert!(manager.pending_group_admitted.get(&observer).is_none());
    assert!(manager.group_recovery_fallback(observer).is_some());
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(updates.iter().all(|update| update.end_of_rib.is_empty()));
    assert_eq!(wire.len(), 3);
    inject(&mut manager, local_route(blocked, 29));
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(updates.iter().all(|update| update.announce.is_empty()
        && update.unicast_withdrawals().next().is_none()
        && update.end_of_rib.is_empty()));
    assert_eq!(wire.len(), 3);
    assert_eq!(capacity(&manager), (2, Some(0)));
    let (reply, mut removed) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: Prefix::V6(host),
        path_id: 17,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    removed.try_recv().unwrap().unwrap();
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(
        updates
            .iter()
            .all(|update| update.announce.is_empty() && update.end_of_rib.is_empty())
    );
    assert_eq!(wire.len(), 2);
    assert_eq!(
        capacity(&manager),
        (2, Some(0)),
        "received sibling still owns the host prefix slot"
    );
    assert_late_waiter_advertised_truth(
        &mut manager,
        observer,
        2,
        "limited body after local sibling deletion",
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 83,
        afi: family.0,
        safi: family.1,
    });
    let mut terminals = apply_wire(&mut rx, &mut wire)
        .iter()
        .flat_map(|update| &update.end_of_rib)
        .filter(|marker| **marker == family)
        .count();
    manager.distribute_resync_request();
    terminals += apply_wire(&mut rx, &mut wire)
        .iter()
        .flat_map(|update| &update.end_of_rib)
        .filter(|marker| **marker == family)
        .count();
    // Its initial End-of-RIB went out at registration, before the hold.
    assert_eq!(terminals, 0);
    assert_eq!(wire.len(), 2);
    assert!(wire.keys().any(|key| key.0 == Prefix::V6(ordinary)));
    // ADR-0113 allows H and B to compete in batch order for the remaining
    // slot, without a preference.
    assert_ne!(
        wire.keys().any(|key| key.0 == Prefix::V6(host)),
        wire.keys().any(|key| key.0 == Prefix::V6(blocked)),
        "exactly one competing prefix fills the remaining slot"
    );
    assert_eq!(capacity(&manager), (2, Some(0)));
    assert_late_waiter_advertised_truth(
        &mut manager,
        observer,
        2,
        "limited body after selection release",
    );
    assert!(!manager.pending_group_admitted.contains_record(observer));
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![],
        withdrawn: vec![(Prefix::V6(ordinary), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(
        updates
            .iter()
            .all(|update| update.announce.is_empty() && update.end_of_rib.is_empty())
    );
    assert_eq!(wire.len(), 1);
    assert_eq!(capacity(&manager), (1, Some(1)));
    assert!(
        manager.drain_outbound_limit_recovery(),
        "last-prefix withdrawal queues existing capacity recovery"
    );
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(updates.iter().all(
        |update| update.unicast_withdrawals().next().is_none() && update.end_of_rib.is_empty()
    ));
    assert_eq!(wire.len(), 2);
    assert_eq!(
        wire.keys().map(|key| key.0).collect::<HashSet<_>>(),
        HashSet::from([Prefix::V6(host), Prefix::V6(blocked)]),
        "queued recovery fills the freed ordinary slot with remaining intent"
    );
    assert!(!wire.keys().any(|key| key.0 == Prefix::V6(ordinary)));
    assert_eq!(capacity(&manager), (2, Some(0)));
    assert_late_waiter_advertised_truth(
        &mut manager,
        observer,
        2,
        "limited body after queued intent recovery",
    );
    assert!(!manager.dirty_peers.contains(&observer));
}

/// Refused proof while a deleted RTBH path's key is re-announced for its
/// surviving sibling. A private Add-Path receiver's table still matches its
/// admitted counts after the refused retry, so it is the wire: the delete
/// withdraws only the deleted path's key, the sibling keeps its own before
/// and after release, and the prefix stays blackholed throughout. With one
/// path per prefix, the replacement updates the admitted key in place: no
/// intermediate withdrawal may remove the receiver's last blackhole.
/// `held_counts` also checks the advertised count inside the hold.
#[expect(
    clippy::too_many_lines,
    reason = "one transcript covers pre-hold admission, refused proof, the replacement and release"
)]
fn assert_refused_proof_rtbh_replacement(add_path: bool, held_counts: bool) {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (tx, mut rx) = mpsc::channel(64);
    let registration = |tx| {
        let mut up = super::lifecycle::test_peer_up(observer, 82, tx);
        if let RibUpdate::PeerUp {
            per_client_best,
            add_path_send_families,
            sendable_families,
            ..
        } = &mut up
        {
            *sendable_families = vec![FAMILY];
            if add_path {
                *per_client_best = true;
                *add_path_send_families = add_path_limits([FAMILY], 2);
            }
        }
        up
    };
    manager.handle_update(registration(tx));
    // Add-Path receivers are private; a single-best one joins a group.
    assert_eq!(manager.grouped_member_of(observer).is_some(), !add_path);
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    // A configured limit makes recovery depend on exact admission proof.
    super::outbound_prefix_limits::prepare(
        &mut manager,
        1,
        super::outbound_prefix_limits::limit_config(&[(observer, Some(3), None)], &[]),
    )
    .unwrap();
    super::outbound_prefix_limits::apply(&mut manager, 1, true).unwrap();
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    let prefix = Prefix::V4(host);
    let first = u32::from(add_path);
    // Path 17 ranks first on local preference; path 23 second.
    for (path_id, preference) in [(17, 200), (23, 100)] {
        let mut route = make_route_with_lp(host, SOURCE, preference);
        set_peer(&mut route, crate::PeerId::LOCAL);
        route.origin_type = crate::route::RouteOrigin::Local;
        route.path_id = path_id;
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute { route, reply });
        result.try_recv().unwrap().unwrap();
    }
    // A received row admitted before the hold stays frozen, which holds
    // this receiver's recovery on exact admission proof.
    let ordinary = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            SOURCE,
        )],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    apply_wire(&mut rx, &mut wire);
    assert!(wire.contains_key(&(ordinary, first)));
    assert_eq!(wire[&(prefix, first)].local_pref(), 200);
    assert_eq!(
        wire.get(&(prefix, 2)).map(Route::local_pref),
        add_path.then_some(100)
    );
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let writer = manager.outbound_peers[&observer].clone();
    // A new RTBH waits behind a full writer; explicitly require dirty
    // recovery so the retry must reserve proof.
    let pending = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32));
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    inject_host(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
    );
    manager.mark_outbound_dirty(observer);
    assert!(manager.dirty_peers.contains(&observer));
    drop(occupied);
    assert!(apply_wire(&mut rx, &mut wire).is_empty());
    let refusals = counter_metric_value(
        &manager.metrics,
        "bgp_update_group_recovery_fallback_total",
        &[("cause", "allocation_failure")],
    );
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.distribute_scoped_resync([observer], HashMap::new(), false);
    assert_eq!(
        counter_metric_value(
            &manager.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", "allocation_failure")],
        ),
        refusals + 1.0,
        "the dirty retry must refuse an admission-proof allocation"
    );
    assert!(manager.pending_group_admitted.get(&observer).is_none());
    assert!(manager.group_recovery_fallback(observer).is_some());
    // Private bodies prove the Add-Path case. With a single path the
    // admitted host count and the local key prove the new host was absent.
    apply_wire(&mut rx, &mut wire);
    assert!(wire.contains_key(&(pending, first)));
    let before = wire.len();
    if held_counts {
        assert_eq!(manager.actual_unicast_advertised_count(observer), before);
    }

    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix,
        path_id: 17,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(result.try_recv().unwrap().unwrap().removed);
    let mut updates = apply_wire(&mut rx, &mut wire);
    if !add_path {
        assert!(
            wire.contains_key(&(prefix, 0)),
            "no gap before the dirty retry"
        );
        drain_resync_ticks(&mut manager);
        updates.extend(apply_wire(&mut rx, &mut wire));
    }
    assert!(manager.selection_deferred(FAMILY));
    let withdrawn: Vec<_> = updates
        .iter()
        .flat_map(crate::update::OutboundRouteUpdate::unicast_withdrawals)
        .copied()
        .collect();
    if add_path {
        // The hold keeps Add-Path keys: only the deleted path's key leaves,
        // and path 23 stays blackholing at its own key.
        assert_eq!(withdrawn, [(prefix, 1)], "the deleted path's key leaves");
        assert_eq!(
            wire.get(&(prefix, 2)).map(Route::local_pref),
            Some(100),
            "the surviving RTBH path keeps its key"
        );
        assert!(!wire.contains_key(&(prefix, 1)));
        if held_counts {
            assert_eq!(
                manager.actual_unicast_advertised_count(observer),
                before - 1
            );
        }
    } else {
        // The installed path changes in place, not via a withdrawal of
        // the sole wire key followed by a later announcement.
        assert_eq!(withdrawn, [], "the replacement has no other key");
        assert_eq!(
            wire.get(&(prefix, 0)).map(Route::local_pref),
            Some(100),
            "the surviving blackhole replaces the deleted source under the hold"
        );
        assert_eq!(manager.actual_unicast_advertised_count(observer), before);
    }
    assert!(wire.keys().any(|key| key.0 == prefix));

    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    for _ in 0..3 {
        manager.distribute_resync_request();
        apply_wire(&mut rx, &mut wire);
    }
    // An Add-Path survivor keeps its own key 2 through the release.
    let survivor = 2 * first;
    assert_eq!(wire[&(prefix, survivor)].local_pref(), 100);
    assert!(
        wire.values().all(|route| route.local_pref() != 200),
        "the deleted path never returns"
    );
    let expected = HashSet::from([(prefix, survivor), (pending, first), (ordinary, first)]);
    assert_eq!(wire.keys().copied().collect::<HashSet<_>>(), expected);
    assert_eq!(
        manager.actual_unicast_advertised_count(observer),
        wire.len()
    );
    assert!(!manager.dirty_peers.contains(&observer));
}

#[test]
fn refused_proof_withdraws_a_deleted_add_path_rtbh_and_keeps_its_moved_sibling() {
    assert_refused_proof_rtbh_replacement(true, false);
}

#[test]
fn refused_proof_add_path_rtbh_admission_keeps_held_advertised_count() {
    assert_refused_proof_rtbh_replacement(true, true);
}

#[test]
fn refused_proof_keeps_a_single_best_prefix_blackholed_across_rtbh_replacement() {
    assert_refused_proof_rtbh_replacement(false, true);
}

/// The refused-proof replacement salvage is linear in the batch. A grouped
/// receiver dirty in the hold regroups onto a peer-context export policy,
/// leaving its private admission incomplete. One refused retry then
/// re-announces the backup of every deleted RTBH, and each re-announcement
/// must not rescan the receiver's other export sources.
fn refused_replacement_salvage_visits(prefixes: u8) -> usize {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let mut rx = connect(&mut manager, OBSERVER, 256, false, false);
    assert!(manager.grouped_member_of(observer).is_some());
    let host = |n| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, n), 32);
    for n in 1..=prefixes {
        for (path_id, preference) in [(100, 200), (101, 100)] {
            let mut route = make_route_with_lp(host(n), SOURCE, preference);
            set_peer(&mut route, crate::PeerId::LOCAL);
            route.origin_type = crate::route::RouteOrigin::Local;
            route.path_id = path_id;
            let (reply, mut result) = oneshot::channel();
            manager.handle_update(RibUpdate::InjectRoute { route, reply });
            result.try_recv().unwrap().unwrap();
        }
    }
    drain_route_chunks(&mut manager);
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), usize::from(prefixes));
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let writer = manager.outbound_peers[&observer].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    inject_host(&mut manager, host(prefixes + 1));
    assert!(manager.dirty_peers.contains(&observer));
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: observer,
        export_policy: Some(private_policy(None)),
        reply,
    });
    result.try_recv().unwrap().unwrap();
    assert!(manager.grouped_member_of(observer).is_none());
    assert!(manager.private_common_admission_incomplete(observer));
    for n in 1..=prefixes {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: Prefix::V4(host(n)),
            path_id: 100,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        assert!(result.try_recv().unwrap().unwrap().removed);
    }
    drop(occupied);
    manager.refused_replacement_salvage_visits = 0;
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.distribute_scoped_resync([observer], HashMap::new(), false);
    assert!(manager.group_recovery_fallback(observer).is_some());
    manager.refused_replacement_salvage_visits
}

#[test]
fn refused_replacement_salvage_work_is_linear_in_departing_rtbh_prefixes() {
    for prefixes in [4, 16, 64] {
        let visits = refused_replacement_salvage_visits(prefixes);
        let bound = 3 * usize::from(prefixes) + 8;
        assert!(
            visits > usize::from(prefixes) && visits <= bound,
            "{prefixes} departing prefixes cost {visits} salvage visits; bound {bound}"
        );
    }
}

/// A per-client-best receiver that enforces RFC 7947 control communities
/// toward `asn` (route-server ASN 65000).
fn connect_rs_member(
    manager: &mut RibManager,
    address: Ipv4Addr,
    asn: u32,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    let session_id = u64::from(address.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer,
        session_id,
        rs_control_asn: Some(65000),
    });
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: asn,
        peer_router_id: address,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![FAMILY],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: true,
        interpret_rfc1997: false,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    outbound_rx
}

/// A route-server client whose received best path is suppressed toward it
/// (`0:65004`) holds the local RTBH host route ranked below it. Removing
/// that injection in the selection hold withdraws the client's row: the
/// row's recorded provenance is the local exempt route it actually got,
/// not the suppressed winner. Grouped and ungrouped clients agree.
#[test]
fn rs_member_fallback_rtbh_removal_is_withdrawn_in_the_hold() {
    let member = Ipv4Addr::new(192, 0, 2, 84);
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    for grouped in [true, false] {
        let mut manager = manager_with_dormant_waiter();
        manager.test_force_ungrouped = !grouped;
        let _source_rx = connect(&mut manager, SOURCE, 64, false, false);
        let mut member_rx = connect_rs_member(&mut manager, member, 65004);
        let _other_rx = connect_rs_member(&mut manager, Ipv4Addr::new(192, 0, 2, 85), 65005);
        assert_eq!(
            manager.grouped_member_of(peer_v4(member)).is_some(),
            grouped
        );
        let mut wire = std::collections::HashMap::new();
        apply_wire(&mut member_rx, &mut wire);
        let mut received = make_route_with_lp(host, SOURCE, 100);
        AttrSet::edit(&mut received.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(vec![65004]));
        });
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: u64::from(SOURCE.octets()[3]),
            announced: vec![received],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        let mut local = make_route_with_lp(host, SOURCE, 50);
        set_peer(&mut local, crate::PeerId::LOCAL);
        local.origin_type = crate::route::RouteOrigin::Local;
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute {
            route: local,
            reply,
        });
        result.try_recv().unwrap().unwrap();
        apply_wire(&mut member_rx, &mut wire);
        assert_eq!(
            wire.get(&(Prefix::V4(host), 0)).map(|route| route.peer),
            Some(crate::PeerId::LOCAL),
            "grouped={grouped}: the client holds the local route"
        );

        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        assert!(manager.selection_deferred(FAMILY));
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: Prefix::V4(host),
            path_id: 0,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        result.try_recv().unwrap().unwrap();
        apply_wire(&mut member_rx, &mut wire);
        assert!(
            wire.is_empty(),
            "grouped={grouped}: the removed RTBH row leaves the wire in the hold: {wire:?}"
        );
    }
}

/// A dual-stack receiver's initial End-of-RIB markers are refused by a full
/// channel, so it is dirty owing both; then our IPv4 selection hold arms. Its
/// resync finds an empty export view while the hold still holds its IPv4
/// state: the IPv6 marker owes nothing to the hold and goes out now, the
/// IPv4 marker waits for the release. Red proof: without the held-peer
/// flush on the empty-view exit, the IPv6 End-of-RIB waits for the release.
#[test]
fn held_empty_view_resync_flushes_the_markers_the_hold_does_not_hold() {
    const IPV6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let observer = peer_v4(OBSERVER);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY],
            }],
        })
        .with_outbound_row_credit(4);
    manager.test_force_ungrouped = true;
    let (outbound_tx, mut observer_rx) = mpsc::channel(1);
    outbound_tx
        .try_send(OutboundRouteUpdate::default())
        .expect("the session's earlier update fills the channel");
    let mut up = super::lifecycle::test_peer_up(observer, 82, outbound_tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, IPV6];
    }
    manager.handle_update(up);
    assert!(manager.dirty_peers.contains(&observer));
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_convergence_held(FAMILY));
    assert!(manager.selection_resync_held(observer));
    observer_rx.try_recv().expect("the earlier update");

    manager.resync_dirty_peers_bounded();
    // The session sends it: the resync operation it belongs to drains.
    let flushed = observer_rx
        .try_recv()
        .map(delivered)
        .expect("the IPv6 End-of-RIB");
    assert_eq!(flushed.end_of_rib, vec![IPV6]);
    assert!(observer_rx.try_recv().is_err(), "IPv4 waits for the hold");

    assert!(manager.selection_partial_caught_up(observer));
    let empty_stagings = manager.outbound_stagings(observer);
    manager.distribute_scoped_resync([observer], HashMap::new(), false);
    assert_eq!(
        manager.outbound_stagings(observer),
        empty_stagings,
        "an empty follow-up pass does not repeat staging for a caught-up held peer"
    );
    let spent = crate::OutboundCharge::new(&manager.outbound_credit_handle(observer), 4);
    let stagings = manager.outbound_stagings(observer);
    let mut route = make_v6_route(
        Ipv6Prefix::new("2001:db8:30::".parse().unwrap(), 64),
        "2001:db8::81".parse().unwrap(),
    );
    set_peer(&mut route, LOCAL_PEER);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
    ]);
    let prefix = route.prefix;
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
    assert_eq!(
        manager.outbound_stagings(observer),
        stagings,
        "a partially caught-up dirty peer still checks credit before staging an unheld family"
    );
    assert!(observer_rx.try_recv().is_err());
    drop(spent);
    manager.resync_dirty_peers_bounded();
    let update = observer_rx
        .try_recv()
        .map(delivered)
        .expect("IPv6 recovers while IPv4 stays held");
    assert_eq!(
        update
            .announce
            .iter()
            .map(|route| route.prefix)
            .collect::<Vec<_>>(),
        [prefix]
    );
    assert_eq!(update.end_of_rib, []);

    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert!(!manager.selection_convergence_held(FAMILY));
    manager.resync_dirty_peers_bounded();
    let mut released = Vec::new();
    while let Ok(update) = observer_rx.try_recv() {
        released.extend(update.end_of_rib);
    }
    assert_eq!(released, vec![FAMILY]);
    assert!(!manager.dirty_peers.contains(&observer));
}

/// The `bgp_rib_adj_out_prefixes` value for one peer and family.
fn adj_out_gauge(manager: &RibManager, peer: PeerId, family: &str) -> f64 {
    let peer_label = peer.label();
    manager
        .metrics
        .registry()
        .gather()
        .iter()
        .find(|metrics| metrics.name() == "bgp_rib_adj_out_prefixes")
        .and_then(|metrics| {
            metrics.get_metric().iter().find(|metric| {
                let labels = metric.get_label();
                labels
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer_label)
                    && labels
                        .iter()
                        .any(|label| label.name() == "family" && label.value() == family)
            })
        })
        .map_or(0.0, |metric| metric.get_gauge().get_value())
}

/// A grouped member's first session establishes inside the hold behind a
/// full writer, so it is dirty with nothing sent, and a reload installs an
/// outbound prefix limit then. The limiter's admitted set must start from
/// what the member was actually sent, not the group's desired view: a
/// desired prefix it never received is never withdrawn from it, so it would
/// stay counted after release. `delete` removes the host route inside the
/// hold; otherwise it reaches the member at release and is counted then.
/// `refuse_proof` exhausts the admission-proof budget, so the member is
/// dirty with no proof and on the conservative withdrawal fallback, which
/// may withdraw a key it never announced.
#[expect(
    clippy::too_many_lines,
    reason = "one transcript follows a limit installed on a dirty member through the hold release and the next update"
)]
fn assert_limited_dirty_member_counts_its_wire(
    delete: bool,
    per_client_best: bool,
    refuse_proof: bool,
) {
    let case = format!("delete={delete} per_client_best={per_client_best} refuse={refuse_proof}");
    let mut manager = manager_with_dormant_waiter();
    if refuse_proof {
        manager.pending_group_admitted =
            crate::manager::update_groups::admitted_recovery::AdmittedRecovery::with_test_limits(
                0,
                512 * 1024 * 1024,
            );
    }
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_host(&mut manager, host);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let (tx, mut rx) = mpsc::channel(4);
    let occupied: Vec<_> = std::iter::from_fn(|| tx.clone().try_reserve_owned().ok()).collect();
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: observer,
        session_id: 82,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let mut up = super::lifecycle::test_peer_up(observer, 82, tx.clone());
    if let RibUpdate::PeerUp {
        sendable_families,
        per_client_best: pcb,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY];
        *pcb = per_client_best;
    }
    manager.handle_update(up);
    assert!(manager.grouped_member_of(observer).is_some(), "{case}");
    assert!(
        manager.dirty_peers.contains(&observer),
        "{case}: nothing was sent"
    );
    assert_eq!(
        manager.pending_group_admitted.get(&observer).is_none(),
        refuse_proof,
        "{case}: the member's proof"
    );
    assert_eq!(
        manager.group_recovery_fallback(observer).is_some(),
        refuse_proof,
        "{case}: the member's fallback"
    );
    super::outbound_prefix_limits::prepare(
        &mut manager,
        1,
        super::outbound_prefix_limits::limit_config(&[(observer, Some(64), None)], &[]),
    )
    .unwrap();
    super::outbound_prefix_limits::apply(&mut manager, 1, true).unwrap();
    let mut wire = std::collections::HashMap::new();
    let apply = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
                 wire: &mut std::collections::HashMap<(Prefix, u32), Route>| {
        let updates: Vec<_> = std::iter::from_fn(|| rx.try_recv().map(delivered).ok()).collect();
        for update in &updates {
            for key in update.unicast_withdrawals() {
                assert!(
                    wire.remove(key).is_some() || refuse_proof,
                    "{case}: no unknown withdrawal with a proof"
                );
            }
            for route in update.announce.iter() {
                wire.insert((route.prefix, route.path_id), route.clone());
            }
        }
        updates.len()
    };
    assert_eq!(apply(&mut rx, &mut wire), 0, "{case}");
    if delete {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::WithdrawInjected {
            prefix: Prefix::V4(host),
            path_id: 0,
            allow_missing: false,
            owner: String::new(),
            override_owner: false,
            reply,
        });
        assert!(result.try_recv().unwrap().unwrap().removed, "{case}");
    }
    drop(occupied);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    for _ in 0..4 {
        manager.distribute_resync_request();
        manager.resync_dirty_peers_bounded();
        apply(&mut rx, &mut wire);
    }
    assert!(!manager.selection_deferred(FAMILY), "{case}");
    assert!(!manager.dirty_peers.contains(&observer), "{case}");
    assert_eq!(wire.len(), usize::from(!delete), "{case}: wire {wire:?}");
    let released = manager.actual_unicast_advertised_count(observer);
    let released_wire = wire.len();
    // The next unicast commit to the member publishes its gauge from the
    // same admitted count.
    inject_host(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32),
    );
    apply(&mut rx, &mut wire);
    assert_eq!(wire.len(), 1 + released_wire, "{case}: wire {wire:?}");
    let count = manager.actual_unicast_advertised_count(observer);
    let gauge = adj_out_gauge(&manager, observer, "ipv4_unicast");
    #[expect(clippy::cast_precision_loss, reason = "a single-digit key count")]
    let expected = wire.len() as f64;
    assert!(
        released == released_wire && count == wire.len() && (gauge - expected).abs() < f64::EPSILON,
        "{case}: the advertised count after release is {released} for {released_wire} wire keys; \
         after the next update the count is {count} and the Adj-RIB-Out gauge {gauge} for {} wire keys",
        wire.len()
    );
}

#[test]
fn limited_dirty_member_drops_a_deleted_route_it_was_never_sent_from_its_count() {
    for per_client_best in [false, true] {
        assert_limited_dirty_member_counts_its_wire(true, per_client_best, false);
    }
}

/// A guard, not a regression: it passes with the desired-view seed too. It
/// keeps a proof seed from losing a route the member receives at release.
#[test]
fn limited_dirty_member_counts_a_route_it_receives_at_release() {
    for per_client_best in [false, true] {
        assert_limited_dirty_member_counts_its_wire(false, per_client_best, false);
    }
}

#[test]
fn limited_dirty_member_without_a_proof_counts_its_wire() {
    for delete in [false, true] {
        for per_client_best in [false, true] {
            assert_limited_dirty_member_counts_its_wire(delete, per_client_best, true);
        }
    }
}

#[test]
fn held_join_counts_only_eligible_policy_evaluations_and_denials() {
    let mut manager = manager_with_dormant_waiter();
    let prefixes = [1, 2, 3, 4].map(|octet| Ipv4Prefix::new(Ipv4Addr::new(10, 20, octet, 0), 24));
    let policy = deny_prefixes_chain(&[Prefix::V4(prefixes[1]), Prefix::V4(prefixes[3])]);
    let join = |manager: &mut RibManager, address| {
        let mut up = registering_peer_up(peer_v4(address), 7);
        let RibUpdate::PeerUp {
            outbound_tx,
            sendable_families,
            export_policy,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        let (tx, rx) = mpsc::channel(16);
        *outbound_tx = tx;
        *sendable_families = vec![FAMILY];
        *export_policy = Some(policy.clone());
        manager.handle_update(up);
        rx
    };
    let _existing = join(&mut manager, OBSERVER);
    for (index, prefix) in prefixes.into_iter().enumerate() {
        // Last two carry an explicit BLACKHOLE on their original local path.
        inject_aggregate(&mut manager, prefix, 42, index >= 2);
    }
    let gid = manager.grouped_member_of(peer_v4(OBSERVER)).unwrap();
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    for (octet, private) in [(91, false), (92, true)] {
        let address = Ipv4Addr::new(192, 0, 2, octet);
        let peer = peer_v4(address);
        manager.test_force_ungrouped = private;
        let _rx = join(&mut manager, address);
        assert_eq!(manager.grouped_member_of(peer), (!private).then_some(gid));
        let stats = manager.export_policy_counters[&peer].snapshot();
        assert_eq!(
            (
                stats.export_policy_routes_permitted,
                stats.export_policy_routes_denied
            ),
            (1, 1),
        );
        // The hold keeps back what a client of a group is told.
        assert!(!manager.denial_scans_runnable());
        let denials = manager.recorded_denials(peer);
        let told = denials.contains_key(&Prefix::V4(prefixes[3]));
        assert_eq!(told, private);
        assert!(!denials.contains_key(&Prefix::V4(prefixes[1])));
    }
}

/// A refresh answer deferred behind a proofless member's withdrawals waits
/// for another family's selection hold. The member's proof is refused when
/// the VPN hold begins, so the hold owns its whole resync: nothing goes out
/// for unicast until the release, and then the withdrawal, `BoRR` and `EoRR`
/// in that order, once. The wait ends at the selection-deferral timeout at
/// the latest. Without the group-withdrawal deferral the answer path still
/// keeps this request pending (the answer is not admitted inside the hold),
/// so the test pins the release's retry, not that deferral.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one transcript holds VPN selection across a unicast refresh and its release"
)]
fn refresh_behind_group_withdrawals_is_answered_in_another_familys_selection_hold() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    let vpn_family = (Afi::Ipv4, Safi::MplsVpn);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![vpn_family],
            }],
        });
    let _source_rx = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (tx, mut rx) = mpsc::channel(4);
    let both = |up: &mut RibUpdate| {
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = up
        {
            *sendable_families = vec![FAMILY, vpn_family];
        }
    };
    let mut up = super::lifecycle::test_peer_up(observer, 82, tx.clone());
    both(&mut up);
    manager.handle_update(up);
    while rx.try_recv().is_ok() {}
    let owed = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 2), 32);
    let source_update = |manager: &mut RibManager, announced, withdrawn| {
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: 81,
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(manager);
    };
    source_update(
        &mut manager,
        vec![make_route(owed, SOURCE), make_route(kept, SOURCE)],
        vec![],
    );
    let mut held = std::collections::BTreeMap::new();
    let mut order = Vec::new();
    let mut apply = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>, order: &mut Vec<&str>| {
        while let Ok(update) = rx.try_recv().map(delivered) {
            let marker = |kind| update.refresh_markers.contains(&(FAMILY.0, FAMILY.1, kind));
            if marker(BoRR) {
                order.push("BoRR");
                for stale in held.values_mut() {
                    *stale = true;
                }
            }
            for key in update.unicast_withdrawals() {
                // The release repeats a withdrawal that the hold has sent.
                if held.remove(key).is_some() {
                    order.push("W");
                }
            }
            for route in update.announce.iter() {
                held.insert((route.prefix, route.path_id), false);
            }
            if marker(EoRR) {
                order.push("EoRR");
                held.retain(|_, stale| !*stale);
            }
        }
        held.keys().copied().collect::<Vec<_>>()
    };
    assert_eq!(
        apply(&mut rx, &mut order),
        [(Prefix::V4(owed), 0), (Prefix::V4(kept), 0)]
    );

    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(WAITER),
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([vpn_family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (waiter_tx, _waiter) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(peer_v4(WAITER), 83, waiter_tx);
    both(&mut up);
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.handle_update(up);
    assert!(manager.selection_deferred(vpn_family));
    assert!(!manager.selection_deferred(FAMILY));

    assert!(manager.dirty_peers.contains(&observer));
    assert!(manager.pending_group_admitted.get(&observer).is_none());
    assert_eq!(
        manager.group_recovery_fallback(observer),
        Some(super::super::update_groups::RecoveryFallbackCause::AllocationFailure)
    );
    // The dirty member misses the withdrawal; the group keeps its tombstone.
    source_update(&mut manager, vec![], vec![(Prefix::V4(owed), 0)]);
    let gid = manager.grouped_member_of(observer).unwrap();
    assert!(
        manager.group_ribs[&gid]
            .tombstones
            .contains(&(Prefix::V4(owed), 0))
    );

    let refresh = |manager: &mut RibManager| {
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: observer,
            session_id: 82,
            afi: FAMILY.0,
            safi: FAMILY.1,
        });
    };
    refresh(&mut manager);
    assert!(manager.pending_refresh[&observer].contains(&FAMILY));
    apply(&mut rx, &mut order);
    assert_eq!(order, [""; 0]);

    // The VPN hold keeps the member's resync open, but not the IPv4 part. The
    // answer follows once the client has read the withdrawal.
    drain_resync_ticks(&mut manager);
    apply(&mut rx, &mut order);
    drain_resync_ticks(&mut manager);
    assert_eq!(apply(&mut rx, &mut order), [(Prefix::V4(kept), 0)]);
    assert_eq!(order, ["W", "BoRR", "EoRR"]);
    assert!(manager.dirty_peers.contains(&observer));
    assert!(manager.selection_resync_held(observer));
    assert!(!manager.pending_refresh.contains_key(&observer));
    // So is a second request, once.
    refresh(&mut manager);
    drain_resync_ticks(&mut manager);
    apply(&mut rx, &mut order);
    let answered = ["W", "BoRR", "EoRR", "BoRR", "EoRR"];
    assert_eq!(order, answered);

    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 83,
        afi: vpn_family.0,
        safi: vpn_family.1,
    });
    assert!(!manager.selection_deferred(vpn_family));
    drain_resync_ticks(&mut manager);
    assert_eq!(apply(&mut rx, &mut order), [(Prefix::V4(kept), 0)]);
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(!manager.pending_refresh.contains_key(&observer));
    drain_resync_ticks(&mut manager);
    apply(&mut rx, &mut order);
    assert_eq!(order, answered, "answered again");
}

/// A refused proof re-announces a proven row only while this writer's
/// evidence for it can have changed. One retry admits the new host; the
/// tagged `/24` stays owed, so the hold keeps retrying, and no retry repeats
/// rows whose body this writer already carries.
#[test]
fn refused_proof_reannounces_a_proven_row_only_once_across_dirty_retries() {
    for per_client_best in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect(&mut manager, SOURCE, 64, false, false);
        let observer = peer_v4(OBSERVER);
        let mut rx = connect_session_mode(
            &mut manager,
            OBSERVER,
            u64::from(OBSERVER.octets()[3]),
            1,
            false,
            false,
            if per_client_best {
                ExportMode::PerClientBest
            } else {
                ExportMode::SingleBest
            },
        );
        assert!(
            manager.grouped_member_of(observer).is_some(),
            "pcb={per_client_best}"
        );
        assert_eq!(delivered(rx.try_recv().unwrap()).end_of_rib, vec![FAMILY]);
        let mut wire = std::collections::HashMap::new();

        // A received /24 keeps this writer's family receipt unequal to its
        // local provenance, so only the host receipt can prove a new host.
        let ordinary = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: u64::from(SOURCE.octets()[3]),
            announced: vec![make_route_with_lp(ordinary, SOURCE, 100)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        apply_wire(&mut rx, &mut wire);
        assert_eq!(wire.len(), 1, "pcb={per_client_best}: {wire:?}");

        // Admitted before the hold: every retry must leave its body alone.
        let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 10), 32);
        inject_host(&mut manager, kept);
        apply_wire(&mut rx, &mut wire);
        assert_eq!(wire.len(), 2, "pcb={per_client_best}: {wire:?}");

        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        assert!(manager.selection_deferred(FAMILY));

        // Both new local rows stage behind the full writer: one host the
        // receipt can prove absent, one tagged /24 it cannot.
        let permit = manager.outbound_peers[&observer]
            .clone()
            .try_reserve_owned()
            .unwrap();
        let new_host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 20), 32);
        let tagged = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
        inject_host(&mut manager, new_host);
        inject_aggregate(&mut manager, tagged, 0, true);
        assert!(apply_wire(&mut rx, &mut wire).is_empty());
        manager
            .pending_group_admitted
            .fail_next_allocation_for_test();
        drop(permit);

        // The refused capture leaves fallback. The host is provable; the
        // tagged /24 stays owed, so the member remains dirty through the
        // retries below.
        manager.distribute_resync_request();
        assert!(manager.group_recovery_fallback(observer).is_some());
        assert!(manager.dirty_peers.contains(&observer));

        let mut updates = Vec::new();
        updates.extend(apply_wire(&mut rx, &mut wire));
        for _ in 0..3 {
            manager.distribute_resync_request();
            updates.extend(apply_wire(&mut rx, &mut wire));
        }

        let bodies: Vec<_> = updates
            .iter()
            .filter(|u| !u.announce.is_empty() || u.unicast_withdrawals().next().is_some())
            .collect();
        assert_eq!(
            bodies.len(),
            1,
            "one UPDATE across four retries, pcb={per_client_best}"
        );
        assert_eq!(bodies[0].announce.len(), 1);
        assert_eq!(
            (bodies[0].announce[0].prefix, bodies[0].announce[0].path_id),
            (Prefix::V4(new_host), 0)
        );
        assert!(bodies[0].unicast_withdrawals().next().is_none());
        assert!(
            !wire.contains_key(&(Prefix::V4(tagged), 0)),
            "pcb={per_client_best}: the tagged /24 stays owed"
        );
        assert!(wire.contains_key(&(Prefix::V4(new_host), 0)));
        assert!(wire.contains_key(&(Prefix::V4(kept), 0)));
        assert!(wire.contains_key(&(Prefix::V4(ordinary), 0)));
        assert!(manager.selection_deferred(FAMILY));
        assert!(
            manager.dirty_peers.contains(&observer),
            "pcb={per_client_best}: the tagged /24 keeps the resync owed"
        );

        assert_retry_release(&mut manager, &mut rx, &mut wire, tagged);
    }
}

fn assert_retry_release(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    wire: &mut std::collections::HashMap<(Prefix, u32), Route>,
    tagged: Ipv4Prefix,
) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    let mut tagged_announcements = 0;
    for _ in 0..3 {
        manager.distribute_resync_request();
        for update in apply_wire(rx, wire) {
            assert!(
                update.unicast_withdrawals().next().is_none(),
                "a retained candidate must not become a withdrawal"
            );
            tagged_announcements += update
                .announce
                .iter()
                .filter(|r| r.prefix == Prefix::V4(tagged))
                .count();
        }
    }
    assert!(!manager.selection_deferred(FAMILY));
    assert_eq!(
        tagged_announcements, 1,
        "the owed tagged /24 is delivered once"
    );
    assert!(wire.contains_key(&(Prefix::V4(tagged), 0)));
    assert_eq!(wire.len(), 4);
    assert!(!manager.dirty_peers.contains(&peer_v4(OBSERVER)));
}

/// A fresh grouped member's exact-zero receipt must not survive a first send
/// it cannot count. A VPN announcement is such a send: no proof exists to
/// plan its counts, yet the writer now carries a row, so the baseline is
/// invalid rather than an exact unicast zero.
#[test]
fn uncountable_first_vpn_send_invalidates_an_exact_zero_receipt() {
    let vpn_family = (Afi::Ipv4, Safi::MplsVpn);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let observer = peer_v4(OBSERVER);
    let (tx, mut wire) = mpsc::channel(16);
    let mut up = super::lifecycle::test_peer_up(observer, 82, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, vpn_family];
    }
    manager.handle_update(up);
    while wire.try_recv().is_ok() {}
    assert!(
        manager.grouped_member_of(observer).is_some(),
        "the observer joins a group"
    );
    let session = manager.outbound_session_ids[&observer];
    let record = manager
        .newest_live_session_mut(observer, session)
        .expect("the registration left a live session");
    record.selection_initial_admitted = [0; 8];
    record.selection_initial_admitted_valid = true;
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let route = make_vpn_rib_route(SOURCE, 31, 100, 100);
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![route],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut manager);
    let updates: Vec<_> = std::iter::from_fn(|| wire.try_recv().map(delivered).ok()).collect();
    assert!(
        updates.iter().any(|update| !update.vpn_announce.is_empty()),
        "the first changed send is the VPN announcement"
    );
    let record = manager.live_sessions[&observer]
        .last()
        .expect("the writer's live session");
    assert!(
        !record.selection_initial_admitted_valid,
        "an uncountable first send clears the exact-zero receipt"
    );
}

const RS_AS: u32 = 65_100;
const MEMBER_AS: u32 = 65_000;
const CLIENT_AS: u32 = 64_500;
type Lc = rustbgpd_wire::LargeCommunity;

fn rs_tag(function: u32) -> Lc {
    Lc {
        global_admin: RS_AS,
        local_data1: function,
        local_data2: MEMBER_AS,
    }
}

fn inject_local_host(manager: &mut RibManager, prefix: Ipv4Prefix, tags: &[Lc]) {
    let mut route = make_route(prefix, SOURCE);
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![CLIENT_AS])],
        }),
        PathAttribute::LargeCommunities(tags.to_vec()),
    ]);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
}

fn assert_host_path(route: &Route, prepend: u8, tag: &str) {
    let asns = vec![CLIENT_AS; usize::from(prepend) + 1];
    let expected = AsPath {
        segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(asns)],
    };
    assert_eq!(route.as_path(), Some(&expected), "{tag}: exact AS_PATH");
}

fn assert_held_rs_change(
    label: &str,
    after: u32,
    expected_prepend: u8,
    per_client_best: bool,
    strip: bool,
) {
    let tag = format!("{label} pcb={per_client_best} strip={strip}");
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer: observer,
        session_id: u64::from(OBSERVER.octets()[3]),
        rs_control_asn: Some(RS_AS),
    });
    let mut mods = rustbgpd_policy::RouteModifications::default();
    if strip {
        mods.large_communities_remove = vec![rs_tag(0), rs_tag(101), rs_tag(102)];
    }
    let mut rx = target_with_policy(
        &mut manager,
        super::rs_control::modifying_export_chain(mods),
        per_client_best,
        0,
    );
    assert!(manager.grouped_member_of(observer).is_some());
    let mut wire = std::collections::HashMap::new();
    assert_eq!(
        delivered(rx.try_recv().unwrap()).end_of_rib,
        vec![FAMILY],
        "{tag}"
    );

    let ordinary = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    manager.handle_update(super::lifecycle::test_session_routes_received(
        peer_v4(SOURCE),
        u64::from(SOURCE.octets()[3]),
        vec![make_route_with_lp(ordinary, SOURCE, 100)],
    ));
    drain_route_chunks(&mut manager);
    apply_wire(&mut rx, &mut wire);

    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 10), 32);
    let host_key = (Prefix::V4(host), 0);
    inject_local_host(&mut manager, host, &[rs_tag(101)]);
    apply_wire(&mut rx, &mut wire);
    assert_host_path(&wire[&host_key], 1, &tag);

    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY), "{tag}");
    let permit = manager.outbound_peers[&observer]
        .clone()
        .try_reserve_owned()
        .unwrap();
    let owed = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    inject_aggregate(&mut manager, owed, 0, true);
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    drop(permit);
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    assert!(manager.group_recovery_fallback(observer).is_some(), "{tag}");
    assert!(manager.dirty_peers.contains(&observer), "{tag}");

    inject_local_host(&mut manager, host, &[rs_tag(after)]);
    let mut updates = apply_wire(&mut rx, &mut wire);
    for _ in 0..3 {
        manager.distribute_resync_request();
        updates.extend(apply_wire(&mut rx, &mut wire));
    }
    assert!(manager.selection_deferred(FAMILY), "{tag}: still held");
    assert!(manager.dirty_peers.contains(&observer), "{tag}: retrying");
    assert!(
        wire.contains_key(&(Prefix::V4(ordinary), 0)),
        "{tag}: unrelated row"
    );
    assert!(
        !wire.contains_key(&(Prefix::V4(owed), 0)),
        "{tag}: owed parked"
    );
    let announcements = updates
        .iter()
        .flat_map(|u| u.announce.iter())
        .filter(|r| (r.prefix, r.path_id) == host_key)
        .count();
    let withdrawals = updates
        .iter()
        .flat_map(OutboundRouteUpdate::unicast_withdrawals)
        .filter(|key| **key == host_key)
        .count();
    assert_eq!(
        (announcements, withdrawals),
        if expected_prepend == 0 {
            (0, 1)
        } else {
            (1, 0)
        },
        "{tag}: exactly one change across repeated dirty retries"
    );
    if expected_prepend == 0 {
        assert!(
            !wire.contains_key(&host_key),
            "{tag}: suppressed host leaves the wire"
        );
    } else {
        assert_host_path(&wire[&host_key], expected_prepend, &format!("{tag}: held"));
    }
}

macro_rules! held_rs_change_tests {
    ($($name:ident: $label:literal, $after:expr, $prepend:expr, $pcb:expr, $strip:expr;)*) => {
        $(
            #[test]
            fn $name() {
                assert_held_rs_change($label, $after, $prepend, $pcb, $strip);
            }
        )*
    };
}

held_rs_change_tests! {
    held_prepend_single_stripped: "prepend", 102, 2, false, true;
    held_prepend_per_client_stripped: "prepend", 102, 2, true, true;
    held_prepend_single_unstripped: "prepend", 102, 2, false, false;
    held_prepend_per_client_unstripped: "prepend", 102, 2, true, false;
    held_suppress_single_stripped: "suppress", 0, 0, false, true;
    held_suppress_per_client_stripped: "suppress", 0, 0, true, true;
    held_suppress_single_unstripped: "suppress", 0, 0, false, false;
    held_suppress_per_client_unstripped: "suppress", 0, 0, true, false;
}

/// A client joins in the hold, so the release owes it the whole table. The
/// last page's changed rows grow its record past the budget. No later page
/// can notice that, so this one must arrange the resync that sends the
/// unchanged rows, ahead of the client's End-of-RIB.
#[test]
fn proof_refused_in_the_last_release_page_still_delivers_the_whole_table() {
    // One page, and two pages whose second one holds the refused growth.
    for (rows, changed, budget) in [(240_u32, 0..100_u32, 2_000), (2_000, 1_995..2_000, 40_000)] {
        let mut manager = manager_with_dormant_waiter();
        let source = peer_v4(SOURCE);
        let _source = connect(&mut manager, SOURCE, 64, false, false);
        let send = |manager: &mut RibManager, range: std::ops::Range<u32>, local_pref| {
            let routes = range
                .map(|n| {
                    let address = Ipv4Addr::from(0x1400_0000 + (n << 8));
                    make_route_with_lp(Ipv4Prefix::new(address, 24), SOURCE, local_pref)
                })
                .collect();
            manager.handle_update(super::lifecycle::test_session_routes_received(
                source, 81, routes,
            ));
            drain_route_chunks(manager);
        };
        send(&mut manager, 0..rows, 100);
        let mut waiter = connect(&mut manager, WAITER, 64, true, false);
        manager.pending_group_admitted.set_test_peer_limit(budget);
        let observer = peer_v4(OBSERVER);
        let mut rx = connect(&mut manager, OBSERVER, 64, false, false);
        assert!(manager.grouped_member_of(observer).is_some());
        assert!(rx.try_recv().is_err(), "the hold owes the whole table");
        send(&mut manager, changed, 130);
        assert!(!manager.dirty_peers.contains(&observer));

        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: 83,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
        drain_unicast_release(&mut manager);
        drain_resync_ticks(&mut manager);
        let mut waiter_wire = std::collections::HashMap::new();
        apply_wire(&mut waiter, &mut waiter_wire);
        assert_eq!(waiter_wire.len(), rows as usize);
        let mut wire = std::collections::HashMap::new();
        let mut ended = false;
        for update in apply_wire(&mut rx, &mut wire) {
            assert!(!ended, "{rows} rows: nothing follows End-of-RIB");
            ended |= update.end_of_rib.contains(&FAMILY);
        }
        assert!(ended, "{rows} rows: End-of-RIB is sent");
        assert_eq!(wire.len(), rows as usize);
        assert_eq!(
            adj_out_gauge(&manager, observer, "ipv4_unicast"),
            f64::from(rows)
        );
        assert!(!manager.dirty_peers.contains(&observer));
        assert!(manager.group_recovery_fallback(observer).is_none());
        // The waiter joined in the hold too.
        assert_paced_fallbacks(
            &manager.metrics,
            &[("release_fanout", "missing_proof", 2.0)],
        );
    }
}

/// The VPN release sends its changed rows first, then replays the rows the
/// client's record lacks, then End-of-RIB. When those changed rows cost the
/// client its record, the replay cannot name the missing rows. It must refuse
/// and leave the table and the marker to a full resync.
#[test]
fn vpn_proof_refused_by_the_release_still_delivers_the_table_before_end_of_rib() {
    let vpn = (Afi::Ipv4, Safi::MplsVpn);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![vpn],
            }],
        });
    let join = |manager: &mut RibManager, address, waits: bool| {
        let peer = peer_v4(address);
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: if waits { preserved([vpn]) } else { vec![] },
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (writer, output) = mpsc::channel(64);
        let mut up = super::update_groups_recovery::peer_up(peer, writer, None);
        if let RibUpdate::PeerUp {
            session_id,
            sendable_families,
            is_ebgp,
            ..
        } = &mut up
        {
            *session_id = 1;
            sendable_families.push(vpn);
            *is_ebgp = true;
        }
        manager.handle_update(up);
        output
    };
    let rows = |range: std::ops::Range<u8>, local_pref| -> Vec<_> {
        range
            .map(|n| make_vpn_rib_route(SOURCE, n, 100, local_pref))
            .collect()
    };
    let _source = join(&mut manager, SOURCE, false);
    manager.handle_vpn_routes_received(peer_v4(SOURCE), rows(0..40, 100), vec![]);
    let _waiter = join(&mut manager, WAITER, true);
    assert!(manager.selection_deferred(vpn));
    let observer = peer_v4(OBSERVER);
    let mut output = join(&mut manager, OBSERVER, false);
    assert!(manager.vpn_grouped_member_of(observer).is_some());
    manager.handle_vpn_routes_received(peer_v4(SOURCE), rows(0..20, 130), vec![]);

    // The record is valid before the release and has no room to grow in it.
    let used = manager.pending_group_admitted.bytes();
    manager.pending_group_admitted.set_test_peer_limit(used);
    assert!(manager.pending_group_admitted.contains_key(&observer));
    assert!(!manager.dirty_peers.contains(&observer));

    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: 1,
        afi: vpn.0,
        safi: vpn.1,
    });
    drain_unicast_release(&mut manager);
    drain_resync_ticks(&mut manager);
    let mut held = HashSet::new();
    let mut ended = false;
    while let Ok(update) = output.try_recv().map(delivered) {
        assert_eq!(update.vpn_withdraw.len(), 0);
        held.extend(
            update
                .vpn_announce
                .iter()
                .map(crate::route::VpnRibRoute::key),
        );
        if update.end_of_rib.contains(&vpn) {
            assert!(!ended, "one End-of-RIB");
            assert_eq!(held.len(), 40, "End-of-RIB follows the whole table");
            ended = true;
        }
    }
    assert!(ended);
    assert!(!manager.dirty_peers.contains(&observer));
}

#[test]
fn refused_proof_rtbh_local_readback_waits_for_resync() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let mut rx = connect(&mut manager, OBSERVER, 1, false, false);
    rx.try_recv().map(delivered).unwrap();
    let ordinary = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![make_route(ordinary, SOURCE)],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    let mut wire = std::collections::HashMap::new();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 1, "ordinary /24 admitted before the hold");
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    inject_host(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32),
    );
    inject_host(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
    );
    apply_wire(&mut rx, &mut wire);
    manager
        .pending_group_admitted
        .fail_next_allocation_for_test();
    manager.distribute_resync_request();
    apply_wire(&mut rx, &mut wire);
    assert_eq!(wire.len(), 3);
    assert!(manager.selection_partial_caught_up(observer));
    assert!(manager.dirty_peers.contains(&observer));
    assert!(manager.pending_group_admitted.get(&observer).is_none());
    assert!(manager.group_recovery_fallback(observer).is_some());

    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    inject_aggregate(&mut manager, rtbh, 0, true);
    let updates = apply_wire(&mut rx, &mut wire);
    assert!(
        updates.iter().all(|update| update
            .announce
            .iter()
            .all(|route| route.prefix != Prefix::V4(rtbh))),
        "a refused proof skips the clean-sibling RTBH announce"
    );
    assert!(manager.selection_partial_caught_up(observer));
    let readback = |manager: &mut RibManager| {
        let (reply, mut response) = oneshot::channel();
        manager.handle_update(RibUpdate::QueryLocalRouteExport {
            keys: vec![Some((Prefix::V4(rtbh), 0))],
            managed: None,
            resume: None,
            page_size: 10,
            reply,
        });
        let page = response.try_recv().unwrap().unwrap();
        let row = page.routes[0]
            .peers
            .iter()
            .find(|row| row.peer == observer.addr())
            .expect("observer row");
        (row.disposition, row.reason.clone())
    };
    assert_eq!(
        readback(&mut manager),
        (
            crate::update::RouteExportDisposition::Pending,
            "outbound_resync".to_string(),
        ),
        "the skipped RTBH announce is not committed"
    );

    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    for _ in 0..4 {
        manager.distribute_resync_request();
        apply_wire(&mut rx, &mut wire);
    }
    assert!(wire.contains_key(&(Prefix::V4(rtbh), 0)));
    assert_eq!(
        readback(&mut manager),
        (
            crate::update::RouteExportDisposition::Committed,
            String::new(),
        ),
        "readback commits after the resync sends the RTBH"
    );
}
