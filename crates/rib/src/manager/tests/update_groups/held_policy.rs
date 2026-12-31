use super::*;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const OLD: u32 = 0xfde8_0010;
const NEW: u32 = 0xfde8_0011;

fn arm(fleet: &mut BatchedPcbFleet) -> mpsc::Receiver<OutboundRouteUpdate> {
    let waiter = Ipv4Addr::new(192, 0, 2, 83);
    let config = crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(waiter).into(),
            families: vec![FAMILY],
        }],
    };
    let (_, rx) = mpsc::channel(1);
    let other = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    fleet.manager = std::mem::replace(&mut fleet.manager, other).with_selection_deferral(config);
    super::super::selection_deferral_dirty_rtbh::connect(
        &mut fleet.manager,
        waiter,
        64,
        true,
        false,
    )
}

#[derive(Default)]
struct Client {
    routes: HashMap<(Prefix, u32), (PeerId, Vec<u32>)>,
    order: Vec<(bool, Prefix, u32)>,
    markers: usize,
}
impl Client {
    fn read(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(update) = rx.try_recv().map(delivered) {
            for &(prefix, id) in update.unicast_withdrawals() {
                assert_eq!(self.markers, 0, "late withdrawal after marker");
                assert!(
                    self.routes.remove(&(prefix, id)).is_some(),
                    "withdrew an identity never admitted: {prefix:?}/{id}"
                );
                self.order.push((false, prefix, id));
            }
            for row in update
                .announce
                .iter()
                .filter(|r| Some(r.peer) != update.announce_source_exclusion)
            {
                assert_eq!(self.markers, 0, "late route after marker");
                self.routes.insert(
                    (row.prefix, row.path_id),
                    (row.peer, row.communities().to_vec()),
                );
                self.order.push((true, row.prefix, row.path_id));
            }
            self.markers += update.end_of_rib.iter().filter(|&&f| f == FAMILY).count();
        }
    }
}

#[test]
fn held_shared_move_orders_old_removal_before_all_current_routes_and_marker() {
    let mut fleet = batched_pcb_fleet(None);
    let mover = fleet.members[2];
    let stable = fleet.members[3];
    let dead = Prefix::V4(fleet.shared_prefix);
    let mut update = deny_statement(fleet.shared_prefix);
    update.prefix = None;
    update.action = PolicyAction::Permit;
    update.modifications.communities_add.push(NEW);
    let next = PolicyChain::new(vec![Policy {
        entries: vec![deny_statement(fleet.shared_prefix), update],
        default_action: PolicyAction::Permit,
    }]);
    let old = community_chain(OLD);
    assert_eq!(
        fleet
            .manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                &fleet.members,
                &old
            ))
            .unwrap(),
        [] as [PeerId; 0]
    );
    let mut client = Client::default();
    client.read(&mut fleet.receivers[2]);
    assert!(client.routes.contains_key(&(dead, 0)));
    assert!(client.routes.values().all(|(_, tags)| tags.contains(&OLD)));
    let mut expected = client.routes.clone();
    expected.remove(&(dead, 0));
    for (_, tags) in expected.values_mut() {
        for tag in tags.iter_mut() {
            if *tag == OLD {
                *tag = NEW;
            }
        }
    }
    assert!(!expected.is_empty());
    client.order.clear();
    assert_eq!(
        fleet
            .manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                &[stable],
                &next
            ))
            .unwrap(),
        [] as [PeerId; 0]
    );
    let _waiter = arm(&mut fleet);
    assert!(fleet.manager.selection_deferred(FAMILY));
    fleet.manager.owe_eor(mover, FAMILY);
    assert_eq!(
        fleet
            .manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                &[mover],
                &next
            ))
            .unwrap(),
        [] as [PeerId; 0]
    );
    client.read(&mut fleet.receivers[2]);
    assert!(
        client.order.is_empty(),
        "OLD bodies were changed during selection: {:?}",
        client.order
    );
    assert_eq!(client.markers, 0);
    fleet.manager.expire_selection_deferral();
    for _ in 0..64 {
        if fleet.manager.unicast_release_runnable() {
            fleet.manager.advance_unicast_release();
        } else if fleet.manager.next_late_release_join().is_some() {
            fleet.manager.recover_late_release_join();
        } else {
            break;
        }
        client.read(&mut fleet.receivers[2]);
    }
    client.read(&mut fleet.receivers[2]);
    assert_eq!(client.order.first(), Some(&(false, dead, 0)));
    assert_eq!(client.routes, expected);
    assert_eq!(client.markers, 1);
    assert!(!fleet.manager.dirty_peers.contains(&mover));
}

#[test]
fn free_family_growth_under_pressure_does_not_delay_the_client_or_count_its_sibling() {
    let free = Prefix::V6(Ipv6Prefix::new("2001:db8:54::".parse().unwrap(), 48));
    let mut fleet = replacement_readiness_fleet(&deny_prefixes_chain(&[free]));
    let (mover, stable, incumbent) = (fleet.members[0], fleet.members[1], fleet.members[3]);
    let next = deny_prefixes_chain(&[]);
    assert_eq!(
        fleet
            .manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                &[incumbent],
                &next
            ))
            .unwrap(),
        [] as [PeerId; 0]
    );
    let _waiter = arm(&mut fleet);
    let manager = &mut fleet.manager;
    assert!(manager.selection_deferred(FAMILY));
    assert!(!manager.selection_deferred((Afi::Ipv6, Safi::Unicast)));
    assert!(
        !manager
            .initial_group_admitted(mover)
            .unwrap()
            .contains(&ExactExportKey::Unicast(free, 0))
    );
    let used = manager.pending_group_admitted.bytes();
    manager.pending_group_admitted.set_test_daemon_limit(used);
    assert_eq!(
        manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                &[mover],
                &next
            ))
            .unwrap(),
        [] as [PeerId; 0]
    );
    let mut received = Client::default();
    received.read(&mut fleet.receivers[0]);
    assert!(received.routes.contains_key(&(free, 0)));
    assert_eq!(received.markers, 0);
    assert!(manager.initial_group_admitted(stable).is_some());
    assert!(manager.group_recovery_fallback(stable).is_none());
    assert_eq!(
        manager.group_recovery_fallback(mover).unwrap().as_str(),
        "daemon_limit"
    );
    assert!(!manager.dirty_peers.contains(&stable));
    let episodes = || {
        super::super::counter_metric_value(
            &manager.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", "daemon_limit")],
        )
    };
    assert!((episodes() - 1.).abs() < f64::EPSILON);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one permitted writer slot spans the held, free and exempt delivery phases"
)]
fn one_slot_delivers_permitted_free_and_exempt_rows_not_an_empty_release() {
    let host = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 191), 32);
    let ordinary = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let free = Prefix::V6(Ipv6Prefix::new("2001:db8:55::".parse().unwrap(), 48));
    let mut fleet =
        replacement_readiness_fleet(&deny_prefixes_chain(&[ordinary, Prefix::V4(host), free]));
    super::super::selection_deferral_dirty_rtbh::inject_host(&mut fleet.manager, host);
    let mover = fleet.members[0];
    while fleet.receivers[0].try_recv().is_ok() {}
    let next = community_chain(NEW);
    fleet
        .manager
        .replace_peer_export_policy_synchronously(fleet.members[3], Some(next.clone()))
        .unwrap();
    let _waiter = arm(&mut fleet);
    let m = &mut fleet.manager;
    let tx = m.outbound_peers[&mover].clone();
    let permits: Vec<_> = (1..tx.capacity())
        .map(|_| tx.clone().try_reserve_owned().unwrap())
        .collect();
    m.owe_eor(mover, FAMILY);
    assert_eq!(
        m.apply_export_policy_replacements_deferring_residual(batch_replacements(&[mover], &next))
            .unwrap(),
        [] as [PeerId; 0]
    );
    let mut client = Client::default();
    client.read(&mut fleet.receivers[0]);
    assert!(!client.routes.contains_key(&(ordinary, 0)));
    for key in [Prefix::V4(host), free] {
        assert!(
            client
                .routes
                .get(&(key, 0))
                .is_some_and(|(_, tags)| tags.contains(&NEW)),
            "immediate {key:?}: {:?}",
            client.order
        );
    }
    assert_eq!(client.markers, 0);
    for key in [ordinary, free] {
        let (reply, mut explanation) = oneshot::channel();
        m.handle_explain_advertised_route(mover, key, None, false, None, reply);
        let (reply, mut listing) = oneshot::channel();
        m.handle_query_routes_page_versioned(
            crate::update::RouteQueryScope::Advertised { peer: mover },
            Some(&crate::update::prefix_route_query_filter(key, |_| true)),
            None,
            None,
            8,
            reply,
        );
        if key == free {
            let explanation = explanation.try_recv().unwrap().unwrap();
            assert_eq!(
                explanation.route_peer,
                Some(peer_v4(Ipv4Addr::new(192, 0, 2, 54)))
            );
            let rows = listing.try_recv().unwrap().unwrap().routes;
            assert_eq!(rows.len(), 1);
            assert_eq!((rows[0].prefix, rows[0].path_id), (free, 0));
            assert!(rows[0].communities().contains(&NEW));
        } else {
            assert!(matches!(
                explanation.try_recv().unwrap(),
                Err(crate::update::ExplainAdvertisedRouteError::FailedPrecondition(_))
            ));
            assert!(matches!(
                listing.try_recv().unwrap(),
                Err(crate::update::RoutePageError::ResyncInProgress)
            ));
        }
    }
    m.expire_selection_deferral();
    let mut saw_ordinary = false;
    let mut markers = 0;
    for _ in 0..64 {
        while let Ok(u) = fleet.receivers[0].try_recv().map(delivered) {
            assert!(
                !u.announce.is_empty()
                    || u.unicast_withdrawals().next().is_some()
                    || !u.end_of_rib.is_empty(),
                "empty held delta consumed the only available permit"
            );
            saw_ordinary |= u
                .announce
                .iter()
                .any(|r| r.prefix == ordinary && r.path_id == 0 && r.communities().contains(&NEW));
            if u.end_of_rib.contains(&FAMILY) {
                assert!(saw_ordinary);
                markers += 1;
            }
        }
        assert!(
            !m.dirty_peers.contains(&mover),
            "filtered data must not displace its owner"
        );
        if m.unicast_release_runnable() {
            m.advance_unicast_release();
        } else if m.resync_tick_pending() {
            m.resync_dirty_peers_bounded();
        } else {
            break;
        }
    }
    drop(permits);
    assert!(saw_ordinary);
    assert_eq!(markers, 1);
}

#[test]
fn moved_then_private_receiver_gets_deferred_refresh_after_convergence() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    let mut fleet = replacement_readiness_fleet(&community_chain(OLD));
    let mover = fleet.members[0];
    let next = community_chain(NEW);
    fleet
        .manager
        .replace_peer_export_policy_synchronously(fleet.members[3], Some(next.clone()))
        .unwrap();
    let _waiter = arm(&mut fleet);
    let m = &mut fleet.manager;
    m.owe_eor(mover, FAMILY);
    assert_eq!(
        m.apply_export_policy_replacements_deferring_residual(batch_replacements(&[mover], &next))
            .unwrap(),
        [] as [PeerId; 0]
    );
    m.handle_route_refresh_request(mover, FAMILY.0, FAMILY.1);
    assert!(
        m.selection_deferred_refresh
            .get(&FAMILY)
            .is_some_and(|p| p.contains(&mover))
    );
    m.expire_selection_deferral();
    assert!(m.held_policy_page(mover, 0).is_some());
    m.replace_peer_export_policy_synchronously(mover, Some(peer_context_chain()))
        .unwrap();
    assert!(m.grouped_member_of(mover).is_none());
    let mut events = Vec::new();
    let mut refreshed = Vec::new();
    for _ in 0..64 {
        while let Ok(u) = fleet.receivers[0].try_recv().map(delivered) {
            if u.end_of_rib.contains(&FAMILY) {
                events.push("EoR");
            }
            if !u.refresh_markers.is_empty() {
                assert_eq!(
                    u.refresh_markers,
                    [(FAMILY.0, FAMILY.1, BoRR), (FAMILY.0, FAMILY.1, EoRR)]
                );
                events.push("refresh");
                refreshed.extend(u.announce.iter().map(|r| (r.prefix, r.path_id)));
            }
        }
        if m.unicast_release_runnable() {
            m.advance_unicast_release();
        } else if m.resync_tick_pending() {
            m.resync_dirty_peers_bounded();
        } else if m.deferred_refresh_pending() {
            m.retry_pending_refresh(mover);
        } else {
            break;
        }
    }
    refreshed.sort_unstable();
    assert_eq!(events, ["EoR", "refresh"]);
    assert_eq!(
        refreshed,
        [
            (
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
                0
            ),
            (Prefix::V4(fleet.shared_prefix), 0)
        ]
    );
}

#[test]
fn rollback_without_a_saved_list_keeps_existing_writer_admission() {
    let mut fleet = replacement_readiness_fleet(&deny_prefixes_chain(&[]));
    let (mover, incumbent) = (fleet.members[0], fleet.members[3]);
    let dead = Prefix::V4(fleet.shared_prefix);
    let next = deny_prefixes_chain(&[dead]);
    fleet
        .manager
        .replace_peer_export_policy_synchronously(incumbent, Some(next.clone()))
        .unwrap();
    let mut client = Client::default();
    fleet
        .manager
        .handle_route_refresh_request(mover, FAMILY.0, FAMILY.1);
    client.read(&mut fleet.receivers[0]);
    assert!(client.routes.contains_key(&(dead, 0)));
    client.markers = 0;
    client.order.clear();
    let _waiter = arm(&mut fleet);
    let m = &mut fleet.manager;
    // Start at LAN-3645's specified boundary, without simulating a cap
    // failure. The live receiver still owns all of its actual OLD routes.
    m.release_group_admitted_keys(mover);
    assert!(m.initial_group_admitted(mover).is_none());
    let result = m
        .restore_export_policy_replacements_deferring_residual(batch_replacements(&[mover], &next))
        .unwrap();
    assert_eq!(
        result,
        [crate::update::PeerExportPolicyRestoreReceipt::Restored {
            peer: mover,
            original_matched: false,
        }]
    );
    client.read(&mut fleet.receivers[0]);
    assert!(m.selection_deferred(FAMILY));
    assert_eq!((client.order.as_slice(), client.markers), (&[][..], 0));
    // The release sends what the new policy withdraws.
    m.expire_selection_deferral();
    for _ in 0..64 {
        m.advance_unicast_release();
        m.resync_dirty_peers_bounded();
        client.read(&mut fleet.receivers[0]);
    }
    assert_eq!(client.order.first(), Some(&(false, dead, 0)));
    assert!(!client.routes.contains_key(&(dead, 0)));
    assert!(m.group_recovery_fallback(mover).is_none());
    for cause in ["peer_limit", "daemon_limit", "allocation_failure"] {
        let count = super::super::counter_metric_value(
            &m.metrics,
            "bgp_update_group_recovery_fallback_total",
            &[("cause", cause)],
        );
        assert!(count.abs() < f64::EPSILON);
    }
}

#[test]
fn held_policy_page_keeps_local_export_pending_after_deferral_expiry() {
    let ordinary = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let host = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 32);
    let free = Prefix::V6(Ipv6Prefix::new("2001:db8:55::".parse().unwrap(), 48));
    let mut fleet =
        replacement_readiness_fleet(&deny_prefixes_chain(&[ordinary, Prefix::V4(host), free]));
    super::super::selection_deferral_dirty_rtbh::inject_host(&mut fleet.manager, host);
    let mover = fleet.members[0];
    while fleet.receivers[0].try_recv().is_ok() {}
    let next = community_chain(NEW);
    fleet
        .manager
        .replace_peer_export_policy_synchronously(fleet.members[3], Some(next.clone()))
        .unwrap();
    let _waiter = arm(&mut fleet);
    let m = &mut fleet.manager;
    let tx = m.outbound_peers[&mover].clone();
    let permits: Vec<_> = (1..tx.capacity())
        .map(|_| tx.clone().try_reserve_owned().unwrap())
        .collect();
    m.owe_eor(mover, FAMILY);
    assert_eq!(
        m.apply_export_policy_replacements_deferring_residual(batch_replacements(&[mover], &next))
            .unwrap(),
        [] as [PeerId; 0]
    );
    let mut client = Client::default();
    client.read(&mut fleet.receivers[0]);
    assert!(!client.routes.contains_key(&(ordinary, 0)));
    m.expire_selection_deferral();
    assert!(!m.selection_deferred(FAMILY));
    assert!(m.held_policy_page(mover, 0).is_some());

    let Prefix::V4(ordinary_v4) = ordinary else {
        unreachable!()
    };
    let mut local = make_route(ordinary_v4, Ipv4Addr::new(198, 51, 100, 54));
    set_peer(&mut local, crate::PeerId::LOCAL);
    local.origin_type = crate::route::RouteOrigin::Local;
    local.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(400),
    ]);
    let (reply, mut result) = oneshot::channel();
    m.handle_update(RibUpdate::InjectRoute {
        route: local,
        reply,
    });
    result.try_recv().unwrap().unwrap();
    assert!(m.held_policy_page(mover, 0).is_some());

    let readback = |m: &mut RibManager| {
        let (reply, mut response) = oneshot::channel();
        m.handle_update(RibUpdate::QueryLocalRouteExport {
            keys: vec![Some((ordinary, 0))],
            managed: None,
            resume: None,
            page_size: 10,
            reply,
        });
        let page = response.try_recv().unwrap().unwrap();
        let row = page.routes[0]
            .peers
            .iter()
            .find(|row| row.peer == mover.addr())
            .expect("member row");
        (row.disposition, row.reason.clone())
    };
    assert_eq!(
        readback(m),
        (
            crate::update::RouteExportDisposition::Pending,
            "outbound_resync".to_string(),
        ),
        "a held policy page keeps the local row uncommitted after deferral expiry"
    );

    drop(permits);
    let mut saw_ordinary = false;
    for _ in 0..64 {
        while let Ok(update) = fleet.receivers[0].try_recv().map(delivered) {
            saw_ordinary |= update
                .announce
                .iter()
                .any(|r| r.prefix == ordinary && r.path_id == 0 && r.communities().contains(&NEW));
        }
        if m.unicast_release_runnable() {
            m.advance_unicast_release();
        } else if m.resync_tick_pending() {
            m.resync_dirty_peers_bounded();
        } else {
            break;
        }
    }
    assert!(saw_ordinary);
    assert_eq!(
        readback(m),
        (
            crate::update::RouteExportDisposition::Committed,
            String::new(),
        ),
        "the released local row is committed"
    );
}

mod actor_schedules;
mod double_move;
mod fallback_counts;
mod intake;
mod large_handback;
mod release_growth;
mod status;
mod unrecorded_movers;
