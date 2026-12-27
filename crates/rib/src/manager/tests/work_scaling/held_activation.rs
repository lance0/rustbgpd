//! A selection hold settles every receiver in one turn. Refusing the
//! admission proof must not multiply a shared host recount by the number
//! of receivers, even when split horizon gives them different receipts.

use super::*;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const WAITER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
const WAITER_SESSION: u64 = 99;
const OWN_HOSTS: usize = 2;

fn deferred_manager() -> RibManager {
    let (_tx, manager) = manager();
    manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(WAITER).into(),
            families: vec![FAMILY],
        }],
    })
}

/// A policy no member shares, so the waiter registers as a private peer and
/// contributes no group-view work to the measured hold activation.
fn private_policy() -> rustbgpd_policy::PolicyChain {
    let mut chain = deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))]);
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
}

/// The configured waiter's GR-advertised family arms the deferral gate
/// during this registration, so the call is the whole hold activation.
fn connect_waiter(manager: &mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(WAITER);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: WAITER_SESSION,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(4096);
    let mut up = test_peer_up(peer, WAITER_SESSION, tx);
    if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
        *export_policy = Some(private_policy());
    }
    manager.handle_update(up);
    rx
}

/// Run one daemon-limit hold activation and return `(visits, table_rows)`.
///
/// Only the first eight members source hosts, so both fleet sizes have
/// the same table and larger fleets include non-sourcing receivers too.
fn hold_activation(refused_members: usize, rows: usize, own_hosts: usize) -> (usize, usize) {
    let mut manager = deferred_manager();
    let mut receivers = members(&mut manager, refused_members, false, None);
    manager.handle_update(routes_from(external(), 0, 1, rows));
    if own_hosts > 0 {
        for index in 0..SMALL {
            manager.handle_update(routes_from(member(index), 1, 100 + index, own_hosts));
        }
        manager.handle_update(test_routes_received(
            external(),
            vec![make_route(
                Ipv4Prefix::new(Ipv4Addr::new(10, 42, 0, 0), 16),
                Ipv4Addr::new(198, 51, 100, 1),
            )],
        ));
    }
    drain_route_chunks(&mut manager);
    let hosts = rows + SMALL * own_hosts;
    let aggregates = usize::from(own_hosts > 0);
    let sent_hosts = |index| hosts - if index < SMALL { own_hosts } else { 0 };
    for (index, rx) in receivers.iter_mut().enumerate() {
        assert_eq!(
            drain(std::slice::from_mut(rx)),
            (sent_hosts(index) + aggregates, 0)
        );
    }
    assert!(
        !manager.selection_deferred(FAMILY),
        "the gate is dormant until its waiter registers"
    );
    let group = manager
        .grouped_member_of(member(0))
        .expect("members share a group");
    assert_eq!(
        manager.grouped_member_of(member(refused_members - 1)),
        Some(group),
        "the fixture stages one group"
    );
    let table_rows = manager.group_ribs[&group].table.len();
    assert_eq!(table_rows, hosts + aggregates);

    manager.pending_group_admitted.set_test_daemon_limit(0);
    let mut waiter = None;
    let work = checkpoints_in(|| waiter = Some(connect_waiter(&mut manager)));
    let _waiter = waiter.expect("the waiter registered");
    assert!(manager.selection_deferred(FAMILY), "the hold armed");
    for index in 0..refused_members {
        let peer = member(index);
        assert!(
            manager.group_recovery_fallback(peer).is_some_and(|cause| {
                cause == crate::manager::update_groups::RecoveryFallbackCause::DaemonLimit
            }),
            "member {index} must be refused for the daemon limit, not skipped"
        );
        let stored = manager
            .initial_group_admitted_counts(peer)
            .unwrap_or_else(|| panic!("member {index} has no admission receipt"));
        assert_eq!(
            [stored[6], stored[7]],
            [sent_hosts(index), 0],
            "member {index} host receipt from the group topology"
        );
    }
    assert_eq!(drain(&mut receivers), (0, 0), "refusal must not send");
    let visits = work.get("grouped_advertised_input").copied().unwrap_or(0);
    (visits, table_rows)
}

#[test]
fn hold_activation_counts_hosts_at_most_once_per_group() {
    for (rows, own_hosts) in [(ROUTES, 0), (ROUTES * 4, 0), (ROUTES, OWN_HOSTS)] {
        let small = hold_activation(SMALL, rows, own_hosts);
        let large = hold_activation(LARGE, rows, own_hosts);
        eprintln!("rows={rows} own={own_hosts} K=8 {small:?} K=32 {large:?}");
        assert_eq!(small, large, "more receivers must not add table visits");
        assert!(large.0 <= large.1, "more than one table walk: {large:?}");
    }
}

#[test]
fn refused_host_counts_match_the_wire_with_member_overlays() {
    use crate::manager::tests::exportability::MockExactExportEncoder;
    use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
    use crate::update::ExactExportKey;

    let mut manager = deferred_manager();
    let mut receivers = members(&mut manager, SMALL, true, None);
    let encoder = MockExactExportEncoder::accepting(1);
    encoder.set_profile(1, [ExactExportKey::Unicast(Prefix::V4(prefix(1, 2)), 0)]);
    manager.peer_export_encoders.insert(member(1), encoder);
    let config = limit_config(&[(member(2), Some(2), None)], &[]);
    prepare(&mut manager, 1, config).unwrap();
    apply(&mut manager, 1, true).unwrap();
    let mut update = routes_from(external(), 0, 1, ROUTES);
    if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
        // A global suppression naming the member too must count only once.
        for (route, tags) in announced
            .iter_mut()
            .zip([vec![RS_AS, 65_100], vec![65_100]])
        {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities(tags));
            });
        }
    }
    manager.handle_update(update);
    drain_route_chunks(&mut manager);
    let sent: Vec<_> = receivers
        .iter_mut()
        .map(|rx| drain(std::slice::from_mut(rx)))
        .collect();
    assert_eq!(&sent[..4], &[(6, 0), (6, 0), (2, 0), (7, 0)]);
    manager.pending_group_admitted.set_test_daemon_limit(0);
    let work = checkpoints_in(|| {
        let _waiter = connect_waiter(&mut manager);
    });
    for (index, (hosts, _)) in sent.into_iter().enumerate() {
        let peer = member(index);
        assert!(manager.group_recovery_fallback(peer).is_some());
        let counts = manager.initial_group_admitted_counts(peer).unwrap();
        assert_eq!([counts[6], counts[7]], [hosts, 0], "member {index}");
    }
    assert!(work["grouped_advertised_input"] <= ROUTES);
    assert_eq!(drain(&mut receivers), (0, 0));
}

#[test]
fn refused_host_counts_include_the_sources_eligible_alternate() {
    let mut manager = deferred_manager();
    let mut receivers: Vec<_> = (0..SMALL)
        .map(|index| {
            let (tx, rx) = mpsc::channel(16);
            let mut up = test_peer_up(member(index), 1, tx);
            if let RibUpdate::PeerUp {
                per_client_best, ..
            } = &mut up
            {
                *per_client_best = true;
            }
            manager.handle_update(up);
            rx
        })
        .collect();
    for (source, session, pref, rows) in [(member(0), 1, 200, ROUTES), (external(), 0, 100, 3)] {
        let mut update = routes_from(source, session, 1, rows);
        if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
            for route in announced {
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.retain(|a| !matches!(a, PathAttribute::LocalPref(_)));
                    attrs.push(PathAttribute::LocalPref(pref));
                });
            }
        }
        manager.handle_update(update);
        drain_route_chunks(&mut manager);
    }
    assert_eq!(drain(&mut receivers[..1]), (3, 0));
    assert_eq!(drain(&mut receivers[1..]), ((SMALL - 1) * ROUTES, 0));
    manager.pending_group_admitted.set_test_daemon_limit(0);
    let _waiter = connect_waiter(&mut manager);
    for index in 0..SMALL {
        let peer = member(index);
        assert!(manager.group_recovery_fallback(peer).is_some());
        let counts = manager.initial_group_admitted_counts(peer).unwrap();
        assert_eq!(counts[6], if index == 0 { 3 } else { ROUTES });
    }
    assert_eq!(drain(&mut receivers), (0, 0));
}
