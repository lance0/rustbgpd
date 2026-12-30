//! Policy contents can recur. Retired numbers and their metric labels cannot.

use super::*;
use crate::manager::grouped_move_work::measured;

pub(super) fn join(
    manager: &mut RibManager,
    peer: PeerId,
    session: u64,
    previous: Option<u64>,
    policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(8);
    let mut update = super::super::lifecycle::test_peer_up(peer, session, tx);
    let RibUpdate::PeerUp {
        supersedes,
        is_ebgp,
        route_reflector_client,
        export_policy,
        ..
    } = &mut update
    else {
        unreachable!()
    };
    *supersedes = previous.and_then(std::num::NonZeroU64::new);
    *is_ebgp = false;
    *route_reflector_client = true;
    *export_policy = policy;
    manager.handle_update(update);
    rx
}

#[test]
fn distinct_reloads_retain_only_the_live_group_and_policy() {
    let (mut manager, peers, _rx) = direct_clean_transition_manager(4, 0, None);
    let mut previous = manager.grouped_member_of(peers[0]).unwrap();
    for generation in 1..=5_000 {
        let policy = community_chain(0xfde9_0000 + generation);
        let residual = manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                &peers, &policy,
            ))
            .unwrap();
        assert_eq!(residual, Vec::<PeerId>::new());
        let gid = manager.grouped_member_of(peers[0]).unwrap();
        assert!(gid > previous);
        for &peer in &peers {
            assert_eq!(manager.grouped_member_of(peer), Some(gid));
        }
        let [(keys, _), (chains, _)] = manager.update_groups.fleet_registry_shape();
        assert_eq!((keys, chains), (1, 1), "reload {generation}");
        previous = gid;
    }
    assert_metric(
        gauge_metric_value(&manager.metrics, "bgp_update_group_keys", &[]),
        5_001.0,
        "lifetime group allocations",
    );
}

#[test]
fn only_the_retired_member_series_is_removed_once() {
    let (mut manager, peers, _rx) = direct_clean_transition_manager(4, 0, None);
    let policy = community_chain(0xfde9_0001);
    let old = manager.grouped_member_of(peers[0]).unwrap();
    manager
        .replace_peer_export_policy_synchronously(peers[0], Some(policy.clone()))
        .unwrap();
    let live = manager.grouped_member_of(peers[0]).unwrap();
    assert_ne!(old, live);
    let name = "bgp_update_group_members";
    assert_metric(
        gauge_metric_value(&manager.metrics, name, &[("group", &old.to_string())]),
        3.0,
        "original group",
    );
    let ((), work) = measured(|| {
        for &peer in &peers[1..] {
            manager
                .replace_peer_export_policy_synchronously(peer, Some(policy.clone()))
                .unwrap();
        }
        // Another membership refresh must not attempt removal again.
        manager.handle_update(RibUpdate::PeerDown {
            peer: peers[0],
            session_id: 0,
        });
    });
    assert_eq!(work.total("group series removals"), 1);
    let families = manager.metrics.registry().gather();
    let family = families
        .iter()
        .find(|family| family.name() == name)
        .unwrap();
    assert_eq!(family.get_metric().len(), 1, "no stale zero-valued series");
    assert_metric(
        gauge_metric_value(&manager.metrics, name, &[("group", &live.to_string())]),
        3.0,
        "surviving group",
    );
}
