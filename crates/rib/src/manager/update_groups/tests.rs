use crate::PeerId;
use crate::test_support::peer_v4;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustbgpd_policy::{Policy, PolicyStatement, RouteModifications};
use rustbgpd_wire::{
    Ipv4Prefix, Ipv6Prefix, MplsLabelEntry, Origin, PathAttribute, RouteDistinguisher, VpnNlri,
    VpnPrefix,
};

use super::*;
use crate::manager::distribution::OutboundCommitBatch;

impl UpdateGroupRegistry {
    /// Construct the holes left by distinct retired policies without a quadratic reload loop.
    pub(in crate::manager) fn add_retired_groups(&mut self, count: usize) {
        self.next_group += count;
        self.next_chain += count;
    }
}

#[test]
fn canceled_update_group_snapshot_does_not_invoke_builder() {
    let (reply, receiver) = tokio::sync::oneshot::channel::<UpdateGroupSnapshot>();
    drop(receiver);
    send_update_group_snapshot(reply, |_| panic!("canceled query materialized"));
}

fn test_snapshot_row(peer: PeerId) -> UpdateGroupPeerSnapshot {
    let input = UpdateGroupClassifierInput {
        sole_neighbor: false,
        policy_fingerprint: None,
        policy_provenance: None,
        policy_requires_peer_context: false,
        target_is_ebgp: true,
        target_is_rr_client: false,
        target_local_role: None,
        interpret_rfc1997: Rfc1997Export::Enforce,
        sendable_families: vec![(Afi::Ipv4 as u16, Safi::Unicast as u8)],
        llgr_families: Vec::new(),
        add_path_send: false,
        per_client_best: false,
        orr_vantage: None,
        orf_installed: false,
        conditional_advertisement: false,
    };
    UpdateGroupPeerSnapshot {
        peer,
        classification: classify_update_group(input.clone()),
        input,
        runtime_membership: "group:0".to_string(),
    }
}

fn unsorted_mixed_snapshot_peers() -> Vec<PeerId> {
    [
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    ]
    .into_iter()
    .map(PeerId::from_addr)
    .collect()
}

#[test]
fn snapshot_peer_order_key_is_fixed_stack_storage() {
    fn require_copy<T: Copy>(value: T) -> T {
        value
    }

    let v4: [u8; 17] = snapshot_peer_order_key(peer_v4(Ipv4Addr::new(192, 0, 2, 7)));
    let v6: [u8; 17] = snapshot_peer_order_key(PeerId::from_addr(IpAddr::V6(Ipv6Addr::new(
        0x2001, 0xdb8, 1, 2, 3, 4, 5, 6,
    ))));
    assert_eq!(v4, [0, 192, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        v6,
        [
            1, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6
        ]
    );
    assert_eq!(std::mem::size_of_val(&require_copy(v4)), 17);
    assert_eq!(std::mem::align_of_val(&v6), 1);
    assert!(!std::mem::needs_drop::<[u8; 17]>());
}

#[test]
fn snapshot_materializer_uses_stack_key_for_fixed_mixed_roster() {
    let (reply, _receiver) = tokio::sync::oneshot::channel::<UpdateGroupSnapshot>();
    let mut peers = Vec::with_capacity(1_000);
    for index in (0..500_u32).rev() {
        peers.push(PeerId::from_addr(IpAddr::V6(Ipv6Addr::from(
            0x2001_0db8_0000_0000_0000_0000_0000_0000_u128 + u128::from(index),
        ))));
        peers.push(peer_v4(Ipv4Addr::from(0x0a00_0000 + index)));
    }
    let expected = (0..500_u32)
        .map(|index| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + index)))
        .chain((0..500_u128).map(|index| {
            IpAddr::V6(Ipv6Addr::from(
                0x2001_0db8_0000_0000_0000_0000_0000_0000_u128 + index,
            ))
        }))
        .collect::<Vec<_>>();
    SNAPSHOT_PEER_ORDER_KEY_CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
    let mut builds = 0;

    let snapshot = materialize_update_group_snapshot(&reply, &mut peers, |peer| {
        builds += 1;
        test_snapshot_row(peer)
    })
    .expect("open snapshot query materializes");

    assert_eq!(snapshot.peers.len(), 1_000);
    assert_eq!(builds, 1_000);
    assert!(
        SNAPSHOT_PEER_ORDER_KEY_CALLS.load(std::sync::atomic::Ordering::Relaxed) >= 1_000,
        "the materializer must route every peer through the stack key helper"
    );
    assert_eq!(
        snapshot
            .peers
            .into_iter()
            .map(|row| row.peer.addr())
            .collect::<Vec<_>>(),
        expected,
        "snapshot order is independently derived from the legacy family/address contract"
    );
}

#[test]
fn canceled_update_group_snapshot_stops_between_sorted_rows() {
    let (reply, receiver) = tokio::sync::oneshot::channel::<UpdateGroupSnapshot>();
    let mut receiver = Some(receiver);
    let mut peers = unsorted_mixed_snapshot_peers();
    let mut observed = Vec::new();

    let snapshot = materialize_update_group_snapshot(&reply, &mut peers, |peer| {
        observed.push(peer);
        if observed.len() == 3 {
            drop(receiver.take());
        }
        test_snapshot_row(peer)
    });

    assert!(snapshot.is_none(), "a canceled snapshot must not be sent");
    assert_eq!(
        observed,
        vec![
            peer_v4(Ipv4Addr::new(10, 0, 0, 1)),
            peer_v4(Ipv4Addr::new(192, 0, 2, 1)),
            peer_v4(Ipv4Addr::new(192, 0, 2, 2)),
        ],
        "cancellation after K=3 row builds must stop before row K+1"
    );
}

#[test]
fn canceled_after_address_collection_does_not_sort_or_build_rows() {
    let (reply, receiver) = tokio::sync::oneshot::channel::<UpdateGroupSnapshot>();
    let mut peers = unsorted_mixed_snapshot_peers();
    let collected_order = peers.clone();
    drop(receiver);

    let snapshot = materialize_update_group_snapshot(&reply, &mut peers, |_| {
        panic!("canceled snapshot built a row")
    });

    assert!(snapshot.is_none());
    assert_eq!(
        peers, collected_order,
        "post-collection cancellation must be observed before sorting"
    );
}

#[test]
fn cancellation_from_last_row_does_not_complete_snapshot() {
    let (reply, receiver) = tokio::sync::oneshot::channel::<UpdateGroupSnapshot>();
    let mut receiver = Some(receiver);
    let mut peers = unsorted_mixed_snapshot_peers();
    let row_count = peers.len();
    let mut built = 0;

    let snapshot = materialize_update_group_snapshot(&reply, &mut peers, |peer| {
        built += 1;
        if built == row_count {
            drop(receiver.take());
        }
        test_snapshot_row(peer)
    });

    assert_eq!(built, row_count, "the receiver closes from the final row");
    assert!(
        snapshot.is_none(),
        "final cancellation must prevent completing the snapshot"
    );
}

#[test]
fn update_group_snapshot_preserves_legacy_mixed_address_order() {
    let (reply, receiver) = tokio::sync::oneshot::channel::<UpdateGroupSnapshot>();
    let mut peers = unsorted_mixed_snapshot_peers();
    send_update_group_snapshot(reply, |reply| {
        materialize_update_group_snapshot(reply, &mut peers, test_snapshot_row)
    });

    let snapshot = receiver
        .blocking_recv()
        .expect("complete snapshot is delivered");
    assert_eq!(
        snapshot
            .peers
            .iter()
            .map(|row| row.peer.addr())
            .collect::<Vec<_>>(),
        vec![
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        ]
    );
}
use crate::test_support::make_route;

fn comparison_key() -> GroupKey {
    GroupKey {
        chain: Some(1),
        target_is_ebgp: true,
        target_is_rr_client: false,
        target_local_role: None,
        interpret_rfc1997: Rfc1997Export::Enforce,
        sendable_ipv4_unicast: true,
        sendable_ipv6_unicast: false,
        sendable_vpnv4: false,
        sendable_vpnv6: false,
        owns_evpn: false,
        rtc_negotiated: false,
        per_client_best: false,
        llgr_families: vec![(1, 1)],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GrowthSnapshot {
    key_slots: usize,
    interned_chains: usize,
    registered_members: usize,
    active_cells: usize,
    active_cell_members: usize,
    inactive_key_slots: usize,
    dirty_peers: usize,
    regroup_baselines: usize,
    extra_withdraw_sets: usize,
}

fn growth_snapshot(manager: &RibManager) -> GrowthSnapshot {
    let active_cells = manager.group_ribs.len();
    GrowthSnapshot {
        key_slots: manager.update_groups.groups.len(),
        interned_chains: manager.update_groups.chains.len(),
        registered_members: manager.update_groups.members.len(),
        active_cells,
        active_cell_members: manager
            .group_ribs
            .values()
            .map(|group| group.members.len())
            .sum(),
        inactive_key_slots: manager
            .update_groups
            .groups
            .len()
            .saturating_sub(active_cells),
        dirty_peers: manager.dirty_peers.len(),
        regroup_baselines: manager.pending_regroup_baseline.len(),
        extra_withdraw_sets: manager.pending_extra_withdraws.len(),
    }
}

fn empty_policy(default_action: PolicyAction) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: Vec::new(),
        default_action,
    }])
}

fn register_growth_peer(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
) -> tokio::sync::mpsc::Receiver<crate::update::OutboundRouteUpdate> {
    let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel(16);
    manager.handle_update(crate::RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    assert_eq!(
        outbound_rx.try_recv().unwrap().end_of_rib,
        vec![(Afi::Ipv4, Safi::Unicast)]
    );
    outbound_rx
}

#[test]
fn registration_of_rr_non_client_uses_the_authoritative_group_build() {
    let mut manager = staging_manager();
    manager.cluster_id = Some(Ipv4Addr::LOCALHOST);
    let _receiver = register_growth_peer(&mut manager, MEMBER, 1);
    assert!(manager.grouped_member_of(MEMBER).is_some());
}

#[test]
fn registration_with_a_blocking_role_uses_the_authoritative_group_build() {
    let mut manager = staging_manager();
    manager.first_group_build_min_routes = 0;
    manager.handle_update(crate::RibUpdate::SetPeerExportContext {
        peer: MEMBER,
        session_id: 1,
        local_role: Some(BgpRole::Customer),
    });
    // This helper requires the initial EoR immediately after PeerUp.
    let _receiver = register_growth_peer(&mut manager, MEMBER, 1);
    let gid = manager.grouped_member_of(MEMBER).expect("group installed");
    assert_eq!(manager.group_ribs[&gid].local_role, Some(BgpRole::Customer));
    assert!(manager.pending_initial_registrations.is_empty());
}

fn replace_growth_policy(manager: &mut RibManager, peer: PeerId, policy: Option<PolicyChain>) {
    assert_eq!(
        manager.replace_peer_export_policy_synchronously(peer, policy),
        Ok(())
    );
}

/// Load-bearing bounded-growth regression: removing the production
/// membership erase in `remove_update_group_member`, or the empty-cell
/// reap in `leave_group_without_gauge_refresh`, makes the post-delete
/// snapshot differ from `quiescent` on the first completed cycle.
#[test]
fn repeated_regroup_delete_recreate_returns_to_bounded_state() {
    const REPEATED_CYCLES: u64 = 16;
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
    let mut manager = RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, 45));
    let permit = empty_policy(PolicyAction::Permit);
    let deny = empty_policy(PolicyAction::Deny);

    // Only the reusable policy-free profile remains after teardown.
    let receiver = register_growth_peer(&mut manager, peer, 1);
    replace_growth_policy(&mut manager, peer, Some(permit.clone()));
    replace_growth_policy(&mut manager, peer, Some(deny.clone()));
    replace_growth_policy(&mut manager, peer, None);
    manager.handle_update(crate::RibUpdate::PeerDown {
        peer,
        session_id: 1,
    });
    manager.handle_update(crate::RibUpdate::PeerDeleted {
        peer,
        label: None,
        keep_series: false,
    });
    drop(receiver);

    let active = GrowthSnapshot {
        key_slots: 1,
        interned_chains: 0,
        registered_members: 1,
        active_cells: 1,
        active_cell_members: 1,
        inactive_key_slots: 0,
        dirty_peers: 0,
        regroup_baselines: 0,
        extra_withdraw_sets: 0,
    };
    let with_policy = GrowthSnapshot {
        key_slots: 2,
        interned_chains: 1,
        inactive_key_slots: 1,
        ..active
    };
    let quiescent = GrowthSnapshot {
        key_slots: 1,
        interned_chains: 0,
        registered_members: 0,
        active_cells: 0,
        active_cell_members: 0,
        inactive_key_slots: 1,
        dirty_peers: 0,
        regroup_baselines: 0,
        extra_withdraw_sets: 0,
    };
    assert_eq!(growth_snapshot(&manager), quiescent, "warm-up teardown");

    for cycle in 0..REPEATED_CYCLES {
        let session_id = cycle + 2;
        let receiver = register_growth_peer(&mut manager, peer, session_id);
        assert_eq!(growth_snapshot(&manager), active, "cycle {cycle}: join");

        replace_growth_policy(&mut manager, peer, Some(permit.clone()));
        assert_eq!(
            growth_snapshot(&manager),
            with_policy,
            "cycle {cycle}: first regroup"
        );
        replace_growth_policy(&mut manager, peer, Some(deny.clone()));
        assert_eq!(
            growth_snapshot(&manager),
            with_policy,
            "cycle {cycle}: second regroup"
        );
        replace_growth_policy(&mut manager, peer, None);
        assert_eq!(
            growth_snapshot(&manager),
            active,
            "cycle {cycle}: return regroup"
        );

        manager.handle_update(crate::RibUpdate::PeerDown { peer, session_id });
        manager.handle_update(crate::RibUpdate::PeerDeleted {
            peer,
            label: None,
            keep_series: false,
        });
        drop(receiver);
        assert_eq!(
            growth_snapshot(&manager),
            quiescent,
            "cycle {cycle}: delete must return to the bounded steady state"
        );
    }
}

fn compare(manager: &mut RibManager, left: PeerId, right: PeerId) -> UpdateGroupPeerComparison {
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    manager.handle_update(crate::RibUpdate::QueryNeighborRibSnapshots {
        peers: vec![left],
        comparison: Some((left, right)),
        include_retained: crate::RetainedRows::None,
        reply: tx,
    });
    rx.try_recv().unwrap().comparison.unwrap()
}

#[test]
fn comparison_reasons_cover_every_group_key_axis() {
    use UpdateGroupComparisonDifference as D;
    let base = comparison_key();
    macro_rules! check {
        ($field:ident = $value:expr => $reason:expr) => {{
            let mut key = base.clone();
            key.$field = $value;
            assert_eq!(grouped_differences(&base, &key), vec![$reason]);
        }};
    }
    check!(chain = Some(2) => D::ExportPolicy);
    check!(target_is_ebgp = false => D::SessionKind);
    check!(target_is_rr_client = true => D::RouteReflectorClient);
    check!(target_local_role = Some(1) => D::LocalRole);
    check!(interpret_rfc1997 = Rfc1997Export::RelayNoExport => D::Rfc1997Mode);
    check!(interpret_rfc1997 = Rfc1997Export::RelayReceived => D::Rfc1997Mode);
    check!(sendable_ipv4_unicast = false => D::NegotiatedFamilies);
    check!(sendable_ipv6_unicast = true => D::NegotiatedFamilies);
    check!(sendable_vpnv4 = true => D::NegotiatedFamilies);
    check!(sendable_vpnv6 = true => D::NegotiatedFamilies);
    check!(owns_evpn = true => D::NegotiatedFamilies);
    check!(rtc_negotiated = true => D::NegotiatedFamilies);
    check!(per_client_best = true => D::PerClientBest);
    check!(llgr_families = vec![(2, 1)] => D::LlgrFamilies);
    let mut combined = base.clone();
    combined.chain = None;
    combined.target_is_ebgp = false;
    combined.sendable_ipv4_unicast = false;
    combined.sendable_ipv6_unicast = true;
    combined.llgr_families.clear();
    assert_eq!(
        grouped_differences(&base, &combined),
        vec![
            D::ExportPolicy,
            D::SessionKind,
            D::NegotiatedFamilies,
            D::LlgrFamilies,
        ]
    );
}

#[test]
fn comparison_verdicts_use_runtime_identity_and_preserve_sides() {
    use UpdateGroupComparisonMembership as M;
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
    let mut manager = RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    manager.update_groups.groups = [0, 1]
        .map(|id| {
            (
                id,
                RegisteredGroup {
                    key: comparison_key(),
                    published: false,
                },
            )
        })
        .into();
    manager
        .update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(0));
    manager
        .update_groups
        .members
        .insert(OTHER1, GroupMembership::Grouped(1));
    let separate = compare(&mut manager, MEMBER, OTHER1);
    assert_eq!(separate.verdict, UpdateGroupComparisonVerdict::Separate);
    assert_eq!(separate.primary_update_group, "group:0");
    assert_eq!(separate.differences.len(), 0);
    assert_eq!(
        compare(&mut manager, MEMBER, OTHER2).verdict,
        UpdateGroupComparisonVerdict::Unknown
    );
    assert_eq!(
        compare(&mut manager, OTHER2, MEMBER).verdict,
        UpdateGroupComparisonVerdict::Unknown
    );
    let absent = PeerId::from_addr("192.0.2.254".parse().unwrap());
    assert_eq!(
        compare(&mut manager, OTHER2, absent).verdict,
        UpdateGroupComparisonVerdict::Unknown
    );

    for (private, expected) in [
        (GroupMembership::PolicyPeerContext, M::PolicyPeerContext),
        (GroupMembership::AddPathSend, M::AddPathSend),
        (GroupMembership::PerClientBest, M::PerClientBest),
        (GroupMembership::OrrVantage, M::OrrVantage),
        (GroupMembership::OrfInstalled, M::OrfInstalled),
        (GroupMembership::SlowPeer, M::SlowPeer),
        (GroupMembership::SoleNeighbor, M::SoleNeighbor),
        (
            GroupMembership::ConditionalAdvertisement,
            M::ConditionalAdvertisement,
        ),
    ] {
        manager.update_groups.members.insert(OTHER1, private);
        assert_eq!(
            compare(&mut manager, OTHER2, OTHER1).verdict,
            UpdateGroupComparisonVerdict::Unknown
        );
        let left = compare(&mut manager, OTHER1, MEMBER);
        let right = compare(&mut manager, MEMBER, OTHER1);
        assert_eq!(
            (left.verdict, left.primary_membership),
            (UpdateGroupComparisonVerdict::Private, expected)
        );
        assert_eq!(
            (right.verdict, right.comparison_membership),
            (UpdateGroupComparisonVerdict::Private, expected)
        );
        assert_eq!(right.primary_membership, M::Grouped);
    }
    manager
        .update_groups
        .members
        .insert(OTHER1, GroupMembership::Grouped(0));
    assert_eq!(
        compare(&mut manager, MEMBER, OTHER1).verdict,
        UpdateGroupComparisonVerdict::Shared
    );
}

#[test]
fn effective_distribution_mode_precedence_is_deterministic() {
    use crate::EffectiveDistributionMode;

    assert_eq!(
        classify_effective_distribution_mode(false, true, true, true),
        EffectiveDistributionMode::Unknown
    );
    assert_eq!(
        classify_effective_distribution_mode(true, true, true, true),
        EffectiveDistributionMode::AddPath
    );
    assert_eq!(
        classify_effective_distribution_mode(true, false, true, true),
        EffectiveDistributionMode::PerClientBest
    );
    assert_eq!(
        classify_effective_distribution_mode(true, false, false, true),
        EffectiveDistributionMode::Orr
    );
    assert_eq!(
        classify_effective_distribution_mode(true, false, false, false),
        EffectiveDistributionMode::SingleBest
    );
}

#[test]
fn uncommitted_policy_transition_cleanup_refuses_owned_groups() {
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
    let mut manager = RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    manager.group_ribs.insert(7, empty_group());
    assert!(manager.discard_uncommitted_policy_transition_group(7));
    assert!(!manager.group_ribs.contains_key(&7));

    let mut owned = empty_group();
    owned.members.insert(MEMBER);
    manager.group_ribs.insert(8, owned);
    assert!(!manager.discard_uncommitted_policy_transition_group(8));
    assert!(manager.group_ribs.contains_key(&8));
}

const MEMBER: PeerId = peer_v4(Ipv4Addr::new(10, 9, 0, 1));
const OTHER1: PeerId = peer_v4(Ipv4Addr::new(10, 9, 0, 2));
const OTHER2: PeerId = peer_v4(Ipv4Addr::new(10, 9, 0, 3));

fn prefix(n: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 100, n, 0), 24))
}

fn route(p: Prefix, src: PeerId) -> Route {
    let Prefix::V4(v4) = p else { unreachable!() };
    let IpAddr::V4(src4) = src.addr() else {
        unreachable!()
    };
    let mut route = make_route(v4, src4);
    route.peer = src;
    route
}

fn empty_group() -> GroupRibOut {
    GroupRibOut::new(
        None,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![(Afi::Ipv4, Safi::Unicast)],
        vec![],
        false,
        0,
    )
}

fn growth_prefix(index: u32) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + index), 32))
}

#[test]
fn source_attrs_grows_one_shard_per_insert() {
    let mut group = plain_group_with_chain(Some(strip_communities_chain(vec![7])));
    assert!(!group.source_control_passthrough);
    crate::fast_hash::assert_growth_bounded(
        "group source attrs",
        &mut group,
        |group, index| {
            let mut delta = announce_route_delta(route_with_comm(growth_prefix(index), OTHER1, 7));
            delta.policy_label = group.permit_policy_label.clone();
            group.apply_delta(&delta);
        },
        |group| group.source_attrs.sharded().capacity(),
    );
}

#[test]
fn runner_up_grows_one_shard_per_insert() {
    crate::fast_hash::assert_growth_bounded(
        "group runner up",
        &mut per_client_best_group(None),
        |group, index| {
            let prefix = growth_prefix(index);
            group.apply_lane(
                prefix,
                Some(RunnerUp {
                    local_source: None,
                    route: route(prefix, OTHER2),
                    nh: None,
                    source_attrs: None,
                    policy_label: None,
                    winner_source: OTHER1,
                }),
            );
        },
        |group| group.runner_up.sharded().capacity(),
    );
}

#[test]
fn inventory_log_grows_one_shard_per_insert() {
    let mut group = empty_group();
    group.inventory_log = Some(ShardedMap::default());
    crate::fast_hash::assert_growth_bounded(
        "group inventory log",
        &mut group,
        |group, index| group.apply_delta(&announce_delta(growth_prefix(index), OTHER1, None)),
        |group| group.inventory_log.as_ref().unwrap().capacity(),
    );
    assert_eq!(group.inventory_log.as_ref().unwrap().len(), 32_768);
}

#[test]
fn overlapping_prestage_logs_finish_without_leaving_a_writer_attached() {
    let mut manager = staging_manager();
    for gid in [1, 2] {
        manager.group_ribs.insert(gid, empty_group());
    }
    manager.begin_prestaged_transition_inventory(1, 2);
    for index in 0..32_768 {
        let delta = announce_delta(growth_prefix(index), OTHER1, None);
        for gid in [1, 2] {
            manager
                .group_ribs
                .get_mut(&gid)
                .unwrap()
                .apply_delta(&delta);
        }
    }
    while !manager.extend_prestaged_transition_inventory() {}
    assert!(matches!(
        manager.take_prestaged_transition_inventory(1, 2, &[]),
        PrestagedInventoryOutcome::Ready(..)
    ));
    assert!(manager.prestaged_inventory.is_none());
    assert!(
        manager
            .group_ribs
            .values()
            .all(|group| group.inventory_log.is_none())
    );
}

#[test]
fn vpn_policy_denied_grows_one_shard_per_insert() {
    let mut manager = staging_manager();
    let mut group = plain_group_with_chain(Some(empty_policy(PolicyAction::Deny)));
    group.sendable.push((Afi::Ipv4, Safi::MplsVpn));
    manager.group_ribs.insert(1, group);
    crate::fast_hash::assert_growth_bounded(
        "group VPN denials",
        &mut manager,
        |manager, index| {
            let mut route = vpn_route(0, OTHER1);
            route.origin_type = crate::route::RouteOrigin::Ebgp;
            route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x0a00_0000 + index), 32).unwrap();
            let key = route.nlri.key();
            manager.loc_rib.insert_vpn(route);
            manager.stage_group_vpn_keys(1, &HashSet::from([key]));
            assert!(manager.group_ribs[&1].vpn_policy_denied.contains_key(&key));
        },
        |manager| manager.group_ribs[&1].vpn_policy_denied.capacity(),
    );
    assert_eq!(manager.group_ribs[&1].vpn_policy_denied.len(), 32_768);
    let first = VpnRouteKey {
        route_distinguisher: vpn_key(0).route_distinguisher,
        prefix: VpnPrefix::v4(Ipv4Addr::from(0x0a00_0000), 32).unwrap(),
    };
    manager.group_ribs.get_mut(&1).unwrap().export_chain = Some(empty_policy(PolicyAction::Permit));
    manager.stage_group_vpn_keys(1, &HashSet::from([first]));
    assert!(
        !manager.group_ribs[&1]
            .vpn_policy_denied
            .contains_key(&first)
    );
    assert_eq!(manager.group_ribs[&1].vpn_policy_denied.len(), 32_767);
}

#[test]
fn regroup_snapshot_reserves_next_hop_overrides_before_filling() {
    let mut group = empty_group();
    for index in 0..32_768 {
        // The member's own half stays out of its view, so a reserve made
        // before filling leaves more capacity than growth would.
        let source = if index % 2 == 0 { OTHER1 } else { MEMBER };
        let mut delta = announce_delta(growth_prefix(index), source, None);
        delta.new.as_mut().unwrap().1 = Some(NextHopAction::Self_);
        group.apply_delta(&delta);
    }
    let snapshot =
        group.member_view_snapshot_with_checkpoint(MEMBER, None, &HashSet::new(), &mut |_| {});
    assert_eq!(snapshot.next_hop_overrides.len(), 16_384);
    assert_eq!(snapshot.unicast.len(), 16_384);
    assert!(
        snapshot.next_hop_overrides.capacity() >= 32_768,
        "every table override is reserved before filling"
    );
}

#[test]
fn regroup_snapshot_sizes_next_hop_overrides_to_the_override_count() {
    let mut group = empty_group();
    for index in 0..32_768 {
        let mut delta = announce_delta(growth_prefix(index), OTHER1, None);
        if index < 3 {
            delta.new.as_mut().unwrap().1 = Some(NextHopAction::Self_);
        }
        group.apply_delta(&delta);
    }
    let snapshot =
        group.member_view_snapshot_with_checkpoint(MEMBER, None, &HashSet::new(), &mut |_| {});
    assert_eq!(snapshot.next_hop_overrides.len(), 3);
    assert_eq!(snapshot.unicast.len(), 32_768);
    assert!(
        snapshot.next_hop_overrides.capacity() < 64,
        "three overrides do not reserve a full-table map"
    );
}

/// Per-client-best sibling of [`empty_group`] with a caller-chosen
/// export chain — the ONLY way a per-client-best group can exist
/// until the ADR-0126 Phase 3 classifier flip.
fn per_client_best_group(chain: Option<PolicyChain>) -> GroupRibOut {
    GroupRibOut::new(
        chain,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![(Afi::Ipv4, Safi::Unicast)],
        vec![],
        true,
        0,
    )
}

fn named_permit_chain(label: &str) -> PolicyChain {
    let mut chain = empty_policy(PolicyAction::Permit);
    chain.policies[0].name = Some(label.to_string());
    chain
}

fn announce_delta(p: Prefix, src: PeerId, old: Option<PeerId>) -> GroupDelta {
    let new = route(p, src);
    let source_attrs = capture_source_attrs(&new);
    GroupDelta {
        local_source: None,
        prefix: p,
        path_id: 0,
        new: Some((new, None)),
        old_source: old,
        prior_source_attrs: None,
        prior: None,
        policy_label: None,
        source_attrs,
        lane: None,
    }
}

fn withdraw_delta(p: Prefix, old: Option<PeerId>) -> GroupDelta {
    GroupDelta {
        local_source: None,
        prefix: p,
        path_id: 0,
        new: None,
        old_source: old,
        prior_source_attrs: None,
        prior: None,
        policy_label: None,
        source_attrs: None,
        lane: None,
    }
}

/// Risk-2 exhaustive source-flip matrix: every combination of
/// `{old_source} × {new source | withdraw}` for a fixed member,
/// asserted against the per-peer-path reference semantics:
///
/// - the member HAD the key iff an old entry existed with a source
///   other than the member (split horizon excluded own-sourced);
/// - the member GETS the key iff the new entry exists with a source
///   other than the member;
/// - expected announce ⇔ GETS; expected withdraw ⇔ HAD ∧ ¬GETS
///   (announce-replaces is BGP implicit withdraw).
#[test]
fn source_flip_matrix_exhaustive() {
    let old_sources = [None, Some(MEMBER), Some(OTHER1), Some(OTHER2)];
    // `None` = withdraw delta; `Some(src)` = announce sourced by src.
    let new_sources = [None, Some(MEMBER), Some(OTHER1), Some(OTHER2)];
    for old in old_sources {
        for new in new_sources {
            if new.is_none() && old.is_none() {
                // A withdraw delta always has an old entry (the
                // staging body only withdraws existing keys).
                continue;
            }
            let p = prefix(1);
            let delta = match new {
                Some(src) => announce_delta(p, src, old),
                None => withdraw_delta(p, old.map(PeerId::addr).map(PeerId::from_addr)),
            };
            let mut announce = Vec::new();
            let mut withdraw = Vec::new();
            let mut nh_flags = Vec::new();
            emit_group_deltas_for_member(
                std::slice::from_ref(&delta),
                MEMBER,
                None,
                &mut announce,
                &mut withdraw,
                &mut nh_flags,
            );

            let member_had = old.is_some_and(|s| s != MEMBER);
            let member_gets = new.is_some_and(|s| s != MEMBER);
            let expect_announce = usize::from(member_gets);
            let expect_withdraw = usize::from(member_had && !member_gets);
            assert_eq!(
                announce.len(),
                expect_announce,
                "announce mismatch for old={old:?} new={new:?}"
            );
            assert_eq!(
                withdraw.len(),
                expect_withdraw,
                "withdraw mismatch for old={old:?} new={new:?}"
            );
            assert_eq!(
                nh_flags.len(),
                announce.len(),
                "nh flags must stay aligned with announces"
            );
            if member_gets {
                assert_eq!(announce[0].peer, new.unwrap());
            }
        }
    }
}

// --- ADR-0126 Phase 1: per-client-best group staging (winner walk
// --- + exception lane), dark behind the unchanged classifier. The
// --- groups below exist only because these tests construct them.

use crate::adj_rib_in::AdjRibIn;
use crate::test_support::make_route_with_lp;

const PCB_GID: usize = 91;

fn staging_manager() -> RibManager {
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
    RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    )
}

/// A candidate with a controlled best-path rank (higher `lp` ranks
/// first) whose next hop IS its source peer, so a
/// [`deny_next_hop_statement`] discriminates candidates per source.
fn cand(p: Prefix, src: PeerId, lp: u32) -> Route {
    let Prefix::V4(v4) = p else { unreachable!() };
    let IpAddr::V4(src4) = src.addr() else {
        unreachable!()
    };
    make_route_with_lp(v4, src4, lp)
}

/// Seed one Adj-RIB-In candidate plus the announcing-peers reverse
/// index — everything the per-client-best walk reads.
fn seed(manager: &mut RibManager, route: Route) {
    manager.register_unicast_announcer(route.peer, route.prefix);
    manager
        .ribs
        .entry(route.peer)
        .or_insert_with(|| AdjRibIn::new(route.peer))
        .insert(route);
}

fn unseed(manager: &mut RibManager, peer: PeerId, p: Prefix) {
    if let Some(rib) = manager.ribs.get_mut(&peer) {
        rib.withdraw(&p, 0);
    }
}

/// The policy-transition destination snapshot names every Loc-RIB
/// prefix exactly once while Add-Path peers offer several paths per
/// prefix, and staging it chunk by chunk installs each prefix once.
#[test]
fn policy_transition_discovery_stages_each_loc_rib_prefix_once() {
    const GID: usize = 404;
    let mut m = staging_manager();
    m.peer_sendable_families
        .insert(MEMBER, vec![(Afi::Ipv4, Safi::Unicast)]);
    m.peer_is_rr_client.insert(MEMBER, true);
    let prefixes: Vec<Prefix> = (1..=6).map(prefix).collect();
    for &p in &prefixes {
        let paths: Vec<Route> = [(OTHER1, 1), (OTHER1, 2), (OTHER2, 0)]
            .into_iter()
            .map(|(src, path_id)| {
                let mut path = route(p, src);
                path.path_id = path_id;
                path
            })
            .collect();
        for path in &paths {
            seed(&mut m, path.clone());
        }
        m.loc_rib.recompute(p, paths.iter());
    }
    let candidates: usize = m.ribs.values().map(|rib| rib.iter().count()).sum();
    assert_eq!(candidates, 3 * prefixes.len(), "three paths per prefix");

    let PolicyTransitionGroupStart::Created = m.begin_policy_transition_group(GID, MEMBER, None)
    else {
        panic!("new destination needs discovery");
    };
    let mut snapshot = Vec::new();
    while !m.loc_rib.registration_discovery_finished() {
        snapshot.extend(m.loc_rib.take_registration_page().keys);
    }
    m.loc_rib.stop_policy_discovery(GID);
    assert_eq!(
        snapshot.len(),
        prefixes.len(),
        "one entry per Loc-RIB prefix"
    );
    assert_eq!(
        snapshot.iter().copied().collect::<HashSet<_>>(),
        prefixes.iter().copied().collect::<HashSet<_>>(),
        "no prefix is missed"
    );

    let mut memo = super::super::distribution::ExportMemo::default();
    for chunk in snapshot.chunks(4) {
        m.stage_policy_transition_group_chunk(GID, chunk, &mut memo);
    }
    let table = &m.group_ribs[&GID].table;
    assert_eq!(table.len(), prefixes.len());
    for p in &prefixes {
        assert!(table.get(p, 0).is_some(), "{p} staged");
    }
}

fn stage_pcb(manager: &mut RibManager, prefixes: &[Prefix]) -> GroupStageOutput {
    let set: HashSet<Prefix> = prefixes.iter().copied().collect();
    let mut memo = super::super::distribution::ExportMemo::default();
    manager.stage_group_prefixes(PCB_GID, &set, &mut memo)
}

fn deny_next_hop_statement(next_hop: IpAddr) -> PolicyStatement {
    PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action: PolicyAction::Deny,
        match_community: vec![],
        match_as_path: None,
        match_neighbor_set: None,
        match_route_type: None,
        match_evpn_route_type: None,
        match_rpki_validation: None,
        match_aspa_validation: None,
        match_as_path_length_ge: None,
        match_as_path_length_le: None,
        match_local_pref_ge: None,
        match_local_pref_le: None,
        match_med_ge: None,
        match_med_le: None,
        match_next_hop: Some(next_hop),
        modifications: RouteModifications::default(),
    }
}

/// Chain denying the given sources (by their next hop), permitting
/// everything else.
fn deny_sources_chain(denied: &[IpAddr]) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: denied
            .iter()
            .copied()
            .map(deny_next_hop_statement)
            .collect(),
        default_action: PolicyAction::Permit,
    }])
}

/// (permits, denies) summed over the accumulator's totals rows.
fn eval_totals(evals: &GroupEvalAccumulator) -> (u64, u64) {
    let mut permits = 0;
    let mut denies = 0;
    for (_, action, n) in &evals.totals {
        match action {
            PolicyAction::Permit => permits += n,
            PolicyAction::Deny => denies += n,
        }
    }
    (permits, denies)
}

/// Source peers with at least one recorded per-source row — the
/// candidates the walk actually evaluated.
fn eval_sources(evals: &GroupEvalAccumulator) -> HashSet<PeerId> {
    evals.per_source.keys().copied().collect()
}

fn lane_source(manager: &RibManager, p: Prefix) -> Option<IpAddr> {
    manager
        .group_ribs
        .get(&PCB_GID)
        .unwrap()
        .runner_up
        .get(&p)
        .map(|entry| entry.route.peer)
        .map(PeerId::addr)
}

/// Sorted `(winner_source, [v4, v6])` rows of the group's
/// `lane_counts`.
fn lane_count_rows(manager: &RibManager) -> Vec<(PeerId, [usize; 2])> {
    let mut rows: Vec<(PeerId, [usize; 2])> = manager
        .group_ribs
        .get(&PCB_GID)
        .unwrap()
        .lane_counts
        .iter()
        .map(|(&peer, &counts)| (peer, counts))
        .collect();
    rows.sort();
    rows
}

/// [`cand`] plus one standard community — a source-attribute
/// difference a [`strip_communities_chain`] erases post-policy.
fn cand_with_comm(p: Prefix, src: PeerId, lp: u32, comm: u32) -> Route {
    let mut route = cand(p, src, lp);
    let mut attrs = route.attributes.to_vec();
    attrs.push(PathAttribute::Communities(vec![comm]));
    route.attributes = AttrSet::new(attrs);
    route
}

/// Permit-all chain whose modifications remove the given
/// communities, so candidates differing only in them converge to
/// one post-policy form.
fn strip_communities_chain(comms: Vec<u32>) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            action: PolicyAction::Permit,
            match_next_hop: None,
            modifications: RouteModifications {
                communities_remove: comms,
                ..RouteModifications::default()
            },
            ..deny_next_hop_statement(OTHER1.addr())
        }],
        default_action: PolicyAction::Permit,
    }])
}

#[test]
fn paged_release_shares_equal_modified_winners_across_prefixes() {
    let mut manager = staging_manager();
    manager.group_ribs.insert(
        PCB_GID,
        per_client_best_group(Some(strip_communities_chain(vec![1, 2]))),
    );
    let mut winners = Vec::new();
    for i in [1, 2] {
        let p = prefix(i);
        seed(&mut manager, cand_with_comm(p, OTHER1, 100, u32::from(i)));
        let mut walk = crate::manager::distribution::release_pcb::ReleasePcb::default();
        let prepared = (0..8)
            .find_map(|_| manager.poll_release_pcb(PCB_GID, p, &mut walk, &mut 1))
            .expect("one candidate completes in bounded polls");
        let winner = &prepared.rows.announce[0];
        assert_eq!(winner.prefix, p);
        assert_eq!(winner.communities(), &[] as &[u32]);
        winners.push(Arc::clone(&winner.attributes));
    }
    assert!(Arc::ptr_eq(&winners[0], &winners[1]));
}

#[test]
fn release_ranks_crowded_per_client_best_candidates_in_pages() {
    let mut manager = staging_manager();
    let prefix = prefix(1);
    let denied_paths = 1_024;
    for path_id in 0..denied_paths {
        let mut denied = cand(prefix, OTHER1, 500 + path_id);
        denied.path_id = path_id;
        seed(&mut manager, denied);
    }
    seed(&mut manager, cand(prefix, OTHER2, 250));
    seed(&mut manager, cand(prefix, MEMBER, 100));
    manager.group_ribs.insert(
        PCB_GID,
        per_client_best_group(Some(deny_sources_chain(&[OTHER1.addr()]))),
    );
    let mut walk = crate::manager::distribution::release_pcb::ReleasePcb::default();
    let mut polls = 0;
    let mut visits = 0;
    let _ = AdjRibIn::take_path_visits();
    let prepared = loop {
        let result = manager.poll_release_pcb(PCB_GID, prefix, &mut walk, &mut 128);
        let examined = AdjRibIn::take_path_visits();
        polls += 1;
        visits += examined;
        assert!(
            examined <= 128,
            "one ranking poll examined {examined} inbound paths"
        );
        if let Some(prepared) = result {
            break prepared;
        }
    };
    assert_eq!(visits, usize::try_from(denied_paths).unwrap() + 2);
    assert!(
        polls >= 16,
        "collecting and evaluating candidates each uses a work budget"
    );
    let totals = prepared
        .evals
        .iter()
        .map(eval_totals)
        .fold((0, 0), |(a, b), (c, d)| (a + c, b + d));
    assert_eq!(totals, (2, u64::from(denied_paths)));
    assert_eq!(prepared.rows.announce[0].peer, OTHER2);
    assert_eq!(prepared.stage.runner_up.unwrap().route.peer, MEMBER);
    assert_eq!(
        prepared.rows.policy_filtered.len(),
        usize::try_from(denied_paths).unwrap()
    );
}

#[test]
fn release_pcb_poll_progress_is_bounded() {
    use crate::manager::distribution::release_pcb::ReleasePcb;

    let p = prefix(1);
    let mut manager = staging_manager();
    for path_id in 0..200 {
        let mut route = cand(p, OTHER1, 500 + path_id);
        route.path_id = path_id;
        seed(&mut manager, route);
    }
    manager
        .group_ribs
        .insert(PCB_GID, per_client_best_group(None));
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut walk = ReleasePcb::default();
        let mut prepared = None;
        for polls in 1..=64 {
            if manager
                .poll_release_pcb(PCB_GID, p, &mut walk, &mut 128)
                .is_some()
            {
                prepared = Some(polls);
                break;
            }
        }
        let _ = done.send(prepared);
    });
    let polls = wait
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("release poll must return with a bounded budget")
        .expect("per-client-best release completes in bounded polls");
    assert!(polls <= 64);
}

#[test]
fn release_pcb_publishes_eval_errors_for_a_nonempty_group() {
    use crate::manager::distribution::release_pcb::ReleasePcb;

    let mut entry = deny_next_hop_statement(OTHER1.addr());
    entry.action = PolicyAction::Permit;
    entry.match_next_hop = None;
    entry.modifications = RouteModifications {
        set_med_computed: Some(Arc::new(rustbgpd_policy::ir::ValueExpr::Field(
            rustbgpd_policy::ir::ValueField::OriginAs,
        ))),
        ..RouteModifications::default()
    };
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![entry],
        default_action: PolicyAction::Permit,
    }]);
    let p = prefix(1);
    let mut manager = staging_manager();
    let mut group = per_client_best_group(Some(chain));
    group.members.insert(MEMBER);
    manager.group_ribs.insert(PCB_GID, group);
    let mut failed = cand(p, OTHER1, 100);
    AttrSet::edit(&mut failed.attributes, |attrs| {
        let path = attrs
            .iter_mut()
            .find_map(|attr| match attr {
                PathAttribute::AsPath(path) => Some(path),
                _ => None,
            })
            .unwrap();
        path.segments = vec![rustbgpd_wire::AsPathSegment::AsSet(vec![65001])];
    });
    seed(&mut manager, failed);
    let mut walk = ReleasePcb::default();
    let prepared = (0..8)
        .find_map(|_| manager.poll_release_pcb(PCB_GID, p, &mut walk, &mut 128))
        .expect("candidate evaluates in bounded polls");
    assert_eq!(prepared.rows.policy_filtered.len(), 1);
    let errors = manager
        .metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_policy_eval_errors_total")
        .map_or(0.0, |family| {
            family
                .get_metric()
                .iter()
                .filter(|metric| {
                    let has = |name: &str, value: &str| {
                        metric
                            .get_label()
                            .iter()
                            .any(|label| label.name() == name && label.value() == value)
                    };
                    has("direction", "export") && has("kind", "absent-operand")
                })
                .map(|metric| metric.get_counter().get_value())
                .sum::<f64>()
        });
    assert!(
        (errors - 1.0).abs() < f64::EPSILON,
        "a nonempty group publishes its eval error immediately, got {errors}"
    );
}

#[test]
fn large_release_denials_page_old_keys_and_report_only_new_paths() {
    use crate::manager::distribution::release_denials::{DENIALS_PER_POLL, ReleaseDenials};
    let p = prefix(1);
    let mut group = per_client_best_group(None);
    let mut number = 0;
    let mut reconcile = |range: std::ops::Range<u32>, new: std::ops::Range<u32>, old: usize| {
        let rows: Vec<_> = range
            .map(|path_id| {
                let key = PolicyFilteredRouteKey {
                    target_peer: GROUP_FILTERED_PLACEHOLDER,
                    source_peer: OTHER1,
                    prefix: p,
                    path_id,
                };
                (key, Some(Arc::<str>::from("denied")))
            })
            .collect();
        let total = rows.len();
        number += 1;
        let before: HashMap<_, _> =
            group
                .policy_filtered
                .get(&p)
                .map_or_else(HashMap::new, |paths| {
                    paths
                        .iter()
                        .map(|(path, denial)| (*path, denial.number))
                        .collect()
                });
        let mut work = ReleaseDenials::new(p, rows, number);
        let mut polls = 1;
        while !work.poll_group(&mut group, &mut { DENIALS_PER_POLL }) {
            polls += 1;
        }
        assert!(
            polls >= (old + total).div_ceil(128),
            "retired and inserted denial keys share one page budget"
        );
        let paths = group.policy_filtered.get(&p);
        assert_eq!(paths.map(GroupDenials::len), (total != 0).then_some(total));
        for (path, denial) in paths.into_iter().flat_map(GroupDenials::iter) {
            // A path that stays denied keeps its number.
            assert_eq!(denial.number, *before.get(path).unwrap_or(&number));
        }
        let mut told: Vec<_> = work.take_new().iter().map(|key| key.path_id).collect();
        told.sort_unstable();
        assert_eq!(told, new.collect::<Vec<_>>());
    };
    reconcile(0..513, 0..513, 0);
    reconcile(256..768, 513..768, 513);
    reconcile(0..0, 0..0, 512);
    reconcile(0..1, 0..1, 0);
    reconcile(0..128, 1..128, 1);
}

/// Winner = best permitted candidate, lane = first distinct-source
/// permitted candidate, early exit before the third candidate.
#[test]
fn pcb_winner_and_lane_from_permitted_candidates() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    seed(&mut m, cand(p, MEMBER, 100));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.deltas.len(), 1);
    let delta = &out.deltas[0];
    let (winner, _) = delta.new.as_ref().expect("winner announce");
    assert_eq!((winner.peer, winner.path_id), (OTHER1, 0));
    assert_eq!(delta.old_source, None);
    assert_eq!(out.lane_deltas.len(), 1);
    assert_eq!(
        out.lane_deltas[0].new.as_ref().map(|r| r.route.peer),
        Some(OTHER2)
    );
    assert_eq!(out.lane_deltas[0].old_source, None);

    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.table.get(&p, 0).map(|r| r.peer), Some(OTHER1));
    assert_eq!(lane_source(&m, p), Some(OTHER2.addr()));
    // Early exit: the third candidate is never evaluated.
    assert_eq!(eval_totals(&out.evals), (2, 0));
    assert_eq!(eval_sources(&out.evals), HashSet::from([OTHER1, OTHER2]));
}

/// ADR-0126 divergence 2: the chain denies the best candidate, the
/// walk stages the first permitted one (where plain grouped staging
/// stages nothing), and the denial is recorded with residue.
#[test]
fn pcb_denied_best_walks_to_first_permitted() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    seed(&mut m, cand(p, MEMBER, 100));
    m.group_ribs.insert(
        PCB_GID,
        per_client_best_group(Some(deny_sources_chain(&[OTHER1.addr()]))),
    );

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.deltas.len(), 1);
    let (winner, _) = out.deltas[0].new.as_ref().expect("winner announce");
    assert_eq!(winner.peer, OTHER2);
    assert_eq!(lane_source(&m, p), Some(MEMBER.addr()));
    assert_eq!(eval_totals(&out.evals), (2, 1));
    assert_eq!(
        eval_sources(&out.evals),
        HashSet::from([OTHER1, OTHER2, MEMBER])
    );
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert!(
        group
            .policy_filtered
            .get(&p)
            .is_some_and(|denials| denials.get(&(OTHER1, 0)).is_some())
    );
}

/// A same-source remainder is stepped over WITHOUT evaluation: the
/// winner's source never sees its own candidates (split horizon)
/// and every other member stops at the winner, so no per-peer walk
/// records those evals.
#[test]
fn pcb_same_source_remainder_leaves_lane_empty_without_evals() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    let mut second = cand(p, OTHER1, 200);
    second.path_id = 1;
    seed(&mut m, second);
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.deltas.len(), 1);
    assert_eq!(lane_source(&m, p), None);
    assert!(out.lane_deltas.is_empty());
    assert_eq!(eval_totals(&out.evals), (1, 0));
    assert_eq!(eval_sources(&out.evals), HashSet::from([OTHER1]));
}

/// All candidates denied: nothing staged, the existing entry is
/// withdrawn, and the lane clears through the same transition
/// encoding (no early exit — every candidate is evaluated).
#[test]
fn pcb_all_denied_withdraws_and_clears_lane() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    let mut group = per_client_best_group(Some(empty_policy(PolicyAction::Deny)));
    let mut staged = announce_delta(p, OTHER1, None);
    staged.policy_label = group.permit_policy_label.clone();
    group.apply_delta(&staged);
    group.apply_lane(
        p,
        Some(RunnerUp {
            local_source: None,
            route: route(p, OTHER2),
            nh: None,
            source_attrs: None,
            policy_label: None,
            winner_source: OTHER1,
        }),
    );
    m.group_ribs.insert(PCB_GID, group);

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.deltas.len(), 1);
    assert!(out.deltas[0].new.is_none(), "withdraw of path_id 0");
    assert_eq!(out.deltas[0].old_source, Some(OTHER1));
    assert_eq!(out.lane_deltas.len(), 1);
    assert!(out.lane_deltas[0].new.is_none());
    assert_eq!(out.lane_deltas[0].old_source, Some(OTHER2));
    assert_eq!(lane_source(&m, p), None);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert!(group.table.get(&p, 0).is_none());
    assert_eq!(eval_totals(&out.evals), (0, 2));
}

/// No candidates at all: same withdraw + lane-clear shape, zero
/// evaluations.
#[test]
fn pcb_no_candidates_stages_nothing_and_clears() {
    let mut m = staging_manager();
    let p = prefix(1);
    let mut group = per_client_best_group(None);
    group.apply_delta(&announce_delta(p, OTHER1, None));
    group.apply_lane(
        p,
        Some(RunnerUp {
            local_source: None,
            route: route(p, OTHER2),
            nh: None,
            source_attrs: None,
            policy_label: None,
            winner_source: OTHER1,
        }),
    );
    m.group_ribs.insert(PCB_GID, group);

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.deltas.len(), 1);
    assert!(out.deltas[0].new.is_none());
    assert_eq!(out.lane_deltas.len(), 1);
    assert!(out.lane_deltas[0].new.is_none());
    assert_eq!(lane_source(&m, p), None);
    assert_eq!(eval_totals(&out.evals), (0, 0));
}

/// Single candidate: winner staged, lane empty, one evaluation.
#[test]
fn pcb_single_candidate_winner_no_lane() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.deltas.len(), 1);
    let (winner, _) = out.deltas[0].new.as_ref().expect("winner announce");
    assert_eq!(winner.peer, OTHER1);
    assert_eq!(lane_source(&m, p), None);
    assert!(out.lane_deltas.is_empty());
    assert_eq!(eval_totals(&out.evals), (1, 0));
}

/// The take-last hazard pin: the winner's staged label is captured
/// at the winner's own permit point. A trailing denial (evaluated
/// while searching for a runner-up) is the accumulator's LAST
/// evaluation — labeling the staged entry from `take_last` would
/// stamp the winner with the denying policy.
#[test]
fn pcb_winner_label_is_captured_at_its_permit_point() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    let mut chain = PolicyChain::new(vec![
        Policy {
            entries: vec![deny_next_hop_statement(OTHER2.addr())],
            default_action: PolicyAction::Permit,
        },
        Policy {
            entries: Vec::new(),
            default_action: PolicyAction::Permit,
        },
    ]);
    chain.policies[0].name = Some("screen".to_string());
    chain.policies[1].name = Some("tail".to_string());
    m.group_ribs
        .insert(PCB_GID, per_client_best_group(Some(chain)));

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.deltas.len(), 1);
    // The completed chain Permit uses the stable sentinel; the trailing
    // denial still attributes to "screen".
    assert_eq!(
        out.deltas[0].policy_label.as_deref(),
        Some(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)
    );
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(
        group.permit_policy_label.as_deref(),
        Some(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)
    );
    assert_eq!(
        group
            .policy_filtered
            .get(&p)
            .and_then(|denials| denials.get(&(OTHER2, 0)))
            .and_then(|denial| denial.label.as_deref()),
        Some("screen")
    );
    assert_eq!(lane_source(&m, p), None);
    assert_eq!(eval_totals(&out.evals), (1, 1));
}

/// The ADR-0126 Decision 5 lane/source-flip matrix: every lane
/// transition ({appears, content-flip, source-flip, retires,
/// unchanged}) crossed with the winner axis ({unchanged,
/// content-change, source-flip}), asserted on the pass-2 delta
/// encoding AND the committed lane state. A content-equal
/// same-source lane reinstall is suppressed (no transition); a
/// source flip never is (`routes_equal` includes the source peer).
///
/// "Winner source-flip × lane unchanged" is realized with a NEW
/// distinct source overtaking the old winner — with a static chain
/// the retiring winner's lane successor is otherwise the new
/// winner itself, so this is the only reachable shape of that cell.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive lane/source-flip matrix enumerates every cell inline"
)]
fn pcb_lane_transition_matrix_exhaustive() {
    // `PeerId::addr` reads the peer table, so spell the fixtures' addresses.
    const A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2));
    const B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 3));
    const C: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1));
    struct Case {
        name: &'static str,
        initial: &'static [(IpAddr, u32)],
        remove: &'static [IpAddr],
        add: &'static [(IpAddr, u32)],
        /// Expected pass-2 winner announce as (source,
        /// `old_source`); `None` = equality-suppressed (winner
        /// unchanged).
        expect_winner: Option<(IpAddr, Option<IpAddr>)>,
        /// Expected pass-2 lane transition as (new source or
        /// `None` = lane empties, old lane source); outer `None` =
        /// suppressed (no transition).
        expect_lane: Option<(Option<IpAddr>, Option<IpAddr>)>,
        /// Committed lane content after pass 2.
        lane_state: Option<IpAddr>,
    }
    let cases = [
        Case {
            name: "appears/winner-unchanged",
            initial: &[(A, 300)],
            remove: &[],
            add: &[(B, 200)],
            expect_winner: None,
            expect_lane: Some((Some(B), None)),
            lane_state: Some(B),
        },
        Case {
            name: "content-flip/winner-unchanged (lane-only delta)",
            initial: &[(A, 300), (B, 200)],
            remove: &[],
            add: &[(B, 250)],
            expect_winner: None,
            expect_lane: Some((Some(B), Some(B))),
            lane_state: Some(B),
        },
        Case {
            name: "source-flip/winner-unchanged (lane-only delta)",
            initial: &[(A, 300), (B, 200), (C, 100)],
            remove: &[B],
            add: &[],
            expect_winner: None,
            expect_lane: Some((Some(C), Some(B))),
            lane_state: Some(C),
        },
        Case {
            name: "retires/winner-unchanged (lane-only delta)",
            initial: &[(A, 300), (B, 200)],
            remove: &[B],
            add: &[],
            expect_winner: None,
            expect_lane: Some((None, Some(B))),
            lane_state: None,
        },
        Case {
            name: "unchanged/winner-unchanged (content-equal reinstall suppressed)",
            initial: &[(A, 300), (B, 200)],
            remove: &[],
            add: &[(B, 200)],
            expect_winner: None,
            expect_lane: None,
            lane_state: Some(B),
        },
        Case {
            name: "appears/winner-content-change",
            initial: &[(A, 300)],
            remove: &[],
            add: &[(A, 400), (B, 200)],
            expect_winner: Some((A, Some(A))),
            expect_lane: Some((Some(B), None)),
            lane_state: Some(B),
        },
        Case {
            name: "content-flip/winner-content-change",
            initial: &[(A, 300), (B, 200)],
            remove: &[],
            add: &[(A, 400), (B, 250)],
            expect_winner: Some((A, Some(A))),
            expect_lane: Some((Some(B), Some(B))),
            lane_state: Some(B),
        },
        Case {
            name: "source-flip/winner-content-change",
            initial: &[(A, 300), (B, 200), (C, 100)],
            remove: &[B],
            add: &[(A, 400)],
            expect_winner: Some((A, Some(A))),
            expect_lane: Some((Some(C), Some(B))),
            lane_state: Some(C),
        },
        Case {
            name: "retires/winner-content-change",
            initial: &[(A, 300), (B, 200)],
            remove: &[B],
            add: &[(A, 400)],
            expect_winner: Some((A, Some(A))),
            expect_lane: Some((None, Some(B))),
            lane_state: None,
        },
        Case {
            name: "unchanged/winner-content-change",
            initial: &[(A, 300), (B, 200)],
            remove: &[],
            add: &[(A, 400)],
            expect_winner: Some((A, Some(A))),
            expect_lane: None,
            lane_state: Some(B),
        },
        Case {
            name: "appears/winner-source-flip",
            initial: &[(A, 300)],
            remove: &[A],
            add: &[(B, 200), (C, 100)],
            expect_winner: Some((B, Some(A))),
            expect_lane: Some((Some(C), None)),
            lane_state: Some(C),
        },
        Case {
            name: "content-flip/winner-source-flip",
            initial: &[(A, 400), (C, 200)],
            remove: &[A],
            add: &[(B, 300), (C, 250)],
            expect_winner: Some((B, Some(A))),
            expect_lane: Some((Some(C), Some(C))),
            lane_state: Some(C),
        },
        Case {
            name: "source-flip/winner-source-flip",
            initial: &[(A, 400), (B, 300), (C, 200)],
            remove: &[A],
            add: &[],
            expect_winner: Some((B, Some(A))),
            expect_lane: Some((Some(C), Some(B))),
            lane_state: Some(C),
        },
        Case {
            name: "retires/winner-source-flip",
            initial: &[(A, 400), (B, 300)],
            remove: &[A],
            add: &[],
            expect_winner: Some((B, Some(A))),
            expect_lane: Some((None, Some(B))),
            lane_state: None,
        },
        Case {
            name: "unchanged/winner-source-flip (lane suppressed across the flip)",
            initial: &[(A, 400), (C, 200)],
            remove: &[A],
            add: &[(B, 300)],
            expect_winner: Some((B, Some(A))),
            expect_lane: None,
            lane_state: Some(C),
        },
    ];
    for case in &cases {
        let mut m = staging_manager();
        let p = prefix(7);
        m.group_ribs.insert(PCB_GID, per_client_best_group(None));
        for &(src, lp) in case.initial {
            seed(&mut m, cand(p, PeerId::from_addr(src), lp));
        }
        let _ = stage_pcb(&mut m, &[p]);
        for &src in case.remove {
            unseed(&mut m, PeerId::from_addr(src), p);
        }
        for &(src, lp) in case.add {
            seed(&mut m, cand(p, PeerId::from_addr(src), lp));
        }

        let out = stage_pcb(&mut m, &[p]);

        let announces: Vec<&GroupDelta> = out.deltas.iter().filter(|d| d.new.is_some()).collect();
        match case.expect_winner {
            Some((src, old)) => {
                assert_eq!(announces.len(), 1, "{}: winner delta count", case.name);
                let delta = announces[0];
                let (winner, _) = delta.new.as_ref().unwrap();
                assert_eq!(
                    winner.peer,
                    PeerId::from_addr(src),
                    "{}: winner source",
                    case.name
                );
                assert_eq!(
                    delta.old_source,
                    old.map(PeerId::from_addr),
                    "{}: winner old_source",
                    case.name
                );
            }
            None => {
                assert!(
                    announces.is_empty(),
                    "{}: winner delta must be suppressed",
                    case.name
                );
            }
        }
        assert!(
            out.deltas.iter().all(|d| d.new.is_some()),
            "{}: no withdraw deltas in this matrix",
            case.name
        );
        match case.expect_lane {
            Some((new, old)) => {
                assert_eq!(out.lane_deltas.len(), 1, "{}: lane delta count", case.name);
                let lane = &out.lane_deltas[0];
                assert_eq!(lane.prefix, p, "{}: lane prefix", case.name);
                assert_eq!(
                    lane.new.as_ref().map(|entry| entry.route.peer),
                    new.map(PeerId::from_addr),
                    "{}: lane new source",
                    case.name
                );
                assert_eq!(
                    lane.old_source,
                    old.map(PeerId::from_addr),
                    "{}: lane old_source",
                    case.name
                );
            }
            None => {
                assert!(
                    out.lane_deltas.is_empty(),
                    "{}: lane transition must be suppressed",
                    case.name
                );
            }
        }
        assert_eq!(
            lane_source(&m, p),
            case.lane_state,
            "{}: committed lane state",
            case.name
        );
    }
}

/// [`RunnerUp::winner_source`] carries the source of the winner the
/// lane entry substitutes for — in the ordinary case AND when the
/// walk stepped past a denied Loc-RIB best, where the winner is
/// NOT the best and no seam could re-derive it from the Loc-RIB.
#[test]
fn pcb_runner_up_records_winner_source() {
    // Ordinary: winner OTHER1, runner-up OTHER2.
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let out = stage_pcb(&mut m, &[p]);
    let lane = out.lane_deltas[0].new.as_ref().expect("lane announce");
    assert_eq!((lane.route.peer, lane.winner_source), (OTHER2, OTHER1));
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(
        group.runner_up.get(&p).map(|entry| entry.winner_source),
        Some(OTHER1)
    );

    // Denied best (the `pcb_denied_best_walks_to_first_permitted`
    // scenario): the chain denies OTHER1, the winner walks on to
    // OTHER2, and the lane entry substitutes for OTHER2.
    let mut m = staging_manager();
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    seed(&mut m, cand(p, MEMBER, 100));
    m.group_ribs.insert(
        PCB_GID,
        per_client_best_group(Some(deny_sources_chain(&[OTHER1.addr()]))),
    );
    let out = stage_pcb(&mut m, &[p]);
    let lane = out.lane_deltas[0].new.as_ref().expect("lane announce");
    assert_eq!((lane.route.peer, lane.winner_source), (MEMBER, OTHER2));
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(
        group.runner_up.get(&p).map(|entry| entry.winner_source),
        Some(OTHER2)
    );
}

/// `lane_counts` lifecycle: insert increments the winner-source
/// row, a content replace under the same winner leaves it alone,
/// and lane removal drops the zeroed row.
#[test]
fn pcb_lane_counts_insert_replace_remove() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));

    let _ = stage_pcb(&mut m, &[p]);
    assert_eq!(lane_count_rows(&m), vec![(OTHER1, [1, 0])]);

    // Content replace, same winner source: a lane transition is
    // recorded, the count row is unchanged.
    seed(&mut m, cand(p, OTHER2, 250));
    let out = stage_pcb(&mut m, &[p]);
    assert_eq!(out.lane_deltas.len(), 1);
    assert_eq!(lane_count_rows(&m), vec![(OTHER1, [1, 0])]);

    // Runner-up retires: the lane empties, the zeroed row drops.
    unseed(&mut m, OTHER2, p);
    let out = stage_pcb(&mut m, &[p]);
    assert_eq!(out.lane_deltas.len(), 1);
    assert!(out.lane_deltas[0].new.is_none());
    assert_eq!(lane_count_rows(&m).len(), 0);
}

/// Winner source-flip under an unchanged runner-up: the lane route
/// is content-equal so NO [`LaneDelta`] is encoded, yet the count
/// must move from the old winner's row to the new one's — exactly
/// what `apply_lane`'s unconditional replace (Decision 6) carries.
#[test]
fn pcb_lane_count_moves_on_winner_flip_without_lane_delta() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 400));
    seed(&mut m, cand(p, MEMBER, 200));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p]);
    assert_eq!(lane_count_rows(&m), vec![(OTHER1, [1, 0])]);

    // OTHER1 retires, a NEW distinct source OTHER2 overtakes:
    // winner OTHER1 → OTHER2, runner-up stays MEMBER.
    unseed(&mut m, OTHER1, p);
    seed(&mut m, cand(p, OTHER2, 300));
    let out = stage_pcb(&mut m, &[p]);
    assert!(
        out.lane_deltas.is_empty(),
        "unchanged lane route is suppressed across the winner flip"
    );
    assert_eq!(lane_source(&m, p), Some(MEMBER.addr()));
    assert_eq!(lane_count_rows(&m), vec![(OTHER2, [1, 0])]);
}

/// ADR-0126 Decision 5: lane entries carry SOURCE attributes so
/// rs-control tag transitions extend to them. A control-community
/// change on the runner-up's source that the chain erases
/// post-policy must still record a [`LaneDelta`]; full equality —
/// post-policy route AND source-control input — stays suppressed.
/// (`capture_source_attrs` returns `None` for community-less
/// sources, so the reachable divergence needs communities on the
/// source; `None` vs `None` is always source-control-equal.)
#[test]
fn pcb_lane_source_attr_change_records_transition() {
    const COMM_OLD: u32 = 0xFDE9_0001;
    const COMM_NEW: u32 = 0xFDE9_0002;
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand_with_comm(p, OTHER2, 200, COMM_OLD));
    m.group_ribs.insert(
        PCB_GID,
        per_client_best_group(Some(strip_communities_chain(vec![COMM_OLD, COMM_NEW]))),
    );
    let out = stage_pcb(&mut m, &[p]);
    assert_eq!(out.lane_deltas.len(), 1);
    let staged = out.lane_deltas[0].new.as_ref().expect("lane announce");
    assert_eq!(
        source_control_input(staged.source_attrs.as_ref()).0,
        &[COMM_OLD]
    );
    let staged_route = staged.route.clone();

    // Content-equal reinstall, source-control input unchanged:
    // suppressed.
    seed(&mut m, cand_with_comm(p, OTHER2, 200, COMM_OLD));
    let out = stage_pcb(&mut m, &[p]);
    assert!(out.lane_deltas.is_empty(), "full equality is suppressed");

    // Source control community flips; the chain strips both, so
    // the post-policy lane route is unchanged — the transition
    // must be recorded anyway.
    seed(&mut m, cand_with_comm(p, OTHER2, 200, COMM_NEW));
    let out = stage_pcb(&mut m, &[p]);
    assert_eq!(out.lane_deltas.len(), 1);
    let lane = out.lane_deltas[0]
        .new
        .as_ref()
        .expect("announce, not a retire");
    assert!(
        routes_equal(&lane.route, &staged_route),
        "post-policy lane route unchanged — only the source attrs moved"
    );
    assert_eq!(
        source_control_input(lane.source_attrs.as_ref()).0,
        &[COMM_NEW]
    );
}

/// Darkness proof, plain-group side: a plain group over the same
/// candidate inputs never touches the lane — no `lane_deltas`, no
/// `runner_up` state — and stages the Loc-RIB best exactly as
/// before (the rest of this file's suite pins the full shape).
#[test]
fn plain_group_same_inputs_stages_no_lane() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    let _ = m.recompute_best(&HashSet::from([p]));
    m.group_ribs.insert(PCB_GID, empty_group());

    let out = stage_pcb(&mut m, &[p]);

    assert!(out.lane_deltas.is_empty());
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert!(group.runner_up.is_empty());
    assert_eq!(out.deltas.len(), 1);
    let (staged, _) = out.deltas[0].new.as_ref().expect("Loc-RIB best staged");
    assert_eq!(staged.peer, OTHER1);
}

/// Darkness proof, emit side: every existing emit consumer reads
/// only `deltas`, so its output is identical with the lane
/// transitions present or cleared.
#[test]
fn pcb_emit_consumers_ignore_lane_fields() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p]);
    // Winner content-change + lane content-change: both delta
    // kinds present in one pass.
    seed(&mut m, cand(p, OTHER1, 400));
    seed(&mut m, cand(p, OTHER2, 250));
    let mut out = stage_pcb(&mut m, &[p]);
    assert!(!out.lane_deltas.is_empty());
    let prior = out.deltas[0].prior.as_ref().unwrap();
    assert_eq!(prior.adv_entry(MEMBER).unwrap().route.local_pref(), 300);
    assert_eq!(prior.adv_entry(OTHER1).unwrap().route.local_pref(), 200);
    assert_eq!(
        m.group_ribs[&PCB_GID]
            .adv_entry(OTHER1, &p, 0)
            .unwrap()
            .route
            .local_pref(),
        250,
        "the prior snapshot must survive the desired-view commit"
    );

    let member_emit = |deltas: &[GroupDelta]| {
        let mut announce = Vec::new();
        let mut withdraw = Vec::new();
        let mut nh_flags = Vec::new();
        emit_group_deltas_for_member(
            deltas,
            MEMBER,
            None,
            &mut announce,
            &mut withdraw,
            &mut nh_flags,
        );
        let keys: Vec<(Prefix, PeerId)> = announce.iter().map(|r| (r.prefix, r.peer)).collect();
        (keys, withdraw, nh_flags.len())
    };
    let with_lane = (
        member_emit(&out.deltas),
        out.withdrawn_keys(|| {}).collect::<Vec<_>>(),
        out.member_scoped_withdraws(MEMBER, || {})
            .collect::<Vec<_>>(),
    );
    out.build_shared_emit(&mut |_| {});
    let shared_with_lane: Vec<(Prefix, PeerId)> = out
        .shared_announce
        .iter()
        .map(|r| (r.prefix, r.peer))
        .collect();
    let shared_withdraw_with_lane = out.shared_withdraw.clone();
    let shared_encode_with_lane = Arc::clone(&out.shared_encode);

    out.lane_deltas.clear();
    let without_lane = (
        member_emit(&out.deltas),
        out.withdrawn_keys(|| {}).collect::<Vec<_>>(),
        out.member_scoped_withdraws(MEMBER, || {})
            .collect::<Vec<_>>(),
    );
    out.build_shared_emit(&mut |_| {});
    let shared_without_lane: Vec<(Prefix, PeerId)> = out
        .shared_announce
        .iter()
        .map(|r| (r.prefix, r.peer))
        .collect();

    assert_eq!(with_lane, without_lane);
    assert_eq!(shared_with_lane, shared_without_lane);
    assert_eq!(shared_withdraw_with_lane, out.shared_withdraw);
    assert!(
        !Arc::ptr_eq(&shared_encode_with_lane, &out.shared_encode),
        "rebuilt payloads must not reuse a previous encoding"
    );
}

/// The `join_group` table-build seam: lane commits live in the
/// staging pass's commit block, so a full-table build pass whose
/// output is DISCARDED (exactly what `join_group` runs before the
/// first member replays) still leaves a fully populated lane. The
/// pass is driven directly here against a fixture group cell.
#[test]
fn pcb_table_build_pass_populates_lane() {
    let mut m = staging_manager();
    let overlapped = prefix(1);
    let single = prefix(2);
    seed(&mut m, cand(overlapped, OTHER1, 300));
    seed(&mut m, cand(overlapped, OTHER2, 200));
    seed(&mut m, cand(single, OTHER1, 300));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));

    let _ = stage_pcb(&mut m, &[overlapped, single]);

    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(
        group.table.get(&overlapped, 0).map(|r| r.peer),
        Some(OTHER1)
    );
    assert_eq!(group.table.get(&single, 0).map(|r| r.peer), Some(OTHER1));
    // O(overlapped prefixes): only the prefix with a distinct-
    // source runner-up occupies the lane.
    assert_eq!(group.runner_up.len(), 1);
    assert_eq!(lane_source(&m, overlapped), Some(OTHER2.addr()));
}

// --- ADR-0126 Phase 2 (read-only seams): the adv(m) derivation
// --- (`adv_entry`, Decision 4) and the derived views routed
// --- through it — queries, counts, and join-counter replay.

/// A lane entry with a full payload, for driving `adv_entry`
/// directly.
fn lane_entry(route: Route, winner_source: PeerId, label: &str, comm: Option<u32>) -> RunnerUp {
    RunnerUp {
        local_source: None,
        route,
        nh: Some(NextHopAction::Self_),
        source_attrs: comm.map(|c| AttrSet::new(vec![PathAttribute::Communities(vec![c])])),
        policy_label: Some(Arc::from(label)),
        winner_source,
    }
}

/// ADR-0126 Decision 4 `adv_entry` matrix: non-own passthrough
/// with the table residue; own-sourced + lane → the runner-up's
/// payload (route, nh, source attrs, label all from the lane);
/// own-sourced + empty lane → nothing; and the `per_client_best`
/// gate keeping a plain group's read path at the historical skip
/// rule even with a lane entry forced in.
#[test]
fn adv_entry_derivation_matrix() {
    let p = prefix(1);

    // Non-own staged entry: passthrough with its table residue.
    let mut group = per_client_best_group(Some(named_permit_chain("staged")));
    group.apply_delta(&GroupDelta {
        local_source: None,
        prefix: p,
        path_id: 0,
        new: Some((route_with_comm(p, OTHER1, 7), Some(NextHopAction::Self_))),
        old_source: None,
        prior_source_attrs: None,
        prior: None,
        policy_label: Some(Arc::from(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)),
        source_attrs: Some(AttrSet::new(vec![PathAttribute::Communities(vec![7])])),
        lane: None,
    });
    let adv = group
        .adv_entry(MEMBER, &p, 0)
        .expect("non-own staged entry");
    assert_eq!((adv.route.peer, adv.route.path_id), (OTHER1, 0));
    assert!(matches!(adv.nh, Some(NextHopAction::Self_)));
    assert_eq!(
        group
            .source_control_for_route(adv.route, adv.source_attrs)
            .0,
        &[7]
    );
    assert_eq!(
        adv.policy_label.map(|label| &**label),
        Some(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)
    );

    // Own-sourced + lane: the runner-up substitutes with ITS
    // payload, at the same (prefix, path_id 0) slot.
    let mut group = per_client_best_group(None);
    group.apply_delta(&announce_delta(p, MEMBER, None));
    group.apply_lane(
        p,
        Some(lane_entry(
            route_with_comm(p, OTHER2, 9),
            MEMBER,
            "lane",
            Some(9),
        )),
    );
    let adv = group.adv_entry(MEMBER, &p, 0).expect("lane substitutes");
    assert_eq!((adv.route.peer, adv.route.path_id), (OTHER2, 0));
    assert!(matches!(adv.nh, Some(NextHopAction::Self_)));
    assert_eq!(
        group
            .source_control_for_route(adv.route, adv.source_attrs)
            .0,
        &[9]
    );
    assert_eq!(adv.policy_label.map(|label| &**label), Some("lane"));
    // Any other member still sees the staged winner (with the
    // winner's residue: none was staged for it).
    let adv = group.adv_entry(OTHER1, &p, 0).expect("staged winner");
    assert_eq!(adv.route.peer, MEMBER);
    assert!(adv.nh.is_none());
    assert!(adv.policy_label.is_none());

    // Own-sourced + empty lane: nothing.
    let mut group = per_client_best_group(None);
    group.apply_delta(&announce_delta(p, MEMBER, None));
    assert!(group.adv_entry(MEMBER, &p, 0).is_none());

    // Plain group: the flag gates the lane off even were one
    // somehow populated — the plain-group read path is provably
    // the historical `peer == member ⇒ skip` rule.
    let mut group = empty_group();
    group.apply_delta(&announce_delta(p, MEMBER, None));
    group.apply_lane(p, Some(lane_entry(route(p, OTHER2), MEMBER, "lane", None)));
    assert!(group.adv_entry(MEMBER, &p, 0).is_none());
    assert_eq!(
        group.adv_entry(OTHER1, &p, 0).map(|adv| adv.route.peer),
        Some(MEMBER)
    );

    // No staged entry at all: nothing, lane or not.
    assert!(group.adv_entry(MEMBER, &prefix(2), 0).is_none());
}

/// Decision 4 count synthesis: `advertised_count_for` and
/// `family_counts_for` (table − own + lane) agree with a
/// brute-force fold over `adv_entry` — the synthesis and the
/// materialized derivation are the same function, which IS the
/// Decision 4 claim.
#[test]
fn pcb_counts_agree_with_adv_entry_fold() {
    let mut m = staging_manager();
    let (p1, p2, p3) = (prefix(1), prefix(2), prefix(3));
    // p1: MEMBER wins, OTHER1 runner-up; p2: OTHER1 wins, OTHER2
    // runner-up; p3: OTHER1 wins, no runner-up.
    seed(&mut m, cand(p1, MEMBER, 300));
    seed(&mut m, cand(p1, OTHER1, 200));
    seed(&mut m, cand(p2, OTHER1, 300));
    seed(&mut m, cand(p2, OTHER2, 200));
    seed(&mut m, cand(p3, OTHER1, 300));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p1, p2, p3]);

    let group = m.group_ribs.get(&PCB_GID).unwrap();
    for member in [MEMBER, OTHER1, OTHER2] {
        let folded = group
            .table
            .iter()
            .filter_map(|staged| group.adv_entry(member, &staged.prefix, staged.path_id))
            .count();
        assert_eq!(
            group.advertised_count_for(member),
            folded,
            "synthesized count diverged from the adv_entry fold for {member}"
        );
        let family_total: u64 = group
            .family_counts_for(member)
            .iter()
            .map(|(_, count)| *count)
            .sum();
        assert_eq!(
            family_total,
            u64::try_from(folded).unwrap(),
            "family counts diverged from the adv_entry fold for {member}"
        );
    }
    // Hand-computed: MEMBER = 3 − 1 own + 1 lane; OTHER1 = 3 − 2
    // own + 1 lane (p2's runner-up; its own p3 winner has none);
    // OTHER2 sources no winner.
    assert_eq!(group.advertised_count_for(MEMBER), 3);
    assert_eq!(group.advertised_count_for(OTHER1), 2);
    assert_eq!(group.advertised_count_for(OTHER2), 3);
    assert_eq!(
        group.family_counts_for(MEMBER),
        vec![((Afi::Ipv4, Safi::Unicast), 3)]
    );
    assert_eq!(
        group.family_counts_for(OTHER1),
        vec![((Afi::Ipv4, Safi::Unicast), 2)]
    );
}

/// The lane term is per family: a v6 substitution lands in the v6
/// row only, and an own-sourced v4 slot without a lane entry still
/// drops out of both the family row and the summed count.
#[test]
fn pcb_family_counts_lane_term_is_per_family() {
    use crate::test_support::{make_v6_route, set_peer};
    let p4 = prefix(1);
    let p6 = Prefix::V6(Ipv6Prefix::new(
        std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
        64,
    ));
    let mut group = per_client_best_group(None);
    // v4 winner sourced by MEMBER, no runner-up.
    group.apply_delta(&announce_delta(p4, MEMBER, None));
    // v6 winner sourced by MEMBER with a v6 runner-up in the lane.
    let mut w6 = make_v6_route(
        match p6 {
            Prefix::V6(prefix) => prefix,
            Prefix::V4(_) => unreachable!(),
        },
        std::net::Ipv6Addr::LOCALHOST,
    );
    set_peer(&mut w6, MEMBER);
    group.apply_delta(&GroupDelta {
        local_source: None,
        prefix: p6,
        path_id: 0,
        new: Some((w6.clone(), None)),
        old_source: None,
        prior_source_attrs: None,
        prior: None,
        policy_label: None,
        source_attrs: None,
        lane: None,
    });
    let mut r6 = w6;
    set_peer(&mut r6, OTHER2);
    group.apply_lane(p6, Some(lane_entry(r6, MEMBER, "lane", None)));

    assert_eq!(
        group.family_counts_for(MEMBER),
        vec![((Afi::Ipv6, Safi::Unicast), 1)],
        "only the v6 row gains the lane term"
    );
    assert_eq!(group.advertised_count_for(MEMBER), 1);
    // A member sourcing nothing sees both staged winners.
    assert_eq!(
        group.family_counts_for(OTHER1),
        vec![
            ((Afi::Ipv4, Safi::Unicast), 1),
            ((Afi::Ipv6, Safi::Unicast), 1),
        ]
    );
}

/// All three advertised-route views expose the member's eligible alternate.
#[test]
fn pcb_advertised_iterators_substitute_lane_entry() {
    let mut m = staging_manager();
    let (p1, p2, p3) = (prefix(1), prefix(2), prefix(3));
    seed(&mut m, cand(p1, MEMBER, 300));
    seed(&mut m, cand(p1, OTHER1, 200));
    seed(&mut m, cand(p2, OTHER1, 300));
    seed(&mut m, cand(p3, OTHER1, 300));
    seed(&mut m, cand(p3, OTHER2, 200));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p1, p2, p3]);
    for peer in [MEMBER, OTHER2] {
        m.update_groups
            .members
            .insert(peer, GroupMembership::Grouped(PCB_GID));
    }

    // MEMBER sources p1's winner: its view substitutes the lane
    // route (OTHER1's candidate) there and nowhere else.
    let mut rows: Vec<(Prefix, PeerId, u32)> = m
        .grouped_advertised_routes_iter(MEMBER)
        .unwrap()
        .map(|r| (r.prefix, r.peer, r.path_id))
        .collect();
    rows.sort();
    assert_eq!(
        rows,
        vec![(p1, OTHER1, 0), (p2, OTHER1, 0), (p3, OTHER1, 0)]
    );
    // OTHER2 sources no winner: the staged table, split horizon
    // moot, no substitution anywhere.
    let mut rows: Vec<(Prefix, PeerId)> = m
        .grouped_advertised_routes_iter(OTHER2)
        .unwrap()
        .map(|r| (r.prefix, r.peer))
        .collect();
    rows.sort();
    assert_eq!(rows, vec![(p1, MEMBER), (p2, OTHER1), (p3, OTHER1)]);

    // Ordered variant: the substitution keeps the winner's prefix
    // position, so the prefix-index order is unchanged.
    let ordered: Vec<(Prefix, PeerId)> = m
        .grouped_advertised_routes_ordered_iter(MEMBER, None)
        .unwrap()
        .map(|r| (r.prefix, r.peer))
        .collect();
    assert_eq!(ordered, vec![(p1, OTHER1), (p2, OTHER1), (p3, OTHER1)]);

    // Materialized wrapper delegates to the same derivation.
    let materialized = m.grouped_advertised_routes(MEMBER).unwrap();
    assert_eq!(materialized.len(), 3);
    assert!(materialized.iter().all(|r| r.peer == OTHER1));
}

/// A page boundary ON a substituted row: the caller's cursor
/// carries the yielded lane route's source peer, while the staged
/// key ranks past it — resume must not duplicate the prefix.
#[test]
fn pcb_ordered_iterator_resumes_past_substituted_row() {
    let mut m = staging_manager();
    let (p1, p2) = (prefix(1), prefix(2));
    // Winner source OTHER2 ranks ABOVE lane source MEMBER in the
    // cursor key order, so the underlying staged-key filter alone
    // would re-yield p1 on resume.
    seed(&mut m, cand(p1, OTHER2, 300));
    seed(&mut m, cand(p1, MEMBER, 200));
    seed(&mut m, cand(p2, OTHER1, 300));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p1, p2]);
    m.update_groups
        .members
        .insert(OTHER2, GroupMembership::Grouped(PCB_GID));

    let full: Vec<(Prefix, PeerId)> = m
        .grouped_advertised_routes_ordered_iter(OTHER2, None)
        .unwrap()
        .map(|r| (r.prefix, r.peer))
        .collect();
    assert_eq!(full, vec![(p1, MEMBER), (p2, OTHER1)]);

    let cursor = m
        .grouped_advertised_routes_ordered_iter(OTHER2, None)
        .unwrap()
        .next()
        .map(crate::update::route_query_key)
        .unwrap();
    assert_eq!(cursor, (p1, crate::update::PageSource::of(MEMBER), 0));
    let resumed: Vec<(Prefix, PeerId)> = m
        .grouped_advertised_routes_ordered_iter(OTHER2, Some(cursor))
        .unwrap()
        .map(|r| (r.prefix, r.peer))
        .collect();
    assert_eq!(
        resumed,
        vec![(p2, OTHER1)],
        "the substituted prefix must not repeat past its own cursor"
    );
}

/// The actor-level count queries synthesize adv(m): the unlimited
/// branch of `grouped_advertised_count` and the BMP stat-17
/// `grouped_family_counts` both include the lane substitution, and
/// the exact-export rejection overlay subtracts a substituted slot
/// (it is on the member's wire).
#[test]
fn pcb_grouped_count_queries_include_lane_term() {
    let mut m = staging_manager();
    let (p1, p2) = (prefix(1), prefix(2));
    seed(&mut m, cand(p1, MEMBER, 300));
    seed(&mut m, cand(p1, OTHER1, 200));
    seed(&mut m, cand(p2, OTHER1, 300));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p1, p2]);
    // The joining member brings a rejection of its substituted slot.
    m.set_exact_export_rejection(MEMBER, ExactExportKey::Unicast(p1, 0), true);
    m.update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(PCB_GID));
    m.install_group_member(PCB_GID, MEMBER);

    assert_eq!(m.grouped_advertised_count(MEMBER), Some(1));
    assert_eq!(
        m.grouped_family_counts(MEMBER),
        Some(vec![((Afi::Ipv4, Safi::Unicast), 1)])
    );

    m.set_exact_export_rejection(MEMBER, ExactExportKey::Unicast(p1, 0), false);
    assert_eq!(m.grouped_advertised_count(MEMBER), Some(2));
    assert_eq!(
        m.grouped_family_counts(MEMBER),
        Some(vec![((Afi::Ipv4, Safi::Unicast), 2)])
    );
}

/// Join-counter replay delivers one permit per adv(m) slot: the
/// staged label for non-own entries and the LANE entry's label
/// where the member sourced the winner (Decision 2's over-replay
/// posture — the runner-up's permit WAS evaluated). Totals and
/// per-label attribution both match the hand-computed expectation;
/// a member with an own-sourced slot and no lane gets nothing for
/// it.
#[test]
fn pcb_join_counters_replay_lane_permit() {
    let (p1, p2) = (prefix(1), prefix(2));
    let mut group = per_client_best_group(Some(named_permit_chain("win")));
    // p1: winner MEMBER, runner-up OTHER2 in the lane. p2: winner
    // OTHER1. Every completed chain evaluation uses one sentinel.
    group.apply_delta(&GroupDelta {
        local_source: None,
        prefix: p1,
        path_id: 0,
        new: Some((route(p1, MEMBER), None)),
        old_source: None,
        prior_source_attrs: None,
        prior: None,
        policy_label: Some(Arc::from(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)),
        source_attrs: None,
        lane: None,
    });
    group.apply_lane(
        p1,
        Some(lane_entry(
            route(p1, OTHER2),
            MEMBER,
            rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION,
            None,
        )),
    );
    group.apply_delta(&GroupDelta {
        local_source: None,
        prefix: p2,
        path_id: 0,
        new: Some((route(p2, OTHER1), None)),
        old_source: None,
        prior_source_attrs: None,
        prior: None,
        policy_label: Some(Arc::from(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)),
        source_attrs: None,
        lane: None,
    });
    let mut m = staging_manager();
    m.group_ribs.insert(PCB_GID, group);

    // An OTC diagnostic may coexist with p2's eligible slot, or stand alone
    // at p3. Neither diagnostic adds a replayed policy permit.
    let group = m.group_ribs.get_mut(&PCB_GID).unwrap();
    group.local_role = Some(BgpRole::Peer);
    let p3 = prefix(3);
    group.record_otc_blocked(
        &HashSet::from([p2, p3]),
        &[
            with_otc_attr(route(p2, OTHER2)),
            with_otc_attr(route(p3, OTHER2)),
        ],
        &mut || {},
    );

    // MEMBER sourced p1's winner: replay = p2's staged permit plus
    // p1's lane permit, both under the chain-default sentinel.
    m.apply_group_join_counters(MEMBER, PCB_GID, None);
    // OTHER1 sourced p2's winner with NO lane entry: replay =
    // p1's staged permit only.
    m.apply_group_join_counters(OTHER1, PCB_GID, None);

    let stats = |peer: IpAddr| {
        m.export_policy_counters
            .get(&PeerId::from_addr(peer))
            .map_or(0, |stats| stats.snapshot().export_policy_routes_permitted)
    };
    assert_eq!(stats(MEMBER.addr()), 2);
    assert_eq!(stats(OTHER1.addr()), 1);

    // Label attribution is uniform across staged and lane permits.
    let gathered = m.metrics.registry().gather();
    let family = gathered
        .iter()
        .find(|family| family.name() == "bgp_policy_routes_total")
        .expect("policy routes counter family registered");
    let permits = |peer: PeerId, policy: &str| {
        let peer_label = peer.to_string();
        family
            .get_metric()
            .iter()
            .find(|metric| {
                let has = |name: &str, value: &str| {
                    metric
                        .get_label()
                        .iter()
                        .any(|label| label.name() == name && label.value() == value)
                };
                has("peer", &peer_label)
                    && has("policy", policy)
                    && has("direction", "export")
                    && has("action", "permit")
            })
            .map_or(0.0, |metric| metric.get_counter().get_value())
    };
    assert!(
        (permits(MEMBER, rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION) - 2.0).abs()
            < f64::EPSILON
    );
    assert!(
        (permits(OTHER1, rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION) - 1.0).abs()
            < f64::EPSILON
    );
}

// --- ADR-0126 Phase 2 (steady-state emit): the Decision 5 matrix
// --- arms + member-scoped lane emission, proven against adv(m).

const FOURTH: PeerId = peer_v4(Ipv4Addr::new(10, 9, 0, 4));
const RS_ASN: u32 = 65000;
const TARGET_ASN: u32 = 64512;

/// Fixed per-source LP so every (winner, lane) state in the
/// steady-state matrix is a pure seed-set choice: OTHER1 = 300
/// outranks OTHER2 = 200 outranks MEMBER = 100.
fn matrix_lp(src: PeerId) -> u32 {
    if src == OTHER1 {
        300
    } else if src == OTHER2 {
        200
    } else {
        100
    }
}

/// Winner-delta + lane-delta + tag-transition walks for one member
/// — the per-member exception path of the fanout driver, in its
/// exact call order.
fn emit_walk(
    out: &GroupStageOutput,
    member: PeerId,
    rs_control: Option<(u32, u32)>,
) -> (Vec<Route>, Vec<(Prefix, u32)>) {
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    let mut nh_flags = Vec::new();
    emit_group_deltas_for_member(
        &out.deltas,
        member,
        rs_control,
        &mut announce,
        &mut withdraw,
        &mut nh_flags,
    );
    emit_lane_deltas_for_member(
        &out.lane_deltas,
        member,
        rs_control,
        &mut announce,
        &mut withdraw,
        &mut nh_flags,
    );
    emit_rs_tag_transitions(
        &out.rs_transitions,
        member,
        rs_control,
        &mut announce,
        &mut withdraw,
        &mut nh_flags,
    );
    assert_eq!(
        nh_flags.len(),
        announce.len(),
        "nh flags must stay aligned with announces"
    );
    (announce, withdraw)
}

/// [`emit_walk`] plus the driver's dispatch property: when the
/// pre-built shared payload covers the member
/// (`shared_applies_to`), the walk must produce exactly the shared
/// emission — the exception-routing invariant (a member NOT in
/// `exceptions` is exactly served by the shared payload).
fn member_emission(out: &GroupStageOutput, member: PeerId) -> (Vec<Route>, Vec<(Prefix, u32)>) {
    let (announce, withdraw) = emit_walk(out, member, None);
    if out.shared_applies_to(member) {
        assert_eq!(
            announce.len(),
            out.shared_announce.len(),
            "shared/walk announce count diverged for {member}"
        );
        for (walked, shared) in announce.iter().zip(out.shared_announce.iter()) {
            assert!(
                routes_equal(walked, shared),
                "shared/walk announce diverged for {member}"
            );
        }
        assert_eq!(
            withdraw.as_slice(),
            out.shared_withdraw.as_slice(),
            "shared/walk withdraw diverged for {member}"
        );
    }
    if out.shared_applies_with_source_exclusion(member) {
        let filtered = out
            .shared_announce
            .iter()
            .filter(|route| route.peer != member)
            .collect::<Vec<_>>();
        assert_eq!(
            announce.len(),
            filtered.len(),
            "source-excluded shared/walk announce count diverged for {member}"
        );
        for (walked, shared) in announce.iter().zip(filtered) {
            assert!(
                routes_equal(walked, shared),
                "source-excluded shared/walk announce diverged for {member}"
            );
        }
        // The fanout's own-row exclusion, against the independent walk.
        let mut excluded = Vec::new();
        let served = if out.copy_withdrawals_without_own(member, &mut excluded, &mut || {}) {
            excluded.as_slice()
        } else {
            out.shared_withdraw.as_slice()
        };
        assert_eq!(
            withdraw.as_slice(),
            served,
            "source-excluded shared/walk withdraw diverged for {member}"
        );
    }
    (announce, withdraw)
}

/// ADR-0126 Decision 5 steady-state reference matrix. Every
/// (winner-source × lane) group state over sources {OTHER1,
/// OTHER2, MEMBER} — (∅,∅), (A,∅), (A,B), (A,C), (B,∅), (B,C)
/// with runner-up source ≠ winner source by construction —
/// crossed as (old → new) transitions, staged through the REAL
/// per-client-best pass and emitted per member exactly as the
/// fanout driver would (shared payload where it applies, the
/// per-member walks otherwise — [`member_emission`] asserts both
/// agree). After folding each pass's emission, every member's
/// simulated wire must equal adv(m) (`adv_entry`, Decision 4); no
/// duplicate announce, duplicate withdraw, or announce+withdraw
/// composition may escape; a lane-only transition emits exactly
/// one member-scoped delta toward `source(w)`; an identity
/// transition emits nothing at all.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive steady-state matrix folds every transition inline"
)]
fn pcb_steady_state_emission_matrix_matches_adv() {
    type State = (Option<PeerId>, Option<PeerId>);
    const A: PeerId = OTHER1;
    const B: PeerId = OTHER2;
    const C: PeerId = MEMBER;
    let members = [A, B, C, FOURTH];
    let states: [State; 6] = [
        (None, None),
        (Some(A), None),
        (Some(A), Some(B)),
        (Some(A), Some(C)),
        (Some(B), None),
        (Some(B), Some(C)),
    ];
    for &old_state in &states {
        for &new_state in &states {
            let p = prefix(9);
            let mut m = staging_manager();
            m.group_ribs.insert(PCB_GID, per_client_best_group(None));
            let mut wires: HashMap<PeerId, HashMap<(Prefix, u32), Route>> =
                members.iter().map(|&peer| (peer, HashMap::new())).collect();
            for (pass, state) in [(1u8, old_state), (2, new_state)] {
                if pass == 2 {
                    for src in [A, B, C] {
                        unseed(&mut m, src, p);
                    }
                }
                for src in state.0.into_iter().chain(state.1) {
                    seed(&mut m, cand(p, src, matrix_lp(src)));
                }
                let mut out = stage_pcb(&mut m, &[p]);
                out.build_shared_emit(&mut |_| {});
                let group = m.group_ribs.get(&PCB_GID).unwrap();
                let mut emitted: HashMap<PeerId, usize> = HashMap::new();
                for &member in &members {
                    let case =
                        format!("{old_state:?} -> {new_state:?}, pass {pass}, member {member}");
                    let (announce, withdraw) = member_emission(&out, member);
                    let announce_keys: Vec<(Prefix, u32)> =
                        announce.iter().map(|r| (r.prefix, r.path_id)).collect();
                    let unique: HashSet<(Prefix, u32)> = announce_keys.iter().copied().collect();
                    assert_eq!(
                        unique.len(),
                        announce_keys.len(),
                        "{case}: duplicate announce"
                    );
                    let unique_withdraw: HashSet<(Prefix, u32)> =
                        withdraw.iter().copied().collect();
                    assert_eq!(
                        unique_withdraw.len(),
                        withdraw.len(),
                        "{case}: duplicate withdraw"
                    );
                    assert!(
                        unique.is_disjoint(&unique_withdraw),
                        "{case}: announce+withdraw of one key"
                    );
                    emitted.insert(member, announce.len() + withdraw.len());
                    let wire = wires.get_mut(&member).unwrap();
                    for key in &withdraw {
                        assert!(wire.remove(key).is_some(), "{case}: unknown withdrawal");
                    }
                    for route in announce {
                        assert!(
                            wire.get(&(route.prefix, route.path_id))
                                .is_none_or(|old| !routes_equal(old, &route)),
                            "{case}: unchanged slot was re-announced"
                        );
                        wire.insert((route.prefix, route.path_id), route);
                    }
                    let adv: HashMap<(Prefix, u32), &Route> = group
                        .table
                        .iter()
                        .filter_map(|staged| {
                            group
                                .adv_entry(member, &staged.prefix, staged.path_id)
                                .map(|adv| ((staged.prefix, staged.path_id), adv.route))
                        })
                        .collect();
                    assert_eq!(
                        wire.keys().copied().collect::<HashSet<_>>(),
                        adv.keys().copied().collect::<HashSet<_>>(),
                        "{case}: wire keys diverged from adv(m)"
                    );
                    for (key, advertised) in &adv {
                        assert!(
                            routes_equal(&wire[key], advertised),
                            "{case}: wire route diverged from adv(m) at {key:?}"
                        );
                    }
                }
                if pass == 2 {
                    let case = format!("{old_state:?} -> {new_state:?}");
                    if old_state == new_state {
                        assert!(
                            emitted.values().all(|&n| n == 0),
                            "{case}: identity transition must emit nothing"
                        );
                    } else if old_state.0 == new_state.0 && old_state.0.is_some() {
                        let winner = old_state.0.unwrap();
                        for &member in &members {
                            assert_eq!(
                                emitted[&member],
                                usize::from(member == winner),
                                "{case}: lane-only scoping for {member}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn pcb_promotion_compares_the_former_winners_advertised_slot() {
    for change in ["equal", "attributes", "next-hop"] {
        let mut m = staging_manager();
        let p = prefix(1);
        m.group_ribs.insert(PCB_GID, per_client_best_group(None));
        seed(&mut m, cand(p, OTHER1, 300));
        let old_runner_up = cand(p, OTHER2, 200);
        seed(&mut m, old_runner_up.clone());
        stage_pcb(&mut m, &[p]);

        unseed(&mut m, OTHER1, p);
        let mut promoted = cand(p, OTHER2, 200);
        promoted.attributes = AttrSet::new(promoted.attributes.to_vec());
        match change {
            "attributes" => {
                let mut attrs = promoted.attributes.to_vec();
                attrs.push(PathAttribute::Med(99));
                promoted.attributes = AttrSet::new(attrs);
            }
            "next-hop" => promoted.next_hop = FOURTH.addr(),
            _ => assert!(!Arc::ptr_eq(
                &old_runner_up.attributes,
                &promoted.attributes
            )),
        }
        seed(&mut m, promoted);
        let mut out = stage_pcb(&mut m, &[p]);
        out.build_shared_emit(&mut |_| {});
        assert!(!out.shared_applies_to(OTHER1));
        assert!(!out.shared_applies_with_source_exclusion(OTHER1));
        let (announce, withdraw) = member_emission(&out, OTHER1);
        assert_eq!(announce.len(), usize::from(change != "equal"), "{change}");
        assert!(withdraw.is_empty(), "{change}");
        let (announce, withdraw) = member_emission(&out, OTHER2);
        assert!(announce.is_empty());
        assert_eq!(withdraw, vec![(p, 0)]);
        assert!(out.shared_applies_to(FOURTH));
        assert_eq!(member_emission(&out, FOURTH).0.len(), 1);
    }
}

#[test]
fn pcb_overtaking_compares_the_new_winners_advertised_slot() {
    let mut m = staging_manager();
    let p = prefix(1);
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    stage_pcb(&mut m, &[p]);
    assert_eq!(lane_count_rows(&m), vec![(OTHER1, [1, 0])]);

    seed(&mut m, cand(p, OTHER2, 400));
    let mut out = stage_pcb(&mut m, &[p]);
    out.build_shared_emit(&mut |_| {});
    let (announce, withdraw) = member_emission(&out, OTHER2);
    assert!(announce.is_empty() && withdraw.is_empty());
    assert_eq!(member_emission(&out, OTHER1).0.len(), 1);
    assert_eq!(lane_count_rows(&m), vec![(OTHER2, [1, 0])]);
    assert_eq!(lane_source(&m, p), Some(OTHER1.addr()));
}

#[test]
fn pcb_promotion_compares_source_control_before_policy_scrubbing() {
    let deny = TARGET_ASN;
    let allow = 42;
    for (old_tag, new_tag, announces, withdrawals) in [
        (deny, allow, 1, 0),
        (allow, deny, 0, 1),
        (deny, deny, 0, 0),
        (allow, allow, 0, 0),
    ] {
        let mut m = staging_manager();
        let p = prefix(1);
        m.group_ribs.insert(
            PCB_GID,
            per_client_best_group(Some(strip_communities_chain(vec![deny, allow]))),
        );
        seed(&mut m, cand(p, OTHER1, 300));
        seed(&mut m, cand_with_comm(p, OTHER2, 200, old_tag));
        stage_pcb(&mut m, &[p]);
        unseed(&mut m, OTHER1, p);
        seed(&mut m, cand_with_comm(p, OTHER2, 200, new_tag));
        let out = stage_pcb(&mut m, &[p]);
        let (announce, withdraw) = emit_walk(&out, OTHER1, Some((RS_ASN, TARGET_ASN)));
        assert_eq!((announce.len(), withdraw.len()), (announces, withdrawals));
    }
}

/// A lane-only transition (winner untouched) is member-scoped:
/// `source(w)` — and nobody else — receives the delta, the target
/// leaves the shared payload (exception routing), and the wire
/// delta is exactly announce-`r'` / withdraw-`(prefix, 0)`.
#[test]
fn pcb_lane_only_transition_targets_winner_source_only() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p]);

    // Content flip: the runner-up is replaced in place.
    seed(&mut m, cand(p, OTHER2, 250));
    let mut out = stage_pcb(&mut m, &[p]);
    out.build_shared_emit(&mut |_| {});
    assert!(
        out.deltas.is_empty(),
        "winner must stay equality-suppressed"
    );
    assert_eq!(out.lane_deltas.len(), 1);
    assert_eq!(out.lane_deltas[0].emit_target, Some(OTHER1));
    assert_eq!(
        out.lane_deltas[0]
            .prior
            .as_ref()
            .unwrap()
            .route
            .local_pref(),
        200,
        "lane-only emission must retain its old advertised slot"
    );
    assert!(
        !out.shared_applies_to(OTHER1),
        "the lane target must not ride the shared payload"
    );
    assert!(out.shared_announce.is_empty() && out.shared_withdraw.is_empty());
    let (announce, withdraw) = member_emission(&out, OTHER1);
    assert_eq!(announce.len(), 1);
    assert_eq!((announce[0].peer, announce[0].path_id), (OTHER2, 0));
    assert_eq!(withdraw.len(), 0);
    for member in [OTHER2, MEMBER, FOURTH] {
        let (announce, withdraw) = member_emission(&out, member);
        assert!(
            announce.is_empty() && withdraw.is_empty(),
            "lane-only emission leaked to {member}"
        );
    }

    // Retire: the runner-up disappears.
    unseed(&mut m, OTHER2, p);
    let mut out = stage_pcb(&mut m, &[p]);
    out.build_shared_emit(&mut |_| {});
    assert!(out.deltas.is_empty());
    assert_eq!(out.lane_deltas.len(), 1);
    assert!(out.lane_deltas[0].new.is_none());
    assert_eq!(out.lane_deltas[0].emit_target, Some(OTHER1));
    let (announce, withdraw) = member_emission(&out, OTHER1);
    assert!(announce.is_empty());
    assert_eq!(withdraw, vec![(p, 0)]);
    for member in [OTHER2, MEMBER, FOURTH] {
        let (announce, withdraw) = member_emission(&out, member);
        assert!(
            announce.is_empty() && withdraw.is_empty(),
            "lane retire leaked to {member}"
        );
    }
}

/// All-candidates-gone with a populated lane: every member
/// withdraws the slot — the old `source(w)` included, whose wire
/// held the runner-up at the same path-id-free key (its withdraw
/// rides the lane-retire arm, exactly once — the winner withdraw
/// arm skips it, so no duplicate composes).
#[test]
fn pcb_all_gone_with_lane_withdraws_old_winner_source() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p]);

    unseed(&mut m, OTHER1, p);
    unseed(&mut m, OTHER2, p);
    let mut out = stage_pcb(&mut m, &[p]);
    out.build_shared_emit(&mut |_| {});
    assert_eq!(out.deltas.len(), 1);
    assert!(out.deltas[0].new.is_none());
    assert_eq!(out.lane_deltas.len(), 1);
    assert_eq!(out.lane_deltas[0].emit_target, Some(OTHER1));
    for member in [OTHER1, OTHER2, MEMBER, FOURTH] {
        let (announce, withdraw) = member_emission(&out, member);
        assert!(announce.is_empty(), "{member}: nothing to announce");
        assert_eq!(
            withdraw,
            vec![(p, 0)],
            "{member}: exactly one withdraw of the slot"
        );
    }
}

/// rs-control applies to the lane substitution from the LANE
/// entry's SOURCE attributes — on the winner-delta arm (pass 1:
/// the new source's slot reads `GroupDelta::lane`) and the
/// lane-delta arm alike: an announced substitution is rewritten
/// (control communities scrubbed) toward an rs-control target
/// while a transparent target receives it untouched, and a
/// suppressing tag collapses the substitution to a withdraw of
/// the held runner-up (over-withdraw is the safe direction).
#[test]
fn pcb_lane_emission_applies_rs_control() {
    let rs = Some((RS_ASN, TARGET_ASN));
    // Announce-override form RS:TARGET — control-space (scrubbed)
    // but not suppressing.
    let scrub_comm = (RS_ASN << 16) | TARGET_ASN;
    // Target-specific deny form 0:TARGET.
    let deny_comm = TARGET_ASN;
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand_with_comm(p, OTHER2, 200, scrub_comm));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let out = stage_pcb(&mut m, &[p]);

    // Pass 1: the winner announce supersedes the lane delta — the
    // winner arm substitutes toward its own source, rs-aware.
    assert_eq!(out.lane_deltas[0].emit_target, None);
    let (announce, withdraw) = emit_walk(&out, OTHER1, rs);
    assert_eq!((announce.len(), withdraw.len()), (1, 0));
    assert_eq!(announce[0].peer, OTHER2);
    assert!(
        announce[0].communities().is_empty(),
        "control community must be scrubbed toward the rs target"
    );
    let (announce, _) = emit_walk(&out, OTHER1, None);
    assert_eq!(
        announce[0].communities(),
        &[scrub_comm],
        "transparent target receives the untouched substitution"
    );

    // Lane-only content+tag change to a suppressing form: the rs
    // target's substitution collapses to a withdraw of the held
    // runner-up; a transparent target still gets the announce.
    seed(&mut m, cand_with_comm(p, OTHER2, 250, deny_comm));
    let out = stage_pcb(&mut m, &[p]);
    assert!(out.deltas.is_empty());
    assert_eq!(out.lane_deltas[0].emit_target, Some(OTHER1));
    let (announce, withdraw) = emit_walk(&out, OTHER1, rs);
    assert!(announce.is_empty());
    assert_eq!(withdraw, vec![(p, 0)]);
    let (announce, withdraw) = emit_walk(&out, OTHER1, None);
    assert_eq!((announce.len(), withdraw.len()), (1, 0));
    assert_eq!(announce[0].communities(), &[deny_comm]);
}

/// A tag-only lane transition (post-policy content equal, SOURCE
/// control communities moved): nothing toward a transparent
/// target — its wire form is unchanged and the per-peer path
/// would equality-suppress — while an rs-control target whose
/// suppression verdict flips gets exactly the re-announce /
/// withdraw.
#[test]
fn pcb_lane_tag_only_transition_emits_only_on_verdict_flips() {
    let rs = Some((RS_ASN, TARGET_ASN));
    let deny_comm = TARGET_ASN;
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand_with_comm(p, OTHER2, 200, deny_comm));
    m.group_ribs.insert(
        PCB_GID,
        per_client_best_group(Some(strip_communities_chain(vec![deny_comm]))),
    );
    let _ = stage_pcb(&mut m, &[p]);

    // Tag off: content-equal post-policy, the verdict flips to
    // announce for the rs target.
    seed(&mut m, cand(p, OTHER2, 200));
    let out = stage_pcb(&mut m, &[p]);
    assert!(out.deltas.is_empty());
    assert_eq!(out.lane_deltas.len(), 1);
    assert!(out.lane_deltas[0].content_unchanged);
    assert_eq!(out.lane_deltas[0].emit_target, Some(OTHER1));
    let (announce, withdraw) = emit_walk(&out, OTHER1, None);
    assert!(
        announce.is_empty() && withdraw.is_empty(),
        "transparent target: wire form unchanged, nothing may emit"
    );
    let (announce, withdraw) = emit_walk(&out, OTHER1, rs);
    assert_eq!(
        (announce.len(), withdraw.len()),
        (1, 0),
        "suppression lifted: re-announce toward the rs target"
    );

    // Tag back on: the verdict flips to suppressed — withdraw.
    seed(&mut m, cand_with_comm(p, OTHER2, 200, deny_comm));
    let out = stage_pcb(&mut m, &[p]);
    assert_eq!(out.lane_deltas.len(), 1);
    assert!(out.lane_deltas[0].content_unchanged);
    let (announce, withdraw) = emit_walk(&out, OTHER1, None);
    assert!(announce.is_empty() && withdraw.is_empty());
    let (announce, withdraw) = emit_walk(&out, OTHER1, rs);
    assert!(announce.is_empty());
    assert_eq!(withdraw, vec![(p, 0)]);
}

/// `has_tagged_route` scans the lane: a control-tagged lane
/// source must push `source(w)` onto the per-member walk even
/// when every staged winner is untagged.
#[test]
fn has_tagged_route_scans_lane_deltas() {
    let scrub_comm = (RS_ASN << 16) | TARGET_ASN;
    let p = prefix(1);
    let mut m = staging_manager();
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand_with_comm(p, OTHER2, 200, scrub_comm));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let out = stage_pcb(&mut m, &[p]);
    assert!(
        out.has_tagged_route(RS_ASN),
        "a tagged lane source must divert rs members to the walk"
    );
    assert!(
        !out.has_tagged_route(RS_ASN + 1),
        "another rs identity sees no control form"
    );

    let mut m = staging_manager();
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let out = stage_pcb(&mut m, &[p]);
    assert!(
        !out.has_tagged_route(RS_ASN),
        "an untagged pass keeps the shared emission"
    );
}

/// The winner-side rs-tag transition for per-client-best groups
/// (the zero-delta, source-attrs-moved case Phase 1 deliberately
/// skipped): recorded by the pcb staging arm, committed to the
/// source-attr residue, and emitted toward rs-control members
/// through the existing transition emitter.
#[test]
fn pcb_winner_rs_tag_transition_recorded_and_emitted() {
    let deny_comm = TARGET_ASN;
    // Control-space form naming another target — lifts the
    // suppression toward TARGET_ASN.
    let other_comm = TARGET_ASN + 1;
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand_with_comm(p, OTHER1, 300, deny_comm));
    m.group_ribs.insert(
        PCB_GID,
        per_client_best_group(Some(strip_communities_chain(vec![deny_comm, other_comm]))),
    );
    let out = stage_pcb(&mut m, &[p]);
    assert_eq!(out.deltas.len(), 1);
    assert!(out.rs_transitions.is_empty());

    // The winner's source tag moves while the chain erases it
    // post-policy: zero deltas, one recorded transition, residue
    // committed.
    seed(&mut m, cand_with_comm(p, OTHER1, 300, other_comm));
    let out = stage_pcb(&mut m, &[p]);
    assert!(
        out.deltas.is_empty(),
        "content-equal winner reinstall stays suppressed"
    );
    assert_eq!(out.rs_transitions.len(), 1);
    let transition = &out.rs_transitions[0];
    assert_eq!(
        source_control_input(transition.prior_source_attrs.as_ref()).0,
        &[deny_comm]
    );
    assert_eq!(
        source_control_input(transition.source_attrs.as_ref()).0,
        &[other_comm]
    );
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.source_control((p, 0)).0, &[other_comm]);

    // Suppression toward TARGET_ASN was on (0:TARGET) and lifts:
    // the rs member re-announces, a transparent member sees
    // nothing.
    let (announce, withdraw) = emit_walk(&out, MEMBER, Some((RS_ASN, TARGET_ASN)));
    assert_eq!((announce.len(), withdraw.len()), (1, 0));
    let (announce, withdraw) = emit_walk(&out, MEMBER, None);
    assert!(announce.is_empty() && withdraw.is_empty());
}

/// Darkness, emit side: a per-client-best group whose lane is
/// empty (no overlapped sources) stages and emits exactly like a
/// plain group over the same table — delta shape, per-member walk
/// output, and exception routing alike.
#[test]
fn pcb_empty_lane_emits_like_plain_group() {
    const PLAIN_GID: usize = 92;
    let mut m = staging_manager();
    let (p1, p2) = (prefix(1), prefix(2));
    seed(&mut m, cand(p1, OTHER1, 300));
    seed(&mut m, cand(p2, OTHER2, 300));
    let _ = m.recompute_best(&HashSet::from([p1, p2]));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    m.group_ribs.insert(PLAIN_GID, empty_group());
    let prefixes: HashSet<Prefix> = HashSet::from([p1, p2]);
    let mut memo = super::super::distribution::ExportMemo::default();
    let mut pcb = m.stage_group_prefixes(PCB_GID, &prefixes, &mut memo);
    let mut plain = m.stage_group_prefixes(PLAIN_GID, &prefixes, &mut memo);
    pcb.build_shared_emit(&mut |_| {});
    plain.build_shared_emit(&mut |_| {});

    assert!(pcb.lane_deltas.is_empty());
    let shape = |out: &GroupStageOutput| {
        let mut rows: Vec<(Prefix, u32, Option<PeerId>)> = out
            .deltas
            .iter()
            .map(|d| (d.prefix, d.path_id, d.new.as_ref().map(|(r, _)| r.peer)))
            .collect();
        rows.sort();
        rows
    };
    assert_eq!(shape(&pcb), shape(&plain));
    for member in [OTHER1, OTHER2, MEMBER] {
        assert_eq!(
            pcb.shared_applies_to(member),
            plain.shared_applies_to(member),
            "exception routing diverged for {member}"
        );
        let keys = |routes: &[Route]| {
            let mut keys: Vec<(Prefix, u32, PeerId)> = routes
                .iter()
                .map(|r| (r.prefix, r.path_id, r.peer))
                .collect();
            keys.sort();
            keys
        };
        let (pcb_announce, mut pcb_withdraw) = emit_walk(&pcb, member, None);
        let (plain_announce, mut plain_withdraw) = emit_walk(&plain, member, None);
        assert_eq!(
            keys(&pcb_announce),
            keys(&plain_announce),
            "announce set diverged for {member}"
        );
        pcb_withdraw.sort();
        plain_withdraw.sort();
        assert_eq!(
            pcb_withdraw, plain_withdraw,
            "withdraw set diverged for {member}"
        );
    }
}

/// Dirty-member resync: full-table announce minus own-sourced;
/// tombstones withdraw unless the member still retains the key
/// (staged by another source), and only for actually admitted keys.
#[test]
fn dirty_resync_replays_table_and_tombstones() {
    let mut group = empty_group();
    let (k1, k2, k3, k4) = (prefix(1), prefix(2), prefix(3), prefix(4));
    group.apply_delta(&announce_delta(k1, OTHER1, None));
    group.apply_delta(&announce_delta(k2, MEMBER, None));
    group.apply_delta(&announce_delta(k4, MEMBER, None));
    group.tombstones.insert((k1, 0)); // retained via OTHER1 — no withdraw
    group.tombstones.insert((k3, 0)); // gone — withdraw
    group.tombstones.insert((k4, 0)); // formerly foreign, member-sourced now
    group.tombstones.insert((prefix(5), 0)); // never admitted — no withdraw
    let admitted: super::admitted_recovery::AdmittedKeys = [
        ExactExportKey::Unicast(k1, 0),
        ExactExportKey::Unicast(k3, 0),
        ExactExportKey::Unicast(k4, 0),
    ]
    .into_iter()
    .collect();

    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    let mut nh_flags = Vec::new();
    RibManager::assemble_group_resync(
        &group,
        MEMBER,
        None,
        true,
        false,
        None,
        None,
        None,
        Some(admitted.view()),
        &mut announce,
        &mut withdraw,
        &mut nh_flags,
        &mut |_| {},
    );
    let announced: HashSet<Prefix> = announce.iter().map(|r| r.prefix).collect();
    assert_eq!(
        announced,
        HashSet::from([k1]),
        "own-sourced entries excluded"
    );
    let withdrawn: HashSet<(Prefix, u32)> = withdraw.into_iter().collect();
    assert_eq!(withdrawn, HashSet::from([(k3, 0), (k4, 0)]));
    assert_eq!(nh_flags.len(), announce.len());
}

/// Regroup one-shot diff: entries `routes_equal` to the baseline
/// are suppressed, changed entries announce, baseline keys no
/// longer retained withdraw — and `force` bypasses only the
/// equality suppression.
#[test]
fn regroup_baseline_diff_and_force() {
    let mut group = empty_group();
    let (k1, k5, k6) = (prefix(1), prefix(5), prefix(6));
    group.apply_delta(&announce_delta(k1, OTHER1, None));
    group.apply_delta(&announce_delta(k6, OTHER2, None));

    let mut baseline: FastMap<(Prefix, u32), Route> = FastMap::default();
    baseline.insert((k1, 0), route(k1, OTHER1)); // unchanged — suppressed
    baseline.insert((k5, 0), route(k5, OTHER1)); // gone — withdraw
    baseline.insert((k6, 0), route(k6, OTHER1)); // source flipped — announce

    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    let mut nh_flags = Vec::new();
    RibManager::assemble_group_resync(
        &group,
        MEMBER,
        None,
        true,
        false,
        Some(&baseline),
        None,
        None,
        None,
        &mut announce,
        &mut withdraw,
        &mut nh_flags,
        &mut |_| {},
    );
    let announced: HashSet<Prefix> = announce.iter().map(|r| r.prefix).collect();
    assert_eq!(announced, HashSet::from([k6]));
    let withdrawn: HashSet<(Prefix, u32)> = withdraw.into_iter().collect();
    assert_eq!(withdrawn, HashSet::from([(k5, 0)]));

    // Force (GShut refresh): every retained entry re-announces.
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    let mut nh_flags = Vec::new();
    RibManager::assemble_group_resync(
        &group,
        MEMBER,
        None,
        false,
        true,
        Some(&baseline),
        None,
        None,
        None,
        &mut announce,
        &mut withdraw,
        &mut nh_flags,
        &mut |_| {},
    );
    let announced: HashSet<Prefix> = announce.iter().map(|r| r.prefix).collect();
    assert_eq!(announced, HashSet::from([k1, k6]));
    let withdrawn: HashSet<(Prefix, u32)> = withdraw.into_iter().collect();
    assert_eq!(withdrawn, HashSet::from([(k5, 0)]));
}

/// The per-peer update-group gauge tracks membership: it reports the
/// group id after grouping, changes on regroup, and drops to the ungrouped
/// sentinel on the fallback path.
#[test]
fn peer_update_group_gauge_tracks_membership() {
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
    let mut manager = RibManager::new(
        rx,
        query_rx,
        None,
        None,
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let peer = MEMBER.to_string();

    // Grouped: the gauge reports the peer's group id.
    manager
        .update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(2));
    manager.refresh_update_group_gauges();
    assert_eq!(manager.metrics.peer_update_group(&peer), 2);

    // Regroup: moving to another group id updates the gauge.
    manager
        .update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(5));
    manager.refresh_update_group_gauges();
    assert_eq!(manager.metrics.peer_update_group(&peer), 5);

    // Grouped → fallback: the ungrouped sentinel, which can never
    // collide with a real (≥ 0) group id.
    manager
        .update_groups
        .members
        .insert(MEMBER, GroupMembership::OrrVantage);
    manager.refresh_update_group_gauges();
    assert_eq!(
        manager.metrics.peer_update_group(&peer),
        rustbgpd_telemetry::BgpMetrics::UPDATE_GROUP_UNGROUPED
    );
}

fn gathered_peer_update_group(
    metrics: &rustbgpd_telemetry::BgpMetrics,
    peer: PeerId,
) -> Option<f64> {
    let peer = peer.to_string();
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_peer_update_group")
        .and_then(|family| {
            family.get_metric().iter().find_map(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "peer" && label.value() == peer)
                    .then(|| metric.get_gauge().get_value())
            })
        })
}

/// A down or GR-retained session has no outbound membership; a replacement
/// and a surviving member keep theirs. Query the registry directly because
/// `BgpMetrics::peer_update_group` creates a child for an absent peer.
#[test]
fn peer_update_group_series_follows_session_teardown() {
    let metrics = rustbgpd_telemetry::BgpMetrics::new();
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
    let mut manager = RibManager::new(rx, query_rx, None, None, metrics.clone());
    let _down_rx = register_growth_peer(&mut manager, MEMBER, 1);
    let _gr_rx = register_growth_peer(&mut manager, OTHER1, 2);
    let _survivor_rx = register_growth_peer(&mut manager, OTHER2, 3);
    let _replacement_rx = register_growth_peer(&mut manager, OTHER2, 4);

    let surviving_group = gathered_peer_update_group(&metrics, OTHER2)
        .expect("registered survivor has a group series");
    assert!(gathered_peer_update_group(&metrics, MEMBER).is_some());
    assert!(gathered_peer_update_group(&metrics, OTHER1).is_some());

    manager.handle_update(crate::RibUpdate::PeerDown {
        peer: OTHER2,
        session_id: 3,
    });
    assert_eq!(
        gathered_peer_update_group(&metrics, OTHER2),
        Some(surviving_group),
        "stale predecessor teardown must preserve the replacement's series"
    );

    manager.handle_update(crate::RibUpdate::PeerDown {
        peer: MEMBER,
        session_id: 1,
    });
    assert_eq!(gathered_peer_update_group(&metrics, MEMBER), None);
    assert_eq!(
        gathered_peer_update_group(&metrics, OTHER2),
        Some(surviving_group)
    );

    manager.handle_update(crate::RibUpdate::PeerGracefulRestart {
        peer: OTHER1,
        session_id: 2,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: Vec::new(),
        llgr_stale_time: 0,
    });
    assert!(manager.gr_peers.contains_key(&OTHER1));
    assert_eq!(gathered_peer_update_group(&metrics, OTHER1), None);
    assert_eq!(
        gathered_peer_update_group(&metrics, OTHER2),
        Some(surviving_group)
    );

    let _second_replacement_rx = register_growth_peer(&mut manager, OTHER2, 5);
    assert!(gathered_peer_update_group(&metrics, OTHER2).is_some());
    manager.handle_update(crate::RibUpdate::PeerDown {
        peer: OTHER2,
        session_id: 5,
    });
    assert!(
        gathered_peer_update_group(&metrics, OTHER2).is_some(),
        "failover must publish the promoted session's new membership"
    );
    manager.handle_update(crate::RibUpdate::PeerDown {
        peer: OTHER2,
        session_id: 4,
    });
    assert_eq!(gathered_peer_update_group(&metrics, OTHER2), None);
}

/// Carried-over extra withdraws (a dirty member regrouping) emit
/// unless the member retains the key in the new group.
#[test]
fn extra_withdraws_respect_retained_keys() {
    let mut group = empty_group();
    let (k1, k7) = (prefix(1), prefix(7));
    group.apply_delta(&announce_delta(k1, OTHER1, None));
    let extras: HashSet<(Prefix, u32)> = HashSet::from([(k1, 0), (k7, 0), (prefix(8), 0)]);
    let admitted: super::admitted_recovery::AdmittedKeys = [
        ExactExportKey::Unicast(k1, 0),
        ExactExportKey::Unicast(k7, 0),
    ]
    .into_iter()
    .collect();

    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    let mut nh_flags = Vec::new();
    RibManager::assemble_group_resync(
        &group,
        MEMBER,
        None,
        true,
        false,
        None,
        None,
        Some(&extras),
        Some(admitted.view()),
        &mut announce,
        &mut withdraw,
        &mut nh_flags,
        &mut |_| {},
    );
    let withdrawn: HashSet<(Prefix, u32)> = withdraw.into_iter().collect();
    assert_eq!(
        withdrawn,
        HashSet::from([(k7, 0)]),
        "a key still retained (k1 via OTHER1) must not be withdrawn"
    );
}

// --- ADR-0126 Phase 2: dirty-resync substitution + channel-full
// --- lane residue (`assemble_group_resync` routed through
// --- `adv_entry`; `member_scoped_withdraws` lane-retire arm).

/// `(announce, withdraw, nh_flags)` of one assembled resync.
type ResyncEmission = (Vec<Route>, Vec<(Prefix, u32)>, Vec<Option<NextHopAction>>);

/// Run [`RibManager::assemble_group_resync`] and return
/// `(announce, withdraw, nh_flags)`.
fn resync(
    group: &GroupRibOut,
    member: PeerId,
    rs_control: Option<(u32, u32)>,
    is_dirty: bool,
    is_force: bool,
    extras: Option<&HashSet<(Prefix, u32)>>,
) -> ResyncEmission {
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    let mut nh_flags = Vec::new();
    RibManager::assemble_group_resync(
        group,
        member,
        rs_control,
        is_dirty,
        is_force,
        None,
        None,
        extras,
        None,
        &mut announce,
        &mut withdraw,
        &mut nh_flags,
        &mut |_| {},
    );
    assert_eq!(
        nh_flags.len(),
        announce.len(),
        "nh flags must stay aligned with announces"
    );
    (announce, withdraw, nh_flags)
}

/// Assert a folded wire equals the member's `adv_entry`-derived
/// view — the ADR-0126 Decision 4 invariant every resync must
/// converge to.
fn assert_wire_is_adv(group: &GroupRibOut, member: PeerId, wire: &HashMap<(Prefix, u32), Route>) {
    let adv: HashMap<(Prefix, u32), &Route> = group
        .table
        .iter()
        .filter_map(|staged| {
            group
                .adv_entry(member, &staged.prefix, staged.path_id)
                .map(|adv| ((staged.prefix, staged.path_id), adv.route))
        })
        .collect();
    assert_eq!(
        wire.keys().copied().collect::<HashSet<_>>(),
        adv.keys().copied().collect::<HashSet<_>>(),
        "wire keys diverged from adv(m) for {member}"
    );
    for (key, advertised) in &adv {
        assert!(
            routes_equal(&wire[key], advertised),
            "wire route diverged from adv(m) at {key:?} for {member}"
        );
    }
}

/// Fold a resync emission onto a simulated wire (withdraws first;
/// announces are implicit replaces).
fn fold_wire(
    wire: &mut HashMap<(Prefix, u32), Route>,
    announce: Vec<Route>,
    withdraw: &[(Prefix, u32)],
) {
    for key in withdraw {
        wire.remove(key);
    }
    for route in announce {
        wire.insert((route.prefix, route.path_id), route);
    }
}

/// Dirty-resync substitution matrix (ADR-0126 Decision 4): the
/// dirty member sourcing the staged winner receives the LANE entry
/// — route and nh residue both the lane's — where one exists;
/// nothing for the slot where the lane is empty (tombstone
/// withdraws still apply); a dirty member NOT sourcing the winner
/// sees the staged winners unchanged.
#[test]
fn pcb_dirty_resync_substitutes_lane_for_winner_source() {
    let mut group = per_client_best_group(None);
    let (k1, k2, k3, k4) = (prefix(1), prefix(2), prefix(3), prefix(4));
    group.apply_delta(&announce_delta(k1, OTHER1, None)); // plain slot
    group.apply_delta(&announce_delta(k2, MEMBER, None)); // winner == member, lane below
    group.apply_delta(&announce_delta(k3, MEMBER, None)); // winner == member, lane empty
    group.apply_lane(
        k2,
        Some(lane_entry(route(k2, OTHER2), MEMBER, "lane", None)),
    );
    group.tombstones.insert((k3, 0)); // wire may hold a displaced entry
    group.tombstones.insert((k4, 0)); // gone from the table entirely

    let (announce, withdraw, nh_flags) = resync(&group, MEMBER, None, true, false, None);
    let announced: HashMap<Prefix, PeerId> = announce.iter().map(|r| (r.prefix, r.peer)).collect();
    assert_eq!(
        announced,
        HashMap::from([(k1, OTHER1), (k2, OTHER2)]),
        "k2 substitutes the lane entry; k3's empty lane announces nothing"
    );
    let k2_pos = announce.iter().position(|r| r.prefix == k2).unwrap();
    assert!(
        matches!(nh_flags[k2_pos], Some(NextHopAction::Self_)),
        "the substituted slot carries the LANE's nh residue"
    );
    let withdrawn: HashSet<(Prefix, u32)> = withdraw.into_iter().collect();
    assert_eq!(withdrawn, HashSet::from([(k3, 0), (k4, 0)]));

    // Wire end-state == adv(m): fold onto a wire that held every
    // tombstoned key (worst-case missed sends).
    let mut wire: HashMap<(Prefix, u32), Route> =
        HashMap::from([((k3, 0), route(k3, OTHER2)), ((k4, 0), route(k4, OTHER2))]);
    let (announce, withdraw, _) = resync(&group, MEMBER, None, true, false, None);
    fold_wire(&mut wire, announce, &withdraw);
    assert_wire_is_adv(&group, MEMBER, &wire);

    // A dirty member that does NOT source the winner is untouched
    // by the lane: it receives the staged winners.
    let (announce, withdraw, _) = resync(&group, OTHER1, None, true, false, None);
    let announced: HashMap<Prefix, PeerId> = announce.iter().map(|r| (r.prefix, r.peer)).collect();
    assert_eq!(announced, HashMap::from([(k2, MEMBER), (k3, MEMBER)]));
    let withdrawn: HashSet<(Prefix, u32)> = withdraw.into_iter().collect();
    assert_eq!(
        withdrawn,
        HashSet::from([(k4, 0)]),
        "k3 is retained for OTHER1 via the staged winner"
    );
}

/// Force-refresh (RFC 8326 `GShut`) re-announces adv(m) — the lane
/// substitution included — and withdraws nothing.
#[test]
fn pcb_force_resync_reannounces_substitution() {
    let mut group = per_client_best_group(None);
    let (k1, k2) = (prefix(1), prefix(2));
    group.apply_delta(&announce_delta(k1, OTHER1, None));
    group.apply_delta(&announce_delta(k2, MEMBER, None));
    group.apply_lane(
        k2,
        Some(lane_entry(route(k2, OTHER2), MEMBER, "lane", None)),
    );

    let (announce, withdraw, _) = resync(&group, MEMBER, None, false, true, None);
    let announced: HashMap<Prefix, PeerId> = announce.iter().map(|r| (r.prefix, r.peer)).collect();
    assert_eq!(announced, HashMap::from([(k1, OTHER1), (k2, OTHER2)]));
    assert!(withdraw.is_empty(), "force-only withdraws nothing");
}

/// Retention through `adv_entry`: a recorded lane withdraw is
/// delivered while the lane is still empty (the wire held the
/// retired substitution) and dropped once the lane refills — the
/// substituted announce replaces it, never composing
/// announce+withdraw of one key. Wire end-state == adv(m) both
/// ways.
#[test]
fn pcb_recorded_lane_withdraw_delivered_iff_lane_empty() {
    let k = prefix(1);
    let mut group = per_client_best_group(None);
    group.apply_delta(&announce_delta(k, MEMBER, None));
    let extras: HashSet<(Prefix, u32)> = HashSet::from([(k, 0)]);
    // The member's wire still holds the retired substitution.
    let stale_wire = HashMap::from([((k, 0), route(k, OTHER2))]);

    // Lane empty: the withdraw MUST be delivered.
    let (announce, withdraw, _) = resync(&group, MEMBER, None, true, false, Some(&extras));
    assert!(announce.is_empty());
    assert_eq!(withdraw, vec![(k, 0)]);
    let mut wire = stale_wire.clone();
    fold_wire(&mut wire, announce, &withdraw);
    assert_wire_is_adv(&group, MEMBER, &wire);

    // Lane refilled before the resync ran: the recorded withdraw
    // is dropped and the substituted announce replaces it.
    group.apply_lane(k, Some(lane_entry(route(k, OTHER2), MEMBER, "lane", None)));
    let (announce, withdraw, _) = resync(&group, MEMBER, None, true, false, Some(&extras));
    assert!(
        withdraw.is_empty(),
        "a still-substituted key must not be withdrawn"
    );
    assert_eq!(announce.len(), 1);
    assert_eq!((announce[0].prefix, announce[0].peer), (k, OTHER2));
    let mut wire = stale_wire;
    fold_wire(&mut wire, announce, &withdraw);
    assert_wire_is_adv(&group, MEMBER, &wire);
}

/// rs-control on the substituted resync slot decides from the
/// LANE entry's source attributes: a suppressing tag collapses the
/// substitution to a skip + dirty over-withdraw (today's
/// rs-suppressed staged shape), a non-suppressing control tag is
/// scrubbed toward the rs member and left untouched toward a
/// transparent one.
#[test]
fn pcb_resync_substitution_applies_rs_control() {
    let rs = Some((RS_ASN, TARGET_ASN));
    let scrub_comm = (RS_ASN << 16) | TARGET_ASN;
    let deny_comm = TARGET_ASN;
    let k = prefix(1);

    // Suppressing tag: skip + withdraw, and the extras filter
    // agrees (a suppressed substitution does not retain).
    let mut group = per_client_best_group(Some(strip_communities_chain(vec![deny_comm])));
    let mut staged = announce_delta(k, MEMBER, None);
    staged.policy_label = group.permit_policy_label.clone();
    group.apply_delta(&staged);
    group.apply_lane(
        k,
        Some(lane_entry(
            route(k, OTHER2),
            MEMBER,
            "lane",
            Some(deny_comm),
        )),
    );
    let extras: HashSet<(Prefix, u32)> = HashSet::from([(k, 0)]);
    let (announce, withdraw, _) = resync(&group, MEMBER, rs, true, false, Some(&extras));
    assert!(
        announce.is_empty(),
        "suppressed substitution never announces"
    );
    assert_eq!(withdraw, vec![(k, 0)]);

    // Non-suppressing control tag: announced, rewritten from the
    // lane's attributes.
    let mut group = per_client_best_group(None);
    group.apply_delta(&announce_delta(k, MEMBER, None));
    let mut substituted = route(k, OTHER2);
    let mut attrs = substituted.attributes.to_vec();
    attrs.push(PathAttribute::Communities(vec![scrub_comm]));
    substituted.attributes = AttrSet::new(attrs);
    group.apply_lane(
        k,
        Some(lane_entry(substituted, MEMBER, "lane", Some(scrub_comm))),
    );
    let (announce, withdraw, _) = resync(&group, MEMBER, rs, true, false, None);
    assert_eq!(withdraw.len(), 0);
    assert_eq!(announce.len(), 1);
    assert!(
        announce[0].communities().is_empty(),
        "control community must be scrubbed toward the rs member"
    );
    let (announce, _, _) = resync(&group, MEMBER, None, true, false, None);
    assert_eq!(
        announce[0].communities(),
        &[scrub_comm],
        "transparent member receives the untouched substitution"
    );
}

/// Darkness at the resync seam: an empty-lane per-client-best
/// group resyncs byte-identically to a plain group over the same
/// table, tombstones, and extras.
#[test]
fn pcb_empty_lane_resync_matches_plain_group() {
    let (k1, k2, k3) = (prefix(1), prefix(2), prefix(3));
    let build = |mut group: GroupRibOut| {
        group.apply_delta(&announce_delta(k1, OTHER1, None));
        group.apply_delta(&announce_delta(k2, MEMBER, None));
        group.tombstones.insert((k2, 0));
        group.tombstones.insert((k3, 0));
        group
    };
    let pcb = build(per_client_best_group(None));
    let plain = build(empty_group());
    let extras: HashSet<(Prefix, u32)> = HashSet::from([(k1, 0), (k3, 0)]);
    for (is_dirty, is_force) in [(true, false), (false, true)] {
        let (pcb_announce, mut pcb_withdraw, _) =
            resync(&pcb, MEMBER, None, is_dirty, is_force, Some(&extras));
        let (plain_announce, mut plain_withdraw, _) =
            resync(&plain, MEMBER, None, is_dirty, is_force, Some(&extras));
        let keys = |routes: &[Route]| {
            let mut keys: Vec<(Prefix, u32, PeerId)> = routes
                .iter()
                .map(|r| (r.prefix, r.path_id, r.peer))
                .collect();
            keys.sort();
            keys
        };
        assert_eq!(
            keys(&pcb_announce),
            keys(&plain_announce),
            "announce diverged (dirty={is_dirty}, force={is_force})"
        );
        pcb_withdraw.sort();
        plain_withdraw.sort();
        assert_eq!(
            pcb_withdraw, plain_withdraw,
            "withdraw diverged (dirty={is_dirty}, force={is_force})"
        );
    }
}

/// The channel-full residue seam: a lane RETIRE records
/// `(prefix, 0)` toward its `emit_target` alone; a lane announce
/// records nothing (announces heal through resync); a superseded
/// transition records nothing (a winner delta owns its slot); the
/// source-flip arm keeps recording when the delta carries a lane —
/// the resync retention guard filters it while the substitution
/// stands.
#[test]
fn lane_retire_records_member_scoped_withdraw() {
    let (p1, p2, p3) = (prefix(1), prefix(2), prefix(3));
    let mut out = GroupStageOutput::default();
    out.lane_deltas.push(LaneDelta {
        prefix: p1,
        new: None,
        prior: None,
        old_source: Some(OTHER2),
        emit_target: Some(MEMBER),
        prior_source_attrs: None,
        content_unchanged: false,
    });
    out.lane_deltas.push(LaneDelta {
        prefix: p2,
        new: Some(lane_entry(route(p2, OTHER2), OTHER1, "lane", None)),
        prior: None,
        old_source: None,
        emit_target: Some(OTHER1),
        prior_source_attrs: None,
        content_unchanged: false,
    });
    out.lane_deltas.push(LaneDelta {
        prefix: p3,
        new: None,
        prior: None,
        old_source: Some(OTHER2),
        emit_target: None,
        prior_source_attrs: None,
        content_unchanged: false,
    });
    assert_eq!(
        out.member_scoped_withdraws(MEMBER, || {})
            .collect::<Vec<_>>(),
        vec![(p1, 0)],
        "only the retire toward MEMBER is recorded"
    );
    assert!(
        out.member_scoped_withdraws(OTHER1, || {}).next().is_none(),
        "a lane announce leaves no residue"
    );
    assert!(out.member_scoped_withdraws(OTHER2, || {}).next().is_none());

    let mut out = GroupStageOutput::default();
    let mut delta = announce_delta(p1, MEMBER, Some(OTHER1));
    delta.lane = Some(lane_entry(route(p1, OTHER1), MEMBER, "lane", None));
    out.deltas.push(delta);
    assert_eq!(
        out.member_scoped_withdraws(MEMBER, || {})
            .collect::<Vec<_>>(),
        vec![(p1, 0)],
        "the source-flip arm records regardless of the lane"
    );
}

/// Channel-full round trips through the REAL staging pass: a lost
/// per-member emission — (a) a lane retire, (b) a lane fill's
/// substituted announce, (c) a source flip ONTO the member with a
/// populated lane — recorded exactly as the channel-full site
/// records it (tombstones from `withdrawn_keys`, extras from
/// `member_scoped_withdraws`), then resynced; the victim's wire
/// must converge to the `adv_entry`-derived adv(m) with no
/// announce+withdraw composition.
#[test]
fn pcb_channel_full_lost_emission_converges_to_adv() {
    let p = prefix(1);
    // Mimic the fanout driver's channel-full arm for `victim`,
    // then run its dirty resync and fold onto `wire`.
    let lose_and_resync =
        |m: &mut RibManager, victim: IpAddr, wire: &mut HashMap<(Prefix, u32), Route>| {
            let out = stage_pcb(m, &[p]);
            let group = m.group_ribs.get_mut(&PCB_GID).unwrap();
            group.tombstones.extend(out.withdrawn_keys(|| {}));
            let extras: HashSet<(Prefix, u32)> = out
                .member_scoped_withdraws(PeerId::from_addr(victim), || {})
                .collect();
            let group = m.group_ribs.get(&PCB_GID).unwrap();
            let (announce, withdraw, _) = resync(
                group,
                PeerId::from_addr(victim),
                None,
                true,
                false,
                Some(&extras),
            );
            let announce_keys: HashSet<(Prefix, u32)> =
                announce.iter().map(|r| (r.prefix, r.path_id)).collect();
            assert!(
                announce_keys.is_disjoint(&withdraw.iter().copied().collect()),
                "announce+withdraw of one key escaped for {victim}"
            );
            fold_wire(wire, announce, &withdraw);
            assert_wire_is_adv(group, PeerId::from_addr(victim), wire);
        };

    // (a) Lane retire lost: OTHER1 sources the winner, its wire
    // holds the substitution, the runner-up disappears.
    let mut m = staging_manager();
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    let out = stage_pcb(&mut m, &[p]);
    let mut wire = HashMap::new();
    let (announce, withdraw) = emit_walk(&out, OTHER1, None);
    fold_wire(&mut wire, announce, &withdraw);
    assert_eq!(wire[&(p, 0)].peer, OTHER2, "wire holds the substitution");
    unseed(&mut m, OTHER2, p);
    lose_and_resync(&mut m, OTHER1.addr(), &mut wire);
    assert!(wire.is_empty(), "the retire withdraw must be delivered");

    // (b) Substituted announce lost: the lane fills under an
    // unchanged winner; the resync re-derives the announce.
    let mut m = staging_manager();
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    seed(&mut m, cand(p, OTHER1, 300));
    let out = stage_pcb(&mut m, &[p]);
    let mut wire = HashMap::new();
    let (announce, withdraw) = emit_walk(&out, OTHER1, None);
    fold_wire(&mut wire, announce, &withdraw);
    assert!(wire.is_empty(), "winner's own source starts empty");
    seed(&mut m, cand(p, OTHER2, 200));
    lose_and_resync(&mut m, OTHER1.addr(), &mut wire);
    assert_eq!(
        wire[&(p, 0)].peer,
        OTHER2,
        "the substitution was re-derived"
    );

    // (c) Source flip ONTO the member with a populated lane: the
    // recorded source-flip withdraw must be filtered (the lane
    // substitutes) and the substituted announce delivered.
    let mut m = staging_manager();
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, MEMBER, 100));
    let out = stage_pcb(&mut m, &[p]);
    let mut wire = HashMap::new();
    let (announce, withdraw) = emit_walk(&out, MEMBER, None);
    fold_wire(&mut wire, announce, &withdraw);
    assert_eq!(wire[&(p, 0)].peer, OTHER1, "wire holds the staged winner");
    seed(&mut m, cand(p, MEMBER, 400));
    lose_and_resync(&mut m, MEMBER.addr(), &mut wire);
    assert_eq!(
        wire[&(p, 0)].peer,
        OTHER1,
        "the new winner's source ends on the runner-up"
    );
}

// --- ADR-0126 Phase 2 (cold replays): refresh/join replay, the
// --- regroup baseline snapshot, and the force-refresh prior — all
// --- routed through `adv_entry`.

/// The three-slot replay fixture: k1 a plain slot (OTHER1), k2
/// winner MEMBER with the lane holding OTHER2 (nh residue, source
/// communities from `lane_comm`), k3 winner MEMBER with no lane.
fn replay_group(lane_comm: Option<u32>) -> GroupRibOut {
    let mut group = per_client_best_group(None);
    group.apply_delta(&announce_delta(prefix(1), OTHER1, None));
    group.apply_delta(&announce_delta(prefix(2), MEMBER, None));
    group.apply_delta(&announce_delta(prefix(3), MEMBER, None));
    let mut lane_route = route(prefix(2), OTHER2);
    if let Some(community) = lane_comm {
        let mut attrs = lane_route.attributes.to_vec();
        attrs.push(PathAttribute::Communities(vec![community]));
        lane_route.attributes = AttrSet::new(attrs);
    }
    group.apply_lane(
        prefix(2),
        Some(lane_entry(lane_route, MEMBER, "lane", lane_comm)),
    );
    group
}

/// Register `member` as a live outbound peer (real `PeerUp`, IPv4
/// unicast, the permissive test exact encoder unless one is
/// pending) and point its membership at the constructed group,
/// bypassing the classifier so the fixture controls the group cell
/// exactly. The registration's own dump is drained so a test
/// observes only what it triggers.
fn register_pcb_member(
    m: &mut RibManager,
    member: PeerId,
    mut group: GroupRibOut,
) -> tokio::sync::mpsc::Receiver<crate::update::OutboundRouteUpdate> {
    let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel(8);
    m.handle_update(crate::update::RibUpdate::PeerUp {
        supersedes: None,
        peer: member,
        session_id: 0,
        peer_asn: TARGET_ASN,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
        is_ebgp: false,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while outbound_rx.try_recv().is_ok() {}
    group.members.insert(member);
    m.group_ribs.insert(PCB_GID, group);
    m.update_groups
        .members
        .insert(member, GroupMembership::Grouped(PCB_GID));
    outbound_rx
}

/// Fold every queued outbound update into
/// `(prefix → (source, nh flag), withdraws)`.
#[expect(
    clippy::type_complexity,
    reason = "one folded wire tuple keeps the replay assertions single-call"
)]
fn folded_outbound(
    rx: &mut tokio::sync::mpsc::Receiver<crate::update::OutboundRouteUpdate>,
) -> (
    HashMap<Prefix, (PeerId, Option<NextHopAction>)>,
    Vec<(Prefix, u32)>,
) {
    let mut announced = HashMap::new();
    let mut withdrawn = Vec::new();
    while let Ok(update) = rx.try_recv() {
        assert_eq!(
            update.next_hop_override.len(),
            update.announce.len(),
            "nh flags must stay aligned with announces"
        );
        for (route, nh) in update.announce.iter().zip(update.next_hop_override.iter()) {
            announced.insert(route.prefix, (route.peer, nh.clone()));
        }
        withdrawn.extend(update.unicast_withdrawals().copied());
    }
    (announced, withdrawn)
}

/// RFC 2918 refresh replay substitution matrix through the REAL
/// grouped refresh arm: the member sourcing k2's winner receives
/// the LANE entry there (route, nh residue both the lane's), the
/// laneless own-sourced k3 replays nothing, and the plain k1 slot
/// is untouched.
#[test]
fn pcb_route_refresh_replays_lane_substitution() {
    let mut m = staging_manager();
    let mut rx = register_pcb_member(&mut m, MEMBER, replay_group(None));
    m.send_route_refresh_response(MEMBER, Afi::Ipv4, Safi::Unicast);
    let (announced, withdrawn) = folded_outbound(&mut rx);
    assert_eq!(
        announced.keys().copied().collect::<HashSet<_>>(),
        HashSet::from([prefix(1), prefix(2)]),
        "k2 substitutes the lane entry; k3's empty lane replays nothing"
    );
    assert_eq!(announced[&prefix(1)], (OTHER1, None));
    assert_eq!(
        announced[&prefix(2)],
        (OTHER2, Some(NextHopAction::Self_)),
        "the substituted slot carries the LANE's route and nh residue"
    );
    assert_eq!(withdrawn.len(), 0);
}

/// rs-control at the refresh replay decides the substituted slot
/// from the LANE entry's source attributes: a suppressing tag
/// removes exactly that slot from the replay.
#[test]
fn pcb_route_refresh_rs_member_suppresses_tagged_lane() {
    let mut m = staging_manager();
    // Community == the member's ASN ⇒ suppressed toward it.
    let mut rx = register_pcb_member(&mut m, MEMBER, replay_group(Some(TARGET_ASN)));
    m.peer_rs_control.insert(MEMBER, RS_ASN);
    m.send_route_refresh_response(MEMBER, Afi::Ipv4, Safi::Unicast);
    let (announced, withdrawn) = folded_outbound(&mut rx);
    assert_eq!(
        announced.keys().copied().collect::<Vec<_>>(),
        vec![prefix(1)],
        "the suppressed lane source removes the substituted slot"
    );
    assert_eq!(withdrawn.len(), 0);
}

/// A dirty rs-control member without a proof owes the withdrawal of a slot
/// its control communities suppress. No tombstone, baseline or extra key
/// records that slot, so the member's refresh answer waits for the resync
/// that withdraws it. Red proof: without the rs-control candidate the answer
/// goes out first and the resync withdraws the slot after `EoRR`.
#[test]
fn pcb_dirty_rs_member_refresh_follows_its_suppressed_slot_withdrawal() {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
    let mut m = staging_manager();
    let mut rx = register_pcb_member(&mut m, MEMBER, replay_group(Some(TARGET_ASN)));
    m.peer_rs_control.insert(MEMBER, RS_ASN);
    m.pending_group_admitted.fail_next_allocation_for_test();
    m.mark_outbound_dirty(MEMBER);
    assert!(m.dirty_peers.contains(&MEMBER));
    assert!(m.group_ribs[&PCB_GID].tombstones.is_empty());
    assert!(!m.pending_group_admitted.contains_key(&MEMBER));
    assert!(!m.pending_regroup_baseline.contains_key(&MEMBER));
    assert!(!m.pending_extra_withdraws.contains_key(&MEMBER));
    m.send_route_refresh_response(MEMBER, Afi::Ipv4, Safi::Unicast);
    assert!(rx.try_recv().is_err(), "answered ahead of the resync");
    m.resync_dirty_peers_bounded();
    let mut order = Vec::new();
    while let Ok(update) = rx.try_recv() {
        let marker = |kind| {
            update
                .refresh_markers
                .contains(&(Afi::Ipv4, Safi::Unicast, kind))
        };
        if marker(BoRR) {
            order.push("BoRR".to_string());
        }
        order.extend(
            update
                .unicast_withdrawals()
                .map(|(prefix, _)| format!("W {prefix}")),
        );
        if marker(EoRR) {
            order.push("EoRR".to_string());
        }
    }
    assert_eq!(order, [&format!("W {}", prefix(2)), "BoRR", "EoRR"]);
    assert!(!m.pending_refresh.contains_key(&MEMBER));
}

/// Join / initial-dump replay substitution matrix, plus the
/// Decision 4 agreement the counters replay must keep: the
/// replayed announce set and `apply_group_join_counters`'s permit
/// count (run by the same dump) are the same fold over adv(m).
#[test]
fn pcb_initial_dump_replays_substitution_and_join_counters_agree() {
    let mut m = staging_manager();
    let mut rx = register_pcb_member(&mut m, MEMBER, replay_group(None));
    let permitted_before = m
        .export_policy_counters
        .get(&MEMBER)
        .map_or(0, |stats| stats.snapshot().export_policy_routes_permitted);
    m.send_initial_table(MEMBER);
    let (announced, withdrawn) = folded_outbound(&mut rx);
    assert_eq!(
        announced.keys().copied().collect::<HashSet<_>>(),
        HashSet::from([prefix(1), prefix(2)])
    );
    assert_eq!(announced[&prefix(1)], (OTHER1, None));
    assert_eq!(announced[&prefix(2)], (OTHER2, Some(NextHopAction::Self_)));
    assert_eq!(withdrawn.len(), 0);
    let permitted = m
        .export_policy_counters
        .get(&MEMBER)
        .map_or(0, |stats| stats.snapshot().export_policy_routes_permitted)
        - permitted_before;
    assert_eq!(
        permitted,
        u64::try_from(announced.len()).unwrap(),
        "the join replay and its counter replay diverged over adv(m)"
    );
}

/// Darkness at the replay seams: an empty-lane per-client-best
/// group refresh-replays byte-identically to a plain group over
/// the same table.
#[test]
fn pcb_empty_lane_refresh_replay_matches_plain_group() {
    let build = |mut group: GroupRibOut| {
        group.apply_delta(&announce_delta(prefix(1), OTHER1, None));
        group.apply_delta(&announce_delta(prefix(2), MEMBER, None));
        group
    };
    let mut replays = [build(per_client_best_group(None)), build(empty_group())]
        .into_iter()
        .map(|group| {
            let mut m = staging_manager();
            let mut rx = register_pcb_member(&mut m, MEMBER, group);
            m.send_route_refresh_response(MEMBER, Afi::Ipv4, Safi::Unicast);
            let (announced, withdrawn) = folded_outbound(&mut rx);
            let mut announced: Vec<_> = announced.into_iter().collect();
            announced.sort_by_key(|(prefix, _)| *prefix);
            (announced, withdrawn)
        });
    let pcb = replays.next().unwrap();
    let plain = replays.next().unwrap();
    assert_eq!(pcb, plain);
}

/// RFC 8326 `GShut` force-refresh routes through the resync arm with
/// `is_force = true` (the ADR-0126 Decision 4 replay set): driven
/// through the REAL `RefreshPeerOutbound` path, it re-announces
/// adv(m) — the lane substitution included, with the lane's nh
/// residue — and withdraws nothing.
#[test]
fn pcb_force_refresh_reannounces_lane_substitution() {
    let mut m = staging_manager();
    let mut rx = register_pcb_member(&mut m, MEMBER, replay_group(None));
    let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
    m.handle_refresh_peer_outbound(MEMBER, reply_tx, None);
    let (announced, withdrawn) = folded_outbound(&mut rx);
    assert_eq!(
        announced.keys().copied().collect::<HashSet<_>>(),
        HashSet::from([prefix(1), prefix(2)])
    );
    assert_eq!(announced[&prefix(2)], (OTHER2, Some(NextHopAction::Self_)));
    assert!(withdrawn.is_empty(), "force-only withdraws nothing");
}

/// Exact-export encoder rejecting exactly one unicast prefix — the
/// smallest instrument that makes the force prior's owed-withdrawal
/// decision observable.
struct RejectPrefixExactExport(Prefix);
struct RejectPrefixSnapshot(Prefix);

impl crate::update::ExactExportSnapshot for RejectPrefixSnapshot {
    fn owner_id(&self) -> u64 {
        7
    }

    fn generation(&self) -> u64 {
        1
    }

    fn probe_announcement(
        &self,
        candidate: crate::update::ExactExportCandidate<'_>,
    ) -> Result<crate::update::ExactExportResult, crate::update::ExactExportError> {
        match candidate {
            crate::update::ExactExportCandidate::Unicast { route, .. }
                if route.prefix == self.0 =>
            {
                Err(crate::update::ExactExportError::new(
                    crate::update::ExactExportErrorCode::MessageTooLong,
                    "synthetic per-prefix ceiling",
                ))
            }
            _ => Ok(crate::update::ExactExportResult {
                encoded_len: 64,
                max_len: 4_096,
                generation: 1,
            }),
        }
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl crate::update::ExactExportEncoder for RejectPrefixExactExport {
    fn owner_id(&self) -> u64 {
        7
    }

    fn snapshot(&self) -> Arc<dyn crate::update::ExactExportSnapshot> {
        Arc::new(RejectPrefixSnapshot(self.0))
    }
}

/// The force-refresh `group_prior` is adv(m): the substituted slot
/// IS the member's prior wire, so an exact-export rejection of the
/// substituted announce owes the withdrawal that removes it —
/// under the historical own-source skip the slot was absent from
/// the prior and the stale substitution leaked on the peer.
#[test]
fn pcb_force_prior_covers_substituted_slot_for_exact_rejection() {
    let mut m = staging_manager();
    m.handle_update(crate::update::RibUpdate::SetPeerExportEncoder {
        peer: MEMBER,
        session_id: 0,
        encoder: Arc::new(RejectPrefixExactExport(prefix(2))),
    });
    let mut rx = register_pcb_member(&mut m, MEMBER, replay_group(None));
    let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
    m.handle_refresh_peer_outbound(MEMBER, reply_tx, None);
    let (announced, withdrawn) = folded_outbound(&mut rx);
    assert_eq!(
        announced.keys().copied().collect::<Vec<_>>(),
        vec![prefix(1)],
        "the rejected substitution must not be announced"
    );
    assert_eq!(
        withdrawn,
        vec![(prefix(2), 0)],
        "a rejected previously-advertised substitution owes its withdrawal"
    );
    assert!(
        m.peer_unexportable
            .get(&MEMBER)
            .is_some_and(|keys| keys.contains(&ExactExportKey::Unicast(prefix(2), 0))),
        "the rejection must land in the member's overlay"
    );
}

/// Regroup baseline interplay (ADR-0126 Decision 4): the snapshot
/// records adv(m) — the LANE entry's wire form at a substituted
/// slot — so the destination-side one-shot diff suppresses an
/// unchanged substitution, announces a changed one, and withdraws
/// a retired one.
#[test]
fn pcb_member_view_snapshot_records_substitution_for_regroup_diff() {
    let (k1, k2) = (prefix(1), prefix(2));
    let mut group = per_client_best_group(None);
    group.apply_delta(&announce_delta(k1, OTHER1, None));
    group.apply_delta(&announce_delta(k2, MEMBER, None));
    group.apply_lane(
        k2,
        Some(lane_entry(route(k2, OTHER2), MEMBER, "lane", None)),
    );

    let baseline =
        group.member_view_snapshot_with_checkpoint(MEMBER, None, &HashSet::new(), &mut |_| {});
    assert_eq!(baseline.unicast.len(), 2);
    assert_eq!(
        baseline.unicast[&(k2, 0)].peer,
        OTHER2,
        "the baseline records adv(m), not the staged winner"
    );
    assert_eq!(
        baseline.next_hop_overrides.get(&(k2, 0)),
        Some(&NextHopAction::Self_)
    );

    let regroup_diff = |group: &GroupRibOut| {
        let mut announce = Vec::new();
        let mut withdraw = Vec::new();
        let mut nh_flags = Vec::new();
        RibManager::assemble_group_resync(
            group,
            MEMBER,
            None,
            false,
            false,
            Some(&baseline.unicast),
            Some(&baseline.next_hop_overrides),
            None,
            None,
            &mut announce,
            &mut withdraw,
            &mut nh_flags,
            &mut |_| {},
        );
        (announce, withdraw)
    };

    // Unchanged substitution: the one-shot diff is byte-empty.
    let (announce, withdraw) = regroup_diff(&group);
    assert!(
        announce.is_empty() && withdraw.is_empty(),
        "an unchanged substitution must be equality-suppressed"
    );

    // Changed substitution: announced (implicit replace), never
    // withdrawn.
    group.apply_lane(
        k2,
        Some(lane_entry(cand(k2, OTHER2, 250), MEMBER, "lane", None)),
    );
    let (announce, withdraw) = regroup_diff(&group);
    assert_eq!(announce.len(), 1);
    assert_eq!((announce[0].prefix, announce[0].peer), (k2, OTHER2));
    assert!(
        !routes_equal(&announce[0], &baseline.unicast[&(k2, 0)]),
        "the announce is the CHANGED lane content"
    );
    assert_eq!(withdraw.len(), 0);

    // Retired substitution: the baseline key is no longer
    // retained — withdrawn.
    group.apply_lane(k2, None);
    let (announce, withdraw) = regroup_diff(&group);
    assert!(announce.is_empty());
    assert_eq!(withdraw, vec![(k2, 0)]);
}

fn vpn_key(n: u8) -> VpnRouteKey {
    VpnRouteKey {
        route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, n]),
        prefix: VpnPrefix::v4(Ipv4Addr::new(10, 210, n, 0), 24).unwrap(),
    }
}

fn vpn_route(n: u8, src: PeerId) -> VpnRibRoute {
    let key = vpn_key(n);
    VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
            route_distinguisher: key.route_distinguisher,
            prefix: key.prefix,
        },
        next_hop: src.addr(),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: src,
        attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
        received_at: std::time::Instant::now(),
        origin_type: crate::route::RouteOrigin::Ibgp,
        peer_router_id: crate::test_support::session_router_id(src.addr()),
        is_stale: false,
        status: crate::route::PathStatus::default(),
        path_id: 0,
    }
}

fn vpn_announce_delta(n: u8, src: PeerId, old: Option<PeerId>) -> VpnGroupDelta {
    VpnGroupDelta {
        key: vpn_key(n),
        new: Some(vpn_route(n, src)),
        new_source_attrs: None,
        old: old.map(|peer| vpn_route(n, peer)),
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: None,
    }
}

fn vpn_withdraw_delta(n: u8, old: Option<PeerId>) -> VpnGroupDelta {
    VpnGroupDelta {
        key: vpn_key(n),
        new: None,
        new_source_attrs: None,
        old: old.map(|peer| vpn_route(n, peer)),
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: None,
    }
}

#[test]
fn grouped_vpn_non_full_encoder_refusal_keeps_the_owed_withdrawal() {
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
    let mut manager = RibManager::new(
        rx,
        query_rx,
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)];
    let (outbound, mut receiver) = tokio::sync::mpsc::channel(16);
    manager.handle_update(crate::update::RibUpdate::PeerUp {
        supersedes: None,
        peer: MEMBER,
        session_id: 0,
        peer_asn: TARGET_ASN,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: outbound,
        export_policy: None,
        sendable_families: families.clone(),
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while receiver.try_recv().is_ok() {}
    assert_eq!(manager.peer_sendable_families[&MEMBER], families);
    let group = &manager.group_ribs[&manager.vpn_grouped_member_of(MEMBER).unwrap()];
    assert!(group.stages_vpn() && group.is_rr_client);
    crate::manager::tests::register_test_peer(&mut manager, OTHER1, 0);
    let route = vpn_route(1, OTHER1);
    let key = route.key();
    assert_eq!(route.origin_type, crate::route::RouteOrigin::Ibgp);
    manager.handle_update(crate::update::RibUpdate::VpnRoutesReceived {
        peer: OTHER1,
        session_id: 0,
        announced: vec![route],
        withdrawn: vec![],
    });
    let delivered = receiver.try_recv().unwrap();
    assert_eq!(delivered.vpn_announce.len(), 1);
    assert_eq!(delivered.vpn_announce[0].key(), key);
    while receiver.try_recv().is_ok() {}
    assert!(!manager.outbound_channel_full(MEMBER));
    let encoder = manager.peer_export_encoders.remove(&MEMBER).unwrap();
    manager.handle_update(crate::update::RibUpdate::VpnRoutesReceived {
        peer: OTHER1,
        session_id: 0,
        announced: vec![],
        withdrawn: vec![key.clone()],
    });
    assert!(manager.dirty_peers.contains(&MEMBER));
    assert!(!manager.outbound_channel_full(MEMBER));
    assert!(receiver.try_recv().is_err());
    manager.peer_export_encoders.insert(MEMBER, encoder);
    while manager.resync_dirty_peers_bounded() {}
    let recovered = receiver.try_recv().unwrap();
    assert_eq!(recovered.vpn_withdraw, vec![key]);
    assert!(!manager.dirty_peers.contains(&MEMBER));
}

/// One RR-client VPN member with a capacity-1 outbound channel; VPN
/// routes arrive from `OTHER1`.
fn capacity_one_vpn_member() -> (
    RibManager,
    tokio::sync::mpsc::Receiver<crate::update::OutboundRouteUpdate>,
) {
    let (_tx, rx) = tokio::sync::mpsc::channel(1);
    let (_query_tx, query_rx) = tokio::sync::mpsc::channel(1);
    let mut manager = RibManager::new(
        rx,
        query_rx,
        None,
        Some(Ipv4Addr::new(192, 0, 2, 254)),
        rustbgpd_telemetry::BgpMetrics::new(),
    );
    let (outbound, mut receiver) = tokio::sync::mpsc::channel(1);
    manager.handle_update(crate::update::RibUpdate::PeerUp {
        supersedes: None,
        peer: MEMBER,
        session_id: 0,
        peer_asn: TARGET_ASN,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: outbound,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while receiver.try_recv().is_ok() {}
    assert!(manager.vpn_grouped_member_of(MEMBER).is_some());
    (manager, receiver)
}

fn receive_vpn(
    manager: &mut RibManager,
    peer: PeerId,
    announced: Vec<VpnRibRoute>,
    withdrawn: Vec<VpnRibRouteKey>,
) {
    crate::manager::tests::register_test_peer(manager, peer, 0);
    manager.handle_update(crate::update::RibUpdate::VpnRoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn,
    });
}

#[test]
fn grouped_vpn_explain_visits_only_the_requested_identity() {
    use crate::manager::queries::VPN_EXPLAIN_ROWS;

    for count in [8, 32] {
        let (mut manager, mut receiver) = capacity_one_vpn_member();
        let routes = (1..=count).map(|n| vpn_route(n, OTHER1)).collect();
        receive_vpn(&mut manager, OTHER1, routes, vec![]);
        let sent = receiver.try_recv().unwrap();
        assert_eq!(sent.vpn_announce.len(), usize::from(count));
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 210, 7, 0), 24));
        for (rd, expected) in [(7, 1), (8, 0)] {
            let (tx, mut rx) = tokio::sync::oneshot::channel();
            VPN_EXPLAIN_ROWS.set(0);
            manager.handle_explain_advertised_route(
                MEMBER,
                prefix,
                Some(vpn_key(rd).route_distinguisher),
                false,
                None,
                tx,
            );
            let explain = rx.try_recv().unwrap().unwrap();
            assert!(explain.update_group_id.is_some());
            assert_eq!(explain.already_advertised, expected == 1);
            assert_eq!(VPN_EXPLAIN_ROWS.get(), expected);
        }
    }
}

/// Fold the member's queued updates onto `advertised`; returns the
/// withdrawn identities.
fn fold_vpn_wire(
    receiver: &mut tokio::sync::mpsc::Receiver<crate::update::OutboundRouteUpdate>,
    advertised: &mut HashSet<VpnRouteKey>,
) -> HashSet<VpnRouteKey> {
    let mut withdrawn = HashSet::new();
    while let Ok(update) = receiver.try_recv() {
        for key in &update.vpn_withdraw {
            withdrawn.insert(key.nlri_key);
            advertised.remove(&key.nlri_key);
        }
        advertised.extend(update.vpn_announce.iter().map(|r| r.nlri.key()));
    }
    withdrawn
}

/// A VPN member blocked behind a full channel warns once, on the
/// clean→dirty transition; later passes skip its emission while the
/// channel stays full. Once it has room, a dirty member takes the
/// incremental send again. Its resync still folds to the exact table:
/// withdrawals made while it was dirty reach the wire only for
/// identities it had admitted.
#[test]
fn blocked_vpn_member_warns_once_and_skips_emission_until_resync() {
    let (mut manager, mut receiver) = capacity_one_vpn_member();
    let key = |n: u8| vpn_route(n, OTHER1).key();

    // Identity 1 fills the channel; identity 2 is refused → dirty.
    receive_vpn(&mut manager, OTHER1, vec![vpn_route(1, OTHER1)], vec![]);
    assert!(manager.outbound_channel_full(MEMBER));
    receive_vpn(&mut manager, OTHER1, vec![vpn_route(2, OTHER1)], vec![]);
    assert!(manager.dirty_peers.contains(&MEMBER));
    assert_eq!(manager.vpn_member_deferral_warnings, 1);
    let emits = manager.vpn_group_member_emits;

    // N more passes while blocked: announces, plus withdrawals of an
    // admitted (1), a refused (2) and a never-sent (3) identity.
    for n in 3..=10 {
        receive_vpn(&mut manager, OTHER1, vec![vpn_route(n, OTHER1)], vec![]);
    }
    receive_vpn(&mut manager, OTHER1, vec![], vec![key(1), key(2), key(3)]);
    assert_eq!(
        manager.vpn_member_deferral_warnings, 1,
        "an already-dirty member must not warn again"
    );
    assert_eq!(
        manager.vpn_group_member_emits, emits,
        "an already-dirty member must not re-emit group deltas"
    );

    let first = receiver.try_recv().unwrap();
    assert_eq!(first.vpn_announce.len(), 1);
    assert_eq!(first.vpn_announce[0].key(), key(1));
    // Room again, still dirty: the incremental send goes out.
    receive_vpn(&mut manager, OTHER1, vec![vpn_route(11, OTHER1)], vec![]);
    assert_eq!(manager.vpn_group_member_emits, emits + 1);
    assert_eq!(manager.vpn_member_deferral_warnings, 1);
    assert!(manager.dirty_peers.contains(&MEMBER));
    let mut advertised = HashSet::from([key(1).nlri_key]);
    let mut withdrawn = fold_vpn_wire(&mut receiver, &mut advertised);
    assert!(advertised.contains(&vpn_key(11)));
    while manager.resync_dirty_peers_bounded() {}
    assert!(!manager.dirty_peers.contains(&MEMBER));
    withdrawn.extend(fold_vpn_wire(&mut receiver, &mut advertised));
    assert_eq!(
        withdrawn,
        HashSet::from([key(1).nlri_key]),
        "only the admitted identity is withdrawn"
    );
    assert_eq!(advertised, (4..=11).map(vpn_key).collect::<HashSet<_>>());
}

/// Without an admitted-key proof the resync withdraws only recorded
/// residue. Skipped passes for an already-dirty member must still leave
/// both kinds: staging tombstones for table withdrawals, and the
/// member-scoped withdraw of a source flip that keeps the key in the
/// group table.
#[test]
fn blocked_vpn_member_without_proof_still_withdraws_missed_keys() {
    let (mut manager, mut receiver) = capacity_one_vpn_member();
    receive_vpn(
        &mut manager,
        OTHER1,
        vec![vpn_route(1, OTHER1), vpn_route(3, OTHER1)],
        vec![],
    );
    receive_vpn(&mut manager, OTHER1, vec![vpn_route(2, OTHER1)], vec![]);
    assert!(manager.dirty_peers.contains(&MEMBER));
    // The proof-refusal state: no admitted keys, conservative fallback.
    manager.release_group_admitted_keys(MEMBER);
    manager.set_group_recovery_fallback(MEMBER, RecoveryFallbackCause::MissingProof);

    let mut own = vpn_route(1, MEMBER);
    own.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(200),
    ]);
    receive_vpn(&mut manager, MEMBER, vec![own], vec![]);
    assert_eq!(manager.loc_rib.get_vpn(&vpn_key(1)).unwrap().peer, MEMBER);
    receive_vpn(
        &mut manager,
        OTHER1,
        vec![],
        vec![vpn_route(3, OTHER1).key()],
    );

    let first = receiver.try_recv().unwrap();
    assert_eq!(first.vpn_announce.len(), 2);
    while manager.resync_dirty_peers_bounded() {}
    assert!(!manager.dirty_peers.contains(&MEMBER));
    let mut advertised = HashSet::from([vpn_key(1), vpn_key(3)]);
    let withdrawn = fold_vpn_wire(&mut receiver, &mut advertised);
    assert!(withdrawn.contains(&vpn_key(1)), "source flip withdrawn");
    assert!(
        withdrawn.contains(&vpn_key(3)),
        "table withdrawal withdrawn"
    );
    assert_eq!(advertised, HashSet::from([vpn_key(2)]));
}

/// Risk-2 exhaustive VPN source-flip matrix: every combination of
/// `{old source} × {new source | withdraw}` for a fixed member,
/// asserted against the per-peer-path reference semantics (design
/// §2.2, `pass ≡ true`): announce ⇔ GETS; withdraw ⇔ HAD ∧ ¬GETS.
#[test]
fn vpn_source_flip_matrix_exhaustive() {
    let old_sources = [None, Some(MEMBER), Some(OTHER1), Some(OTHER2)];
    let new_sources = [None, Some(MEMBER), Some(OTHER1), Some(OTHER2)];
    for old in old_sources {
        for new in new_sources {
            if new.is_none() && old.is_none() {
                // A withdraw delta always has an old entry.
                continue;
            }
            let delta = match new {
                Some(src) => vpn_announce_delta(1, src, old),
                None => vpn_withdraw_delta(1, old.map(PeerId::addr).map(PeerId::from_addr)),
            };
            let mut announce = Vec::new();
            let mut withdraw = Vec::new();
            let count_delta = emit_vpn_group_deltas_for_member(
                std::slice::from_ref(&delta),
                MEMBER,
                None,
                &mut announce,
                &mut withdraw,
            );

            let member_had = old.is_some_and(|s| s != MEMBER);
            let member_gets = new.is_some_and(|s| s != MEMBER);
            assert_eq!(
                announce.len(),
                usize::from(member_gets),
                "announce mismatch for old={old:?} new={new:?}"
            );
            assert_eq!(
                withdraw.len(),
                usize::from(member_had && !member_gets),
                "withdraw mismatch for old={old:?} new={new:?}"
            );
            assert_eq!(
                count_delta[0],
                i64::from(member_gets && !member_had) - i64::from(member_had && !member_gets),
                "count delta mismatch for old={old:?} new={new:?}"
            );
            if member_gets {
                assert_eq!(announce[0].peer, new.unwrap());
            }
            if member_had && !member_gets {
                assert_eq!(withdraw[0].nlri_key, vpn_key(1));
                assert_eq!(withdraw[0].path_id, 0);
            }
        }
    }
}

/// VPN dirty-member resync: full-VPN-table announce minus
/// own-sourced; VPN tombstones withdraw unless the member still
/// retains the key via another source, and only for admitted keys.
/// Force bypasses only the equality suppression.
#[test]
fn vpn_dirty_resync_replays_table_and_tombstones() {
    let mut group = empty_group();
    group.apply_vpn_delta(&vpn_announce_delta(1, OTHER1, None));
    group.apply_vpn_delta(&vpn_announce_delta(2, MEMBER, None));
    group.vpn_tombstones.insert(vpn_key(1)); // retained via OTHER1 — no withdraw
    group.vpn_tombstones.insert(vpn_key(3)); // gone — withdraw
    group.vpn_tombstones.insert(vpn_key(2)); // formerly foreign, member-sourced now
    group.vpn_tombstones.insert(vpn_key(4)); // never admitted — no withdraw
    let admitted: super::admitted_recovery::AdmittedKeys = [
        ExactExportKey::Vpn(vpn_route(1, OTHER1).key()),
        ExactExportKey::Vpn(vpn_route(2, OTHER1).key()),
        ExactExportKey::Vpn(vpn_route(3, OTHER1).key()),
    ]
    .into_iter()
    .collect();

    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    RibManager::assemble_group_vpn_resync(
        &group,
        MEMBER,
        None,
        true,
        false,
        None,
        None,
        Some(admitted.view()),
        &mut announce,
        &mut withdraw,
        &mut |_| {},
    );
    let announced: HashSet<VpnRouteKey> = announce.iter().map(|r| r.nlri.key()).collect();
    assert_eq!(
        announced,
        HashSet::from([vpn_key(1)]),
        "own-sourced entries excluded"
    );
    let withdrawn: HashSet<VpnRouteKey> = withdraw.iter().map(|k| k.nlri_key).collect();
    assert_eq!(withdrawn, HashSet::from([vpn_key(2), vpn_key(3)]));

    // Regroup one-shot diff: unchanged baseline entry suppressed,
    // baseline key no longer retained withdrawn.
    let mut baseline: FastMap<VpnRouteKey, VpnRibRoute> = FastMap::default();
    baseline.insert(vpn_key(1), vpn_route(1, OTHER1)); // unchanged — suppressed
    baseline.insert(vpn_key(5), vpn_route(5, OTHER1)); // gone — withdraw
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    RibManager::assemble_group_vpn_resync(
        &group,
        MEMBER,
        None,
        true,
        false,
        Some(&baseline),
        None,
        None,
        &mut announce,
        &mut withdraw,
        &mut |_| {},
    );
    assert!(announce.is_empty(), "baseline-equal entries suppressed");
    let withdrawn: HashSet<VpnRouteKey> = withdraw.iter().map(|k| k.nlri_key).collect();
    assert!(withdrawn.contains(&vpn_key(5)));

    // Force re-announces every retained entry.
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    RibManager::assemble_group_vpn_resync(
        &group,
        MEMBER,
        None,
        false,
        true,
        Some(&baseline),
        None,
        None,
        &mut announce,
        &mut withdraw,
        &mut |_| {},
    );
    let announced: HashSet<VpnRouteKey> = announce.iter().map(|r| r.nlri.key()).collect();
    assert_eq!(announced, HashSet::from([vpn_key(1)]));
}
#[test]
fn vpn_resync_only_walks_admitted_losses_with_a_proof() {
    let visits = |count: u8| {
        let mut group = empty_group();
        group.apply_vpn_delta(&vpn_announce_delta(1, OTHER1, None));
        let mut other_path = vpn_route(3, OTHER1).key();
        other_path.path_id = 1;
        let admitted: super::admitted_recovery::AdmittedKeys = [
            ExactExportKey::Vpn(vpn_route(1, OTHER1).key()),
            ExactExportKey::Vpn(vpn_route(2, OTHER1).key()),
            ExactExportKey::Vpn(other_path),
        ]
        .into_iter()
        .collect();
        let baseline = (1..=count)
            .map(|n| (vpn_key(n), vpn_route(n, OTHER1)))
            .collect();
        group.vpn_tombstones.extend((1..=count).map(vpn_key));
        let extras = (1..=count).map(vpn_key).collect();
        let mut announce = Vec::new();
        let mut withdraw = Vec::new();
        let mut work = 0;
        RibManager::assemble_group_vpn_resync(
            &group,
            MEMBER,
            None,
            true,
            false,
            Some(&baseline),
            Some(&extras),
            Some(admitted.view()),
            &mut announce,
            &mut withdraw,
            &mut |force| work += usize::from(!force),
        );
        assert!(announce.is_empty());
        assert_eq!(withdraw, [vpn_route(2, OTHER1).key()]);
        work
    };
    assert_eq!(visits(8), visits(32));
}

#[test]
fn vpn_regroup_compares_the_receivers_reflected_identifier() {
    let reopened = Ipv4Addr::new(192, 0, 2, 11);
    for (is_ebgp, carried) in [(false, false), (true, false), (false, true)] {
        let mut group = GroupRibOut::new(
            None,
            is_ebgp,
            crate::Rfc1997Export::Enforce,
            !is_ebgp,
            None,
            vec![(Afi::Ipv4, Safi::MplsVpn)],
            vec![],
            false,
            0,
        );
        let mut delta = vpn_announce_delta(1, OTHER1, None);
        let selected = delta.new.as_mut().unwrap();
        selected.peer_router_id = Ipv4Addr::new(192, 0, 2, 10);
        if carried {
            selected.attributes = AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::OriginatorId(Ipv4Addr::new(192, 0, 2, 99)),
            ]);
        }
        let baseline = FastMap::from_iter([(delta.key, selected.clone())]);
        selected.peer_router_id = reopened;
        group.apply_vpn_delta(&delta);
        let mut announce = Vec::new();
        let mut withdraw = Vec::new();
        RibManager::assemble_group_vpn_resync(
            &group,
            MEMBER,
            None,
            false,
            false,
            Some(&baseline),
            None,
            None,
            &mut announce,
            &mut withdraw,
            &mut |_| {},
        );
        let received: Vec<_> = announce
            .iter()
            .map(|r| (r.nlri.key(), r.peer_router_id))
            .collect();
        let replacement = (!is_ebgp && !carried).then_some((delta.key, reopened));
        assert_eq!(
            received,
            replacement.as_slice(),
            "eBGP={is_ebgp}, carried={carried}"
        );
        assert!(withdraw.is_empty(), "the member retained its VPN route");
    }
}

/// VPN count synthesis tracks `apply_vpn_delta` (announce, source
/// flip, withdraw), and `family_counts_for` buckets VPN by family.
#[test]
fn vpn_counts_and_family_synthesis_track_deltas() {
    let mut group = GroupRibOut::new(
        None,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        vec![],
        false,
        0,
    );
    assert!(group.stages_vpn());
    group.apply_delta(&announce_delta(prefix(1), OTHER1, None));
    group.apply_vpn_delta(&vpn_announce_delta(1, OTHER1, None));
    group.apply_vpn_delta(&vpn_announce_delta(2, MEMBER, None));
    assert_eq!(group.vpn_advertised_count_for(MEMBER), 1);
    assert_eq!(group.vpn_advertised_count_for(OTHER1), 1);
    assert_eq!(group.vpn_advertised_count_for(OTHER2), 2);
    // Unicast count synthesis is untouched by the VPN entries.
    assert_eq!(group.advertised_count_for(MEMBER), 1);
    assert_eq!(
        group.family_counts_for(MEMBER),
        vec![
            ((Afi::Ipv4, Safi::Unicast), 1),
            ((Afi::Ipv4, Safi::MplsVpn), 1)
        ]
    );
    let view = group.member_vpn_view_snapshot(MEMBER, None, &HashSet::new());
    assert_eq!(view.len(), 1);
    assert!(view.contains_key(&vpn_key(1)));

    // Source flip key 1 OTHER1 → MEMBER keeps counts exact.
    let displaced = group.apply_vpn_delta(&vpn_announce_delta(1, MEMBER, None));
    assert_eq!(displaced.unwrap().peer, OTHER1);
    assert_eq!(group.vpn_advertised_count_for(MEMBER), 0);
    assert_eq!(group.vpn_advertised_count_for(OTHER1), 2);

    // Withdraw drops the entry; the immutable group Permit label remains.
    let displaced = group.apply_vpn_delta(&vpn_withdraw_delta(1, None));
    assert_eq!(displaced.unwrap().peer, MEMBER);
    assert_eq!(group.vpn_advertised_count_for(OTHER1), 1);
    assert_eq!(group.table.vpn_len(), 1);
    assert!(group.permit_policy_label.is_none());

    // An RTC-negotiated sendable set stages VPN too (v2 slice 2):
    // Φ is applied per member at emit, not by a staging gate.
    let rtc_group = GroupRibOut::new(
        None,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::RtConstrain),
        ],
        vec![],
        false,
        0,
    );
    assert!(rtc_group.stages_vpn());
    assert!(rtc_group.rtc_negotiated());
}

/// The group Permit label is derived once from chain presence.
/// No chain and an empty chain are inline; an anonymous nonempty chain is not.
#[test]
fn group_permit_label_distinguishes_nonempty_chain_from_inline() {
    let group = GroupRibOut::new(
        None,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        vec![],
        false,
        0,
    );
    assert!(group.permit_policy_label.is_none());

    let empty = GroupRibOut::new(
        Some(PolicyChain::default()),
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![],
        vec![],
        false,
        0,
    );
    assert!(empty.permit_policy_label.is_none());

    let anonymous = GroupRibOut::new(
        Some(empty_policy(PolicyAction::Permit)),
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![],
        vec![],
        false,
        0,
    );
    assert_eq!(
        anonymous.permit_policy_label.as_deref(),
        Some(rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION)
    );
}

/// A named multi-policy chain retains one group-owned default-Permit label
/// for both unicast and VPN staged routes, independent of restaging.
#[test]
fn nonempty_chain_default_is_one_group_owned_permit_label() {
    let mut chain = PolicyChain::new(vec![
        Policy {
            entries: vec![],
            default_action: PolicyAction::Permit,
        },
        Policy {
            entries: vec![],
            default_action: PolicyAction::Permit,
        },
    ]);
    chain.policies[0].name = Some("screen".into());
    chain.policies[1].name = Some("tail".into());
    let mut group = GroupRibOut::new(
        Some(chain),
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)],
        vec![],
        false,
        0,
    );
    let label = Arc::clone(
        group
            .permit_policy_label
            .as_ref()
            .expect("nonempty chain default"),
    );
    let mut announce = announce_delta(prefix(1), OTHER1, Some(OTHER1));
    announce.policy_label = Some(Arc::clone(&label));
    group.apply_delta(&announce);
    let mut vpn_announce = vpn_announce_delta(1, OTHER1, Some(OTHER1));
    vpn_announce.policy_label = Some(Arc::clone(&label));
    group.apply_vpn_delta(&vpn_announce);
    assert_eq!(
        label.as_ref(),
        rustbgpd_policy::CHAIN_DEFAULT_PERMIT_ATTRIBUTION
    );
    assert!(Arc::ptr_eq(
        &label,
        group
            .adv_entry(OTHER2, &prefix(1), 0)
            .unwrap()
            .policy_label
            .unwrap()
    ));
    let mut restage = announce_delta(prefix(1), OTHER1, Some(OTHER2));
    restage.policy_label = Some(Arc::clone(&label));
    group.apply_delta(&restage);
    let mut vpn_restage = vpn_announce_delta(1, OTHER1, Some(OTHER2));
    vpn_restage.policy_label = Some(Arc::clone(&label));
    group.apply_vpn_delta(&vpn_restage);
    assert!(Arc::ptr_eq(
        &label,
        group.permit_policy_label.as_ref().unwrap()
    ));
}

/// An RTC membership over a specific Route Target (full 96-bit
/// origin-AS + RT prefix).
fn membership(rts: &[u64]) -> RtcMembership {
    let mut entries: Vec<rustbgpd_wire::RtcNlri> = rts
        .iter()
        .map(|&rt| {
            let global_admin = (rt >> 32) & 0xFFFF;
            rustbgpd_wire::RtcNlri::new(global_admin as u32, rt, 96).unwrap()
        })
        .collect();
    entries.sort_unstable();
    entries.dedup();
    RtcMembership::from_entries(false, entries)
}

#[test]
fn rtc_membership_matches_es_import_and_ignores_length_above_96() {
    let es_import = ExtendedCommunity::es_import_rt([0x02, 0, 0, 0, 0, 1]);
    let exact = RtcMembership::from_entries(
        false,
        vec![rustbgpd_wire::RtcNlri::new(0, es_import.as_u64(), 96).unwrap()],
    );
    assert!(exact.matches_any(&[es_import]));
    assert!(!exact.matches_any(&[ExtendedCommunity::new(0x0002_FDE8_0000_0001)]));

    let too_long = RtcMembership::from_entries(
        false,
        vec![rustbgpd_wire::RtcNlri {
            origin_as: 0,
            route_target_bits: u64::MAX,
            prefix_len: 97,
        }],
    );
    assert!(!too_long.matches_any(&[es_import]));
    assert!(!too_long.matches_any(&[ExtendedCommunity::new(0x0002_FDE8_0000_0001)]));
}

/// RT extended community `65000:n` (two-octet-AS route target).
const fn rt(n: u64) -> u64 {
    0x0002_FDE8_0000_0000 | n
}

fn vpn_route_with_rts(n: u8, src: PeerId, rts: &[u64]) -> VpnRibRoute {
    let mut route = vpn_route(n, src);
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::ExtendedCommunities(
            rts.iter().copied().map(ExtendedCommunity::new).collect(),
        ),
    ]);
    route
}

/// The Φ dimension of the emit matrix (design §2.2): `had`/`gets`
/// consult `pass_m` via the REUSED `RtcMembership::matches_any` —
/// route-mutates-out-of-Φ withdraws, into-Φ announces without a
/// spurious withdraw, strict-empty membership receives nothing and
/// withdraws nothing (`had` = false for entries it never had).
#[test]
fn vpn_matrix_rt_filter_dimension() {
    let phi1 = membership(&[rt(1)]);
    let empty = RtcMembership::default();
    let old_r1 = vpn_route_with_rts(1, OTHER1, &[rt(1)]);
    let new_r2 = vpn_route_with_rts(1, OTHER1, &[rt(2)]);

    // Attr change flips the RT out of Φ: had ∧ ¬gets → withdraw.
    let delta = VpnGroupDelta {
        key: vpn_key(1),
        new: Some(new_r2.clone()),
        new_source_attrs: None,
        old: Some(old_r1.clone()),
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: None,
    };
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    let d = emit_vpn_group_deltas_for_member(
        std::slice::from_ref(&delta),
        MEMBER,
        Some(&phi1),
        &mut announce,
        &mut withdraw,
    );
    assert!(announce.is_empty());
    assert_eq!(withdraw.len(), 1);
    assert_eq!(d, [-1, 0]);

    // The reverse mutation (into Φ): ¬had ∧ gets → announce only.
    let delta = VpnGroupDelta {
        key: vpn_key(1),
        new: Some(old_r1.clone()),
        new_source_attrs: None,
        old: Some(new_r2.clone()),
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: None,
    };
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    let d = emit_vpn_group_deltas_for_member(
        std::slice::from_ref(&delta),
        MEMBER,
        Some(&phi1),
        &mut announce,
        &mut withdraw,
    );
    assert_eq!(announce.len(), 1);
    assert_eq!(withdraw.len(), 0);
    assert_eq!(d, [1, 0]);

    // Strict-empty membership: silent for both directions.
    for delta in [
        VpnGroupDelta {
            key: vpn_key(1),
            new: Some(old_r1.clone()),
            new_source_attrs: None,
            old: None,
            old_source_attrs: None,
            post_policy_unchanged: false,
            policy_label: None,
        },
        VpnGroupDelta {
            key: vpn_key(1),
            new: None,
            new_source_attrs: None,
            old: Some(old_r1.clone()),
            old_source_attrs: None,
            post_policy_unchanged: false,
            policy_label: None,
        },
    ] {
        let mut announce = Vec::new();
        let mut withdraw = Vec::new();
        let d = emit_vpn_group_deltas_for_member(
            std::slice::from_ref(&delta),
            MEMBER,
            Some(&empty),
            &mut announce,
            &mut withdraw,
        );
        assert!(announce.is_empty() && withdraw.is_empty());
        assert_eq!(d, [0, 0]);
    }
}

/// The Φ dimension of the dirty resync (design §2.4): announce only
/// Φ-passing entries; the failing-retention backstop withdraws
/// admitted keys outside Φ (healing a membership delta missed while
/// dirty); the snapshot is Φ-filtered.
#[test]
fn vpn_dirty_resync_rt_filter_dimension() {
    let phi1 = membership(&[rt(1)]);
    let mut group = GroupRibOut::new(
        None,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![
            (Afi::Ipv4, Safi::Unicast),
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv4, Safi::RtConstrain),
        ],
        vec![],
        false,
        0,
    );
    let in_phi = vpn_route_with_rts(1, OTHER1, &[rt(1)]);
    let out_phi = vpn_route_with_rts(2, OTHER1, &[rt(2)]);
    group.apply_vpn_delta(&VpnGroupDelta {
        key: in_phi.nlri.key(),
        new: Some(in_phi.clone()),
        new_source_attrs: None,
        old: None,
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: None,
    });
    group.apply_vpn_delta(&VpnGroupDelta {
        key: out_phi.nlri.key(),
        new: Some(out_phi.clone()),
        new_source_attrs: None,
        old: None,
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: None,
    });

    // A membership narrow missed while dirty lands the leaving key
    // in the extra-withdraw residue; the resync announces only the
    // Φ-passing table and withdraws the residue (Φ-aware retention:
    // a staged-but-Φ-failing key is NOT retained).
    let extras: HashSet<VpnRouteKey> = HashSet::from([out_phi.nlri.key()]);
    let admitted: super::admitted_recovery::AdmittedKeys =
        [ExactExportKey::Vpn(out_phi.key())].into_iter().collect();
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    RibManager::assemble_group_vpn_resync(
        &group,
        MEMBER,
        Some(&phi1),
        true,
        false,
        None,
        Some(&extras),
        Some(admitted.view()),
        &mut announce,
        &mut withdraw,
        &mut |_| {},
    );
    let announced: HashSet<VpnRouteKey> = announce.iter().map(|r| r.nlri.key()).collect();
    assert_eq!(announced, HashSet::from([in_phi.nlri.key()]));
    let withdrawn: HashSet<VpnRouteKey> = withdraw.iter().map(|k| k.nlri_key).collect();
    assert_eq!(
        withdrawn,
        HashSet::from([out_phi.nlri.key()]),
        "a staged key failing Φ is not retained — the extras withdraw must emit"
    );

    // Snapshot under Φ = the true advertised set.
    let view = group.member_vpn_view_snapshot(MEMBER, Some(&phi1), &HashSet::new());
    assert_eq!(view.len(), 1);
    assert!(view.contains_key(&in_phi.nlri.key()));

    // Count recompute-from-table under Φ.
    assert_eq!(
        group.vpn_member_counts_from_table(MEMBER, Some(&phi1), &mut || {}),
        [1, 0]
    );
    group.recompute_vpn_member_counts(MEMBER, Some(&phi1), &mut || {});
    assert_eq!(group.vpn_advertised_count_for(MEMBER), 1);
    assert_eq!(
        group.family_counts_for(MEMBER),
        vec![((Afi::Ipv4, Safi::MplsVpn), 1)]
    );
}

/// The join replay dimension: a joining member's view is the table
/// minus its own-sourced entries, with O(1) count synthesis kept in
/// lockstep by `apply_delta` (announce, replace, withdraw).
#[test]
fn join_view_and_count_synthesis_track_deltas() {
    let mut group = empty_group();
    let (k1, k2) = (prefix(1), prefix(2));
    group.apply_delta(&announce_delta(k1, OTHER1, None));
    group.apply_delta(&announce_delta(k2, MEMBER, None));
    assert_eq!(group.advertised_count_for(MEMBER), 1);
    assert_eq!(group.advertised_count_for(OTHER1), 1);
    assert_eq!(group.advertised_count_for(OTHER2), 2);
    assert_eq!(
        group.family_counts_for(MEMBER),
        vec![((Afi::Ipv4, Safi::Unicast), 1)]
    );
    let view = group.member_view_snapshot(MEMBER, None, &HashSet::new());
    assert_eq!(view.len(), 1);
    assert!(view.contains_key(&(k1, 0)));

    // Source flip k1 OTHER1 → MEMBER keeps counts exact.
    group.apply_delta(&announce_delta(k1, MEMBER, Some(OTHER1)));
    assert_eq!(group.advertised_count_for(MEMBER), 0);
    assert_eq!(group.advertised_count_for(OTHER1), 2);

    // Withdraw drops the entry and its residue.
    group.apply_delta(&withdraw_delta(k1, Some(MEMBER)));
    assert_eq!(group.advertised_count_for(OTHER1), 1);
    assert_eq!(group.table.len(), 1);
}

#[test]
fn source_control_passthrough_keeps_dense_residue_empty() {
    const CONTROL: u32 = 65_001 << 16 | 7;
    let p = prefix(1);
    let source = cand_with_comm(p, OTHER1, 300, CONTROL);
    let mut group = empty_group();
    assert!(group.source_control_passthrough);
    group.apply_delta(&GroupDelta {
        local_source: None,
        prefix: p,
        path_id: 0,
        new: Some((source.clone(), None)),
        old_source: None,
        prior_source_attrs: None,
        prior: None,
        policy_label: None,
        source_attrs: capture_source_attrs(&source),
        lane: None,
    });

    assert_eq!(
        (
            group.source_attrs.len(),
            group.source_attrs.sharded().capacity()
        ),
        (0, 0)
    );
    assert_eq!(group.source_control((p, 0)).0, &[CONTROL]);
    let entry = group
        .adv_entry(MEMBER, &p, 0)
        .expect("non-source member retains staged route");
    assert_eq!(
        group
            .source_control_for_route(entry.route, entry.source_attrs)
            .0,
        &[CONTROL]
    );
    let prior = group.table.lookup_prefix(&p);
    assert!(
        group
            .rs_tag_transition_with_staged(p, prior.route, prior.handle, None)
            .is_none()
    );

    group.apply_delta(&withdraw_delta(p, Some(OTHER1)));
    assert_eq!(
        (
            group.source_attrs.len(),
            group.source_attrs.sharded().capacity()
        ),
        (0, 0)
    );
}

#[test]
fn source_control_modifying_mode_preserves_historical_residue_and_transition() {
    const CONTROL: u32 = 65_001 << 16 | 7;
    let p = prefix(1);
    let source = cand_with_comm(p, OTHER1, 300, CONTROL);
    let staged = cand(p, OTHER1, 300);
    let mut group = plain_group_with_chain(Some(strip_communities_chain(vec![CONTROL])));
    assert!(!group.source_control_passthrough);
    let policy_label = group.permit_policy_label.clone();
    group.apply_delta(&GroupDelta {
        local_source: None,
        prefix: p,
        path_id: 0,
        new: Some((staged, None)),
        old_source: None,
        prior_source_attrs: None,
        prior: None,
        policy_label,
        source_attrs: capture_source_attrs(&source),
        lane: None,
    });

    assert_eq!(group.source_attrs.len(), 1);
    assert_eq!(group.source_control((p, 0)).0, &[CONTROL]);
    let prior = group.table.lookup_prefix(&p);
    let transition = group
        .rs_tag_transition_with_staged(p, prior.route, prior.handle, None)
        .expect("source tag removal is invisible post-policy");
    assert_eq!(
        source_control_input(transition.prior_source_attrs.as_ref()).0,
        &[CONTROL]
    );
    assert!(transition.source_attrs.is_none());
    group.commit_rs_transitions(&[transition], &mut || {});
    assert!(group.source_attrs.is_empty());

    group.apply_delta(&withdraw_delta(p, Some(OTHER1)));
    assert!(group.source_attrs.is_empty());
}

// --- ADR-0126 staging trigger: per-client-best groups stage from
// --- the widened all-affected set, plain groups from
// --- `best_changed` exactly.

const OTHER3: PeerId = peer_v4(Ipv4Addr::new(10, 9, 0, 4));

/// Plain sibling of [`per_client_best_group`] with a caller-chosen
/// export chain — the staging-trigger control group.
fn plain_group_with_chain(chain: Option<PolicyChain>) -> GroupRibOut {
    GroupRibOut::new(
        chain,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![(Afi::Ipv4, Safi::Unicast)],
        vec![],
        false,
        0,
    )
}

/// A candidate change that leaves the Loc-RIB best untouched
/// (`best_changed` empty, the prefix carried by `all_affected`
/// alone) must still restage a per-client-best group: the walk's
/// input is the candidate list, not the Loc-RIB best. The chain
/// denies the Loc-RIB best, so the advertised winner is the
/// second-ranked candidate — withdrawing IT moves the wire while
/// the best stands.
#[test]
fn pcb_group_restages_from_all_affected_without_best_change() {
    let mut m = staging_manager();
    let p = prefix(1);
    let mut rx = register_pcb_member(
        &mut m,
        MEMBER,
        per_client_best_group(Some(deny_sources_chain(&[OTHER1.addr()]))),
    );
    seed(&mut m, cand(p, OTHER1, 300)); // Loc-RIB best, chain-denied
    seed(&mut m, cand(p, OTHER2, 200)); // advertised winner
    seed(&mut m, cand(p, OTHER3, 100));
    let changed = m.recompute_best(&HashSet::from([p]));
    m.distribute_changes(&changed, &HashSet::from([p]));
    let (announced, _) = folded_outbound(&mut rx);
    assert_eq!(
        announced[&p].0, OTHER2,
        "precondition: the winner is the second-ranked candidate"
    );

    // Withdraw the WINNER's candidate — not the Loc-RIB best, so
    // selection reports no best change.
    unseed(&mut m, OTHER2, p);
    let changed = m.recompute_best(&HashSet::from([p]));
    assert!(
        changed.is_empty(),
        "precondition: the Loc-RIB best is unmoved"
    );
    m.distribute_changes(&changed, &HashSet::from([p]));
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(
        group.table.get(&p, 0).map(|r| r.peer),
        Some(OTHER3),
        "the widened pass restages the next permitted candidate"
    );
    let (announced, withdrawn) = folded_outbound(&mut rx);
    assert_eq!(
        announced.get(&p).map(|(source, _)| *source),
        Some(OTHER3),
        "the member receives the new winner"
    );
    assert_eq!(withdrawn.len(), 0);
}

/// The staging-trigger control: a plain group with the same
/// candidates and chain stages Loc-RIB-best-or-nothing, so the
/// same candidate withdrawal correctly restages nothing.
#[test]
fn plain_group_denied_best_does_not_restage_on_candidate_withdrawal() {
    let mut m = staging_manager();
    let p = prefix(1);
    let mut rx = register_pcb_member(
        &mut m,
        MEMBER,
        plain_group_with_chain(Some(deny_sources_chain(&[OTHER1.addr()]))),
    );
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    seed(&mut m, cand(p, OTHER3, 100));
    let changed = m.recompute_best(&HashSet::from([p]));
    m.distribute_changes(&changed, &HashSet::from([p]));

    unseed(&mut m, OTHER2, p);
    let changed = m.recompute_best(&HashSet::from([p]));
    assert!(changed.is_empty());
    m.distribute_changes(&changed, &HashSet::from([p]));
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert!(
        group.table.get(&p, 0).is_none(),
        "the denied Loc-RIB best stages nothing for a plain group"
    );
    let (announced, withdrawn) = folded_outbound(&mut rx);
    assert!(announced.is_empty() && withdrawn.is_empty());
}

#[test]
fn plain_best_source_flip_keeps_old_source_on_shared_encoding() {
    let mut manager = staging_manager();
    let p = prefix(1);
    let _receiver = register_pcb_member(&mut manager, OTHER1, plain_group_with_chain(None));
    seed(&mut manager, cand(p, OTHER1, 300));
    seed(&mut manager, cand(p, OTHER2, 200));
    let changed = manager.recompute_best(&HashSet::from([p]));
    manager.stage_update_groups(
        &changed,
        &HashSet::from([p]),
        &mut super::super::distribution::ExportMemo::default(),
        None,
    );
    unseed(&mut manager, OTHER1, p);
    let changed = manager.recompute_best(&HashSet::from([p]));
    let (stages, _) = manager.stage_update_groups(
        &changed,
        &HashSet::from([p]),
        &mut super::super::distribution::ExportMemo::default(),
        None,
    );
    let stage = &stages[&PCB_GID];
    assert!(stage.deltas.iter().all(|delta| delta.prior.is_none()));
    assert!(!stage.exceptions.contains(&OTHER1));
    assert!(stage.shared_applies_with_source_exclusion(OTHER1));
    assert_eq!(stage.shared_announce.len(), 1);
    assert_eq!(stage.shared_announce[0].peer, OTHER2);
}

/// Every three-delta plain pass over sources {MEMBER, OTHER1, OTHER2}: a
/// member that withdraws some of its own routes rides the shared emission,
/// minus exactly those rows, whenever its matrix output allows it. The
/// [`member_emission`] oracle compares that against the matrix walk.
#[test]
fn withdraw_sources_share_the_emission_minus_own_rows() {
    let sources = [MEMBER, OTHER1, OTHER2];
    let olds = [None, Some(MEMBER), Some(OTHER1), Some(OTHER2)];
    let kinds: Vec<(Option<PeerId>, Option<PeerId>)> = sources
        .iter()
        .map(|&old| (None, Some(old)))
        .chain(
            sources
                .iter()
                .flat_map(|&new| olds.iter().map(move |&old| (Some(new), old))),
        )
        .collect();
    let mut shared_sources = 0;
    for a in &kinds {
        for b in &kinds {
            for c in &kinds {
                let mut out = GroupStageOutput::default();
                for (index, &(new, old)) in [a, b, c].into_iter().enumerate() {
                    let p = prefix(u8::try_from(index + 1).unwrap());
                    out.deltas.push(match new {
                        Some(source) => announce_delta(p, source, old),
                        None => withdraw_delta(p, old),
                    });
                }
                out.build_shared_emit(&mut |_| {});
                for member in [MEMBER, OTHER1, OTHER2, FOURTH] {
                    let withdraws_own = out
                        .deltas
                        .iter()
                        .any(|delta| delta.new.is_none() && delta.old_source == Some(member));
                    let (announce, withdraw) = member_emission(&out, member);
                    if withdraws_own && out.shared_applies_with_source_exclusion(member) {
                        shared_sources += 1;
                        assert!(!out.shared_applies_to(member));
                        assert_eq!(
                            out.shared_has_payload_after_source_exclusion(member),
                            !announce.is_empty() || !withdraw.is_empty(),
                            "an all-own pass must stay a no-op for {member}"
                        );
                    }
                }
            }
        }
    }
    assert!(shared_sources > 0);
}

/// The lane-stale shape from the `OpenBGPD` issue-#21 family: the
/// permitted winner IS the (unmoved) Loc-RIB best and the
/// runner-up candidate is withdrawn — `best_changed` stays empty.
/// The widened pass retires the lane and withdraws the substituted
/// slot from `source(w)`; staging only `best_changed` would leave
/// the lane stale and the withdrawn route on that member's wire.
#[test]
fn pcb_lane_retires_when_runner_up_withdrawn_without_best_change() {
    let mut m = staging_manager();
    let p = prefix(1);
    let mut rx = register_pcb_member(&mut m, OTHER1, per_client_best_group(None));
    seed(&mut m, cand(p, OTHER1, 300)); // winner = Loc-RIB best, member-sourced
    seed(&mut m, cand(p, OTHER2, 200)); // runner-up
    let changed = m.recompute_best(&HashSet::from([p]));
    m.distribute_changes(&changed, &HashSet::from([p]));
    let (announced, _) = folded_outbound(&mut rx);
    assert_eq!(
        announced[&p].0, OTHER2,
        "precondition: source(w) holds the lane substitution"
    );
    assert_eq!(lane_source(&m, p), Some(OTHER2.addr()));

    unseed(&mut m, OTHER2, p);
    let changed = m.recompute_best(&HashSet::from([p]));
    assert!(
        changed.is_empty(),
        "precondition: the Loc-RIB best is unmoved"
    );
    m.distribute_changes(&changed, &HashSet::from([p]));
    assert_eq!(
        lane_source(&m, p),
        None,
        "the widened pass retires the lane"
    );
    let (announced, withdrawn) = folded_outbound(&mut rx);
    assert!(announced.is_empty());
    assert_eq!(
        withdrawn,
        vec![(p, 0)],
        "the substituted slot is withdrawn from source(w)"
    );
}

/// Cost guard for the widened pass (ADR-0126 Decision 2 pricing):
/// a candidate change below both slots restages the prefix through
/// the walk, but winner-equality and lane suppression make it a
/// no-op — zero deltas, zero lane transitions.
#[test]
fn pcb_widened_pass_with_unchanged_winner_and_lane_is_noop() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(p, OTHER2, 200));
    seed(&mut m, cand(p, OTHER3, 100));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p]);

    // The third-ranked candidate churns — below the winner AND the
    // lane; the prefix arrives via `all_affected` alone.
    unseed(&mut m, OTHER3, p);
    let mut memo = super::super::distribution::ExportMemo::default();
    let (staged, _) = m.stage_update_groups(&HashSet::new(), &HashSet::from([p]), &mut memo, None);
    let out = staged.get(&PCB_GID).expect("per-client-best group staged");
    assert!(out.deltas.is_empty(), "unchanged winner stays suppressed");
    assert!(
        out.lane_deltas.is_empty(),
        "unchanged lane stays suppressed"
    );
    assert_eq!(lane_source(&m, p), Some(OTHER2.addr()));
}

/// Plain groups keep the exact `best_changed` staging input: an
/// all-affected-only pass stages no plain group at all (the
/// widened set is never even built without a per-client-best
/// group), and a mixed pass never leaks all-affected extras into a
/// plain group's staging.
#[test]
fn plain_group_staging_keeps_best_changed_exactly() {
    const PLAIN_GID: usize = 92;
    let mut m = staging_manager();
    let (p, q) = (prefix(1), prefix(2));
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, cand(q, OTHER2, 300));
    let _ = m.recompute_best(&HashSet::from([p, q]));
    m.group_ribs.insert(PLAIN_GID, empty_group());
    let mut memo = super::super::distribution::ExportMemo::default();
    let (staged, _) = m.stage_update_groups(&HashSet::new(), &HashSet::from([p]), &mut memo, None);
    assert!(
        staged.is_empty(),
        "an all-affected-only pass stages no plain group"
    );
    let (staged, _) =
        m.stage_update_groups(&HashSet::from([p]), &HashSet::from([p, q]), &mut memo, None);
    let out = staged
        .get(&PLAIN_GID)
        .expect("plain group staged over best_changed");
    assert_eq!(out.deltas.len(), 1);
    assert_eq!(
        out.deltas[0].prefix, p,
        "all-affected extras never reach a plain group"
    );
}

// --- ADR-0126 Decision 5: RFC 9234 OTC egress for per-client-best
// --- groups is enforced at the central pre-commit backstop — the
// --- walk records blocked staged output, never acts on it.

fn with_otc_attr(mut route: Route) -> Route {
    let mut attrs = route.attributes.to_vec();
    attrs.push(PathAttribute::OnlyToCustomer(64_496));
    route.attributes = AttrSet::new(attrs);
    route
}

/// [`per_client_best_group`] under a role RFC 9234 blocks OTC
/// egress for. `local_role` is group-uniform (in the group key), so
/// the snapshot is the walk's only role input.
fn per_client_best_customer_group() -> GroupRibOut {
    let mut group = per_client_best_group(None);
    group.local_role = Some(BgpRole::Customer);
    group
}

/// Register `member` on the UNGROUPED per-client-best path — the
/// grouped path's correctness oracle — with the staging knobs of
/// [`per_client_best_group`] (iBGP RR client) so both sides run
/// the same export gates. Since the ADR-0126 Phase 3 flip a
/// unicast-only per-client-best peer classifies Groupable, so the
/// slow-isolation override (which changes membership only, never
/// an export gate) keeps this fixture on the per-peer path.
fn register_ungrouped_pcb_peer(
    m: &mut RibManager,
    member: PeerId,
) -> tokio::sync::mpsc::Receiver<crate::update::OutboundRouteUpdate> {
    m.slow_isolated_peers.insert(member);
    let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel(8);
    m.handle_update(crate::update::RibUpdate::PeerUp {
        supersedes: None,
        peer: member,
        session_id: 0,
        peer_asn: TARGET_ASN,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
        is_ebgp: false,
        route_reflector_client: true,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: true,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    while outbound_rx.try_recv().is_ok() {}
    outbound_rx
}

/// Feed inbound routes through the REAL chunked distribution pass.
fn receive_routes(m: &mut RibManager, source: PeerId, announced: Vec<Route>) {
    crate::manager::tests::register_test_peer(m, source, 0);
    m.handle_update(crate::update::RibUpdate::RoutesReceived {
        peer: source,
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while m.process_next_route_chunk() {}
}

/// Every queued envelope folded to the wire-relevant fields.
#[derive(Debug, PartialEq, Default)]
struct DrainedWire {
    announced: Vec<(Prefix, PeerId)>,
    withdrawn: Vec<(Prefix, u32)>,
    otc_blocked: Vec<(Prefix, PeerId)>,
}

fn drain_wire(
    rx: &mut tokio::sync::mpsc::Receiver<crate::update::OutboundRouteUpdate>,
) -> DrainedWire {
    let mut wire = DrainedWire::default();
    while let Ok(update) = rx.try_recv() {
        wire.announced
            .extend(update.announce.iter().map(|r| (r.prefix, r.peer)));
        wire.withdrawn.extend(update.unicast_withdrawals().copied());
        wire.otc_blocked
            .extend(update.otc_blocked.iter().map(|r| (r.prefix, r.peer)));
    }
    wire
}

/// A diagnostic for the higher-ranked marked route coexists with the
/// eligible path in the table, including on an equality-suppressed restage.
#[test]
fn pcb_otc_blocked_candidate_reported_beside_staged_alternate() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, with_otc_attr(cand(p, OTHER1, 300)));
    seed(&mut m, cand(p, OTHER2, 200));
    m.group_ribs
        .insert(PCB_GID, per_client_best_customer_group());

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.deltas.len(), 1);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.table.get(&p, 0).unwrap().peer, OTHER2);
    assert_eq!(lane_source(&m, p), None);
    assert_eq!(out.otc_blocked.len(), 1);
    assert_eq!(out.otc_blocked[0].peer, OTHER1);
    let blocked = group.otc_blocked_for_member(MEMBER, None);
    assert_eq!(
        blocked.iter().map(|r| r.peer).collect::<Vec<_>>(),
        vec![OTHER1],
        "non-source members see the blocked winner"
    );
    assert!(
        group.otc_blocked_for_member(OTHER1, None).is_empty(),
        "source(w) receives the clean runner-up — nothing blocked for it"
    );

    // Equality-suppressed restage: no delta, residue re-recorded.
    let out = stage_pcb(&mut m, &[p]);
    assert!(out.deltas.is_empty());
    assert_eq!(out.otc_blocked.len(), 1);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.otc_blocked_for_member(MEMBER, None).len(), 1);
}

/// Only the best path's source needs the blocked second path's diagnostic.
/// A member can receive at most one diagnostic per logical slot.
#[test]
fn pcb_otc_blocked_second_path_reported_toward_winner_source() {
    let mut m = staging_manager();
    let p = prefix(1);
    seed(&mut m, cand(p, OTHER1, 300));
    seed(&mut m, with_otc_attr(cand(p, OTHER2, 200)));
    m.group_ribs
        .insert(PCB_GID, per_client_best_customer_group());

    let out = stage_pcb(&mut m, &[p]);

    assert_eq!(out.otc_blocked.len(), 1);
    assert_eq!(out.otc_blocked[0].peer, OTHER2);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert!(
        group.otc_blocked_for_member(MEMBER, None).is_empty(),
        "non-source members receive the clean winner"
    );
    assert_eq!(
        group
            .otc_blocked_for_member(OTHER1, None)
            .iter()
            .map(|r| r.peer)
            .collect::<Vec<_>>(),
        vec![OTHER2],
        "source(w)'s derived view is the blocked runner-up"
    );
    assert!(
        group
            .otc_blocked_for_member(OTHER1, Some(&HashSet::from([prefix(2)])))
            .is_empty(),
        "prefix scoping applies to the lane term"
    );

    // Both paths are marked. Each member reports its first non-own source.
    seed(&mut m, with_otc_attr(cand(p, OTHER1, 300)));
    let out = stage_pcb(&mut m, &[p]);
    assert_eq!(out.otc_blocked.len(), 1);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(
        group
            .otc_blocked_for_member(MEMBER, None)
            .iter()
            .map(|r| r.peer)
            .collect::<Vec<_>>(),
        vec![OTHER1]
    );
    assert_eq!(
        group
            .otc_blocked_for_member(OTHER1, None)
            .iter()
            .map(|r| r.peer)
            .collect::<Vec<_>>(),
        vec![OTHER2]
    );
}

/// Scoped diagnostic queries must agree with a full walk for all member shapes.
#[test]
fn pcb_otc_blocked_scoped_query_matches_unscoped_across_scope_shapes() {
    let mut m = staging_manager();
    let staged: Vec<Prefix> = (1..=3).map(prefix).collect();
    for &p in &staged {
        seed(&mut m, cand(p, OTHER1, 300));
        seed(&mut m, with_otc_attr(cand(p, OTHER2, 200)));
    }
    m.group_ribs
        .insert(PCB_GID, per_client_best_customer_group());
    stage_pcb(&mut m, &staged);
    // Prefix 2 now has a distinct rejection toward the winner's source.
    seed(&mut m, with_otc_attr(cand(prefix(2), OTHER1, 300)));
    stage_pcb(&mut m, &[prefix(2)]);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.runner_up.len(), 0);

    let view = |routes: Vec<Route>| {
        let mut view: Vec<(Prefix, PeerId)> = routes
            .iter()
            .map(|route| (route.prefix, route.peer))
            .collect();
        view.sort_unstable();
        view
    };
    for member in [MEMBER, OTHER1, OTHER2] {
        let unscoped = view(group.otc_blocked_for_member(member, None));
        // Smaller scopes exercise keyed hits and misses.
        for scope in [
            HashSet::from([prefix(1)]),
            HashSet::from([prefix(2)]),
            HashSet::from([prefix(9)]),
            HashSet::from([prefix(2), prefix(9)]),
        ] {
            let expected: Vec<(Prefix, PeerId)> = unscoped
                .iter()
                .copied()
                .filter(|(p, _)| scope.contains(p))
                .collect();
            assert_eq!(
                view(group.otc_blocked_for_member(member, Some(&scope))),
                expected,
                "member {member} scope {scope:?}"
            );
        }
        // A wider scope covers the entire residue.
        let wide: HashSet<Prefix> = (1..=4).map(prefix).collect();
        assert_eq!(
            view(group.otc_blocked_for_member(member, Some(&wide))),
            unscoped,
            "member {member} wide scope"
        );
    }
}

/// The scoped denial query returns the member-restamped denial set
/// restricted to the scope, on both iteration sides, with the
/// member's own-sourced denials excluded — asserted against an
/// expectation built from the staging inputs, not the residue.
#[test]
fn pcb_policy_filtered_scoped_query_matches_full_residue() {
    let mut m = staging_manager();
    let staged: Vec<Prefix> = (1..=3).map(prefix).collect();
    for &p in &staged {
        seed(&mut m, cand(p, OTHER1, 300));
        seed(&mut m, cand(p, OTHER2, 200));
    }
    m.group_ribs.insert(
        PCB_GID,
        per_client_best_group(Some(deny_sources_chain(&[OTHER1.addr()]))),
    );
    stage_pcb(&mut m, &staged);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.policy_filtered.len(), 3);

    let sorted = |mut keys: Vec<PolicyFilteredRouteKey>| {
        keys.sort_unstable_by_key(|key| (key.prefix, key.source_peer, key.path_id));
        keys
    };
    let wide: HashSet<Prefix> = (1..=4).map(prefix).collect();
    let scopes = [
        HashSet::from([prefix(1)]),
        HashSet::from([prefix(9)]),
        HashSet::from([prefix(1), prefix(9)]),
        wide,
    ];
    // Every staged prefix denied OTHER1's candidate at path 0 —
    // visible to every member except OTHER1 itself.
    for member in [MEMBER, OTHER2] {
        for scope in &scopes {
            let expected: Vec<PolicyFilteredRouteKey> = staged
                .iter()
                .filter(|p| scope.contains(p))
                .map(|&p| PolicyFilteredRouteKey {
                    target_peer: member,
                    source_peer: OTHER1,
                    prefix: p,
                    path_id: 0,
                })
                .collect();
            assert_eq!(
                sorted(group.policy_filtered_for_member(member, scope)),
                sorted(expected),
                "member {member} scope {scope:?}"
            );
        }
    }
    for scope in &scopes {
        assert!(
            group.policy_filtered_for_member(OTHER1, scope).is_empty(),
            "own-sourced denials are excluded, scope {scope:?}"
        );
    }
}

/// Replacing the only route with a marked path withdraws the old advertisement
/// and reports the rejection once across steady state, refresh and join.
#[test]
fn pcb_otc_transition_emission_matches_ungrouped_per_client_best() {
    let p = prefix(1);
    let run = |grouped: bool| -> Vec<DrainedWire> {
        let mut m = staging_manager();
        let mut rx = if grouped {
            register_pcb_member(&mut m, MEMBER, per_client_best_customer_group())
        } else {
            register_ungrouped_pcb_peer(&mut m, MEMBER)
        };
        m.peer_local_roles.insert(MEMBER, Some(BgpRole::Customer));
        let mut passes = Vec::new();
        receive_routes(&mut m, OTHER1, vec![cand(p, OTHER1, 300)]);
        passes.push(drain_wire(&mut rx));
        receive_routes(&mut m, OTHER1, vec![with_otc_attr(cand(p, OTHER1, 300))]);
        passes.push(drain_wire(&mut rx));
        m.send_route_refresh_response(MEMBER, Afi::Ipv4, Safi::Unicast);
        passes.push(drain_wire(&mut rx));
        m.send_initial_table(MEMBER);
        passes.push(drain_wire(&mut rx));
        if grouped {
            let group = m.group_ribs.get(&PCB_GID).unwrap();
            assert!(group.table.get(&p, 0).is_none());
            assert_eq!(group.otc_blocked_for_member(MEMBER, None).len(), 1);
        }
        passes
    };
    let grouped = run(true);
    let ungrouped = run(false);
    assert_eq!(grouped, ungrouped, "grouped-vs-ungrouped wire divergence");
    assert_eq!(grouped[0].announced, vec![(p, OTHER1)]);
    assert!(grouped[0].withdrawn.is_empty() && grouped[0].otc_blocked.is_empty());
    assert_eq!(
        grouped[1],
        DrainedWire {
            announced: vec![],
            withdrawn: vec![(p, 0)],
            otc_blocked: vec![(p, OTHER1)],
        },
        "the blocked replacement converts to a withdraw plus its diagnostic"
    );
    assert_eq!(
        grouped[2],
        DrainedWire::default(),
        "a steady blocked identity replays silently on refresh"
    );
    assert_eq!(
        grouped[3],
        DrainedWire::default(),
        "a same-session join replay of the steady blocked state stays silent"
    );
}

#[test]
fn pcb_otc_budget_refused_dirty_recovery_keeps_the_owed_withdrawal() {
    let p = prefix(1);
    let mut manager = staging_manager();
    let mut receiver = register_pcb_member(&mut manager, MEMBER, per_client_best_customer_group());
    manager
        .peer_local_roles
        .insert(MEMBER, Some(BgpRole::Customer));
    receive_routes(&mut manager, OTHER1, vec![cand(p, OTHER1, 300)]);
    assert_eq!(drain_wire(&mut receiver).announced, vec![(p, OTHER1)]);
    manager.pending_group_admitted =
        admitted_recovery::AdmittedRecovery::with_test_limits(0, 512 * 1024 * 1024);
    let sender = manager.outbound_peers[&MEMBER].clone();
    while sender
        .try_send(crate::update::OutboundRouteUpdate::default())
        .is_ok()
    {}
    receive_routes(
        &mut manager,
        OTHER1,
        vec![with_otc_attr(cand(p, OTHER1, 300))],
    );
    assert!(manager.dirty_peers.contains(&MEMBER));
    assert!(manager.pending_group_admitted.get(&MEMBER).is_none());
    assert_eq!(
        manager.group_recovery_fallback(MEMBER),
        Some(RecoveryFallbackCause::PeerLimit),
    );
    let _ = drain_wire(&mut receiver);
    while manager.resync_dirty_peers_bounded() {}
    let recovered = drain_wire(&mut receiver);
    assert_eq!(recovered.announced, [] as [(Prefix, PeerId); 0]);
    assert_eq!(recovered.withdrawn, vec![(p, 0)]);
    assert!(!manager.dirty_peers.contains(&MEMBER));
    assert_eq!(manager.group_recovery_fallback(MEMBER), None);
    assert!(manager.outbound_peers.contains_key(&MEMBER));
}

/// A newly blocked identity that was never delivered reports its diagnostic
/// without a withdrawal, matching the private Adj-RIB-Out gate.
#[test]
fn pcb_otc_fresh_blocked_prefix_matches_private_silence() {
    let p = prefix(1);
    let run = |grouped: bool| -> (DrainedWire, DrainedWire, DrainedWire) {
        let mut m = staging_manager();
        let mut rx = if grouped {
            register_pcb_member(&mut m, MEMBER, per_client_best_customer_group())
        } else {
            register_ungrouped_pcb_peer(&mut m, MEMBER)
        };
        m.peer_local_roles.insert(MEMBER, Some(BgpRole::Customer));
        receive_routes(&mut m, OTHER1, vec![with_otc_attr(cand(p, OTHER1, 300))]);
        let pass = drain_wire(&mut rx);
        m.send_route_refresh_response(MEMBER, Afi::Ipv4, Safi::Unicast);
        let refresh = drain_wire(&mut rx);
        m.handle_update(crate::update::RibUpdate::RoutesReceived {
            peer: OTHER1,
            session_id: 0,
            announced: vec![],
            withdrawn: vec![(p, 0)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while m.process_next_route_chunk() {}
        (pass, refresh, drain_wire(&mut rx))
    };
    let (grouped_pass, grouped_refresh, grouped_withdraw) = run(true);
    let (ungrouped_pass, ungrouped_refresh, ungrouped_withdraw) = run(false);
    assert_eq!(grouped_pass, ungrouped_pass);
    assert_eq!(
        grouped_pass,
        DrainedWire {
            announced: vec![],
            withdrawn: vec![],
            otc_blocked: vec![(p, OTHER1)],
        },
        "the fresh blocked identity keeps its diagnostic without withdrawing"
    );
    assert_eq!(grouped_refresh, DrainedWire::default());
    assert_eq!(ungrouped_refresh, DrainedWire::default());
    assert_eq!(grouped_withdraw, ungrouped_withdraw);
    assert_eq!(
        grouped_withdraw,
        DrainedWire::default(),
        "withdrawing a never-admitted blocked route must stay silent"
    );
}

/// A member that sources the clean winner receives the blocked alternative's
/// diagnostic. Its never-advertised slot has no withdrawal to send.
#[test]
fn pcb_otc_blocked_lane_substitution_matches_ungrouped_toward_winner_source() {
    let p = prefix(1);
    let run = |grouped: bool| -> (DrainedWire, DrainedWire) {
        let mut m = staging_manager();
        let mut rx = if grouped {
            register_pcb_member(&mut m, MEMBER, per_client_best_customer_group())
        } else {
            register_ungrouped_pcb_peer(&mut m, MEMBER)
        };
        m.peer_local_roles.insert(MEMBER, Some(BgpRole::Customer));
        // The member sources the winner; its derived view is the
        // runner-up. The winner pass's emission toward the member
        // is not under test — drained and discarded.
        receive_routes(&mut m, MEMBER, vec![cand(p, MEMBER, 300)]);
        let _ = drain_wire(&mut rx);
        receive_routes(&mut m, OTHER2, vec![with_otc_attr(cand(p, OTHER2, 200))]);
        let pass = drain_wire(&mut rx);
        m.send_route_refresh_response(MEMBER, Afi::Ipv4, Safi::Unicast);
        (pass, drain_wire(&mut rx))
    };
    let (grouped_pass, grouped_refresh) = run(true);
    let (ungrouped_pass, ungrouped_refresh) = run(false);
    assert_eq!(grouped_pass, ungrouped_pass);
    assert!(grouped_pass.announced.is_empty() && ungrouped_pass.announced.is_empty());
    assert_eq!(
        grouped_pass.otc_blocked,
        vec![(p, OTHER2)],
        "the diagnostic is the LANE route toward source(w)"
    );
    assert_eq!(ungrouped_pass.otc_blocked, vec![(p, OTHER2)]);
    assert_eq!(grouped_pass.withdrawn, Vec::<(Prefix, u32)>::new());
    assert_eq!(ungrouped_pass.withdrawn.len(), 0);
    assert_eq!(grouped_refresh, DrainedWire::default());
    assert_eq!(ungrouped_refresh, DrainedWire::default());
}

/// The Decision 4 count synthesis reports the backstop's outcome:
/// Counts agree with a direct fold over each member's eligible slots as
/// candidates gain or lose OTC.
#[test]
fn pcb_otc_counts_agree_with_post_backstop_fold() {
    let mut m = staging_manager();
    let (p1, p2, p3, p4) = (prefix(1), prefix(2), prefix(3), prefix(4));
    // p1: blocked winner OTHER1, clean runner-up OTHER2.
    seed(&mut m, with_otc_attr(cand(p1, OTHER1, 300)));
    seed(&mut m, cand(p1, OTHER2, 200));
    // p2: clean winner MEMBER, blocked runner-up OTHER2.
    seed(&mut m, cand(p2, MEMBER, 300));
    seed(&mut m, with_otc_attr(cand(p2, OTHER2, 200)));
    // p3: clean winner OTHER1 (control).
    seed(&mut m, cand(p3, OTHER1, 300));
    // p4: blocked winner OTHER1, empty lane.
    seed(&mut m, with_otc_attr(cand(p4, OTHER1, 300)));
    m.group_ribs
        .insert(PCB_GID, per_client_best_customer_group());
    let _ = stage_pcb(&mut m, &[p1, p2, p3, p4]);

    let assert_agreement = |m: &RibManager| {
        let group = m.group_ribs.get(&PCB_GID).unwrap();
        for member in [MEMBER, OTHER1, OTHER2] {
            let folded = group
                .table
                .iter()
                .filter_map(|staged| {
                    group.adv_entry_post_backstop(member, &staged.prefix, staged.path_id)
                })
                .count();
            assert_eq!(
                group.advertised_count_for(member),
                folded,
                "synthesized count diverged from the post-backstop fold for {member}"
            );
            let family_total: u64 = group
                .family_counts_for(member)
                .iter()
                .map(|(_, count)| *count)
                .sum();
            assert_eq!(
                family_total,
                u64::try_from(folded).unwrap(),
                "family counts diverged from the post-backstop fold for {member}"
            );
        }
    };
    assert_agreement(&m);
    // MEMBER receives p1's eligible alternate plus p3. OTHER1 receives
    // p1/p2, and OTHER2 receives p2/p3 after split horizon.
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.advertised_count_for(MEMBER), 2);
    assert_eq!(group.advertised_count_for(OTHER1), 2);
    assert_eq!(group.advertised_count_for(OTHER2), 2);
    assert_eq!(
        group.family_counts_for(MEMBER),
        vec![((Afi::Ipv4, Safi::Unicast), 2)]
    );

    // p2's runner-up flips clean: the blocked-lane row retires and
    // MEMBER's substituted slot counts again.
    seed(&mut m, cand(p2, OTHER2, 210));
    let _ = stage_pcb(&mut m, &[p2]);
    assert_agreement(&m);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.advertised_count_for(MEMBER), 3);

    // p1's winner flips clean: the residue rebuild drops its row;
    // only p4's laneless blocked winner stays suppressed.
    seed(&mut m, cand(p1, OTHER1, 300));
    let _ = stage_pcb(&mut m, &[p1]);
    assert_agreement(&m);
    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert_eq!(group.advertised_count_for(MEMBER), 3);
    assert_eq!(group.advertised_count_for(OTHER2), 3);
}

/// The advertised iterators yield adv(m) minus the backstop's
/// strip: a blocked winner disappears toward non-source members, a
/// blocked lane substitution disappears toward `source(w)`, while
/// clean winners and a clean substitution flow unchanged. The
/// ordered variant and the materialized wrapper agree.
#[test]
fn pcb_advertised_iterators_return_eligible_alternate() {
    let mut m = staging_manager();
    let (p1, p2, p3, p4) = (prefix(1), prefix(2), prefix(3), prefix(4));
    seed(&mut m, with_otc_attr(cand(p1, OTHER1, 300)));
    seed(&mut m, cand(p1, OTHER2, 200));
    seed(&mut m, cand(p2, MEMBER, 300));
    seed(&mut m, with_otc_attr(cand(p2, OTHER2, 200)));
    seed(&mut m, cand(p3, OTHER1, 300));
    seed(&mut m, with_otc_attr(cand(p4, OTHER1, 300)));
    m.group_ribs
        .insert(PCB_GID, per_client_best_customer_group());
    let _ = stage_pcb(&mut m, &[p1, p2, p3, p4]);
    for peer in [MEMBER, OTHER1, OTHER2] {
        m.update_groups
            .members
            .insert(peer, GroupMembership::Grouped(PCB_GID));
    }

    let rows = |peer: PeerId| -> Vec<(Prefix, PeerId)> {
        let mut rows: Vec<(Prefix, PeerId)> = m
            .grouped_advertised_routes_iter(peer)
            .unwrap()
            .map(|r| (r.prefix, r.peer))
            .collect();
        rows.sort();
        rows
    };
    assert_eq!(rows(MEMBER), vec![(p1, OTHER2), (p3, OTHER1)]);
    assert_eq!(
        rows(OTHER1),
        vec![(p1, OTHER2), (p2, MEMBER)],
        "the source of the marked path receives the eligible alternate"
    );
    assert_eq!(rows(OTHER2), vec![(p2, MEMBER), (p3, OTHER1)]);

    let ordered: Vec<(Prefix, PeerId)> = m
        .grouped_advertised_routes_ordered_iter(MEMBER, None)
        .unwrap()
        .map(|r| (r.prefix, r.peer))
        .collect();
    assert_eq!(ordered, vec![(p1, OTHER2), (p3, OTHER1)]);
    let materialized = m.grouped_advertised_routes(OTHER1).unwrap();
    assert_eq!(materialized.len(), 2);
}

/// An exact-export rejection on an absent slot cannot reduce the advertised
/// count. A refusal on a newly eligible path takes effect immediately.
#[test]
fn pcb_rejected_and_otc_blocked_slot_subtracts_once() {
    let mut m = staging_manager();
    let (p1, p2) = (prefix(1), prefix(2));
    seed(&mut m, with_otc_attr(cand(p1, OTHER1, 300)));
    seed(&mut m, cand(p2, OTHER1, 300));
    m.group_ribs
        .insert(PCB_GID, per_client_best_customer_group());
    let _ = stage_pcb(&mut m, &[p1, p2]);
    m.update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(PCB_GID));
    m.install_group_member(PCB_GID, MEMBER);

    assert_eq!(m.grouped_advertised_count(MEMBER), Some(1));
    assert_eq!(
        m.grouped_family_counts(MEMBER),
        Some(vec![((Afi::Ipv4, Safi::Unicast), 1)])
    );

    // The absent slot contributes nothing to the advertised count.
    m.set_exact_export_rejection(MEMBER, ExactExportKey::Unicast(p1, 0), true);
    assert_eq!(
        m.grouped_advertised_count(MEMBER),
        Some(1),
        "a rejected+blocked slot must not subtract twice"
    );
    assert_eq!(
        m.grouped_family_counts(MEMBER),
        Some(vec![((Afi::Ipv4, Safi::Unicast), 1)])
    );

    // Restaging can expose or hide a refused slot before the member sends again.
    for route in [cand(p1, OTHER1, 300), with_otc_attr(cand(p1, OTHER1, 300))] {
        seed(&mut m, route);
        let _ = stage_pcb(&mut m, &[p1]);
        assert_eq!(m.grouped_advertised_count(MEMBER), Some(1));
        assert_eq!(
            m.grouped_family_counts(MEMBER),
            Some(vec![((Afi::Ipv4, Safi::Unicast), 1)])
        );
    }

    // A rejected clean slot still subtracts.
    m.set_exact_export_rejection(MEMBER, ExactExportKey::Unicast(p2, 0), true);
    assert_eq!(m.grouped_advertised_count(MEMBER), Some(0));
    assert_eq!(m.grouped_family_counts(MEMBER), Some(vec![]));
}

/// A non-blocking role can advertise marked winners and substitutions.
#[test]
fn pcb_otc_eligibility_is_role_gated() {
    let mut m = staging_manager();
    let (p1, p2) = (prefix(1), prefix(2));
    seed(&mut m, with_otc_attr(cand(p1, OTHER1, 300)));
    seed(&mut m, cand(p1, OTHER2, 200));
    seed(&mut m, cand(p2, MEMBER, 300));
    seed(&mut m, with_otc_attr(cand(p2, OTHER2, 200)));
    m.group_ribs.insert(PCB_GID, per_client_best_group(None));
    let _ = stage_pcb(&mut m, &[p1, p2]);
    m.update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(PCB_GID));

    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert!(
        group.otc_blocked.is_empty(),
        "a non-blocking role records no residue"
    );
    assert_eq!(group.advertised_count_for(MEMBER), 2);
    assert_eq!(m.grouped_advertised_count(MEMBER), Some(2));
    let mut rows: Vec<(Prefix, PeerId)> = m
        .grouped_advertised_routes_iter(MEMBER)
        .unwrap()
        .map(|r| (r.prefix, r.peer))
        .collect();
    rows.sort();
    assert_eq!(rows, vec![(p1, OTHER1), (p2, OTHER2)]);
}

/// A plain group in a blocking role never stages a blocked route
/// (its in-walk gate rejects it), so its residue names
/// never-staged routes — the count synthesis and the iterators
/// must subtract exactly nothing and stay identical to the
/// table-derived view.
#[test]
fn plain_group_otc_residue_subtracts_nothing_from_counts() {
    let mut m = staging_manager();
    let (p1, p2) = (prefix(1), prefix(2));
    seed(&mut m, with_otc_attr(cand(p1, OTHER1, 300)));
    seed(&mut m, cand(p2, OTHER1, 300));
    let _ = m.recompute_best(&HashSet::from([p1, p2]));
    let mut group = empty_group();
    group.local_role = Some(BgpRole::Customer);
    m.group_ribs.insert(PCB_GID, group);
    let _ = stage_pcb(&mut m, &[p1, p2]);
    m.update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(PCB_GID));

    let group = m.group_ribs.get(&PCB_GID).unwrap();
    assert!(
        group.table.get(&p1, 0).is_none(),
        "the in-walk gate keeps the blocked best out of a plain table"
    );
    assert!(
        !group.otc_blocked.is_empty(),
        "the diagnostic residue is recorded regardless"
    );
    assert_eq!(group.advertised_count_for(MEMBER), 1);
    assert_eq!(m.grouped_advertised_count(MEMBER), Some(1));
    assert_eq!(
        m.grouped_family_counts(MEMBER),
        Some(vec![((Afi::Ipv4, Safi::Unicast), 1)])
    );
    let rows: Vec<Prefix> = m
        .grouped_advertised_routes_iter(MEMBER)
        .unwrap()
        .map(|r| r.prefix)
        .collect();
    assert_eq!(rows, vec![p2]);
}

/// Group and private advertised routes, counts and family counts agree
/// across a marked top candidate, a member-sourced winner and a clean control.
#[test]
fn pcb_otc_query_surfaces_match_ungrouped_post_backstop() {
    let (p1, p2, p3) = (prefix(1), prefix(2), prefix(3));
    let feed = |m: &mut RibManager| {
        // p1: blocked winner OTHER1 over a clean OTHER2 runner-up.
        receive_routes(m, OTHER1, vec![with_otc_attr(cand(p1, OTHER1, 300))]);
        receive_routes(m, OTHER2, vec![cand(p1, OTHER2, 200)]);
        // p2: MEMBER sources the winner; its derived view is the
        // BLOCKED runner-up.
        receive_routes(m, MEMBER, vec![cand(p2, MEMBER, 300)]);
        receive_routes(m, OTHER2, vec![with_otc_attr(cand(p2, OTHER2, 200))]);
        // p3: clean control.
        receive_routes(m, OTHER1, vec![cand(p3, OTHER1, 300)]);
    };

    let mut grouped = staging_manager();
    let mut grouped_rx =
        register_pcb_member(&mut grouped, MEMBER, per_client_best_customer_group());
    grouped
        .peer_local_roles
        .insert(MEMBER, Some(BgpRole::Customer));
    feed(&mut grouped);
    let mut grouped_wire = drain_wire(&mut grouped_rx);

    let mut ungrouped = staging_manager();
    let mut ungrouped_rx = register_ungrouped_pcb_peer(&mut ungrouped, MEMBER);
    ungrouped
        .peer_local_roles
        .insert(MEMBER, Some(BgpRole::Customer));
    feed(&mut ungrouped);
    let mut ungrouped_wire = drain_wire(&mut ungrouped_rx);

    // The ungrouped Adj-RIB-Out is the oracle: post-backstop,
    // blocked routes were never committed.
    let oracle_rib = ungrouped.adj_ribs_out.get(&MEMBER).unwrap();
    let mut oracle: Vec<(Prefix, PeerId)> = oracle_rib.iter().map(|r| (r.prefix, r.peer)).collect();
    oracle.sort();
    assert_eq!(oracle, vec![(p1, OTHER2), (p3, OTHER1)]);

    let mut rows: Vec<(Prefix, PeerId)> = grouped
        .grouped_advertised_routes(MEMBER)
        .unwrap()
        .iter()
        .map(|r| (r.prefix, r.peer))
        .collect();
    rows.sort();
    assert_eq!(rows, oracle, "advertised-routes query divergence");
    assert_eq!(
        grouped.grouped_advertised_count(MEMBER),
        Some(oracle_rib.len()),
        "advertised-count divergence"
    );
    assert_eq!(
        grouped.grouped_family_counts(MEMBER),
        Some(oracle_rib.family_counts()),
        "BMP stat 17 family-count divergence"
    );

    grouped_wire.announced.sort();
    ungrouped_wire.announced.sort();
    assert_eq!(
        grouped_wire.announced, ungrouped_wire.announced,
        "announced wire divergence"
    );
}

/// A SINGLE-BEST group reaching the backstop with an OTC-blocked
/// announce is still a bug — its in-walk gate must reject before
/// the shared table commit.
#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "single-best group staging must reject OTC")]
fn single_best_group_otc_at_backstop_trips_debug_assert() {
    let mut m = staging_manager();
    let (outbound_tx, _outbound_rx) = tokio::sync::mpsc::channel(8);
    m.outbound_peers.insert(MEMBER, outbound_tx);
    m.peer_export_encoders
        .insert(MEMBER, super::super::permissive_test_exact_export_encoder());
    m.peer_local_roles.insert(MEMBER, Some(BgpRole::Customer));
    m.update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(PCB_GID));
    m.group_ribs.insert(PCB_GID, empty_group());
    let announce: Arc<Vec<Route>> = vec![with_otc_attr(route(prefix(1), OTHER1))].into();
    let nh: Arc<Vec<Option<NextHopAction>>> = vec![None].into();
    let _ = m.try_send_and_commit_outbound_update(
        MEMBER,
        OutboundCommitBatch::with_unicast(announce, nh),
    );
}

/// The per-client-best counterpart of the assert test: the same
/// backstop entry does NOT panic — the blocked announce strips,
/// the pending diagnostic delivers and retires, and no never-admitted
/// key is withdrawn.
#[test]
fn per_client_best_pending_diagnostic_does_not_invent_withdrawal() {
    let mut m = staging_manager();
    let (outbound_tx, mut outbound_rx) = tokio::sync::mpsc::channel(8);
    m.outbound_peers.insert(MEMBER, outbound_tx);
    m.peer_export_encoders
        .insert(MEMBER, super::super::permissive_test_exact_export_encoder());
    m.peer_local_roles.insert(MEMBER, Some(BgpRole::Customer));
    m.update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(PCB_GID));
    m.group_ribs
        .insert(PCB_GID, per_client_best_customer_group());
    let blocked = with_otc_attr(route(prefix(1), OTHER1));
    m.pending_otc_blocked
        .entry(MEMBER)
        .or_default()
        .insert((prefix(1), 0), blocked.clone());
    let announce: Arc<Vec<Route>> = vec![blocked].into();
    let nh: Arc<Vec<Option<NextHopAction>>> = vec![None].into();
    assert!(
        m.try_send_and_commit_outbound_update(
            MEMBER,
            OutboundCommitBatch::with_unicast(announce, nh),
        )
        .is_ok()
    );
    let update = outbound_rx.try_recv().unwrap();
    assert!(
        update.announce.is_empty(),
        "the blocked announce is stripped"
    );
    assert!(
        update.unicast_withdrawals().next().is_none(),
        "a diagnostic alone is not evidence of an admitted route"
    );
    assert_eq!(update.otc_blocked.len(), 1);
    assert!(
        !m.pending_otc_blocked.contains_key(&MEMBER),
        "the delivered diagnostic retires the pending edge"
    );
}

fn add_stable_denials(group: &mut GroupRibOut, indices: std::ops::Range<u32>) {
    for index in indices {
        let key = PolicyFilteredRouteKey {
            prefix: growth_prefix(index),
            path_id: 0,
            source_peer: OTHER1,
            target_peer: GROUP_FILTERED_PLACEHOLDER,
        };
        group.record_policy_filtered(&HashSet::from([key.prefix]), &[(key, None)], 1, &mut || {});
    }
}

#[test]
fn singleton_denials_need_no_inner_table_after_replacement() {
    for pages in [8, 32] {
        let mut group = empty_group();
        let count = pages * 1024;
        add_stable_denials(&mut group, 0..count);
        let prefix = growth_prefix(0);
        let key = PolicyFilteredRouteKey {
            prefix,
            path_id: 0,
            source_peer: OTHER1,
            target_peer: GROUP_FILTERED_PLACEHOLDER,
        };
        let replace = |group: &mut GroupRibOut, second| {
            group.record_policy_filtered(
                &HashSet::from([prefix]),
                &[(key, None), (second, Some(Arc::from("screen")))],
                1,
                &mut || {},
            );
        };
        for other in [
            PolicyFilteredRouteKey { path_id: 1, ..key },
            PolicyFilteredRouteKey {
                source_peer: OTHER2,
                ..key
            },
        ] {
            replace(&mut group, other);
            let paths = group.policy_filtered.get(&prefix).unwrap();
            assert_eq!(paths.len(), 2);
            assert_eq!(paths.get(&(OTHER1, 0)).unwrap().label, None);
            assert_eq!(
                paths
                    .get(&(other.source_peer, other.path_id))
                    .unwrap()
                    .label
                    .as_deref(),
                Some("screen")
            );
            replace(&mut group, key);
            let paths = group.policy_filtered.get(&prefix).unwrap();
            assert_eq!(paths.len(), 1);
            assert_eq!(
                paths.get(&(OTHER1, 0)).unwrap().label.as_deref(),
                Some("screen")
            );
        }
        let mut rows = Vec::new();
        group
            .denial_counts
            .extend_counter_rows(OTHER1, [false; 2], &mut rows);
        assert!(rows.is_empty(), "the source sees none of its own denials");
        group
            .denial_counts
            .extend_counter_rows(MEMBER, [false; 2], &mut rows);
        assert_eq!(
            rows,
            [
                (None, PolicyAction::Deny, u64::from(count - 1)),
                (Some("screen".to_owned()), PolicyAction::Deny, 1),
            ]
        );
        assert_eq!(group.policy_filtered.len(), count as usize);
        let slots: usize = group
            .policy_filtered
            .values()
            .map(GroupDenials::capacity)
            .sum();
        assert_eq!(slots, 0, "pages={pages}");
    }
}

#[test]
fn stable_denial_walk_has_a_limit() {
    let limit = 16_384;
    let mut manager = staging_manager();
    for gid in [1, 2] {
        let mut group = empty_group();
        add_stable_denials(&mut group, 0..limit);
        manager.group_ribs.insert(gid, group);
    }
    assert!(
        manager
            .begin_clean_policy_transition_inventory(1, 2)
            .is_some()
    );
    for group in manager.group_ribs.values_mut() {
        add_stable_denials(group, limit..limit + 1);
    }
    assert!(
        manager
            .begin_clean_policy_transition_inventory(1, 2)
            .is_none()
    );
}

#[test]
fn stable_denial_count_change_between_inventory_pages_refuses_the_pair() {
    let mut manager = staging_manager();
    for gid in [1, 2] {
        let mut group = empty_group();
        add_stable_denials(&mut group, 0..1024);
        for index in [1, 2] {
            group.apply_delta(&announce_delta(prefix(index), OTHER1, None));
        }
        manager.group_ribs.insert(gid, group);
    }
    manager.begin_prestaged_transition_inventory(1, 2);
    assert!(!manager.extend_prestaged_transition_inventory());
    add_stable_denials(manager.group_ribs.get_mut(&2).unwrap(), 1024..1025);
    while !manager.extend_prestaged_transition_inventory() {}
    assert!(matches!(
        manager.take_prestaged_transition_inventory(1, 2, &[]),
        PrestagedInventoryOutcome::Degraded(
            rustbgpd_telemetry::reason_labels::PacedFallbackCause::InventoryRejected
        )
    ));
}

/// A denied prefix has no advertised slot to put in the mutation log. Change
/// a verdict using its ordinary writer after the prestage walk has completed.
#[test]
fn stable_denial_rechecks_live_identity_after_prestaging() {
    let base = (prefix(1), OTHER1, 0, "old");
    for changed in [
        (prefix(2), OTHER1, 0, "old"),
        (prefix(1), MEMBER, 0, "old"),
        (prefix(1), OTHER1, 7, "old"),
        (prefix(2), OTHER1, 0, "new"),
        (prefix(1), MEMBER, 0, "new"),
        (prefix(1), OTHER1, 7, "new"),
    ] {
        let mut manager = staging_manager();
        let write = |group: &mut GroupRibOut, (p, source, path_id, label): (_, _, _, &str)| {
            let key = PolicyFilteredRouteKey {
                prefix: p,
                source_peer: source,
                path_id,
                target_peer: GROUP_FILTERED_PLACEHOLDER,
            };
            group.record_policy_filtered(
                &HashSet::from([base.0, p]),
                &[(key, Some(Arc::from(label)))],
                1,
                &mut || {},
            );
        };
        for gid in [1, 2] {
            let mut group = empty_group();
            add_stable_denials(&mut group, 0..1024);
            write(&mut group, base);
            manager.group_ribs.insert(gid, group);
        }
        manager.begin_prestaged_transition_inventory(1, 2);
        assert!(manager.prestaged_inventory.is_some());
        while !manager.extend_prestaged_transition_inventory() {}
        write(manager.group_ribs.get_mut(&2).unwrap(), changed);
        assert!(matches!(
            manager.take_prestaged_transition_inventory(1, 2, &[]),
            PrestagedInventoryOutcome::Degraded(
                rustbgpd_telemetry::reason_labels::PacedFallbackCause::InventoryRejected
            )
        ));
        assert!(
            manager
                .begin_clean_policy_transition_inventory(1, 2)
                .is_none()
        );
    }
}

/// A denial-only change has no slot to mark dirty. Even with equal totals
/// the seal must reject a different peer, input path, or denied prefix.
#[test]
fn new_permit_rechecks_unlogged_identity_at_seal() {
    let p = prefix(1);
    for (denied, peer, path_id) in [
        (p, OTHER1, 7),
        (p, OTHER2, 7),
        (p, OTHER1, 0),
        (prefix(2), OTHER1, 7),
    ] {
        let mut manager = staging_manager();
        let mut best = route(p, OTHER1);
        best.path_id = 7;
        manager.loc_rib.recompute(p, std::iter::once(&best));
        let write = |group: &mut GroupRibOut, prefix, source_peer, path_id| {
            let key = PolicyFilteredRouteKey {
                prefix,
                source_peer,
                path_id,
                target_peer: GROUP_FILTERED_PLACEHOLDER,
            };
            group.record_policy_filtered(
                &HashSet::from([p, prefix]),
                &[(key, None)],
                1,
                &mut || {},
            );
        };
        let mut old = empty_group();
        write(&mut old, p, OTHER1, 7);
        let mut new = empty_group();
        new.apply_delta(&announce_delta(p, OTHER1, None));
        manager.group_ribs.insert(1, old);
        manager.group_ribs.insert(2, new);
        manager.begin_prestaged_transition_inventory(1, 2);
        while !manager.extend_prestaged_transition_inventory() {}
        write(
            manager.group_ribs.get_mut(&1).unwrap(),
            denied,
            peer,
            path_id,
        );
        let outcome = manager.take_prestaged_transition_inventory(1, 2, &[]);
        if (denied, peer, path_id) == (p, OTHER1, 7) {
            assert!(matches!(outcome, PrestagedInventoryOutcome::Ready(..)));
        } else {
            assert!(matches!(
                outcome,
                PrestagedInventoryOutcome::Degraded(
                    rustbgpd_telemetry::reason_labels::PacedFallbackCause::InventoryRejected
                )
            ));
        }
    }
}

/// An all-denied destination has no advertised slots to revisit. Change
/// just its denial after preparation, leaving both counts intact.
#[test]
fn new_denial_rechecks_old_slot_and_live_input_at_seal() {
    let p = prefix(1);
    for (denied, peer, path_id, winner) in [
        (p, OTHER1, 7, OTHER1),
        (p, OTHER2, 7, OTHER2), // winner agrees, old advertisement does not
        (p, OTHER1, 7, OTHER2), // slot agrees, winner does not
        (p, OTHER1, 0, OTHER1), // only the outbound ID is zero
        (prefix(2), OTHER1, 7, OTHER1),
    ] {
        let mut manager = staging_manager();
        let mut best = route(p, OTHER1);
        best.path_id = 7;
        manager.loc_rib.recompute(p, std::iter::once(&best));
        let write = |group: &mut GroupRibOut, prefix, source_peer, path_id| {
            let key = PolicyFilteredRouteKey {
                prefix,
                source_peer,
                path_id,
                target_peer: GROUP_FILTERED_PLACEHOLDER,
            };
            group.record_policy_filtered(
                &HashSet::from([p, prefix]),
                &[(key, None)],
                1,
                &mut || {},
            );
        };
        let mut old = empty_group();
        old.apply_delta(&announce_delta(p, OTHER1, None));
        let mut new = empty_group();
        write(&mut new, p, OTHER1, 7);
        manager.group_ribs.extend([(1, old), (2, new)]);
        manager.begin_prestaged_transition_inventory(1, 2);
        assert!(manager.extend_prestaged_transition_inventory());
        best.peer = winner;
        manager.loc_rib.recompute(p, std::iter::once(&best));
        write(
            manager.group_ribs.get_mut(&2).unwrap(),
            denied,
            peer,
            path_id,
        );
        let outcome = manager.take_prestaged_transition_inventory(1, 2, &[]);
        if (denied, peer, path_id, winner) == (p, OTHER1, 7, OTHER1) {
            let PrestagedInventoryOutcome::Ready(builder, _) = outcome else {
                panic!("valid withdrawal refused");
            };
            assert_eq!(builder.finish(&mut |_| {}).withdraw.as_slice(), &[(p, 0)]);
        } else {
            assert!(matches!(
                outcome,
                PrestagedInventoryOutcome::Degraded(
                    rustbgpd_telemetry::reason_labels::PacedFallbackCause::InventoryRejected
                )
            ));
            assert!(
                manager
                    .begin_clean_policy_transition_inventory(1, 2)
                    .is_none()
            );
        }
    }
}

/// Comparing both denial sets needs every term: the counts, one identity per
/// prefix on both sides, and a bounded walk of each identity map. Live staging
/// always writes one identity into a fresh map, so write the others directly.
#[test]
fn stable_denial_proof_needs_equal_counts_and_single_bounded_identities() {
    let build = |rows: &[(Prefix, &[PeerId])]| {
        let mut group = empty_group();
        for &(prefix, sources) in rows {
            let keys: Vec<_> = sources
                .iter()
                .map(|&source_peer| {
                    let key = PolicyFilteredRouteKey {
                        prefix,
                        path_id: 0,
                        source_peer,
                        target_peer: GROUP_FILTERED_PLACEHOLDER,
                    };
                    (key, None)
                })
                .collect();
            group.record_policy_filtered(&HashSet::from([prefix]), &keys, 1, &mut || {});
        }
        group
    };
    let admitted = |old, new| {
        let mut manager = staging_manager();
        manager.group_ribs.extend([(1, old), (2, new)]);
        manager
            .begin_clean_policy_transition_inventory(1, 2)
            .is_some()
    };
    let one = || build(&[(prefix(1), &[OTHER1])]);
    let mut roomy = [one(), one()];
    assert!(admitted(one(), one()));
    // Try both directions and both possible first identities of a two-entry map.
    for other in [
        build(&[(prefix(1), &[OTHER1]), (prefix(2), &[OTHER1])]),
        build(&[(prefix(1), &[OTHER1, OTHER2])]),
        build(&[(prefix(1), &[OTHER2, OTHER1])]),
    ] {
        let copy = |group: &GroupRibOut| {
            let mut copy = empty_group();
            for (prefix, paths) in &group.policy_filtered {
                copy.policy_filtered.insert(*prefix, paths.clone());
            }
            copy
        };
        for source in [OTHER1, OTHER2] {
            assert!(!admitted(copy(&other), build(&[(prefix(1), &[source])])));
            assert!(!admitted(build(&[(prefix(1), &[source])]), copy(&other)));
        }
    }
    for group in &mut roomy {
        let mut paths = AddrMap::default();
        paths.reserve(64);
        paths.insert((OTHER1, 0), Denial::default());
        group
            .policy_filtered
            .insert(prefix(1), GroupDenials::Many(paths));
    }
    let [old, new] = roomy;
    assert!(!admitted(old, new));
}

/// Equal denials must not admit a group that the clean path refuses.
#[test]
fn stable_denials_do_not_admit_unsupported_group_state() {
    type Edit<'a> = &'a dyn Fn(&mut GroupRibOut);

    let key = PolicyFilteredRouteKey {
        prefix: prefix(1),
        path_id: 0,
        source_peer: OTHER1,
        target_peer: GROUP_FILTERED_PLACEHOLDER,
    };
    let blocked = route(prefix(2), OTHER1);
    let edits: [(&str, Edit); 4] = [
        ("plain", &|_| {}),
        ("dirty member", &|group| {
            group.dirty_members.insert(MEMBER);
        }),
        ("tombstone", &|group| {
            group.tombstones.insert((prefix(2), 0));
        }),
        ("OTC-blocked route", &|group| {
            let prefixes = HashSet::from([prefix(2)]);
            group.record_otc_blocked(&prefixes, std::slice::from_ref(&blocked), &mut || {});
        }),
    ];
    for (case, edit) in edits {
        for edited in [1, 2] {
            let mut manager = staging_manager();
            for gid in [1, 2] {
                let mut group = empty_group();
                group.record_policy_filtered(
                    &HashSet::from([prefix(1)]),
                    &[(key, None)],
                    1,
                    &mut || {},
                );
                if gid == edited {
                    edit(&mut group);
                }
                manager.group_ribs.insert(gid, group);
            }
            let admitted = manager
                .begin_clean_policy_transition_inventory(1, 2)
                .is_some();
            assert_eq!(admitted, case == "plain", "{case} on side {edited}");
        }
    }
}

/// ADR-0105 exclusion (ADR-0126 Decision 8): a per-client-best
/// group on EITHER side rejects the clean-transition inventory
/// even when every other clean term holds; plain groups with the
/// same tables stay eligible.
#[test]
fn per_client_best_groups_are_excluded_from_clean_transition_inventory() {
    let mut m = staging_manager();
    let build = |per_client_best: bool| {
        let mut group = if per_client_best {
            per_client_best_group(None)
        } else {
            empty_group()
        };
        group.apply_delta(&announce_delta(prefix(1), OTHER1, None));
        group
    };
    m.group_ribs.insert(1, build(false));
    m.group_ribs.insert(2, build(false));
    m.group_ribs.insert(3, build(true));
    m.group_ribs.insert(4, build(true));
    assert!(
        m.begin_clean_policy_transition_inventory(1, 2).is_some(),
        "plain groups stay eligible"
    );
    for (source, destination) in [(3, 4), (3, 2), (1, 4)] {
        assert!(
            m.begin_clean_policy_transition_inventory(source, destination)
                .is_none(),
            "a per-client-best side must reject the fast path ({source} -> {destination})"
        );
    }
}

/// [`route`] plus one standard community — the smallest wire-form
/// difference between a source and a destination staged entry, and,
/// with a control-space value, an RFC 7947 tag for [`RS_ASN`].
fn route_with_comm(p: Prefix, src: PeerId, comm: u32) -> Route {
    let mut route = route(p, src);
    let mut attrs = route.attributes.to_vec();
    attrs.push(PathAttribute::Communities(vec![comm]));
    route.attributes = AttrSet::new(attrs);
    route
}

/// [`announce_delta`] for a caller-built route (which carries its own
/// prefix and source), so the source attrs match the staged entry.
fn announce_route_delta(new: Route) -> GroupDelta {
    let source_attrs = capture_source_attrs(&new);
    GroupDelta {
        local_source: None,
        prefix: new.prefix,
        path_id: 0,
        new: Some((new, None)),
        old_source: None,
        prior_source_attrs: None,
        prior: None,
        policy_label: None,
        source_attrs,
        lane: None,
    }
}

/// A group whose table holds exactly the given staged entries.
fn group_with(deltas: &[GroupDelta]) -> GroupRibOut {
    let mut group = empty_group();
    for delta in deltas {
        group.apply_delta(delta);
    }
    group
}

fn reserved_group(capacity: usize, deltas: &[GroupDelta]) -> GroupRibOut {
    let mut group = GroupRibOut::new(
        None,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        vec![(Afi::Ipv4, Safi::Unicast)],
        vec![],
        false,
        capacity,
    );
    for delta in deltas {
        group.apply_delta(delta);
    }
    group
}

#[test]
fn ordinary_first_adoption_trims_once_and_preserves_member_view() {
    const GID: usize = 301;
    let p1 = prefix(1);
    let p2 = prefix(2);
    let p3 = prefix(3);
    let mut m = staging_manager();
    m.group_ribs.insert(
        GID,
        reserved_group(
            64,
            &[
                announce_delta(p1, OTHER1, None),
                announce_delta(p2, OTHER1, None),
            ],
        ),
    );
    let capacity_before = m.group_ribs[&GID].table.bench_route_capacity();

    m.install_group_member(GID, MEMBER);

    let group = m.group_ribs.get(&GID).unwrap();
    let capacity_after = group.table.bench_route_capacity();
    assert!(capacity_after >= group.table.len());
    assert!(capacity_after <= capacity_before);
    let view = group.member_view_snapshot(MEMBER, None, &HashSet::new());
    assert_eq!(view.len(), 2);
    assert_eq!(view[&(p1, 0)].prefix, p1);
    assert_eq!(view[&(p2, 0)].prefix, p2);

    m.group_ribs
        .get_mut(&GID)
        .unwrap()
        .apply_delta(&announce_delta(p3, OTHER1, None));
    let grown = m.group_ribs[&GID].table.bench_route_capacity();
    assert!(grown > 3);
    m.install_group_member(GID, OTHER2);
    let group = &m.group_ribs[&GID];
    assert_eq!(group.table.bench_route_capacity(), grown);
    assert_eq!(
        group
            .member_view_snapshot(OTHER2, None, &HashSet::new())
            .len(),
        3
    );
}

#[test]
fn clean_prestaged_first_adoption_trims_complete_table_without_wire_drift() {
    const GID: usize = 302;
    let p1 = prefix(4);
    let p2 = prefix(5);
    let mut m = staging_manager();
    m.group_ribs.insert(
        GID,
        reserved_group(
            128,
            &[
                announce_delta(p1, OTHER1, None),
                announce_delta(p2, OTHER2, None),
            ],
        ),
    );
    let capacity_before = m.group_ribs[&GID].table.bench_route_capacity();

    m.install_group_member(GID, MEMBER);

    let group = &m.group_ribs[&GID];
    let capacity_after = group.table.bench_route_capacity();
    assert!(capacity_after >= group.table.len());
    assert!(capacity_after <= capacity_before);
    let view = group.member_view_snapshot(MEMBER, None, &HashSet::new());
    assert_eq!(view.len(), 2);
    assert_eq!(view[&(p1, 0)].peer, OTHER1);
    assert_eq!(view[&(p2, 0)].peer, OTHER2);
}

const CLEAN_SOURCE: usize = 1;
const CLEAN_DESTINATION: usize = 2;

/// Run one inventory chunk over all physical destination slots against the
/// manager's current group tables.
fn extend_inventory(
    m: &RibManager,
    rs_asns: &[u32],
) -> Result<usize, rustbgpd_telemetry::reason_labels::PacedFallbackCause> {
    let slot_limit = m
        .group_ribs
        .get(&CLEAN_DESTINATION)
        .map_or(0, |group| group.table.unicast_slot_count());
    let mut inventory = CleanPolicyTransitionInventoryBuilder::default();
    m.extend_clean_policy_transition_inventory(
        CLEAN_SOURCE,
        CLEAN_DESTINATION,
        0..slot_limit,
        slot_limit,
        rs_asns,
        &mut inventory,
    )
}

fn inventory_manager(source: GroupRibOut, destination: GroupRibOut) -> RibManager {
    let mut m = staging_manager();
    m.group_ribs.insert(CLEAN_SOURCE, source);
    m.group_ribs.insert(CLEAN_DESTINATION, destination);
    m
}

/// Degradation paths of the clean-transition inventory walk, each of
/// which hands the whole cohort back to the authoritative per-peer
/// machinery: a source flip under the snapshot, and an RFC 7947
/// control set that differs between the generations. Both are asserted
/// against the accepting shape so the `Err` is attributable to the tested
/// term and not to the wire-form change that carries it. A control set
/// equal on both sides rides the shared delta under its rule.
#[test]
fn clean_transition_inventory_degrades_on_source_flip_and_control_tag() {
    // Control-space for RS_ASN: administrator 0 (`0:TARGET_ASN`, the
    // "do not announce to TARGET_ASN" form).
    const TAGGED_COMM: u32 = TARGET_ASN;
    // Administrator is neither 0 nor RS_ASN nor the RFC 1997
    // well-known space: a pure wire-form change, no per-target
    // divergence.
    const PLAIN_COMM: u32 = (64513 << 16) | 7;
    let staged = |src, comm: Option<u32>| match comm {
        Some(comm) => group_with(&[announce_route_delta(route_with_comm(prefix(1), src, comm))]),
        None => group_with(&[announce_delta(prefix(1), src, None)]),
    };

    let m = inventory_manager(staged(OTHER1, None), staged(OTHER2, None));
    assert!(
        extend_inventory(&m, &[]).is_err(),
        "a source flip under the snapshot degrades the cohort"
    );

    let m = inventory_manager(staged(OTHER1, None), staged(OTHER1, Some(PLAIN_COMM)));
    assert!(
        extend_inventory(&m, &[RS_ASN]).is_ok(),
        "the same-source wire-form change alone stays on the shared path"
    );

    let m = inventory_manager(staged(OTHER1, None), staged(OTHER1, Some(TAGGED_COMM)));
    assert_eq!(
        extend_inventory(&m, &[RS_ASN]),
        Err(rustbgpd_telemetry::reason_labels::PacedFallbackCause::RsControlChanged),
        "a control set changed between the generations degrades the cohort"
    );
    assert!(
        extend_inventory(&m, &[]).is_ok(),
        "with no rs-control ASN in the cohort the same delta stays shared"
    );

    // The same control set on both sides with a changed attribute rides.
    let tagged = |local_pref| {
        let mut route = route_with_comm(prefix(1), OTHER1, TAGGED_COMM);
        let mut attrs = route.attributes.to_vec();
        attrs.push(PathAttribute::LocalPref(local_pref));
        route.attributes = crate::attr_set::AttrSet::new(attrs);
        group_with(&[announce_route_delta(route)])
    };
    let m = inventory_manager(tagged(100), tagged(200));
    let mut inventory = CleanPolicyTransitionInventoryBuilder::default();
    let slot_limit = m.group_ribs[&CLEAN_DESTINATION].table.unicast_slot_count();
    assert_eq!(
        m.extend_clean_policy_transition_inventory(
            CLEAN_SOURCE,
            CLEAN_DESTINATION,
            0..slot_limit,
            slot_limit,
            &[RS_ASN],
            &mut inventory,
        ),
        Ok(1)
    );
    assert_eq!(
        inventory.rules,
        [1],
        "the tagged row carries its interned rule"
    );
}

#[test]
fn clean_transition_source_flip_emits_one_structured_info_event() {
    use std::collections::BTreeMap;
    use std::sync::{Arc as StdArc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata, Subscriber};

    #[derive(Debug, Default)]
    struct Fields(BTreeMap<String, String>);
    impl Visit for Fields {
        fn record_u64(&mut self, field: &Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    struct Capture(StdArc<Mutex<Vec<(Level, Fields)>>>);
    impl Subscriber for Capture {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            *metadata.level() == Level::INFO
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), fields));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    let key = (prefix(1), 0);
    let manager = inventory_manager(
        group_with(&[announce_delta(key.0, OTHER1, None)]),
        group_with(&[announce_delta(key.0, OTHER2, None)]),
    );
    let captured = StdArc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Capture(StdArc::clone(&captured)), || {
        // Sibling tests may register this process-wide callsite without a
        // subscriber. Warm it inside this scope, then refresh its cached
        // interest before measuring the real degradation.
        assert!(extend_inventory(&manager, &[]).is_err());
        tracing::callsite::rebuild_interest_cache();
        captured.lock().unwrap().clear();
        assert!(extend_inventory(&manager, &[]).is_err());
    });

    let events = captured.lock().unwrap();
    assert_eq!(events.len(), 1, "exactly one degradation event: {events:?}");
    let (level, fields) = &events[0];
    assert_eq!(*level, Level::INFO);
    assert_eq!(
        fields.0,
        BTreeMap::from([
            ("destination".to_string(), CLEAN_DESTINATION.to_string()),
            ("key".to_string(), format!("{:?}", Some(key))),
            (
                "message".to_string(),
                "clean transition inventory degraded".to_string(),
            ),
            ("source".to_string(), CLEAN_SOURCE.to_string()),
            ("term".to_string(), "source flip".to_string()),
        ])
    );
}

/// Table drift on either side between the snapshot and the walk:
/// a key the snapshot recorded is gone, so the inventory can no
/// longer describe the old-to-new wire delta and degrades.
#[test]
fn clean_transition_inventory_degrades_on_table_drift() {
    let staged = || group_with(&[announce_delta(prefix(1), OTHER1, None)]);

    let m = inventory_manager(staged(), group_with(&[]));
    assert!(
        extend_inventory(&m, &[]).is_err(),
        "the destination no longer stages the snapshot key"
    );

    let m = inventory_manager(group_with(&[]), staged());
    assert!(
        extend_inventory(&m, &[]).is_err(),
        "the source no longer stages the snapshot key"
    );

    let m = inventory_manager(staged(), staged());
    assert!(
        extend_inventory(&m, &[]).is_ok(),
        "an undrifted pair completes the chunk"
    );
}

fn snapshot_capture_channel(
    manager: &mut RibManager,
    peer: PeerId,
    gid: Option<usize>,
) -> tokio::sync::mpsc::Receiver<crate::update::OutboundRouteUpdate> {
    let (outbound, receiver) = tokio::sync::mpsc::channel(1);
    manager.outbound_peers.insert(peer, outbound);
    if let Some(gid) = gid {
        manager
            .update_groups
            .members
            .insert(peer, GroupMembership::Grouped(gid));
        manager
            .group_ribs
            .get_mut(&gid)
            .unwrap()
            .members
            .insert(peer);
    }
    receiver
}

#[test]
fn shared_full_capture_preserves_unsynchronized_uc_vpn_old_views() {
    const GID: usize = 2207;
    let mut manager = staging_manager();
    let healthy_charge = manager.pending_group_admitted.bytes();
    let mut group = empty_group();
    group.sendable.push((Afi::Ipv4, Safi::MplsVpn));
    for n in 1..=16 {
        group.apply_delta(&announce_delta(prefix(n), OTHER1, None));
    }
    group.apply_vpn_delta(&vpn_announce_delta(1, OTHER1, None));
    manager.group_ribs.insert(GID, group);
    let peers = [MEMBER, OTHER2, peer_v4(Ipv4Addr::new(10, 9, 0, 4))];
    let _receivers: Vec<_> = peers
        .iter()
        .map(|peer| snapshot_capture_channel(&mut manager, *peer, Some(GID)))
        .collect();
    assert!(manager.capture_group_admitted_keys(peers[0]));
    let pool = manager.group_ribs[&GID].recovery_snapshot;
    assert!(
        pool.is_some(),
        "a VPN-negotiated group shares its full OLD pool"
    );
    let first = manager
        .pending_group_admitted
        .owned_proof(&peers[0])
        .unwrap();
    manager
        .group_ribs
        .get_mut(&GID)
        .unwrap()
        .apply_delta(&withdraw_delta(prefix(1), Some(OTHER1)));
    manager
        .group_ribs
        .get_mut(&GID)
        .unwrap()
        .apply_delta(&announce_delta(prefix(100), OTHER1, None));
    assert!(manager.capture_group_admitted_keys(peers[1]));
    assert_eq!(manager.group_ribs[&GID].recovery_snapshot, pool);
    let second = manager.pending_group_admitted.get(&peers[1]).unwrap();
    assert!(!second.contains(&ExactExportKey::Unicast(prefix(1), 0)));
    assert!(second.contains(&ExactExportKey::Unicast(prefix(100), 0)));
    assert_eq!(second.len(), 17);
    assert_eq!(
        manager
            .pending_group_admitted
            .owned_proof(&peers[0])
            .unwrap(),
        first
    );
    let second = manager
        .pending_group_admitted
        .owned_proof(&peers[1])
        .unwrap();
    manager
        .group_ribs
        .get_mut(&GID)
        .unwrap()
        .apply_vpn_delta(&vpn_withdraw_delta(1, Some(OTHER1)));
    manager
        .group_ribs
        .get_mut(&GID)
        .unwrap()
        .apply_vpn_delta(&vpn_announce_delta(2, OTHER1, None));
    assert!(manager.capture_group_admitted_keys(peers[2]));
    assert_eq!(manager.group_ribs[&GID].recovery_snapshot, pool);
    let third = manager.pending_group_admitted.get(&peers[2]).unwrap();
    assert!(!third.contains(&ExactExportKey::Vpn(vpn_route(1, OTHER1).key())));
    assert!(third.contains(&ExactExportKey::Vpn(vpn_route(2, OTHER1).key())));
    assert!(third.contains(&ExactExportKey::Unicast(prefix(100), 0)));
    assert_eq!(third.len(), 17);
    assert_eq!(
        manager
            .pending_group_admitted
            .owned_proof(&peers[1])
            .unwrap(),
        second
    );
    for peer in peers {
        manager.release_group_admitted_keys(peer);
    }
    assert_eq!(manager.pending_group_admitted.bytes(), healthy_charge);
    manager
        .group_ribs
        .get_mut(&GID)
        .unwrap()
        .apply_delta(&announce_delta(prefix(101), OTHER1, None));
    assert!(manager.capture_group_admitted_keys(peers[0]));
    let recreated = manager.group_ribs[&GID].recovery_snapshot;
    assert!(recreated.is_some() && recreated != pool);
    let recaptured = manager.pending_group_admitted.get(&peers[0]).unwrap();
    assert_eq!(recaptured.len(), 18);
    assert!(!recaptured.contains(&ExactExportKey::Unicast(prefix(1), 0)));
    assert!(recaptured.contains(&ExactExportKey::Unicast(prefix(101), 0)));
    manager.release_group_admitted_keys(peers[0]);
    assert_eq!(manager.pending_group_admitted.bytes(), healthy_charge);
}

#[test]
fn flat_full_capture_reserves_only_the_filtered_actual_view() {
    const GID: usize = 2208;
    const RAW: u32 = 2_000;
    const ACTUAL: usize = 32;
    let actual_limit = u32::try_from(ACTUAL).unwrap();
    let mut manager = staging_manager();
    manager.pending_group_admitted =
        admitted_recovery::AdmittedRecovery::with_test_limits(8 * 1024, 512 * 1024 * 1024);
    let mut group = empty_group();
    for index in 0..RAW {
        let p = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32));
        let source = if index < actual_limit { OTHER1 } else { MEMBER };
        group.apply_delta(&announce_delta(p, source, None));
    }
    manager.group_ribs.insert(GID, group);
    let _receiver = snapshot_capture_channel(&mut manager, MEMBER, Some(GID));
    assert!(
        manager.capture_group_admitted_keys(MEMBER),
        "the 8 KiB peer cap permits 32 actual OLD keys without reserving 2,000 raw keys"
    );
    assert!(manager.group_ribs[&GID].recovery_snapshot.is_none());
    assert_eq!(manager.group_recovery_fallback(MEMBER), None);
    let proof = manager.pending_group_admitted.get(&MEMBER).unwrap();
    assert_eq!(proof.len(), ACTUAL);
    for index in 0..RAW {
        assert_eq!(
            proof.contains(&ExactExportKey::Unicast(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32)),
                0
            )),
            index < actual_limit
        );
    }
}

fn snapshot_capture_fallback_total(manager: &RibManager) -> f64 {
    manager
        .metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_update_group_recovery_fallback_total")
        .unwrap()
        .get_metric()
        .iter()
        .map(|metric| metric.get_counter().get_value())
        .sum()
}

#[test]
fn flat_full_capture_preserves_disjoint_old_views_within_the_peer_cap() {
    const GID: usize = 2210;
    let mut manager = staging_manager();
    manager.pending_group_admitted =
        admitted_recovery::AdmittedRecovery::with_test_limits(8 * 1024, 512 * 1024 * 1024);
    let healthy_charge = manager.pending_group_admitted.bytes();
    let mut group = empty_group();
    group.sendable.push((Afi::Ipv4, Safi::MplsVpn));
    for n in 1..=128 {
        group.apply_delta(&announce_delta(prefix(n), OTHER1, None));
    }
    group.apply_vpn_delta(&vpn_announce_delta(1, OTHER1, None));
    manager.group_ribs.insert(GID, group);
    let _first = snapshot_capture_channel(&mut manager, MEMBER, Some(GID));
    let _second = snapshot_capture_channel(&mut manager, OTHER2, Some(GID));
    assert!(manager.capture_group_admitted_keys(MEMBER));
    let pool = manager.group_ribs[&GID].recovery_snapshot;
    assert!(pool.is_some());
    let first = manager.pending_group_admitted.owned_proof(&MEMBER).unwrap();
    let group = manager.group_ribs.get_mut(&GID).unwrap();
    for n in 1..=128 {
        group.apply_delta(&withdraw_delta(prefix(n), Some(OTHER1)));
        let p = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 101, n, 0), 24));
        group.apply_delta(&announce_delta(p, OTHER1, None));
    }
    group.apply_vpn_delta(&vpn_withdraw_delta(1, Some(OTHER1)));
    group.apply_vpn_delta(&vpn_announce_delta(2, OTHER1, None));
    assert!(
        manager.capture_group_admitted_keys(OTHER2),
        "each exact flat OLD proof must fit 8 KiB independently of a disjoint retained proof"
    );
    assert_eq!(manager.group_ribs[&GID].recovery_snapshot, pool);
    assert_eq!(
        manager.pending_group_admitted.owned_proof(&MEMBER).unwrap(),
        first
    );
    let proof = manager.pending_group_admitted.get(&OTHER2).unwrap();
    assert_eq!(proof.len(), 129);
    for n in 1..=128 {
        assert!(!proof.contains(&ExactExportKey::Unicast(prefix(n), 0)));
        assert!(proof.contains(&ExactExportKey::Unicast(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 101, n, 0), 24)),
            0,
        )));
    }
    assert!(!proof.contains(&ExactExportKey::Vpn(vpn_route(1, OTHER1).key())));
    assert!(proof.contains(&ExactExportKey::Vpn(vpn_route(2, OTHER1).key())));
    assert_eq!(manager.group_recovery_fallback(OTHER2), None);
    assert!(!manager.dirty_peers.contains(&OTHER2));
    assert_eq!(snapshot_capture_fallback_total(&manager), 0.0);
    manager.release_group_admitted_keys(OTHER2);
    assert_eq!(
        manager.pending_group_admitted.owned_proof(&MEMBER).unwrap(),
        first
    );
    manager.release_group_admitted_keys(MEMBER);
    assert_eq!(manager.pending_group_admitted.bytes(), healthy_charge);
}

fn snapshot_empty_admission_falls_back_to_flat(attach_empty: bool) {
    use admitted_recovery::Key;

    const GID: usize = 2212;
    let mut manager = staging_manager();
    manager.pending_group_admitted =
        admitted_recovery::AdmittedRecovery::with_test_limits(8 * 1024, 512 * 1024 * 1024);
    let healthy_charge = manager.pending_group_admitted.bytes();
    let mut group = empty_group();
    group.sendable.push((Afi::Ipv4, Safi::MplsVpn));
    for n in 1..=128 {
        group.apply_delta(&announce_delta(prefix(n), OTHER1, None));
    }
    group.apply_vpn_delta(&vpn_announce_delta(1, OTHER1, None));
    manager.group_ribs.insert(GID, group);
    let _first = snapshot_capture_channel(&mut manager, MEMBER, Some(GID));
    let mut receiver = snapshot_capture_channel(&mut manager, OTHER2, Some(GID));
    manager.pending_group_admitted.insert_empty(MEMBER).unwrap();
    let initial = (1..=128)
        .map(|n| Key::Unicast(prefix(n), 0))
        .chain(std::iter::once(
            Key::try_from(&ExactExportKey::Vpn(vpn_route(1, OTHER1).key())).unwrap(),
        ));
    manager.prepare_empty_group_recovery_admission(MEMBER, initial.clone().map(Some));
    assert!(manager.group_ribs[&GID].recovery_snapshot.is_some());
    manager
        .pending_group_admitted
        .reserve_admitted(MEMBER, initial.clone())
        .unwrap();
    manager
        .pending_group_admitted
        .apply_admitted(MEMBER, initial, std::iter::empty())
        .unwrap();
    let first = manager.pending_group_admitted.owned_proof(&MEMBER).unwrap();
    manager.pending_group_admitted.insert_empty(OTHER2).unwrap();
    if attach_empty {
        let old = (1..=128)
            .map(|n| Key::Unicast(prefix(n), 0))
            .chain(std::iter::once(
                Key::try_from(&ExactExportKey::Vpn(vpn_route(1, OTHER1).key())).unwrap(),
            ));
        manager.prepare_empty_group_recovery_admission(OTHER2, old.map(Some));
        // A previously rejected envelope can leave reserved sparse capacity
        // on a still-empty proof; none of these candidates proves admission.
        manager
            .pending_group_admitted
            .reserve_admitted(OTHER2, (129..=132).map(|n| Key::Unicast(prefix(n), 0)))
            .unwrap();
        assert!(
            manager
                .pending_group_admitted
                .get(&OTHER2)
                .unwrap()
                .is_empty()
        );
    }
    let group = manager.group_ribs.get_mut(&GID).unwrap();
    let mut candidates = Vec::new();
    for n in 1..=128 {
        group.apply_delta(&withdraw_delta(prefix(n), Some(OTHER1)));
        let p = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 101, n, 0), 24));
        group.apply_delta(&announce_delta(p, OTHER1, None));
        candidates.push(route(p, OTHER1));
    }
    group.apply_vpn_delta(&vpn_withdraw_delta(1, Some(OTHER1)));
    group.apply_vpn_delta(&vpn_announce_delta(2, OTHER1, None));
    manager
        .peer_export_encoders
        .insert(OTHER2, super::super::permissive_test_exact_export_encoder());
    let mut batch = OutboundCommitBatch::with_unicast(candidates.into(), vec![None; 128].into());
    std::sync::Arc::make_mut(&mut batch.vpn_announce).push(vpn_route(2, OTHER1));
    batch.withdraw.push((prefix(1), 0));
    batch.vpn_withdraw.push(vpn_route(1, OTHER1).key());
    assert!(
        manager
            .try_send_and_commit_outbound_update(OTHER2, batch)
            .is_ok()
    );
    let update = receiver.try_recv().unwrap();
    assert_eq!(update.announce.len(), 128);
    assert_eq!(update.vpn_announce.len(), 1);
    assert!(update.unicast_withdrawals().next().is_none());
    assert_eq!(update.vpn_withdraw, [] as [VpnRibRouteKey; 0]);
    let proof = manager.pending_group_admitted.get(&OTHER2).expect(
        "empty-proof optional sharing must leave viable flat admission instead of sticky failure",
    );
    assert_eq!(proof.len(), 129);
    for value in update.announce.iter() {
        assert!(proof.contains(&ExactExportKey::Unicast(value.prefix, value.path_id)));
    }
    assert!(proof.contains(&ExactExportKey::Vpn(update.vpn_announce[0].key())));
    assert!(!proof.contains(&ExactExportKey::Unicast(prefix(1), 0)));
    assert!(!proof.contains(&ExactExportKey::Vpn(vpn_route(1, OTHER1).key())));
    assert_eq!(
        manager.pending_group_admitted.owned_proof(&MEMBER).unwrap(),
        first
    );
    assert_eq!(manager.group_recovery_fallback(OTHER2), None);
    assert_eq!(snapshot_capture_fallback_total(&manager), 0.0);
    manager.release_group_admitted_keys(OTHER2);
    manager.release_group_admitted_keys(MEMBER);
    assert_eq!(manager.pending_group_admitted.bytes(), healthy_charge);
}

#[test]
fn snapshot_reuse_fresh_empty_admission_falls_back_to_actual_flat_proof() {
    snapshot_empty_admission_falls_back_to_flat(false);
}

#[test]
fn snapshot_reuse_attached_empty_admission_reclaims_sparse_slack_before_flat_retry() {
    snapshot_empty_admission_falls_back_to_flat(true);
}

#[test]
fn snapshot_reuse_grouped_full_table_flat_capture_reserves_exact_cardinality() {
    const GID: usize = 2211;
    const COUNT: u32 = 1_048_577;
    const RAW: u32 = 2 * COUNT;
    let mut manager = staging_manager();
    let healthy_charge = manager.pending_group_admitted.bytes();
    let mut group = empty_group();
    let mut delta = announce_delta(prefix(1), OTHER1, None);
    for index in 0..RAW {
        let p = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32));
        delta.prefix = p;
        let (route, _) = delta.new.as_mut().unwrap();
        route.prefix = p;
        route.peer = if index < COUNT { OTHER1 } else { MEMBER };
        group.apply_delta(&delta);
    }
    manager.group_ribs.insert(GID, group);
    let _receiver = snapshot_capture_channel(&mut manager, MEMBER, Some(GID));
    assert!(
        manager.capture_group_admitted_keys(MEMBER),
        "flat full OLD capture must reserve all 1,048,577 actual keys, without geometric growth"
    );
    assert!(manager.group_ribs[&GID].recovery_snapshot.is_none());
    let proof = manager.pending_group_admitted.get(&MEMBER).unwrap();
    assert_eq!(proof.len(), COUNT as usize);
    for index in [0, 1_048_575, 1_048_576] {
        assert!(proof.contains(&ExactExportKey::Unicast(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32)),
            0,
        )));
    }
    for index in [COUNT, RAW - 1] {
        assert!(!proof.contains(&ExactExportKey::Unicast(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32)),
            0,
        )));
    }
    assert_eq!(manager.group_recovery_fallback(MEMBER), None);
    assert_eq!(snapshot_capture_fallback_total(&manager), 0.0);
    manager.release_group_admitted_keys(MEMBER);
    assert_eq!(manager.pending_group_admitted.bytes(), healthy_charge);
}

#[test]
fn full_table_vpn_members_share_one_recovery_pool_within_production_caps() {
    use admitted_recovery::Key;

    const GID: usize = 2258;
    const COUNT: u32 = 1_230_000;
    let mut manager = staging_manager();
    let healthy_charge = manager.pending_group_admitted.bytes();
    let mut group = empty_group();
    group.sendable.push((Afi::Ipv4, Safi::MplsVpn));
    let template = vpn_route(0, OTHER1);
    let key = |index: u32| {
        let mut route = template.clone();
        route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(index), 32).unwrap();
        route
    };
    for index in 0..COUNT {
        group.table.insert_vpn(key(index));
    }
    manager.group_ribs.insert(GID, group);
    // Thirteen exact flat 1.23M-key proofs fill the 512 MiB daemon cap; the
    // fourteenth member would fall back to conservative withdrawal.
    let members: Vec<PeerId> = (1..=14)
        .map(|n| peer_v4(Ipv4Addr::new(10, 22, 58, n)))
        .collect();
    let _receivers: Vec<_> = members
        .iter()
        .map(|peer| snapshot_capture_channel(&mut manager, *peer, Some(GID)))
        .collect();
    for peer in &members {
        assert!(
            manager.capture_group_admitted_keys(*peer),
            "full-table VPN members must share one pool instead of exhausting the daemon cap"
        );
        assert_eq!(manager.group_recovery_fallback(*peer), None);
    }
    assert!(manager.group_ribs[&GID].recovery_snapshot.is_some());
    let flat = COUNT as usize * std::mem::size_of::<Key>();
    assert!(
        manager.pending_group_admitted.bytes() < 2 * flat,
        "fourteen members must retain one shared universe, not fourteen flat proofs"
    );
    assert_eq!(snapshot_capture_fallback_total(&manager), 0.0);
    for peer in &members {
        let proof = manager.pending_group_admitted.get(peer).unwrap();
        assert_eq!(proof.len(), COUNT as usize);
        for index in [0, COUNT / 2, COUNT - 1] {
            assert!(proof.contains(&ExactExportKey::Vpn(key(index).key())));
        }
        assert!(!proof.contains(&ExactExportKey::Vpn(key(COUNT).key())));
    }
    for peer in members {
        manager.release_group_admitted_keys(peer);
    }
    assert_eq!(manager.pending_group_admitted.bytes(), healthy_charge);
}

#[test]
fn snapshot_reuse_private_full_table_flat_capture_reserves_exact_cardinality() {
    const COUNT: u32 = 1_048_577;
    let mut manager = staging_manager();
    let healthy_charge = manager.pending_group_admitted.bytes();
    let _receiver = snapshot_capture_channel(&mut manager, MEMBER, None);
    let mut private = AdjRibOut::with_capacity(MEMBER, COUNT as usize);
    let template = route(prefix(1), OTHER1);
    for index in 0..COUNT {
        let mut value = template.clone();
        value.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32));
        private.insert(value);
    }
    manager.adj_ribs_out.insert(MEMBER, private);
    assert!(
        manager.capture_group_admitted_keys(MEMBER),
        "removing caller exact-size reservation must restore the 1,048,576-key refusal"
    );
    let proof = manager.pending_group_admitted.get(&MEMBER).unwrap();
    assert_eq!(proof.len(), COUNT as usize);
    for index in [0, 1_048_575, 1_048_576] {
        assert!(proof.contains(&ExactExportKey::Unicast(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index), 32)),
            0
        )));
    }
    assert_eq!(manager.group_recovery_fallback(MEMBER), None);
    manager.release_group_admitted_keys(MEMBER);
    assert_eq!(manager.pending_group_admitted.bytes(), healthy_charge);
}

/// The full-table VPN resync reserves only the routes the member can
/// receive: its own-sourced entries are never announced back to it.
#[test]
fn vpn_resync_reserve_excludes_own_sourced_routes() {
    let mut group = empty_group();
    for n in 0..20 {
        group.apply_vpn_delta(&vpn_announce_delta(n, MEMBER, None));
    }
    for n in 20..25 {
        group.apply_vpn_delta(&vpn_announce_delta(n, OTHER1, None));
    }
    let mut announce = Vec::new();
    let mut withdraw = Vec::new();
    RibManager::assemble_group_vpn_resync(
        &group,
        MEMBER,
        None,
        false,
        true,
        None,
        None,
        None,
        &mut announce,
        &mut withdraw,
        &mut |_| {},
    );
    assert_eq!(announce.len(), 5);
    assert!(
        announce.capacity() < 20,
        "reserved {} slots for 5 receivable routes",
        announce.capacity()
    );
}

/// Full-table VPN resync assembly at the full-VPN shape (1,000,000
/// `VPNv4` + 230,000 `VPNv6` keys, every key admitted): total time and the
/// longest gap between readiness checkpoints. Run with
/// `cargo test --release -p rustbgpd-rib vpn_resync_assembly_timing -- --ignored --nocapture`.
/// The test binary uses the system allocator; glibc can grow a large `Vec`
/// by remapping pages, where the daemon's jemalloc copies it, so preload
/// jemalloc (`LD_PRELOAD`) to see the daemon's reallocation cost.
#[test]
#[ignore = "timing diagnostic; run in release with --nocapture"]
fn vpn_resync_assembly_timing() {
    use std::time::{Duration, Instant};

    const V4: u32 = 1_000_000;
    const KEYS: u32 = 1_230_000;
    let mut group = empty_group();
    let mut admitted = Vec::with_capacity(KEYS as usize);
    for i in 0..KEYS {
        let prefix = if i < V4 {
            VpnPrefix::v4(Ipv4Addr::from(i << 8), 24)
        } else {
            VpnPrefix::v6(Ipv6Addr::from(u128::from(i) << 64), 64)
        }
        .unwrap();
        let mut route = vpn_route(1, OTHER1);
        route.nlri.prefix = prefix;
        admitted.push(ExactExportKey::Vpn(route.key()));
        group.apply_vpn_delta(&VpnGroupDelta {
            key: route.nlri.key(),
            new: Some(route),
            new_source_attrs: None,
            old: None,
            old_source_attrs: None,
            post_policy_unchanged: false,
            policy_label: None,
        });
    }
    let admitted: super::admitted_recovery::AdmittedKeys = admitted.into_iter().collect();
    for _ in 0..5 {
        let mut announce = Vec::new();
        let mut withdraw = Vec::new();
        let mut last = Instant::now();
        let mut max_gap = Duration::ZERO;
        let started = last;
        RibManager::assemble_group_vpn_resync(
            &group,
            MEMBER,
            None,
            true,
            false,
            None,
            None,
            Some(admitted.view()),
            &mut announce,
            &mut withdraw,
            &mut |_| {
                let now = Instant::now();
                max_gap = max_gap.max(now - last);
                last = now;
            },
        );
        let elapsed = started.elapsed();
        assert_eq!(announce.len(), KEYS as usize);
        assert_eq!(withdraw.len(), 0);
        println!(
            "{KEYS} keys: assembly {:.1} ms, longest checkpoint gap {:.2} ms",
            elapsed.as_secs_f64() * 1e3,
            max_gap.as_secs_f64() * 1e3
        );
    }
}

/// RFC 7947 targets of a route naming thousands of distinct ASNs, each
/// twice: one sorted, deduped set that keeps the union across records and
/// answers present, absent and route-server-ASN lookups.
#[test]
fn rs_targets_record_thousands_of_asns_as_one_sorted_set() {
    // `0:1`..`0:4000` twice, `0:65000` (`0:RS`) and `1:17185`, which is
    // not a control form.
    let communities: Vec<u32> = (1..=4000_u32)
        .rev()
        .chain(1..=4000)
        .chain([65_000, 0x0001_4321])
        .collect();
    let mut targets = RsTargets::default();
    targets.record(&communities, &[]);
    assert_eq!(targets.asns.len(), 4001);
    assert!(targets.asns.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(!targets.all);
    assert!(targets.names((64_999, 17)), "a named member");
    assert!(!targets.names((64_999, 4001)), "an unnamed member");
    assert!(!targets.names((64_999, 17_185)), "a non-control community");
    assert!(targets.names((65_000, 4001)), "named through `0:RS`");
    let large = |data2| LargeCommunity {
        global_admin: 65_000,
        local_data1: 0,
        local_data2: data2,
    };
    targets.record(&[], &[large(4_200_000_001), large(17)]);
    assert_eq!(targets.asns.len(), 4002, "the union, deduped");
    assert!(targets.names((64_999, 4_200_000_001)));
    assert!(targets.names((64_999, 1)) && targets.names((64_999, 4000)));
    assert!(!targets.names((64_999, 4001)));
    targets.record(&[], &[large(0)]);
    assert!(targets.all && targets.names((64_999, 4001)));
}

#[test]
fn initial_replay_snapshots_source_and_label_counts_before_page_diagnostics() {
    let mut manager = staging_manager();
    let mut group = empty_group();
    group.apply_delta(&announce_delta(prefix(1), MEMBER, None));
    group.apply_delta(&announce_delta(prefix(2), OTHER1, None));
    let denied = |n, source, label: &str| {
        (
            PolicyFilteredRouteKey {
                target_peer: GROUP_FILTERED_PLACEHOLDER,
                source_peer: source,
                path_id: 0,
                prefix: prefix(n),
            },
            Some(Arc::from(label)),
        )
    };
    let scope = HashSet::from([prefix(3), prefix(4), prefix(5)]);
    group.record_policy_filtered(
        &scope,
        &[
            denied(3, OTHER1, "a"),
            denied(4, MEMBER, "a"),
            denied(5, OTHER2, "b"),
        ],
        1,
        &mut || {},
    );
    manager.group_ribs.insert(PCB_GID, group);
    manager.start_initial_replay_policy(MEMBER, PCB_GID);
    let tally = manager.export_policy_counters[&MEMBER].snapshot();
    assert_eq!(tally.export_policy_routes_permitted, 1);
    assert_eq!(tally.export_policy_routes_denied, 2);

    // An unseen denial changes source and label; a second is withdrawn.
    let group = manager.group_ribs.get_mut(&PCB_GID).unwrap();
    group.record_policy_filtered(
        &HashSet::from([prefix(3), prefix(5)]),
        &[denied(3, MEMBER, "b")],
        1,
        &mut || {},
    );
    manager.start_initial_replay_policy(OTHER1, PCB_GID);
    assert_eq!(
        manager.export_policy_counters[&OTHER1]
            .snapshot()
            .export_policy_routes_denied,
        2
    );
    let group = &manager.group_ribs[&PCB_GID];
    for ((_, label), (total, sources)) in &group.denial_counts.labels {
        assert!(matches!(label.as_deref(), Some("a" | "b")));
        assert_eq!((*total, sources.get(&MEMBER)), (1, Some(&1)));
    }
}

#[test]
fn first_group_retirement_pages_policy_denials_and_source_attributes() {
    use crate::manager::slice_timing::take_first_group_retirement_work;

    const CONTROL: u32 = 65_001 << 16 | 7;
    let mut group = plain_group_with_chain(Some(strip_communities_chain(vec![CONTROL])));
    group.prepare_policy_first_group();
    let permit = prefix(1);
    let source = cand_with_comm(permit, OTHER1, 300, CONTROL);
    let source_attrs = Arc::downgrade(&source.attributes);
    let mut delta = announce_delta(permit, OTHER1, None);
    delta.source_attrs = capture_source_attrs(&source);
    delta.policy_label = group.permit_policy_label.clone();
    group.apply_delta(&delta);
    drop((source, delta));
    assert_eq!(source_attrs.strong_count(), 1);

    let label: PolicyLabel = Arc::from("deny");
    let retained_label = Arc::downgrade(&label);
    for p in (2..=7).map(prefix) {
        let key = PolicyFilteredRouteKey {
            target_peer: GROUP_FILTERED_PLACEHOLDER,
            source_peer: OTHER2,
            prefix: p,
            path_id: 0,
        };
        group.record_policy_filtered(
            &HashSet::from([p]),
            &[(key, Some(label.clone()))],
            1,
            &mut || {},
        );
    }
    drop(label);
    take_first_group_retirement_work();
    assert!(!group.retire_first_group_page(0));
    assert_eq!(take_first_group_retirement_work(), [0, 0, 0]);
    assert_eq!(retained_label.strong_count(), 7);
    assert!(!group.retire_first_group_page(1));
    assert_eq!(take_first_group_retirement_work(), [1, 0, 0]);
    assert_eq!(source_attrs.strong_count(), 0);
    assert_eq!(retained_label.strong_count(), 7);
    assert!(!group.retire_first_group_page(4));
    assert_eq!(take_first_group_retirement_work(), [0, 4, 0]);
    assert_eq!(retained_label.strong_count(), 3);
    assert!(group.retire_first_group_page(2));
    assert_eq!(take_first_group_retirement_work(), [0, 2, 0]);
    assert_eq!(retained_label.strong_count(), 0);
}

#[test]
fn pcb_retirement_keeps_the_inline_denial_until_its_path_is_charged() {
    let mut group = per_client_best_group(None);
    let label: PolicyLabel = Arc::from("denied");
    let live = Arc::downgrade(&label);
    let mut paths = GroupDenials::default();
    let denial = Denial {
        label: Some(label),
        number: 1,
    };
    paths.insert((OTHER1, 0), denial);
    group.set_release_denials(prefix(1), paths, Some(1));
    let mut owner = OptionalGroupRetirement::new(group);

    // The last unit went to the prefix bucket, not to its path.
    for _ in 0..64 {
        if owner.visible_entries() == 0 {
            break;
        }
        assert!(!owner.retire_page(&mut 1));
    }
    assert_eq!(owner.visible_entries(), 0);
    assert_eq!(live.strong_count(), 1);
    let mut budget = 1;
    owner.retire_page(&mut budget);
    assert_eq!(budget, 0);
    assert_eq!(live.strong_count(), 0);
}

#[test]
fn optional_group_retirement_charges_sparse_rows_without_advertised_ones() {
    fn last_bucket<V>(map: &ShardedMap<Prefix, V>) -> (usize, Prefix) {
        let [shard] = map.shards() else {
            panic!("unsplit test table")
        };
        (0..shard.num_buckets())
            .rev()
            .find_map(|index| shard.get_bucket(index).map(|(key, _)| (index, *key)))
            .unwrap()
    }

    let mut group = empty_group();
    group.local_role = Some(BgpRole::Customer);
    group.prepare_optional_retirement();
    let policy: HashSet<_> = (0..4096).map(growth_prefix).collect();
    let otc: HashSet<_> = (4096..8192).map(growth_prefix).collect();
    let label: PolicyLabel = Arc::from("denying policy");
    let live_label = Arc::downgrade(&label);
    let denial = |prefix, path_id| {
        (
            PolicyFilteredRouteKey {
                target_peer: GROUP_FILTERED_PLACEHOLDER,
                source_peer: OTHER1,
                prefix,
                path_id,
            },
            Some(Arc::clone(&label)),
        )
    };
    let denied: Vec<_> = policy.iter().map(|&prefix| denial(prefix, 0)).collect();
    group.record_policy_filtered(&policy, &denied, 1, &mut || {});
    drop(denied);
    let blocked: Vec<_> = otc
        .iter()
        .map(|&p| with_otc_attr(route(p, OTHER2)))
        .collect();
    group.record_otc_blocked(&otc, &blocked, &mut || {});
    drop(blocked);

    let retained_policy = growth_prefix(1);
    // Replacing the winner's input path never accumulates per-prefix denials.
    for path_id in 1..16 {
        group.record_policy_filtered(
            &HashSet::from([retained_policy]),
            &[denial(retained_policy, path_id)],
            1,
            &mut || {},
        );
        assert_eq!(
            group.policy_filtered.get(&retained_policy).unwrap().len(),
            1
        );
    }
    drop(label);
    let OtcBlocked::Optional(blocked) = &group.otc_blocked else {
        panic!("blocking optional group")
    };
    let (last_otc, retained_otc) = last_bucket(blocked);
    let live_attrs = Arc::downgrade(&blocked.get(&retained_otc).unwrap().attributes);
    let mut removed = policy;
    removed.remove(&retained_policy);
    group.record_policy_filtered(&removed, &[], 1, &mut || {});
    let mut removed = otc;
    removed.remove(&retained_otc);
    group.record_otc_blocked(&removed, &[], &mut || {});
    assert_eq!(group.table.len(), 0);
    assert!(group.source_counts.is_empty());
    assert!(last_otc > 3 * 1024);

    let mut retired = OptionalGroupRetirement::new(group);
    // The denied paths are ordered: only the one that is left counts.
    let total_buckets = 1 + last_otc + 1;
    let mut charged = 0;
    while charged < total_buckets {
        // The other parts of the same cleanup can consume part of a page.
        let mut budget = 714;
        let done = retired.retire_page(&mut budget);
        charged += 714 - budget;
        assert_eq!(done, charged == total_buckets);
        assert_eq!(live_label.strong_count(), 0);
        assert_eq!(live_attrs.strong_count(), usize::from(!done));
        assert!(done || budget == 0);
    }
}

#[test]
fn adopted_optional_group_keeps_otc_diagnostics_current_for_updates_and_withdrawals() {
    let mut m = staging_manager();
    let (p1, p2) = (prefix(1), prefix(2));
    let mut group = empty_group();
    group.local_role = Some(BgpRole::Customer);
    group.prepare_optional_retirement();
    m.group_ribs.insert(PCB_GID, group);
    let inbound = |prefix, peer, pref, path_id| {
        let mut route = cand(prefix, peer, pref);
        route.path_id = path_id;
        route
    };
    seed(&mut m, with_otc_attr(inbound(p1, OTHER1, 200, 41)));
    seed(&mut m, with_otc_attr(inbound(p1, OTHER2, 100, 42)));
    seed(&mut m, inbound(p2, OTHER2, 200, 77));
    let scope = HashSet::from([p1, p2]);
    let _ = m.recompute_best(&scope);
    let _ = stage_pcb(&mut m, &[p1, p2]);
    m.update_groups
        .members
        .insert(MEMBER, GroupMembership::Grouped(PCB_GID));
    m.install_group_member(PCB_GID, MEMBER);

    let check = |m: &RibManager, blocked: Option<(Prefix, PeerId, u32)>, advertised| {
        let group = &m.group_ribs[&PCB_GID];
        let denied: Vec<_> = group
            .otc_blocked_for_member(MEMBER, None)
            .iter()
            .map(|r| (r.prefix, r.peer, r.path_id))
            .collect();
        if let Some((prefix, peer, received_path)) = blocked {
            let best = m.loc_rib.get(&prefix).unwrap();
            assert_eq!((best.peer, best.path_id), (peer, received_path));
        }
        assert_eq!(
            denied,
            blocked
                .map(|(p, peer, _)| (p, peer, 0))
                .into_iter()
                .collect::<Vec<_>>()
        );
        assert_eq!(
            group.residue_prefixes().collect::<Vec<_>>(),
            blocked.map(|(p, _, _)| p).into_iter().collect::<Vec<_>>()
        );
        assert_eq!(
            m.grouped_advertised_routes_iter(MEMBER)
                .unwrap()
                .map(|r| r.prefix)
                .collect::<Vec<_>>(),
            vec![advertised]
        );
        assert_eq!(m.grouped_advertised_count(MEMBER), Some(1));
    };
    check(&m, Some((p1, OTHER1, 41)), p2);
    assert!(m.ribs.get_mut(&OTHER1).unwrap().withdraw(&p1, 41));
    let _ = m.recompute_best(&HashSet::from([p1]));
    let _ = stage_pcb(&mut m, &[p1]);
    check(&m, Some((p1, OTHER2, 42)), p2);
    seed(&mut m, inbound(p1, OTHER2, 300, 42));
    seed(&mut m, with_otc_attr(inbound(p2, OTHER2, 300, 77)));
    let _ = m.recompute_best(&scope);
    let _ = stage_pcb(&mut m, &[p1, p2]);
    check(&m, Some((p2, OTHER2, 77)), p1);
    assert!(m.ribs.get_mut(&OTHER2).unwrap().withdraw(&p2, 77));
    let _ = m.recompute_best(&HashSet::from([p2]));
    let _ = stage_pcb(&mut m, &[p2]);
    check(&m, None, p1);
}

#[test]
fn optional_group_retirement_releases_source_attributes_with_each_live_slot() {
    let mut group = plain_group_with_chain(Some(strip_communities_chain(vec![7])));
    group.prepare_optional_retirement();
    let mut sources = Vec::new();
    for i in 1..=4 {
        let mut delta = announce_delta(prefix(i), OTHER1, None);
        let input = AttrSet::new(vec![PathAttribute::Communities(vec![7])]);
        sources.push(Arc::downgrade(&input));
        delta.source_attrs = Some(input);
        delta.policy_label.clone_from(&group.permit_policy_label);
        delta.new.as_mut().unwrap().1 = Some(NextHopAction::Self_);
        group.apply_delta(&delta);
    }
    group.apply_delta(&withdraw_delta(prefix(4), Some(OTHER1)));
    assert_eq!(sources[3].strong_count(), 0);
    let mut retired = OptionalGroupRetirement::new(group);
    for (i, left) in [3, 2, 1, 0].into_iter().enumerate() {
        let mut remaining = 1;
        let done = retired.retire_page(&mut remaining);
        assert_eq!(remaining, 0);
        assert_eq!(done, i == 3);
        assert!(
            retired.export_policy().is_some(),
            "a pending join can still check the profile"
        );
        assert_eq!(
            sources
                .iter()
                .filter(|weak| weak.strong_count() != 0)
                .count(),
            left
        );
    }
}

fn vpn_group_for_test(export_chain: Option<PolicyChain>, rtc: bool) -> GroupRibOut {
    let mut sendable = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)];
    if rtc {
        sendable.push((Afi::Ipv4, Safi::RtConstrain));
    }
    GroupRibOut::new(
        export_chain,
        false,
        crate::Rfc1997Export::RelayNoExport,
        true,
        None,
        sendable,
        vec![],
        false,
        0,
    )
}

fn rt_remove_policy_chain(rt_val: u64) -> PolicyChain {
    PolicyChain::new(vec![rustbgpd_policy::Policy {
        entries: vec![rustbgpd_policy::PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: rustbgpd_policy::RouteModifications {
                extended_communities_remove: vec![rustbgpd_wire::ExtendedCommunity::new(rt_val)],
                ..rustbgpd_policy::RouteModifications::default()
            },
        }],
        default_action: PolicyAction::Permit,
    }])
}

#[test]
fn vpn_source_attrs_non_rtc_group_stays_passthrough() {
    let mut non_rtc = vpn_group_for_test(Some(rt_remove_policy_chain(rt(1))), false);
    assert!(non_rtc.vpn_rt_passthrough);
    let stripped = vpn_route_with_rts(9, OTHER1, &[]);
    let src = AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
        rustbgpd_wire::ExtendedCommunity::new(rt(1)),
    ])]);
    non_rtc.apply_vpn_delta(&VpnGroupDelta {
        key: stripped.nlri.key(),
        new: Some(stripped),
        new_source_attrs: Some(src),
        old: None,
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: non_rtc.permit_policy_label.clone(),
    });
    assert!(
        non_rtc.vpn_source_attrs.is_empty(),
        "non-RTC groups must never populate vpn_source_attrs"
    );
}

#[test]
fn vpn_source_attrs_is_sparse_passthrough_zero_and_retires_cleanly() {
    let passthrough = vpn_group_for_test(None, true);
    assert!(passthrough.vpn_rt_passthrough);
    assert!(passthrough.vpn_source_attrs.is_empty());

    let mut group = vpn_group_for_test(Some(rt_remove_policy_chain(rt(1))), true);
    assert!(!group.vpn_rt_passthrough);
    assert!(group.vpn_source_attrs.is_empty());

    let apply_announce = |group: &mut GroupRibOut, route: &VpnRibRoute, src: Arc<AttrSet>| {
        group.apply_vpn_delta(&VpnGroupDelta {
            key: route.nlri.key(),
            new: Some(route.clone()),
            new_source_attrs: Some(src),
            old: None,
            old_source_attrs: None,
            post_policy_unchanged: false,
            policy_label: group.permit_policy_label.clone(),
        });
    };

    // Row 1: staged ECs match source ECs -> stored sparsely (absent from vpn_source_attrs).
    let same = vpn_route_with_rts(1, OTHER1, &[rt(2)]);
    apply_announce(&mut group, &same, Arc::clone(&same.attributes));
    assert!(
        group.vpn_source_attrs.is_empty(),
        "unchanged extended communities must not allocate a vpn_source_attrs row"
    );
    assert_eq!(
        group.vpn_rt_ecs(&same),
        &[rustbgpd_wire::ExtendedCommunity::new(rt(2))]
    );

    // Row 2 & 3: policy stripped rt(1) -> stored sparsely sharing the Arc<AttrSet>.
    let stripped_2 = vpn_route_with_rts(2, OTHER1, &[]);
    let src_2 = AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
        rustbgpd_wire::ExtendedCommunity::new(rt(1)),
    ])]);
    let weak_2 = Arc::downgrade(&src_2);
    apply_announce(&mut group, &stripped_2, Arc::clone(&src_2));
    assert_eq!(group.vpn_source_attrs.len(), 1);
    assert!(Arc::ptr_eq(
        group.vpn_source_attrs.get(&stripped_2.nlri.key()).unwrap(),
        &src_2
    ));
    assert_eq!(
        group.vpn_rt_ecs(&stripped_2),
        &[rustbgpd_wire::ExtendedCommunity::new(rt(1))]
    );
    drop(src_2);
    assert_eq!(weak_2.strong_count(), 1);

    let stripped_3 = vpn_route_with_rts(3, OTHER1, &[]);
    let src_3 = AttrSet::new(vec![PathAttribute::ExtendedCommunities(vec![
        rustbgpd_wire::ExtendedCommunity::new(rt(1)),
    ])]);
    let weak_3 = Arc::downgrade(&src_3);
    apply_announce(&mut group, &stripped_3, src_3);
    assert_eq!(group.vpn_source_attrs.len(), 2);

    // Withdrawing row 2 drops its source Arc immediately.
    group.apply_vpn_delta(&VpnGroupDelta {
        key: stripped_2.nlri.key(),
        new: None,
        new_source_attrs: None,
        old: Some(stripped_2),
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: None,
    });
    assert_eq!(weak_2.strong_count(), 0);
    assert_eq!(group.vpn_source_attrs.len(), 1);

    // Paced retirement checkpoints and releases remaining vpn_source_attrs.
    let mut checkpoints = 0usize;
    group.retire_with(&mut || checkpoints += 1);
    assert!(checkpoints > 0);
    assert_eq!(weak_3.strong_count(), 0);
    assert!(group.vpn_source_attrs.is_empty());
}

#[test]
fn group_staging_looks_up_prior_row_once_per_staged_prefix_across_groups() {
    use rustbgpd_policy::{Policy, PolicyStatement, RouteModifications};

    let self_nh_chain = PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            action: PolicyAction::Permit,
            match_next_hop: None,
            modifications: RouteModifications {
                set_next_hop: Some(NextHopAction::Self_),
                ..RouteModifications::default()
            },
            ..deny_next_hop_statement(OTHER1.addr())
        }],
        default_action: PolicyAction::Permit,
    }]);

    let work_counts = || {
        let work = super::super::slice_timing::group_work();
        (
            work.get("adj_rib_out_prefix_lookup").copied().unwrap_or(0),
            work.get("group_staged_key").copied().unwrap_or(0),
        )
    };

    for group_count in [8usize, 32] {
        let mut manager = staging_manager();
        for gid in 0..group_count {
            let group = match gid % 3 {
                0 => plain_group_with_chain(None),
                1 => plain_group_with_chain(Some(self_nh_chain.share())),
                _ => per_client_best_group(None),
            };
            manager.group_ribs.insert(gid + 1, group);
        }

        let prefixes: Vec<Prefix> = (1u8..=4).map(prefix).collect();
        let scope: HashSet<Prefix> = prefixes.iter().copied().collect();

        let assert_exact_counts = |m: &RibManager, expected: Option<PeerId>, phase: &str| {
            for gid in 1..=group_count {
                let g = &m.group_ribs[&gid];
                let want = expected.map_or([0, 0, 0, 0], |_| [prefixes.len(), 0, 0, 0]);
                assert_eq!(g.family_totals, want, "k={group_count} gid={gid} {phase}");
                if let Some(peer) = expected {
                    assert_eq!(g.source_counts.get(&peer), Some(&want));
                    assert_eq!(g.source_counts.len(), 1);
                } else {
                    assert!(g.source_counts.is_empty());
                }
            }
        };

        let stage_and_assert_one_lookup = |m: &mut RibManager,
                                           expected_old: Option<PeerId>,
                                           phase: &str| {
            let changed = m.recompute_best(&scope);
            let mut memo = super::super::distribution::ExportMemo::default();
            let (before_lookups, before_staged) = work_counts();
            let (outputs, _) = m.stage_update_groups(&changed, &scope, &mut memo, None);
            let (after_lookups, after_staged) = work_counts();
            let (lookups, staged) = (after_lookups - before_lookups, after_staged - before_staged);
            assert_eq!(
                staged,
                group_count * prefixes.len(),
                "k={group_count} {phase}"
            );
            assert_eq!(
                lookups, staged,
                "k={group_count} {phase}: got {lookups}/{staged}"
            );
            for gid in 1..=group_count {
                let deltas = &outputs[&gid].deltas;
                assert_eq!(deltas.len(), prefixes.len());
                assert!(
                    deltas.iter().all(|d| d.old_source == expected_old),
                    "k={group_count} gid={gid} {phase}: old_source must reflect prior row"
                );
            }
        };

        // 1. Fresh announce (absent -> OTHER1)
        for &p in &prefixes {
            seed(&mut manager, cand(p, OTHER1, 200));
        }
        stage_and_assert_one_lookup(&mut manager, None, "announce");
        assert_exact_counts(&manager, Some(OTHER1), "announce");

        // 2. Same-source replacement (OTHER1 LP 200 -> OTHER1 LP 250)
        for &p in &prefixes {
            seed(&mut manager, cand(p, OTHER1, 250));
        }
        stage_and_assert_one_lookup(&mut manager, Some(OTHER1), "same-source-replace");
        assert_exact_counts(&manager, Some(OTHER1), "same-source-replace");

        // 3. Source flip (OTHER1 -> OTHER2)
        for &p in &prefixes {
            seed(&mut manager, cand(p, OTHER2, 300));
        }
        stage_and_assert_one_lookup(&mut manager, Some(OTHER1), "source-flip");
        assert_exact_counts(&manager, Some(OTHER2), "source-flip");

        // 4. Withdrawal (OTHER2 -> absent)
        for &p in &prefixes {
            unseed(&mut manager, OTHER1, p);
            unseed(&mut manager, OTHER2, p);
        }
        stage_and_assert_one_lookup(&mut manager, Some(OTHER2), "withdraw");
        assert_exact_counts(&manager, None, "withdraw");
    }
}

#[test]
fn group_staging_single_lookup_clears_nonzero_path_id_residue() {
    for per_client_best in [false, true] {
        let mut manager = staging_manager();
        let mut group = if per_client_best {
            per_client_best_group(None)
        } else {
            plain_group_with_chain(None)
        };
        let p = prefix(9);

        // Seed path_id = 0 (OTHER1) plus a non-zero Add-Path residue path_id = 7 (OTHER2).
        group.apply_delta(&announce_delta(p, OTHER1, None));
        let mut residue_route = route(p, OTHER2);
        residue_route.path_id = 7;
        let mut residue_delta = announce_delta(p, OTHER2, None);
        residue_delta.path_id = 7;
        residue_delta.new = Some((residue_route, None));
        group.apply_delta(&residue_delta);
        assert_eq!(group.family_totals, [2, 0, 0, 0]);
        assert_eq!(group.source_counts.get(&OTHER1), Some(&[1, 0, 0, 0]));
        assert_eq!(group.source_counts.get(&OTHER2), Some(&[1, 0, 0, 0]));

        let gid = 1;
        manager.group_ribs.insert(gid, group);

        // Stage a replacement winner from OTHER3: replaces path_id = 0 and withdraws path_id = 7.
        seed(&mut manager, cand(p, OTHER3, 300));
        let scope = HashSet::from([p]);
        let changed = manager.recompute_best(&scope);
        let mut memo = super::super::distribution::ExportMemo::default();
        let (staged, _) = manager.stage_update_groups(&changed, &scope, &mut memo, None);
        let out = &staged[&gid];
        assert!(
            out.deltas.iter().any(|d| d.prefix == p
                && d.path_id == 0
                && d.old_source == Some(OTHER1)
                && d.new.as_ref().is_some_and(|(r, _)| r.peer == OTHER3)),
            "per_client_best={per_client_best}: path_id 0 replaced with OTHER3 carrying prior OTHER1"
        );
        assert!(
            out.deltas.iter().any(|d| d.prefix == p
                && d.path_id == 7
                && d.old_source == Some(OTHER2)
                && d.new.is_none()),
            "per_client_best={per_client_best}: non-zero path_id 7 residue withdrawn with its own OTHER2 source"
        );
        // Member-level delivery: OTHER1 received path_id 7 (sourced from OTHER2)
        // and must receive its withdrawal; OTHER2 was its source and skips it.
        for (member, expects_residue_withdraw) in [(OTHER1, true), (MEMBER, true), (OTHER2, false)]
        {
            let mut announce = Vec::new();
            let mut withdraw = Vec::new();
            let mut nh_flags = Vec::new();
            emit_group_deltas_for_member(
                &out.deltas,
                member,
                None,
                &mut announce,
                &mut withdraw,
                &mut nh_flags,
            );
            assert_eq!(
                withdraw.contains(&(p, 7)),
                expects_residue_withdraw,
                "per_client_best={per_client_best} member={member}: path_id 7 residue withdraw delivery"
            );
        }
        let g = &manager.group_ribs[&gid];
        assert_eq!(g.table.path_ids_for_prefix(&p).as_slice(), &[0]);
        assert_eq!(g.family_totals, [1, 0, 0, 0]);
        assert_eq!(g.source_counts.get(&OTHER3), Some(&[1, 0, 0, 0]));
        assert!(!g.source_counts.contains_key(&OTHER1));
        assert!(!g.source_counts.contains_key(&OTHER2));

        // Withdraw all candidates: path_id = 0 removed and counts drop to zero.
        unseed(&mut manager, OTHER3, p);
        let changed = manager.recompute_best(&scope);
        let mut memo = super::super::distribution::ExportMemo::default();
        let (withdraw_out, _) = manager.stage_update_groups(&changed, &scope, &mut memo, None);
        assert!(
            withdraw_out[&gid].deltas.iter().any(|d| d.prefix == p
                && d.path_id == 0
                && d.old_source == Some(OTHER3)
                && d.new.is_none()),
            "per_client_best={per_client_best}: path_id 0 withdrawal carries prior OTHER3"
        );
        let g = &manager.group_ribs[&gid];
        assert!(g.table.path_ids_for_prefix(&p).is_empty());
        assert_eq!(g.family_totals, [0, 0, 0, 0]);
        assert!(g.source_counts.is_empty());
    }
}

/// The original linear membership match, kept only as the randomized oracle
/// for the indexed lookup. No production path calls this.
fn rtc_membership_linear_reference(
    has_default: bool,
    entries: &[rustbgpd_wire::RtcNlri],
    rts: &[ExtendedCommunity],
) -> bool {
    if has_default {
        return true;
    }
    rts.iter().any(|&rt| {
        entries.iter().any(|nlri| {
            nlri.matches(rt)
                || (rt.as_es_import_rt().is_some()
                    && nlri.prefix_len <= 96
                    && (rt.as_u64() ^ nlri.route_target_bits)
                        .checked_shr(96 - u32::from(nlri.prefix_len))
                        .unwrap_or(0)
                        == 0)
        })
    })
}

#[test]
fn rtc_membership_lookup_work_is_constant_and_default_and_short_entries_stay_safe() {
    let query = ExtendedCommunity::new(rt(100));
    let exact_membership = |range: std::ops::Range<u64>| {
        RtcMembership::from_entries(
            false,
            range
                .map(|value| rustbgpd_wire::RtcNlri::new(0, rt(value), 96).unwrap())
                .collect(),
        )
    };
    let one = exact_membership(1..2);
    let thousand = exact_membership(200..1200);
    let work_for = |membership: &RtcMembership, queries: &[ExtendedCommunity]| {
        let mut lookups = 0usize;
        crate::manager::reset_rtc_membership_entries_inspected();
        let hit = membership.matches_any_with_checkpoint(queries, &mut || lookups += 1);
        (
            hit,
            lookups,
            crate::manager::rtc_membership_entries_inspected(),
        )
    };
    let work = |membership: &RtcMembership| work_for(membership, &[query]);
    let one_work = work(&one);
    let thousand_work = work(&thousand);
    assert_eq!(one_work, (false, 1, 1));
    assert_eq!((thousand_work.0, thousand_work.1), (false, 1));
    assert!(
        (1..=12).contains(&thousand_work.2),
        "an exact lookup must not visit every entry: {thousand_work:?}"
    );
    assert!(
        thousand.shares_storage(&thousand.clone()),
        "a membership clone must share the indexed lookup tables"
    );

    // Each target that is looked up answers readiness.
    let misses = [100, 101, 102].map(|value| ExtendedCommunity::new(rt(value)));
    assert_eq!(work_for(&one, &misses), (false, 3, 3));

    // Each short prefix is compared, and answers readiness.
    let short = |value: u64| rustbgpd_wire::RtcNlri::new(0, rt(value * 2), 95).unwrap();
    let short = RtcMembership::from_entries(false, (200..1200).map(short).collect());
    assert_eq!(work(&short), (false, 1001, 1000));

    // Short-prefix entries and the default NLRI keep their older covering
    // rule; a /32 matches every Route Target and the ES-Import RT.
    let short_32 =
        RtcMembership::from_entries(false, vec![rustbgpd_wire::RtcNlri::new(0, 0, 32).unwrap()]);
    let es_import = ExtendedCommunity::es_import_rt([2, 0, 0, 0, 0, 1]);
    assert!(short_32_matches(&short_32, &[query]));
    assert!(short_32_matches(&short_32, &[es_import]));
}

fn short_32_matches(membership: &RtcMembership, rts: &[ExtendedCommunity]) -> bool {
    let mut lookups = 0usize;
    membership.matches_any_with_checkpoint(rts, &mut || lookups += 1)
}

#[test]
fn rtc_membership_index_matches_linear_reference_randomized() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let lengths = [0u8, 32, 33, 48, 64, 80, 96];
    for _ in 0..2000 {
        let entry_count = (next() % 48) as usize;
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let origin_as = (next() & 0xffff_ffff) as u32;
            let value = next();
            let entry = if next() % 8 == 0 {
                rustbgpd_wire::RtcNlri {
                    origin_as,
                    route_target_bits: value,
                    prefix_len: if next() % 2 == 0 { 97 } else { 31 },
                }
            } else {
                let len = lengths[usize::try_from(next()).unwrap() % lengths.len()];
                rustbgpd_wire::RtcNlri::new(origin_as, value, len).unwrap()
            };
            entries.push(entry);
        }
        let has_default = next() % 8 == 0;
        let membership = RtcMembership::from_entries(has_default, entries.clone());
        let rt_count = (next() % 4) as usize;
        let mut rts = Vec::with_capacity(rt_count);
        for _ in 0..rt_count {
            let rt = match next() % 6 {
                0 => ExtendedCommunity::new(0x0002_fde8_0000_0000 | (next() & 0xffff)),
                1 => ExtendedCommunity::new(0x0002_0000_0000_0000 | (next() & 0xffff_ffff)),
                2 => {
                    let bytes = next().to_be_bytes();
                    ExtendedCommunity::es_import_rt([
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
                    ])
                }
                3 => {
                    ExtendedCommunity::mac_mobility(next() & 1 == 0, (next() & 0xffff_ffff) as u32)
                }
                4 => ExtendedCommunity::new(next()),
                _ => ExtendedCommunity::new(0x0003_0000_0000_0000 | (next() & 0xffff_ffff)),
            };
            rts.push(rt);
        }
        let expected = rtc_membership_linear_reference(has_default, &entries, &rts);
        assert_eq!(
            membership.matches_any(&rts),
            expected,
            "entries={entries:?} rts={rts:?}"
        );
    }
}

#[test]
fn rtc_membership_index_matches_linear_reference_for_matching_route_targets() {
    let mut seed = 0x1234_5678_9abc_def0_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..2000 {
        let rt = if next() % 2 == 0 {
            let bytes = next().to_be_bytes();
            let more = next().to_be_bytes();
            ExtendedCommunity::es_import_rt([
                bytes[0], bytes[1], bytes[2], bytes[3], more[0], more[1],
            ])
        } else {
            ExtendedCommunity::new(0x0002_fde8_0000_0000 | (next() & 0xffff_ffff))
        };
        let entry =
            rustbgpd_wire::RtcNlri::new((next() & 0xffff_ffff) as u32, rt.as_u64(), 96).unwrap();
        let mut entries = vec![entry];
        for _ in 0..40 {
            entries.push(
                rustbgpd_wire::RtcNlri::new(0, 0x0002_0000_0000_0000 | (next() & 0xffff_ffff), 96)
                    .unwrap(),
            );
        }
        let membership = RtcMembership::from_entries(false, entries.clone());
        let other = ExtendedCommunity::new(0x0002_0000_0000_0000 | (next() & 0xffff_ffff));
        let rts = if next() % 2 == 0 {
            vec![other, rt]
        } else {
            vec![rt]
        };
        let expected = rtc_membership_linear_reference(false, &entries, &rts);
        assert_eq!(membership.matches_any(&rts), expected, "rts={rts:?}");
        assert!(
            expected,
            "the correlated Route Target must match its /96 entry"
        );
    }
}

#[test]
fn l3vpn_rt_filter_looks_at_the_same_number_of_entries_for_1_and_1000() {
    let make_membership = |count: usize| {
        let mut rts: Vec<u64> = (0..count - 1).map(|n| rt(n as u64)).collect();
        rts.push(rt(0xffff));
        membership(&rts)
    };
    let route = vpn_route_with_rts(1, OTHER1, &[rt(0xffff)]);
    let delta = VpnGroupDelta {
        key: route.key().nlri_key,
        new: Some(route.clone()),
        new_source_attrs: None,
        old: Some(route),
        old_source_attrs: None,
        post_policy_unchanged: false,
        policy_label: None,
    };
    let work = |count: usize| {
        let filter = make_membership(count);
        crate::manager::reset_rtc_membership_entries_inspected();
        let mut withdraw = Vec::new();
        let mut announces = 0usize;
        let count = emit_vpn_group_deltas_for_member_with_checkpoint(
            std::slice::from_ref(&delta),
            MEMBER,
            Some(&filter),
            &mut |_route| announces += 1,
            &mut |key| withdraw.push(key),
            &mut || {},
        );
        assert_eq!(count, [0, 0]);
        assert_eq!(announces, 1);
        assert_eq!(withdraw.len(), 0);
        crate::manager::rtc_membership_entries_inspected()
    };
    let one = work(1);
    let thousand = work(1000);
    assert!(one > 0);
    assert!(
        (1..=12 * one).contains(&thousand),
        "L3VPN RT filtering must not visit every entry: {thousand} for 1000, {one} for 1"
    );
}

/// Of two records of what a peer was sent, the older one wins: it holds what
/// the peer has.
#[test]
fn the_older_record_of_sent_rows_wins_a_merge() {
    let (key, other) = ((prefix(1), 0), (prefix(2), 0));
    let vpn = vpn_key(1);
    let mut newer = RegroupBaseline::default();
    newer.unicast.insert(key, route(key.0, MEMBER));
    newer.next_hop_overrides.insert(key, NextHopAction::Self_);
    newer.vpn.insert(vpn, vpn_route(1, MEMBER));
    let mut older = RegroupBaseline::default();
    older.unicast.insert(key, route(key.0, OTHER1));
    older.unicast.insert(other, route(other.0, OTHER2));
    older.next_hop_overrides.insert(other, NextHopAction::Self_);
    older.vpn.insert(vpn, vpn_route(1, OTHER2));
    newer.merge_prior(older, &mut || {});
    assert_eq!(newer.unicast[&key].peer, OTHER1);
    assert_eq!(newer.unicast[&other].peer, OTHER2);
    assert!(!newer.next_hop_overrides.contains_key(&key));
    assert!(newer.next_hop_overrides.contains_key(&other));
    assert_eq!(newer.vpn[&vpn].peer, OTHER2);
}

/// The policy counts replayed to a member leave out the denials of its own
/// routes.
#[test]
fn replayed_denials_leave_out_the_members_own_routes() {
    let m = staging_manager();
    let p = prefix(1);
    let mut group = empty_group();
    let key = |source_peer| PolicyFilteredRouteKey {
        target_peer: GROUP_FILTERED_PLACEHOLDER,
        source_peer,
        path_id: 0,
        prefix: p,
    };
    let denied = [(key(MEMBER), None), (key(OTHER1), None)];
    group.record_policy_filtered(&HashSet::from([p]), &denied, 1, &mut || {});
    let mut rows = Vec::new();
    m.count_recovery_verdicts(&group, MEMBER, &p, &mut rows);
    assert_eq!(rows, [(None, PolicyAction::Deny, 1)]);
}

/// While a member's first table is on its way, its advertised VPN rows are
/// the ones that it was sent, not the group's.
#[test]
fn advertised_vpn_rows_follow_the_first_table() {
    let mut m = staging_manager();
    let mut group = vpn_group_for_test(None, false);
    group.apply_vpn_delta(&vpn_announce_delta(1, OTHER1, None));
    let _rx = register_pcb_member(&mut m, MEMBER, group);
    let session = m.live_sessions.get_mut(&MEMBER).unwrap();
    session.last_mut().unwrap().selection_initial_pending = true;
    m.pending_group_admitted.insert_empty(MEMBER).unwrap();
    let rows = |m: &RibManager| {
        m.grouped_advertised_vpn_routes_iter(MEMBER)
            .unwrap()
            .count()
    };
    assert_eq!(rows(&m), 0);
    m.release_group_admitted_keys(MEMBER);
    assert_eq!(rows(&m), 1);
}

/// The proof of a member that just changed groups is what its old group sent
/// it, not the new group's table.
#[test]
fn a_moved_members_proof_is_what_it_was_sent() {
    const GID: usize = 2301;
    let mut m = staging_manager();
    let mut group = empty_group();
    group.apply_delta(&announce_delta(prefix(1), OTHER1, None));
    group.apply_vpn_delta(&vpn_announce_delta(1, OTHER1, None));
    m.group_ribs.insert(GID, group);
    let _capture = snapshot_capture_channel(&mut m, MEMBER, Some(GID));
    let vpn = vpn_route(2, OTHER1);
    let mut sent = RegroupBaseline::default();
    sent.unicast
        .insert((prefix(2), 0), route(prefix(2), OTHER1));
    sent.vpn.insert(vpn.key().nlri_key, vpn.clone());
    m.pending_regroup_baseline.insert(MEMBER, sent);
    assert!(m.capture_group_admitted_keys(MEMBER));
    let proof = m.pending_group_admitted.get(&MEMBER).unwrap();
    assert!(proof.contains(&ExactExportKey::Unicast(prefix(2), 0)));
    assert!(proof.contains(&ExactExportKey::Vpn(vpn.key())));
    assert!(!proof.contains(&ExactExportKey::Unicast(prefix(1), 0)));
}

/// Withdrawals of rows that a member was sent lower its counts per family.
#[test]
fn withdrawals_lower_a_joining_members_counts() {
    use crate::manager::update_groups::admitted_recovery::Key;

    let mut m = staging_manager();
    let _rx = register_growth_peer(&mut m, MEMBER, 1);
    let session = m.live_sessions.get_mut(&MEMBER).unwrap();
    session.last_mut().unwrap().selection_initial_pending = true;
    let v4 = prefix(1);
    let v4_host = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 100, 2, 1), 32));
    let v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    let vpn = vpn_route(1, OTHER1).key();
    m.set_initial_group_admitted_counts(MEMBER, [2, 1, 1, 0, 2, 1, 1, 1]);
    m.pending_group_admitted.begin_capture(MEMBER).unwrap();
    for key in [
        Key::Unicast(v4, 0),
        Key::Unicast(v4_host, 0),
        Key::Unicast(v6, 0),
        Key::Vpn(vpn.nlri_key, vpn.path_id),
    ] {
        m.pending_group_admitted.push_capture(MEMBER, key).unwrap();
    }
    m.pending_group_admitted.seal_capture(MEMBER).unwrap();
    let counts = m
        .planned_initial_group_admitted_counts(MEMBER, &[], &[(v4, 0)], None, &[], &[vpn])
        .unwrap();
    assert_eq!(counts, [1, 1, 0, 0, 1, 1, 1, 1]);
}
