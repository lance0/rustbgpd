use super::*;

pub(super) fn work() -> [usize; 6] {
    let counts = crate::manager::slice_timing::group_work();
    [
        "reserved_index",
        "reserved_record",
        "reserved_shared",
        "reserved_supplement",
        "reserved_clear",
        "reserved_join",
    ]
    .map(|name| counts.get(name).copied().unwrap_or(0))
}

fn counted_commit(k: u16, n: u32, changed: u32, records: u32, covered: bool, sparse: bool) {
    let mut fleet = batched_pcb_fleet_n(None, k + 1);
    let (incumbent, movers) = fleet.members.split_last().unwrap();
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![deny_statement(Ipv4Prefix::new(
            Ipv4Addr::new(192, 0, 2, 255),
            32,
        ))],
        default_action: PolicyAction::Permit,
    }]);
    let manager = &mut fleet.manager;
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&[*incumbent], &policy))
        .unwrap();
    let source = manager.grouped_member_of(movers[0]).unwrap();
    let dest = manager.grouped_member_of(*incumbent).unwrap();
    assert_ne!(source, dest);
    let next_hop = Ipv4Addr::new(192, 0, 2, 17);
    // Model the two staged group inventories at commit. Keep the K members'
    // real outbound queues, ordinary refusal writer, probes and reservations.
    for i in 0..n {
        let row = make_indexed_route(i, next_hop);
        if i >= changed {
            manager
                .group_ribs
                .get_mut(&source)
                .unwrap()
                .table
                .insert(row.clone());
        }
        manager.group_ribs.get_mut(&dest).unwrap().table.insert(row);
    }
    for &peer in movers {
        for i in 0..records {
            let idx = if covered { i } else { changed + i };
            let row = make_indexed_route(idx, next_hop);
            manager.set_exact_export_rejection(peer, ExactExportKey::Unicast(row.prefix, 0), true);
        }
        if sparse {
            let keys = manager.peer_unexportable.get_mut(&peer).unwrap();
            keys.reserve(n as usize);
            assert_eq!(keys.len(), 1);
            assert!(keys.capacity() >= changed as usize);
        }
    }
    let before = work();
    let prior = crate::manager::slice_timing::checkpoint_count();
    let shared_before = manager
        .policy_transition_stats
        .batched_authoritative_shared_members;
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(movers, &policy))
        .unwrap();
    let checkpoints = crate::manager::slice_timing::checkpoint_count() - prior;
    let batch_members = manager
        .policy_transition_stats
        .batched_authoritative_shared_members
        - shared_before;
    assert_eq!(batch_members, movers.len());
    let after = work();
    let actual: [usize; 6] = std::array::from_fn(|i| after[i] - before[i]);
    let (k, d, r) = (movers.len(), changed as usize, records as usize);
    let cleared = if covered { r } else { 0 };
    let expected = if r == 0 {
        [0; 6]
    } else if r < d && !sparse {
        [d, k * r, 0, 0, k * cleared, k * (r - cleared)]
    } else {
        [0, 0, k * d, 0, k * cleared, k * (r - cleared)]
    };
    assert_eq!(actual, expected);
    assert!(checkpoints >= actual.iter().sum());
    eprintln!(
        "K={k} N={n} D={d} R={r} covered={covered} sparse={sparse} index,records,shared,supplements,clears,recount={actual:?} whole-command checkpoints={checkpoints}"
    );
    for &peer in movers {
        assert_eq!(
            manager.peer_unexportable.get(&peer).map_or(0, HashSet::len),
            r - cleared
        );
    }
}

#[test]
fn reserved_refusals_count_actual_batch_commit_and_join() {
    for k in [8, 32] {
        for n in [12_288, 24_576] {
            counted_commit(k, n, n, 0, true, false);
            counted_commit(k, n, n, 1, true, false);
            counted_commit(k, n, 1, 1_024, false, false);
            counted_commit(k, n, 1, 4_096, false, false);
            counted_commit(k, n, n, 1_024, true, false);
            counted_commit(k, n, n, n, true, false);
            counted_commit(k, n, 64, 1, true, true);
        }
    }
}

#[test]
fn reserved_announcements_count_and_withdraw_once_per_member() {
    let mut fleet = batched_pcb_fleet(None);
    let source = Ipv4Addr::new(192, 0, 2, 9);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 55), 32);
    let key = ExactExportKey::Unicast(Prefix::V4(prefix), 0);
    distribute_direct_route(&mut fleet.manager, source, prefix);
    // Set up the old accounting directly with its normal writer. Exercise the
    // actual reservation, move, ordinary withdrawal and member queues below.
    let mut before = Vec::new();
    for (&peer, rx) in fleet.members.iter().zip(&mut fleet.receivers) {
        let update = delivered(rx.try_recv().unwrap());
        assert_eq!(
            update
                .announce
                .iter()
                .filter(|r| r.prefix == Prefix::V4(prefix))
                .count(),
            1
        );
        assert!(rx.try_recv().is_err());
        fleet
            .manager
            .set_exact_export_rejection(peer, key.clone(), true);
        before.push(advertised_count(&mut fleet.manager, peer));
    }
    let mut statement = deny_statement(prefix);
    statement.action = PolicyAction::Permit;
    statement.modifications.communities_add.push(0xFDE8_0002);
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }]);
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&fleet.members, &policy))
        .unwrap();
    for ((&peer, rx), &old_count) in fleet.members.iter().zip(&mut fleet.receivers).zip(&before) {
        let update = delivered(rx.try_recv().unwrap());
        assert_eq!(update.announce.len(), 1);
        assert_eq!(update.announce[0].prefix, Prefix::V4(prefix));
        assert_ne!(update.announce[0].peer, peer);
        assert_eq!(update.unicast_withdrawals().count(), 0);
        assert!(rx.try_recv().is_err());
        assert!(!fleet.manager.peer_unexportable.contains_key(&peer));
        assert_eq!(advertised_count(&mut fleet.manager, peer), old_count + 1);
    }
    fleet.manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: 0,
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    while fleet.manager.process_next_route_chunk() {}
    for ((&peer, rx), &old_count) in fleet.members.iter().zip(&mut fleet.receivers).zip(&before) {
        let update = delivered(rx.try_recv().unwrap());
        assert_eq!(
            update.unicast_withdrawals().copied().collect::<Vec<_>>(),
            vec![(Prefix::V4(prefix), 0)]
        );
        assert!(update.announce.is_empty());
        assert!(rx.try_recv().is_err());
        assert_eq!(advertised_count(&mut fleet.manager, peer), old_count);
    }
}

fn advertised_count(manager: &mut RibManager, peer: PeerId) -> usize {
    let (reply, mut count) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount { peer, reply });
    let count = count.try_recv().unwrap();
    assert_eq!(
        manager.grouped_advertised_routes(peer).unwrap().len(),
        count
    );
    assert_eq!(
        super::super::exportability::bmp_advertised(manager, peer, (Afi::Ipv4, Safi::Unicast)),
        count as u64
    );
    count
}

#[test]
fn partial_member_reservation_retains_its_record_until_ordinary_resync() {
    let old_policy = community_chain(0xFDE8_0001);
    let mut fleet = batched_pcb_fleet(Some(&old_policy));
    let source = fleet.manager.grouped_member_of(fleet.members[0]).unwrap();
    let shared = Prefix::V4(fleet.shared_prefix);
    let owner = fleet.manager.group_ribs[&source]
        .table
        .get(&shared, 0)
        .unwrap()
        .peer;
    let sender = fleet.manager.outbound_peers[&owner].clone();
    let permits: Vec<_> = (1..sender.capacity())
        .map(|_| sender.clone().try_reserve_owned().unwrap())
        .collect();
    assert_eq!(sender.capacity(), 1);
    let key = ExactExportKey::Unicast(shared, 0);
    for &peer in &fleet.members {
        fleet
            .manager
            .set_exact_export_rejection(peer, key.clone(), true);
    }
    let before = work();
    let policy = community_chain(0xFDE8_0002);
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&fleet.members, &policy))
        .unwrap();
    let after = work();
    let receipt = fleet
        .manager
        .authoritative_transition_receipts
        .last()
        .unwrap();
    assert_eq!((receipt.emits_succeeded, receipt.emits_degraded), (3, 1));
    assert_eq!(
        after[4] - before[4],
        3,
        "only completely reserved members clear"
    );
    assert_eq!(
        after[5] - before[5],
        1,
        "the failed reservation's record survives its move"
    );
    // The authoritative command runs ordinary dirty recovery after the move.
    // It can enqueue one combined update only if the partial permit was freed.
    assert_eq!(sender.capacity(), 0);
    for (&peer, rx) in fleet.members.iter().zip(&mut fleet.receivers) {
        let update = delivered(rx.try_recv().unwrap());
        assert!(
            update
                .announce
                .iter()
                .any(|row| row.prefix == shared && row.peer != peer)
        );
        assert!(!fleet.manager.peer_unexportable.contains_key(&peer));
        assert!(rx.try_recv().is_err());
    }
    drop(permits);
}

#[test]
fn denied_live_refusal_after_regroup() {
    for mode in ["restore", "paced", "batch", "single"] {
        let (mut manager, peers, mut feeds) = refusal_duo(false, 8);
        let src = Ipv4Addr::new(192, 0, 2, 42);
        let p = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 9), 32);
        let k = Prefix::V4(p);
        refusal_announce(&mut manager, src, p, 100, true);
        assert_eq!(refusal_events(&mut feeds[0]), []);
        assert_eq!(refusal_events(&mut feeds[1]), [('a', k)]);
        assert!(manager.peer_unexportable.contains_key(&peers[0]));
        let policy = deny_prefixes_chain(&[k]);
        let changes = batch_replacements(&peers, &policy);
        match mode {
            "restore" => {
                manager
                    .restore_export_policy_replacements_synchronously(changes)
                    .unwrap();
            }
            "paced" => finish_paced_replacements(&mut manager, peers.to_vec(), &policy),
            "batch" => {
                manager
                    .apply_export_policy_replacements_synchronously(changes)
                    .unwrap();
            }
            _ => {
                for peer in peers {
                    manager
                        .apply_export_policy_replacements_synchronously(batch_replacements(
                            &[peer],
                            &policy,
                        ))
                        .unwrap();
                }
            }
        }
        assert_eq!(refusal_events(&mut feeds[0]), []);
        assert_eq!(refusal_events(&mut feeds[1]), [('w', k)]);
        for &peer in &peers {
            assert_eq!(advertised_count(&mut manager, peer), 0);
            assert!(
                !manager.peer_unexportable.contains_key(&peer),
                "{mode}: {peer}"
            );
            assert!(manager.clean_policy_transition_peer_ready(peer));
        }
        refusal_announce(&mut manager, src, p, 120, false);
        for (i, &peer) in peers.iter().enumerate() {
            assert_eq!(refusal_events(&mut feeds[i]), []);
            assert!(!manager.peer_unexportable.contains_key(&peer));
            assert_eq!(advertised_count(&mut manager, peer), 0);
        }
        let permit = deny_prefixes_chain(&[]);
        manager
            .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &permit))
            .unwrap();
        for (i, &peer) in peers.iter().enumerate() {
            assert_eq!(refusal_events(&mut feeds[i]), [('a', k)]);
            assert_eq!(advertised_count(&mut manager, peer), 1);
        }
        churn_fixture_source(&mut manager, vec![], vec![k]);
        for (i, &peer) in peers.iter().enumerate() {
            assert_eq!(refusal_events(&mut feeds[i]), [('w', k)]);
            assert_eq!(advertised_count(&mut manager, peer), 0);
        }
    }
}

#[test]
fn denied_alternate_keeps_the_refused_winner() {
    let (mut manager, peers, mut feeds) = refusal_duo(true, 8);
    let prefix = fixture_prefix(9);
    let key = Prefix::V4(prefix);
    let winner = Ipv4Addr::new(192, 0, 2, 42);
    let alternate = Ipv4Addr::new(192, 0, 2, 43);
    refusal_announce(&mut manager, winner, prefix, 200, true);
    refusal_announce(&mut manager, alternate, prefix, 100, true);
    assert_eq!(refusal_events(&mut feeds[0]), []);
    assert_eq!(refusal_events(&mut feeds[1]), [('a', key)]);
    let mut deny = deny_statement(prefix);
    deny.match_local_pref_le = Some(101);
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    }]);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &policy))
        .unwrap();
    let group = &manager.group_ribs[&manager.grouped_member_of(peers[0]).unwrap()];
    assert_eq!(group.table.get(&key, 0).unwrap().peer, peer_v4(winner));
    let denied = group.policy_filtered_for_member(peers[0], &HashSet::from([key]));
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].source_peer, peer_v4(alternate));
    assert!(manager.peer_unexportable[&peers[0]].contains(&ExactExportKey::Unicast(key, 0)));
    assert_eq!(advertised_count(&mut manager, peers[0]), 0);
    assert_eq!(advertised_count(&mut manager, peers[1]), 1);
    assert_eq!(refusal_events(&mut feeds[0]), []);
    assert_eq!(refusal_events(&mut feeds[1]), []);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &peers,
            &deny_prefixes_chain(&[key]),
        ))
        .unwrap();
    assert_eq!(refusal_events(&mut feeds[0]), []);
    assert_eq!(refusal_events(&mut feeds[1]), [('w', key)]);
}

#[tokio::test]
async fn a_refusal_waits_only_for_the_release_of_its_own_family() {
    let (manager, [peer, _], _feeds) = refusal_duo(false, 8);
    let waiter = Ipv4Addr::new(192, 0, 2, 83);
    let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer_v4(waiter).into(),
            families: vec![(Afi::Ipv4, Safi::Unicast)],
        }],
    });
    let _waiter =
        super::super::selection_deferral_dirty_rtbh::connect(&mut manager, waiter, 64, true, false);
    let held = ExactExportKey::Unicast(Prefix::V4(fixture_prefix(1)), 0);
    let free = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
        "2001:db8::1".parse().unwrap(),
        128,
    ));
    manager.set_exact_export_rejection(peer, held.clone(), true);
    manager.set_exact_export_rejection(peer, ExactExportKey::Unicast(free, 0), true);
    let group = manager.grouped_member_of(peer).unwrap();
    manager.retire_unoffered_refusals(peer, group, None);
    assert_eq!(manager.peer_unexportable[&peer], HashSet::from([held]));
}

/// One family waits for its release while a policy change denies a refused
/// route of the other. The refusal ends, and a later one is counted again.
#[tokio::test]
async fn a_refusal_ends_while_the_other_family_is_held() {
    // The clients connect during the hold, or have a table when it starts.
    for (mode, joins) in ["restore", "paced", "batch", "single"]
        .into_iter()
        .flat_map(|mode| [(mode, true), (mode, false)])
    {
        let waiter = Ipv4Addr::new(192, 0, 2, 83);
        let hold = |manager: RibManager| {
            let mut manager = manager.with_selection_deferral(crate::SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![crate::SelectionDeferralWaiterConfig {
                    peer: peer_v4(waiter).into(),
                    families: vec![(Afi::Ipv4, Safi::Unicast)],
                }],
            });
            let feed = super::super::selection_deferral_dirty_rtbh::connect(
                &mut manager,
                waiter,
                64,
                true,
                false,
            );
            (manager, feed)
        };
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut _waiter = None;
        if joins {
            let (held, feed) = hold(manager);
            (manager, _waiter) = (held, Some(feed));
        }
        let v6 = Ipv6Prefix::new("2001:db8::1".parse().unwrap(), 128);
        let refused = ExactExportKey::Unicast(Prefix::V6(v6), 0);
        let peers = [1, 2].map(|n| peer_v4(Ipv4Addr::new(10, 91, 0, n)));
        let mut feeds = peers.map(|peer| {
            let encoder = super::super::exportability::MockExactExportEncoder::accepting(1);
            encoder.set_profile(2, [refused.clone()]);
            manager.handle_update(RibUpdate::SetPeerExportEncoder {
                peer,
                session_id: 0,
                encoder,
            });
            register_direct_peer_with_families(&mut manager, peer, dual_stack_sendable())
        });
        let source = Ipv4Addr::new(192, 0, 2, 42);
        distribute_dual_stack_routes(&mut manager, source, fixture_prefix(0), v6);
        if !joins {
            for feed in &mut feeds {
                refusal_events(feed);
            }
            let (held, feed) = hold(manager);
            (manager, _waiter) = (held, Some(feed));
        }
        assert!(manager.selection_deferred((Afi::Ipv4, Safi::Unicast)));
        let counted = |manager: &RibManager| {
            peers.map(|peer| {
                super::super::exportability::message_too_long_rejections(
                    manager,
                    peer,
                    "ipv6_unicast",
                )
                .to_string()
            })
        };
        assert_eq!(counted(&manager), ["1", "1"]);

        let mut set_policy = |policy: &PolicyChain| {
            let changes = batch_replacements(&peers, policy);
            match mode {
                "restore" => {
                    manager
                        .restore_export_policy_replacements_synchronously(changes)
                        .unwrap();
                }
                "paced" => finish_paced_replacements(&mut manager, peers.to_vec(), policy),
                "batch" => {
                    manager
                        .apply_export_policy_replacements_synchronously(changes)
                        .unwrap();
                }
                _ => {
                    for change in changes {
                        manager
                            .apply_export_policy_replacements_synchronously(vec![change])
                            .unwrap();
                    }
                }
            }
            drain_resync_ticks(&mut manager);
            // The next resync of a client waits until it has read the last.
            for feed in &mut feeds {
                assert_eq!(
                    refusal_events(feed),
                    [],
                    "{mode}, joins {joins}: never sent"
                );
            }
            let refusals = peers.map(|peer| manager.peer_unexportable.contains_key(&peer));
            (refusals, counted(&manager))
        };
        let (refusals, _) = set_policy(&deny_prefixes_chain(&[Prefix::V6(v6)]));
        assert_eq!(refusals, [false; 2], "{mode}, joins {joins}: denied");
        let (refusals, count) = set_policy(&deny_prefixes_chain(&[]));
        assert_eq!(
            refusals, [true; 2],
            "{mode}, joins {joins}: permitted again"
        );
        assert_eq!(count, ["2", "2"], "{mode}, joins {joins}");
    }
}

/// A community, or an SRv6 service that cannot be used, stops a refused route
/// while the client is behind. No policy denies the route, and the refusal
/// ends all the same, whether the client catches up in one step or in pages.
#[test]
fn a_refusal_ends_when_a_community_or_service_stops_the_route() {
    // `0:65100`, which stops it for this client, and NO_ADVERTISE.
    let stops = [
        PathAttribute::Communities(vec![65_100]),
        PathAttribute::Communities(vec![0xFFFF_FF02]),
        crate::srv6::tests::unusable_service(),
    ];
    for (stop, paged) in stops.iter().flat_map(|stop| [(stop, false), (stop, true)]) {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let peer = peer_v4(Ipv4Addr::new(10, 91, 0, 1));
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 0,
            rs_control_asn: Some(64_512),
        });
        let mut feed = refusal_client(&mut manager, peer, 100, false, None, 4);
        let source = Ipv4Addr::new(192, 0, 2, 42);
        let (refused, sent) = (fixture_prefix(1), fixture_prefix(2));
        refusal_announce(&mut manager, source, refused, 100, true);
        refusal_announce(&mut manager, source, sent, 100, false);
        assert_eq!(refusal_events(&mut feed), [('a', Prefix::V4(sent))]);
        assert!(manager.peer_unexportable.contains_key(&peer));
        // An unusable route leaves the table. It stays longer than one page.
        let other = fixture_prefix(3);
        refusal_announce(&mut manager, source, other, 100, false);
        assert_eq!(refusal_events(&mut feed), [('a', Prefix::V4(other))]);

        let sender = manager.outbound_peers[&peer].clone();
        let permits: Vec<_> = (0..sender.capacity())
            .map(|_| sender.clone().try_reserve_owned().unwrap())
            .collect();
        refusal_announce(&mut manager, source, sent, 120, false);
        assert!(manager.dirty_peers.contains(&peer));
        let mut hidden = crate::test_support::make_route_with_lp(refused, source, 100);
        AttrSet::edit(&mut hidden.attributes, |attributes| {
            attributes.push(stop.clone());
        });
        churn_fixture_source(&mut manager, vec![hidden], vec![]);
        drop(permits);
        let mut events = Vec::new();
        if paged {
            manager.initial_member_replays.min_routes = Some(1);
            crate::loc_rib::TEST_PAGE_ROWS.set(1);
            manager.resync_dirty_peers_bounded();
            assert!(manager.is_member_reconcile(peer));
            for _ in 0..64 {
                manager.wake_initial_member_replay();
                manager.advance_pending_initial_registration();
                events.extend(refusal_events(&mut feed));
            }
            assert!(!manager.is_initial_member_replay(peer));
        }
        drain_resync_ticks(&mut manager);
        events.extend(refusal_events(&mut feed));
        // A resync can send a current route again.
        events.retain(|event| event.1 != Prefix::V4(other));
        assert_eq!(events, [('a', Prefix::V4(sent))]);
        assert_eq!(advertised_count(&mut manager, peer), 2);
        let left = manager.peer_unexportable.get(&peer);
        assert_eq!(left, None, "{stop:?}, paged {paged}");
    }
}

#[test]
fn denied_refusal_waits_for_the_full_members_withdrawal() {
    let (mut manager, peers, mut feeds) = refusal_duo(false, 4);
    let source = Ipv4Addr::new(192, 0, 2, 42);
    let refused = fixture_prefix(1);
    let sent = fixture_prefix(2);
    refusal_announce(&mut manager, source, refused, 100, true);
    refusal_announce(&mut manager, source, sent, 100, false);
    assert_eq!(refusal_events(&mut feeds[0]), [('a', Prefix::V4(sent))]);
    assert_eq!(refusal_events(&mut feeds[1]).len(), 2);
    let sender = manager.outbound_peers[&peers[0]].clone();
    let permits: Vec<_> = (0..sender.capacity())
        .map(|_| sender.clone().try_reserve_owned().unwrap())
        .collect();
    let policy = deny_prefixes_chain(&[Prefix::V4(refused), Prefix::V4(sent)]);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &policy))
        .unwrap();
    assert!(manager.dirty_peers.contains(&peers[0]));
    assert!(
        manager.peer_unexportable[&peers[0]]
            .contains(&ExactExportKey::Unicast(Prefix::V4(refused), 0))
    );
    assert_eq!(refusal_events(&mut feeds[0]), []);
    let mut withdrawals = drain_unicast_withdrawals(&mut feeds[1]);
    withdrawals.sort_unstable();
    assert_eq!(
        withdrawals,
        [(Prefix::V4(refused), 0), (Prefix::V4(sent), 0)]
    );
    drop(permits);
    drain_resync_ticks(&mut manager);
    manager.resync_dirty_peers_bounded();
    assert_eq!(refusal_events(&mut feeds[0]), [('w', Prefix::V4(sent))]);
    assert!(!manager.peer_unexportable.contains_key(&peers[0]));
    assert_eq!(advertised_count(&mut manager, peers[0]), 0);
}

#[test]
fn denied_ipv6_refusal_work_follows_refusals_not_table_size() {
    for k in [8, 32] {
        for n in [1, 128] {
            let (_tx, rx) = mpsc::channel(1);
            let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
            let v6 = Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128);
            let refused = ExactExportKey::Unicast(Prefix::V6(v6), 0);
            let peers: Vec<_> = (1..=k)
                .map(|i| peer_v4(Ipv4Addr::new(10, 0, 1, i)))
                .collect();
            let mut feeds: Vec<_> = peers
                .iter()
                .map(|&peer| {
                    let encoder = super::super::exportability::MockExactExportEncoder::accepting(1);
                    encoder.set_profile(2, [refused.clone()]);
                    manager.handle_update(RibUpdate::SetPeerExportEncoder {
                        peer,
                        session_id: 0,
                        encoder,
                    });
                    register_direct_peer_with_families(&mut manager, peer, dual_stack_sendable())
                })
                .collect();
            let source = Ipv4Addr::new(192, 0, 2, 42);
            distribute_dual_stack_routes(&mut manager, source, fixture_prefix(0), v6);
            distribute_direct_routes(&mut manager, source, (1..n).map(fixture_prefix));
            for (&peer, feed) in peers.iter().zip(&mut feeds) {
                assert_eq!(
                    drain_unicast_announcements(feed),
                    (0..n).map(|i| Prefix::V4(fixture_prefix(i))).collect()
                );
                assert!(manager.peer_unexportable[&peer].contains(&refused));
            }
            let count = || {
                crate::manager::slice_timing::group_work()
                    .get("unoffered_refusal_probe")
                    .copied()
                    .unwrap_or(0)
            };
            let before = count();
            let checkpoints = crate::manager::slice_timing::checkpoint_count();
            let policy = deny_prefixes_chain(&[Prefix::V6(v6)]);
            manager
                .apply_export_policy_replacements_synchronously(batch_replacements(&peers, &policy))
                .unwrap();
            let visits = count() - before;
            let total = crate::manager::slice_timing::checkpoint_count() - checkpoints;
            eprintln!(
                "members={k} retained={n} denial probes={visits} command checkpoints={total}"
            );
            assert_eq!(visits, peers.len());
            for (&peer, feed) in peers.iter().zip(&mut feeds) {
                assert_eq!(refusal_events(feed), []);
                assert!(!manager.peer_unexportable.contains_key(&peer));
                assert_eq!(advertised_count(&mut manager, peer), usize::from(n));
                assert!(manager.clean_policy_transition_peer_ready(peer));
            }
        }
    }
}

fn add_shared_routes(fleet: &mut BatchedPcbFleet, forwarder: Ipv4Addr, count: u32) {
    if count == 0 {
        return;
    }
    distribute_direct_routes(
        &mut fleet.manager,
        forwarder,
        (0..count).map(|i| {
            let Prefix::V4(prefix) = make_indexed_route(i, forwarder).prefix else {
                unreachable!()
            };
            prefix
        }),
    );
    for receiver in &mut fleet.receivers {
        while receiver.try_recv().is_ok() {}
    }
}

#[test]
fn reserved_shared_source_keeps_its_unchanged_lane_record() {
    for extra in [0, 16] {
        let mut fleet = batched_pcb_fleet_n(None, 5);
        let forwarder = Ipv4Addr::new(192, 0, 2, 33);
        add_shared_routes(&mut fleet, forwarder, extra);
        let prefix = Prefix::V4(fleet.shared_prefix);
        let key = ExactExportKey::Unicast(prefix, 0);
        let movers = &fleet.members[..4];
        let incumbent = fleet.members[4];
        let policy = PolicyChain::new(vec![Policy {
            entries: vec![deny_statement(Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32))],
            default_action: PolicyAction::Permit,
        }]);
        let manager = &mut fleet.manager;
        manager
            .apply_export_policy_replacements_synchronously(batch_replacements(
                &[incumbent],
                &policy,
            ))
            .unwrap();
        let source = manager.grouped_member_of(movers[0]).unwrap();
        let dest = manager.grouped_member_of(incumbent).unwrap();
        assert_ne!(source, dest);
        // Two occupied inventories differ in the shared winner's next hop.
        // Both have the same per-client-best lane from the other announcer.
        let mut winner = manager.group_ribs[&source]
            .table
            .get(&prefix, 0)
            .unwrap()
            .clone();
        let owner = winner.peer;
        assert!(movers.contains(&owner));
        assert_ne!(
            manager.group_ribs[&source]
                .adv_entry_for(owner, &prefix, 0, None)
                .unwrap()
                .route
                .peer,
            owner
        );
        winner.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 19));
        let table = &mut manager.group_ribs.get_mut(&dest).unwrap().table;
        table.insert(winner);
        for i in 0..extra {
            let route_key = make_indexed_route(i, forwarder).prefix;
            let mut row = table.get(&route_key, 0).unwrap().clone();
            row.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55));
            table.insert(row);
        }
        for &peer in movers {
            manager.set_exact_export_rejection(peer, key.clone(), true);
        }
        let before = work();
        manager
            .apply_export_policy_replacements_synchronously(batch_replacements(movers, &policy))
            .unwrap();
        let after = work();
        assert_eq!(
            after[0] - before[0],
            if extra == 0 { 0 } else { extra as usize + 1 }
        );
        assert_eq!(
            after[3] - before[3],
            0,
            "unchanged alternative produces no supplement"
        );
        assert_eq!(after[4] - before[4], movers.len() - 1);
        assert_eq!(after[5] - before[5], 1);
        for (&peer, rx) in movers.iter().zip(&mut fleet.receivers) {
            let shared = delivered(rx.try_recv().unwrap());
            assert_eq!(shared.announce_source_exclusion, Some(peer));
            assert!(
                shared
                    .announce
                    .iter()
                    .any(|r| r.prefix == prefix && r.peer == owner)
            );
            assert!(rx.try_recv().is_err());
            assert_eq!(
                manager
                    .peer_unexportable
                    .get(&peer)
                    .is_some_and(|keys| keys.contains(&key)),
                peer == owner
            );
            let view = manager.grouped_advertised_routes(peer).unwrap();
            assert_eq!(view.iter().any(|r| r.prefix == prefix), peer != owner);
            assert_eq!(view.len(), advertised_count(manager, peer));
        }
    }
}
