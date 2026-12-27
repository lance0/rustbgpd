//! A client whose policy changes in a hold is pending while the hold freezes
//! routes that it was sent.
use super::*;

const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

/// Hold `families` for a restarting neighbor.
fn hold(fleet: &mut BatchedPcbFleet, families: &[(Afi, Safi)]) {
    let waiter = peer_v4(Ipv4Addr::new(192, 0, 2, 83));
    let config = crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: families.to_vec(),
        }],
    };
    let (_, rx) = mpsc::channel(1);
    let other = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    fleet.manager = std::mem::replace(&mut fleet.manager, other).with_selection_deferral(config);
    for update in receive_only_waiter(waiter, 83, families) {
        fleet.manager.handle_update(update);
    }
    for family in [FAMILY, V6] {
        let held = fleet.manager.selection_deferred(family);
        assert_eq!(held, families.contains(&family));
    }
}

fn change(fleet: &mut BatchedPcbFleet, movers: &[usize], policy: &PolicyChain) {
    let movers: Vec<_> = movers.iter().map(|&n| fleet.members[n]).collect();
    let batch = batch_replacements(&movers, policy);
    let left = fleet
        .manager
        .apply_export_policy_replacements_deferring_residual(batch);
    assert_eq!(left.unwrap(), []);
}

fn release(manager: &mut RibManager) {
    for _ in 0..256 {
        if manager.unicast_release_runnable() {
            manager.advance_unicast_release();
        } else if manager.next_late_release_join().is_some() {
            manager.recover_late_release_join();
        }
    }
}

fn v4_and_v6() -> [Prefix; 4] {
    [
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:54::".parse().unwrap(), 48)),
        Prefix::V6(Ipv6Prefix::new("2001:db8:55::".parse().unwrap(), 48)),
    ]
}

/// The members that count as pending, which must be those of `expected`.
fn assert_pending(manager: &RibManager, members: &[PeerId], expected: &[usize]) {
    let pending: Vec<_> = (0..members.len())
        .filter(|&n| {
            let status = manager.neighbor_rib_snapshot(members[n]).outbound_resync;
            assert_eq!(status.pending, status.dirty_secs.is_some());
            assert!(!status.advertised_count_pending);
            status.pending
        })
        .collect();
    assert_eq!(pending, expected);
    assert_eq!(manager.outbound_convergence().pending_peers, expected.len());
    // Each turn of the loop reads all of this map.
    assert_eq!(manager.held_policy_since.len(), expected.len());
}

/// Members 0 and 1 announce the denied prefix. Each of them gets the route of
/// the other, so every client holds one.
#[test]
fn a_client_with_a_denied_route_is_pending_until_the_release_withdraws_it() {
    for movers in [&[0, 1, 2, 3][..], &[2]] {
        let mut fleet = batched_pcb_fleet(None);
        let denied = Prefix::V4(fleet.shared_prefix);
        hold(&mut fleet, &[FAMILY]);
        assert_pending(&fleet.manager, &fleet.members, &[]);
        change(&mut fleet, movers, &deny_prefixes_chain(&[denied]));
        assert_pending(&fleet.manager, &fleet.members, movers);
        for rx in &mut fleet.receivers {
            assert!(rx.try_recv().is_err());
        }
        fleet.manager.expire_selection_deferral();
        release(&mut fleet.manager);
        assert_pending(&fleet.manager, &fleet.members, &[]);
        for &n in movers {
            let withdrawn =
                std::iter::from_fn(|| fleet.receivers[n].try_recv().ok().map(delivered))
                    .flat_map(|u| u.unicast_withdrawals().copied().collect::<Vec<_>>())
                    .collect::<Vec<_>>();
            assert_eq!(withdrawn, [(denied, 0)]);
        }
    }
}

/// As while a daemon starts: the first routes wait for the release too, but the
/// client holds none that its policy may deny. A blackhole route does not wait.
#[test]
fn a_client_that_was_sent_no_frozen_route_is_not_pending() {
    let [a, b, ..] = v4_and_v6();
    let host = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 191), 32);
    for blackhole in [false, true] {
        let mut fleet = replacement_readiness_fleet(&deny_prefixes_chain(&[a, b]));
        if blackhole {
            super::super::super::selection_deferral_dirty_rtbh::inject_host(
                &mut fleet.manager,
                host,
            );
            assert!(fleet.receivers[0].try_recv().is_ok());
        }
        hold(&mut fleet, &[FAMILY]);
        change(&mut fleet, &[0, 1, 2, 3], &deny_prefixes_chain(&[]));
        let counts = fleet
            .manager
            .initial_group_admitted_counts(fleet.members[0]);
        assert_eq!(counts.unwrap()[0], usize::from(blackhole));
        assert_pending(&fleet.manager, &fleet.members, &[]);
    }
}

#[test]
fn a_changed_route_counts_like_a_denied_one() {
    let mut fleet = batched_pcb_fleet(None);
    hold(&mut fleet, &[FAMILY]);
    change(&mut fleet, &[1, 3], &community_chain(NEW));
    assert_pending(&fleet.manager, &fleet.members, &[1, 3]);
    fleet.manager.expire_selection_deferral();
    release(&mut fleet.manager);
    assert_pending(&fleet.manager, &fleet.members, &[]);
}

/// Only IPv6 is held, and the clients were sent no IPv6 route.
#[test]
fn a_hold_of_the_other_family_does_not_count() {
    let [v4, _, a, b] = v4_and_v6();
    let mut fleet = replacement_readiness_fleet(&deny_prefixes_chain(&[a, b]));
    hold(&mut fleet, &[V6]);
    change(&mut fleet, &[0, 1], &deny_prefixes_chain(&[v4, a, b]));
    let sent = delivered(fleet.receivers[0].try_recv().unwrap());
    let withdrawn: Vec<_> = sent.unicast_withdrawals().copied().collect();
    assert_eq!(withdrawn, [(v4, 0)]);
    assert_pending(&fleet.manager, &fleet.members, &[]);
}

#[test]
fn a_client_is_pending_until_the_last_held_family_is_released() {
    let [v4, _, v6, _] = v4_and_v6();
    let mut fleet = replacement_readiness_fleet(&deny_prefixes_chain(&[]));
    hold(&mut fleet, &[FAMILY, V6]);
    change(&mut fleet, &[0, 1], &deny_prefixes_chain(&[v4, v6]));
    assert_pending(&fleet.manager, &fleet.members, &[0, 1]);
    fleet.manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(Ipv4Addr::new(192, 0, 2, 83)),
        session_id: 83,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    release(&mut fleet.manager);
    assert!(fleet.manager.selection_deferred(V6) && !fleet.manager.selection_deferred(FAMILY));
    assert_pending(&fleet.manager, &fleet.members, &[0, 1]);
    fleet.manager.expire_selection_deferral();
    release(&mut fleet.manager);
    assert_pending(&fleet.manager, &fleet.members, &[]);
}

/// The age is that of the oldest reason that still holds, for the client and for
/// the daemon alike.
#[tokio::test(start_paused = true)]
async fn a_pending_client_is_as_old_as_its_oldest_reason() {
    let mut fleet = batched_pcb_fleet(None);
    let peer = fleet.members[0];
    let old = crate::manager::DirtyEpisode::start();
    tokio::time::advance(Duration::from_secs(5)).await;
    hold(&mut fleet, &[FAMILY]);
    let denied = Prefix::V4(fleet.shared_prefix);
    change(&mut fleet, &[0], &deny_prefixes_chain(&[denied]));
    tokio::time::advance(Duration::from_secs(5)).await;
    let manager = &mut fleet.manager;
    let ages = |manager: &RibManager| {
        let client = manager.neighbor_rib_snapshot(peer).outbound_resync;
        let all = manager.outbound_convergence();
        assert_eq!(all.pending_peers, 1);
        (client.dirty_secs, all.oldest_pending_secs)
    };
    assert_eq!(ages(manager), (Some(5), 5));
    manager.dirty_since.insert(peer, old);
    assert_eq!(ages(manager), (Some(5), 5), "an episode that ended");
    manager.dirty_peers.insert(peer);
    assert_eq!(ages(manager), (Some(10), 10));
}

/// The count reads every injected route that the client was sent.
#[test]
fn the_count_of_injected_routes_serves_readiness() {
    for blackholes in [0, 40] {
        let mut fleet = replacement_readiness_fleet(&deny_prefixes_chain(&[]));
        for host in 0..u8::try_from(blackholes).unwrap() {
            let host = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 100 + host), 32);
            super::super::super::selection_deferral_dirty_rtbh::inject_host(
                &mut fleet.manager,
                host,
            );
            for rx in &mut fleet.receivers {
                while rx.try_recv().is_ok() {}
            }
        }
        hold(&mut fleet, &[FAMILY]);
        let peer = fleet.members[0];
        let seen = super::super::super::owned_checkpoints(&mut fleet.manager, |manager| {
            manager.pend_held_policy(peer, 0);
        });
        let counted = seen
            .iter()
            .filter(|&&s| s == ("held_policy_local_route", true));
        assert_eq!(counted.count(), blackholes, "{seen:?}");
    }
}
