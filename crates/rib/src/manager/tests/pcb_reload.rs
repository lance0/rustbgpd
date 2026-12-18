//! Count full walks, including the paced handback, and check every receiver's winner.
use super::lifecycle::{test_peer_up, test_routes_received};
use super::update_groups::{batch_replacements, community_chain, finish_paced_replacements};
use super::*;

const RS: u32 = 64512;
const OLD: u32 = 0xfde8_000b;
const NEW: u32 = 0xfde8_000c;
const WIN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const ALT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

fn prefix(i: u16) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 + u32::from(i)), 32)
}

fn reload(k: u8, rows: u16, tagged: Ipv4Addr, suppress: Option<u32>) -> (usize, usize) {
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let mut members = Vec::new();
    let mut feeds = Vec::new();
    for i in 1..=k {
        let peer = peer_v4(Ipv4Addr::new(198, 51, 100, i));
        manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id: 1,
            rs_control_asn: Some(RS),
        });
        let (out, rx) = mpsc::channel(64);
        let mut up = test_peer_up(peer, 1, out);
        let RibUpdate::PeerUp {
            export_policy,
            peer_asn,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 64600 + u32::from(i);
        *export_policy = Some(community_chain(OLD));
        *per_client_best = true;
        manager.handle_update(up);
        members.push(peer);
        feeds.push(rx);
    }
    for (src, lp) in [(WIN, 200), (ALT, 100)] {
        register_test_peer(&mut manager, peer_v4(src), 0);
        let routes = (0..rows)
            .map(|i| {
                let mut route = make_route_with_lp(prefix(i), src, lp);
                if src == tagged
                    && i % 10 < 7
                    && let Some(target) = suppress
                {
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::Communities(vec![target]));
                    });
                }
                route
            })
            .collect();
        manager.handle_update(test_routes_received(peer_v4(src), routes));
        drain_route_chunks(&mut manager);
        for rx in &mut feeds {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    assert!(manager.dirty_peers.is_empty());
    let policy = community_chain(NEW);
    let (reply, mut response) = oneshot::channel();
    let command = RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&members, &policy),
        reply,
    };
    let exceptions = match suppress {
        None => 0,
        Some(_) if tagged == ALT => members.len(),
        Some(RS) => members.len(),
        Some(_) => 1,
    };
    let builds = || {
        crate::manager::slice_timing::group_work()
            .get("synchronous_group_builds")
            .copied()
            .unwrap_or_default()
    };
    let before = builds();
    let ((), work) = grouped_move_work::measured(|| {
        manager.handle_update(command);
        let pending = response.try_recv().unwrap().unwrap();
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        assert_eq!(pending, members[..exceptions]);
        finish_paced_replacements(&mut manager, pending, &policy);
    });
    assert_eq!(
        manager
            .policy_transition_stats
            .batched_authoritative_shared_members,
        members.len() - exceptions
    );
    assert!(manager.dirty_peers.is_empty());
    if tagged == ALT {
        assert_eq!(builds() - before, 1, "build only on the paced walk");
    }
    check_winners(&mut feeds, rows, if tagged == ALT { 0 } else { exceptions });
    (
        work.total("baseline table rows"),
        work.total("resync table rows"),
    )
}

fn check_winners(feeds: &mut [mpsc::Receiver<OutboundRouteUpdate>], rows: u16, exceptions: usize) {
    for (ix, rx) in feeds.iter_mut().enumerate() {
        let mut received = HashMap::new();
        while let Ok(update) = rx.try_recv().map(delivered) {
            assert_eq!(update.unicast_withdrawals().count(), 0);
            for (j, route) in update.announce.iter().enumerate() {
                if update.announces(j) {
                    assert!(route.communities().contains(&NEW));
                    assert!(received.insert(route.prefix, route.peer).is_none());
                }
            }
        }
        for i in 0..rows {
            let source = if ix < exceptions && i % 10 < 7 {
                ALT
            } else {
                WIN
            };
            assert_eq!(received[&Prefix::V4(prefix(i))], peer_v4(source));
        }
        assert_eq!(received.len(), usize::from(rows));
    }
}

#[test]
fn only_suppression_targets_walk_the_table() {
    for suppress in [None, Some(64601)] {
        for rows in [1024, 4096] {
            let small = reload(8, rows, WIN, suppress);
            let large = reload(32, rows, WIN, suppress);
            eprintln!("rows={rows} suppress={suppress:?} K8={small:?} K32={large:?}");
            let bound = if suppress.is_some() {
                usize::from(rows)
            } else {
                0
            };
            assert_eq!(small, large);
            assert!(large.0 <= bound && large.1 <= bound);
        }
    }
}

#[test]
fn suppressing_every_winner_keeps_each_clients_alternate() {
    reload(8, 32, WIN, Some(RS));
}

#[test]
fn tagged_runner_up_skips_the_speculative_build() {
    for k in [8, 32] {
        let rows = usize::from(k) * 1024;
        assert_eq!(reload(k, 1024, ALT, Some(64601)), (rows, rows));
    }
}

/// Repro for the shared per-client-best lane equality suppression:
/// a reload admits an Add-Path candidate from the same runner-up source
/// whose pre-policy `RS:101:<winner-source>` prepend tag the new policy
/// strips, leaving the post-policy lane route equal to the old lane.
/// Prepend-only tags build no `rs_fallback`, so the shared inventory must
/// still update the winner source's wire (announce the prepended lane or
/// hand the member back to the paced path that does).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "keep the two Add-Path candidates, policy change and receiver history together"
)]
fn reload_admitting_prepend_tagged_add_path_lane_updates_winner_source() {
    use rustbgpd_policy::{
        CommunityMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
    };
    use rustbgpd_wire::LargeCommunity;

    const MEMBER_A_ASN: u32 = 65_101;
    const MEMBER_C_ASN: u32 = 65_102;
    const TAG: u32 = 0xFDE8_0042;
    const DENIED_MARK: u32 = 0xFDE8_0063;
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let a_addr = Ipv4Addr::new(10, 50, 0, 1);
    let c_addr = Ipv4Addr::new(10, 50, 0, 2);
    let b_addr = Ipv4Addr::new(192, 0, 2, 20);
    let control = LargeCommunity::new(RS, 101, MEMBER_A_ASN);

    let statement = |action, match_community, modifications| PolicyStatement {
        prefix: None,
        ge: None,
        le: None,
        action,
        match_community,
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
        modifications,
    };
    let modifications = RouteModifications {
        set_local_pref: Some(100),
        communities_add: vec![TAG],
        communities_remove: vec![DENIED_MARK],
        large_communities_remove: vec![control],
        ..RouteModifications::default()
    };
    let permit = statement(PolicyAction::Permit, vec![], modifications);
    let deny_marked = statement(
        PolicyAction::Deny,
        vec![CommunityMatch::Standard { value: DENIED_MARK }],
        RouteModifications::default(),
    );
    let old_policy = PolicyChain::new(vec![Policy {
        entries: vec![deny_marked, permit.clone()],
        default_action: PolicyAction::Deny,
    }]);
    let new_policy = PolicyChain::new(vec![Policy {
        entries: vec![permit],
        default_action: PolicyAction::Deny,
    }]);

    for warm_destination in [false, true] {
        let (_tx, rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut member = |addr: Ipv4Addr, asn: u32, policy: &PolicyChain| {
            let peer = peer_v4(addr);
            manager.handle_update(RibUpdate::SetPeerRsControl {
                peer,
                session_id: 0,
                rs_control_asn: Some(RS),
            });
            let (out, rx) = mpsc::channel(64);
            let mut up = test_peer_up(peer, 0, out);
            let RibUpdate::PeerUp {
                export_policy,
                peer_asn,
                per_client_best,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            *peer_asn = asn;
            *export_policy = Some(policy.clone());
            *per_client_best = true;
            manager.handle_update(up);
            (peer, rx)
        };
        let (member_a, mut rx_a) = member(a_addr, MEMBER_A_ASN, &old_policy);
        let (member_c, mut rx_c) = member(
            c_addr,
            MEMBER_C_ASN,
            if warm_destination {
                &new_policy
            } else {
                &old_policy
            },
        );

        // Winner from member A itself; the runner-up source B holds an
        // Add-Path second path that old policy denies and new policy
        // admits with the prepend tag stripped post-policy.
        manager.handle_update(test_routes_received(
            member_a,
            vec![make_route_with_lp(prefix, a_addr, 300)],
        ));
        drain_route_chunks(&mut manager);
        register_test_peer(&mut manager, peer_v4(b_addr), 0);
        let old_lane = make_route_with_lp(prefix, b_addr, 100);
        let mut new_lane = make_route_with_lp(prefix, b_addr, 200);
        new_lane.path_id = 1;
        AttrSet::edit(&mut new_lane.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![DENIED_MARK]));
            attrs.push(PathAttribute::LargeCommunities(vec![control]));
        });
        manager.handle_update(test_routes_received(
            peer_v4(b_addr),
            vec![old_lane, new_lane],
        ));
        drain_route_chunks(&mut manager);
        assert!(manager.dirty_peers.is_empty());

        let path_copies = |route: &Route| {
            route
                .as_path()
                .into_iter()
                .flat_map(|path| path.segments.iter())
                .flat_map(|segment| match segment {
                    AsPathSegment::AsSequence(asns) | AsPathSegment::AsSet(asns) => asns.as_slice(),
                })
                .filter(|&&asn| asn == 65_001)
                .count()
        };
        let mut wire_a = HashMap::new();
        let drain = |rx: &mut mpsc::Receiver<OutboundRouteUpdate>| {
            std::iter::from_fn(|| rx.try_recv().map(delivered).ok())
                .collect::<Vec<OutboundRouteUpdate>>()
        };
        let apply = |updates: &[OutboundRouteUpdate], wire: &mut HashMap<(Prefix, u32), Route>| {
            for update in updates {
                for key in update.unicast_withdrawals() {
                    wire.remove(key);
                }
                for (index, route) in update.announce.iter().enumerate() {
                    if update.announces(index)
                        && update.announce_source_exclusion != Some(route.peer)
                    {
                        wire.insert((route.prefix, route.path_id), route.clone());
                    }
                }
            }
        };
        let initial_a_updates = drain(&mut rx_a);
        apply(&initial_a_updates, &mut wire_a);
        drop(drain(&mut rx_c));
        let initial_a = wire_a
            .get(&(Prefix::V4(prefix), 0))
            .expect("winner source starts with the runner-up substitution");
        assert_eq!(initial_a.peer, peer_v4(b_addr));
        assert_eq!(path_copies(initial_a), 1, "old lane is unprepended");

        let movers: Vec<PeerId> = if warm_destination {
            vec![member_a]
        } else {
            vec![member_a, member_c]
        };
        let pending = manager
            .apply_export_policy_replacements_deferring_residual(batch_replacements(
                &movers,
                &new_policy,
            ))
            .expect("authoritative reload commits or hands back");
        while manager.optional_destination_retirement_active() {
            manager.advance_optional_destination_retirement();
        }
        finish_paced_replacements(&mut manager, pending, &new_policy);
        assert!(manager.dirty_peers.is_empty());

        let post_a_updates = drain(&mut rx_a);
        assert!(
            post_a_updates
                .iter()
                .all(|update| update.unicast_withdrawals().next().is_none()),
            "warm_destination={warm_destination}: replace the lane without withdrawing it"
        );
        apply(&post_a_updates, &mut wire_a);
        let final_a = wire_a
            .get(&(Prefix::V4(prefix), 0))
            .expect("winner source still advertises the lane");
        assert_eq!(
            path_copies(final_a),
            2,
            "warm_destination={warm_destination}: new lane source carries RS:101 toward its source\n\
             final route: {final_a:?}"
        );
        assert_eq!(final_a.peer, peer_v4(b_addr));
        assert!(final_a.communities().contains(&TAG));
        assert_eq!(final_a.large_communities(), []);
    }
}
