use super::*;

#[test]
fn release_retains_funded_growth_and_sends_the_receivers_exact_current_table() {
    release_growth(false);
}

#[test]
fn failed_growth_during_release_hands_only_that_receiver_to_existing_recovery() {
    release_growth(true);
}

#[expect(
    clippy::too_many_lines,
    reason = "the credit receipt covers setup, every accepted page, and all eight clients' final tables"
)]
fn release_growth(refuse: bool) {
    let source = Ipv4Addr::new(192, 0, 2, 54);
    let fresh = Ipv4Addr::new(198, 18, 0, 0);
    let mut old = deny_prefixes_chain(&[Prefix::V4(Ipv4Prefix::new(fresh, 16))]);
    old.policies[0].policy.entries[0].ge = Some(32);
    old.policies[0].policy.entries[0].le = Some(32);
    let mut fleet = replacement_readiness_fleet_n(&old, 10);
    let dead = Prefix::V4(fleet.shared_prefix);
    let mut next = deny_prefixes_chain(&[dead]);
    let mut tag = deny_statement(fleet.shared_prefix);
    tag.prefix = None;
    tag.action = PolicyAction::Permit;
    tag.modifications.communities_add.push(NEW);
    next.policies[0].policy.entries.push(tag);
    let incumbent = fleet.members[9];
    fleet
        .manager
        .replace_peer_export_policy_synchronously(incumbent, Some(next.clone()))
        .unwrap();
    let stable = Ipv4Addr::new(198, 19, 0, 0);
    let routes: Vec<_> = (0..1025)
        .map(|i| Ipv4Addr::from(u32::from(stable) + i))
        .chain((0..128).map(|i| Ipv4Addr::from(u32::from(fresh) + i)))
        .map(|addr| make_route(Ipv4Prefix::new(addr, 32), source))
        .collect();
    for chunk in routes.chunks(128) {
        fleet.manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced: chunk.to_vec(),
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while fleet.manager.process_next_route_chunk() {}
        for rx in &mut fleet.receivers {
            while rx.try_recv().is_ok() {}
        }
    }
    let mut clients: Vec<Client> = (0..10).map(|_| Client::default()).collect();
    for (i, client) in clients.iter_mut().enumerate() {
        fleet
            .manager
            .handle_route_refresh_request(fleet.members[i], FAMILY.0, FAMILY.1);
        client.read(&mut fleet.receivers[i]);
        assert_eq!(client.routes.len(), if i == 9 { 1154 } else { 1027 });
        assert_eq!(client.routes.contains_key(&(dead, 0)), i != 9);
        client.order.clear();
        client.markers = 0;
    }
    let expected = clients[9].routes.clone();
    assert!(
        expected
            .values()
            .all(|(p, tags)| *p == peer_v4(source) && tags.contains(&NEW))
    );
    let _waiter = arm(&mut fleet);
    let m = &mut fleet.manager;
    let before = m.pending_group_admitted.bytes();
    for &peer in &fleet.members[..8] {
        m.owe_eor(peer, FAMILY);
    }
    m.apply_export_policy_replacements_synchronously(batch_replacements(
        &fleet.members[..8],
        &next,
    ))
    .unwrap();
    for (i, client) in clients[..8].iter_mut().enumerate() {
        // IPv6 is unheld. This receipt compares IPv4 only.
        client.read(&mut fleet.receivers[i]);
        client.routes.retain(|(p, _), _| matches!(p, Prefix::V4(_)));
        assert!(client.routes.contains_key(&(dead, 0)));
        assert!(
            client
                .order
                .iter()
                .all(|(_, p, _)| matches!(p, Prefix::V6(_)))
        );
        client.order.clear();
    }
    m.expire_selection_deferral();
    let mut highest = before;
    let mut max_sparse = 0;
    let mut steps = 0;
    let mut refused = None;
    if refuse {
        m.pending_group_admitted.fail_next_allocation_for_test();
    }
    for _ in 0..1024 {
        if m.unicast_release_runnable() {
            m.advance_unicast_release();
        } else if m.next_late_release_join().is_some() {
            m.recover_late_release_join();
        } else if !m.dirty_peers.is_empty() {
            m.distribute_resync_request();
        } else {
            break;
        }
        steps += 1;
        highest = highest.max(m.pending_group_admitted.bytes());
        for (i, client) in clients[..8].iter_mut().enumerate() {
            client.read(&mut fleet.receivers[i]);
            if let Some(cause) = m.group_recovery_fallback(fleet.members[i]) {
                assert!(refuse);
                assert_eq!(cause.as_str(), "allocation_failure");
                if let Some(other) = refused {
                    assert_eq!(i, other);
                } else {
                    refused = Some(i);
                    assert_eq!(
                        client.markers, 0,
                        "partial release cannot settle the marker"
                    );
                }
            }
            max_sparse = max_sparse.max(
                m.pending_group_admitted
                    .initial_replay_sparse_len(fleet.members[i])
                    .unwrap_or(0),
            );
        }
    }
    assert!(
        max_sparse >= 128,
        "release must actually add new keys outside the OLD universe: {max_sparse}"
    );
    for client in &clients[..8] {
        let v4: HashMap<_, _> = client
            .routes
            .iter()
            .filter(|((p, _), _)| matches!(p, Prefix::V4(_)))
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        assert_eq!(v4, expected);
        assert_eq!(client.markers, 1);
        assert_eq!(client.order.first(), Some(&(false, dead, 0)));
    }
    assert_eq!(refused.is_some(), refuse);
    let episodes = super::super::super::counter_metric_value(
        &m.metrics,
        "bgp_update_group_recovery_fallback_total",
        &[("cause", "allocation_failure")],
    );
    assert!((episodes - f64::from(refuse)).abs() < f64::EPSILON);
    eprintln!(
        "release_growth clients=8 old_v4=1027 current_v4=1154 outside_old=128 max_sparse={max_sparse} turns={steps} credit_before={before} max_after_turn={highest} peak={} settled={}",
        m.pending_group_admitted.peak_bytes(),
        m.pending_group_admitted.bytes()
    );
}
