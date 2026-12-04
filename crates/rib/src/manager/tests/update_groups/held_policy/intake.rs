use super::*;

// One accepted actor command, not a time benchmark. Each new /64 is absent
// from the OLD group's immutable universe. The identically sized free-family
// payload must arrive during this call, not after IPv4 selection resumes.
#[test]
fn ample_credit_immediate_writer_tracks_all_new_free_family_identities() {
    let visits = intake(2, 1025, 0, false);
    assert!(visits.into_iter().all(|n| n == 2 * 1025));
}

#[test]
fn synchronous_evidence_work_tracks_admissions_not_table_or_refused_writers() {
    for receivers in [8, 32] {
        let base = intake(receivers, 4, 128, false);
        let doubled = intake(receivers, 4, 256, false);
        let more = intake(receivers, 8, 256, false);
        let full = intake(receivers, 4, 256, true);
        assert_eq!(base, doubled);
        for ((base, more), full) in base.into_iter().zip(more).zip(full) {
            assert_eq!(base, receivers * 4);
            assert_eq!(more, base * 2);
            assert_eq!(full, (receivers - 1) * 4);
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one actor dispatch is measured against the same clients' observed initial and final tables"
)]
fn intake(receivers: usize, new_rows: usize, stable_rows: usize, blocked: bool) -> [usize; 3] {
    use crate::manager::slice_timing::group_work;
    use std::net::Ipv6Addr;
    let base = u128::from("2001:db8:7700::".parse::<Ipv6Addr>().unwrap());
    let source = Ipv4Addr::new(192, 0, 2, 54);
    let block = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::from(base), 48));
    let held_new = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let mut old = deny_prefixes_chain(&[block, held_new]);
    old.policies[0].policy.entries[0].ge = Some(64);
    old.policies[0].policy.entries[0].le = Some(64);
    let mut fleet = replacement_readiness_fleet_n(&old, u8::try_from(receivers + 2).unwrap());
    let gone = Prefix::V4(fleet.shared_prefix);
    let denied = Prefix::V6(Ipv6Prefix::new(
        Ipv6Addr::from(base + (65535u128 << 64)),
        64,
    ));
    let free_old = Prefix::V6(Ipv6Prefix::new("2001:db8:54::".parse().unwrap(), 48));
    let new = if stable_rows > 0 {
        deny_prefixes_chain(&[gone, denied, free_old])
    } else {
        deny_prefixes_chain(&[gone, denied])
    };
    fleet
        .manager
        .replace_peer_export_policy_synchronously(fleet.members[receivers + 1], Some(new.clone()))
        .unwrap();
    let added: Vec<_> = (0..new_rows as u128)
        .map(|i| Prefix::V6(Ipv6Prefix::new(Ipv6Addr::from(base + (i << 64)), 64)))
        .collect();
    let unchanged_base = u128::from("2001:db8:7701::".parse::<Ipv6Addr>().unwrap());
    let rows: Vec<_> = added
        .iter()
        .copied()
        .chain([denied])
        .chain((0..stable_rows as u128).map(|i| {
            Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::from(unchanged_base + (i << 64)),
                64,
            ))
        }))
        .collect();
    for chunk in rows.chunks(128) {
        let announced = chunk
            .iter()
            .map(|p| {
                let Prefix::V6(p) = p else { unreachable!() };
                let mut r = make_v6_route(*p, "2001:db8::54".parse().unwrap());
                set_peer(&mut r, peer_v4(source));
                r
            })
            .collect();
        fleet.manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id: 0,
            announced,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        while fleet.manager.process_next_route_chunk() {}
        for rx in &mut fleet.receivers {
            while rx.try_recv().map(delivered).is_ok() {}
        }
    }
    let mut clients: Vec<Client> = (0..receivers).map(|_| Client::default()).collect();
    for (i, client) in clients.iter_mut().enumerate() {
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            fleet
                .manager
                .handle_route_refresh_request(fleet.members[i], afi, Safi::Unicast);
            client.read(&mut fleet.receivers[i]);
            client.markers = 0; // this refresh is complete before requesting the other family
        }
        assert!(client.routes.contains_key(&(gone, 0)));
        assert!(
            client.routes.contains_key(&(free_old, 0)),
            "missing OLD IPv6 baseline on client {i}"
        );
        assert!(added.iter().all(|p| !client.routes.contains_key(&(*p, 0))));
        assert!(!client.routes.contains_key(&(held_new, 0)));
        assert!(!client.routes.contains_key(&(denied, 0)));
        client.order.clear();
        client.markers = 0;
    }
    let _waiter = arm(&mut fleet);
    let m = &mut fleet.manager;
    let sender = m.outbound_peers[&fleet.members[0]].clone();
    let _permits: Vec<_> = (0..if blocked { sender.capacity() } else { 0 })
        .map(|_| sender.clone().try_reserve_owned().unwrap())
        .collect();
    let before_credit = m.pending_group_admitted.bytes();
    let before = group_work();
    let (reply, mut answer) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: batch_replacements(&fleet.members[..receivers], &new),
        reply,
    });
    assert_eq!(
        answer
            .try_recv()
            .expect("ordinary accepted policy answered in the same dispatch")
            .unwrap(),
        [] as [PeerId; 0]
    );
    let after = group_work();
    let dif = |key| after.get(key).copied().unwrap_or(0) - before.get(key).copied().unwrap_or(0);
    for (i, client) in clients.iter_mut().enumerate() {
        let mut envelopes = 0;
        let mut rows = 0;
        while let Ok(u) = fleet.receivers[i].try_recv().map(delivered) {
            envelopes += 1;
            for &k in u.unicast_withdrawals() {
                assert_eq!(k, (free_old, 0), "a held or never-sent key was withdrawn");
                assert!(client.routes.remove(&k).is_some());
            }
            for r in u
                .announce
                .iter()
                .filter(|r| Some(r.peer) != u.announce_source_exclusion)
            {
                rows += 1;
                client
                    .routes
                    .insert((r.prefix, r.path_id), (r.peer, r.communities().to_vec()));
            }
            assert_eq!(u.end_of_rib, [] as [(Afi, Safi); 0]);
        }
        let funded = !(blocked && i == 0);
        assert_eq!(rows, if funded { added.len() } else { 0 });
        assert!(added.iter().all(|p| {
            client
                .routes
                .get(&(*p, 0))
                .is_some_and(|(peer, _)| *peer == peer_v4(source))
                == funded
        }));
        assert!(!client.routes.contains_key(&(held_new, 0)));
        assert!(!client.routes.contains_key(&(denied, 0)));
        let recorded = added
            .iter()
            .filter(|&&p| {
                m.initial_group_admitted(fleet.members[i])
                    .is_some_and(|proof| proof.contains(&ExactExportKey::Unicast(p, 0)))
            })
            .count();
        let held = client.routes.contains_key(&(gone, 0));
        if new_rows > 1024 {
            eprintln!(
                "immediate free intake member={i} envelopes={envelopes} new_ids={rows} exact_new_ids={recorded} held_old={held} fallback={:?}",
                m.group_recovery_fallback(fleet.members[i])
            );
        }
        assert!(m.group_recovery_fallback(fleet.members[i]).is_none());
        assert_eq!(recorded, rows);
        let proof = m
            .initial_group_admitted(fleet.members[i])
            .expect("funded OLD list");
        assert!(!proof.contains(&ExactExportKey::Unicast(held_new, 0)));
        assert!(!proof.contains(&ExactExportKey::Unicast(denied, 0)));
        assert_eq!(
            proof.contains(&ExactExportKey::Unicast(free_old, 0)),
            !funded || stable_rows == 0
        );
        assert_eq!(
            client.routes.contains_key(&(free_old, 0)),
            !funded || stable_rows == 0
        );
        assert!(held);
    }
    let removals = (receivers - usize::from(blocked)) * usize::from(stable_rows > 0);
    assert_eq!(dif("held_policy_count_withdrawals"), removals);
    assert_eq!(dif("held_policy_apply_withdrawal_visits"), 3 * removals);
    eprintln!(
        "immediate free intake members={receivers} accepted={new_rows} stable={stable_rows} blocked={blocked} daemon_bytes_before={before_credit} after={} peak={} reserve={} count={} apply={}",
        m.pending_group_admitted.bytes(),
        m.pending_group_admitted.peak_bytes(),
        dif("held_policy_reserve_candidates"),
        dif("held_policy_count_candidates"),
        dif("held_policy_apply_candidates")
    );
    [
        "held_policy_reserve_candidates",
        "held_policy_count_candidates",
        "held_policy_apply_candidates",
    ]
    .map(dif)
}
