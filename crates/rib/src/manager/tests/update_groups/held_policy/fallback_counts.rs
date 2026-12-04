use super::*;

fn reported(manager: &mut RibManager, peer: PeerId) -> usize {
    let (reply, mut count) = oneshot::channel();
    manager.handle_update(RibUpdate::QueryAdvertisedCount { peer, reply });
    count.try_recv().unwrap()
}

fn register_mover(
    fleet: &mut BatchedPcbFleet,
    peer: PeerId,
    owner: u64,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    fleet
        .manager
        .handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 0,
            encoder: Arc::new(CohortExactEncoder {
                owner,
                profile: 54,
                max_len: 192,
                generation: AtomicUsize::new(0),
                advance_generation: false,
                probes: Arc::clone(&fleet.probes),
                reuses: Arc::clone(&fleet.reuses),
            }),
        });
    register_direct_peer_with_families(
        &mut fleet.manager,
        peer,
        vec![FAMILY, (Afi::Ipv6, Safi::Unicast)],
    )
}

#[test]
fn release_page_reports_only_writer_admissions_even_when_its_proof_is_lost() {
    // The fixture encoder rates tagged odd IPv4 prefixes at 192 bytes and
    // even ones at 256. Both new keys are permitted; only one fits a mover.
    const TAG: u32 = 0xfde8_0002;
    let source = Ipv4Addr::new(192, 0, 2, 54);
    let fits = Ipv4Prefix::new(Ipv4Addr::new(198, 18, 1, 0), 24);
    let oversized = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
    let old = deny_prefixes_chain(&[Prefix::V4(fits), oversized]);
    let next = community_chain(TAG);
    let mut fleet = replacement_readiness_fleet(&old);
    let kept = Prefix::V4(fleet.shared_prefix);
    distribute_direct_route(&mut fleet.manager, source, fits);
    let incumbent = fleet.members[3];
    fleet
        .manager
        .replace_peer_export_policy_synchronously(incumbent, Some(next.clone()))
        .unwrap();
    let mut wide = Client::default();
    wide.read(&mut fleet.receivers[3]);
    for p in [Prefix::V4(fits), oversized] {
        assert_eq!(wide.routes[&(p, 0)], (peer_v4(source), vec![TAG]));
    }

    let endpoints = [5, 6].map(|n| (peer_v4(Ipv4Addr::new(10, 55, 0, n)), u64::from(n)));
    let movers = endpoints.map(|(peer, _)| peer);
    let mut receivers = endpoints.map(|(peer, owner)| register_mover(&mut fleet, peer, owner));
    fleet
        .manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&movers, &old))
        .unwrap();
    let mut clients: [Client; 2] = Default::default();
    for ((peer, rx), client) in movers.into_iter().zip(&mut receivers).zip(&mut clients) {
        while rx.try_recv().map(delivered).is_ok() {}
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            fleet
                .manager
                .handle_route_refresh_request(peer, afi, Safi::Unicast);
            client.read(rx);
            client.markers = 0;
        }
        assert!(client.routes.contains_key(&(kept, 0)));
        assert!(!client.routes.contains_key(&(Prefix::V4(fits), 0)));
        assert!(!client.routes.contains_key(&(oversized, 0)));
        assert_eq!(client.routes.len(), 3); // one IPv4 + two unheld IPv6
        assert_eq!(reported(&mut fleet.manager, peer), client.routes.len());
    }
    let _waiter = arm(&mut fleet);
    let m = &mut fleet.manager;
    for peer in movers {
        m.owe_eor(peer, FAMILY);
    }
    m.apply_export_policy_replacements_synchronously(batch_replacements(&movers, &next))
        .unwrap();
    for (client, rx) in clients.iter_mut().zip(&mut receivers) {
        client.read(rx);
        assert_eq!(client.routes.len(), 3);
        assert_eq!(client.markers, 0);
    }

    m.expire_selection_deferral();
    m.pending_group_admitted.fail_next_allocation_for_test();
    let mut observations = [None; 2];
    for _ in 0..64 {
        if m.unicast_release_runnable() {
            m.advance_unicast_release();
        } else if m.next_late_release_join().is_some() {
            m.recover_late_release_join();
        } else {
            break;
        }
        // Deliberately do not service the dirty retry. Sample at the turn
        // that actually wrote the outside-OLD identity, not at convergence.
        for i in 0..2 {
            let client = &mut clients[i];
            client.read(&mut receivers[i]);
            if observations[i].is_none() && client.routes.contains_key(&(Prefix::V4(fits), 0)) {
                assert_eq!(
                    client.routes[&(Prefix::V4(fits), 0)],
                    (peer_v4(source), vec![TAG])
                );
                assert_eq!(client.routes[&(kept, 0)], (peer_v4(source), vec![TAG]));
                assert!(!client.routes.contains_key(&(oversized, 0)));
                assert_eq!(client.routes.len(), 4);
                let refused = m.group_recovery_fallback(movers[i]).map(
                    rustbgpd_telemetry::reason_labels::UpdateGroupRecoveryFallbackCause::as_str,
                );
                observations[i] = Some((refused, reported(m, movers[i]), client.routes.len()));
            }
        }
        if observations.iter().all(Option::is_some) {
            break;
        }
    }
    let mut observed =
        observations.map(|row| row.expect("both release writers admitted the fitting route"));
    observed.sort_unstable();
    assert_eq!(
        observed,
        [(None, 4, 4), (Some("allocation_failure"), 4, 4)],
        "(fallback cause, advertised count, receiver identities)"
    );
}
