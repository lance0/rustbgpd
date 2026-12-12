use super::*;
use crate::update::PeerExportPolicyReplacement;

#[test]
fn authoritative_destination_requires_only_single_best_unicast() {
    let v6 = [(Afi::Ipv6, Safi::Unicast)];
    let evpn = [(Afi::L2Vpn, Safi::Evpn)];
    let mixed = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv4, Safi::MplsVpn)];
    let labeled = [DUAL[0], (Afi::Ipv4, Safi::LabeledUnicast)];
    let flowspec = [DUAL[0], (Afi::Ipv6, Safi::FlowSpec)];
    for (families, per_client_best, paged) in [
        (&v6[..], false, true),
        (&DUAL[..], false, true),
        (&labeled[..], false, false),
        (&flowspec[..], false, false),
        (&evpn[..], false, false),
        (&mixed[..], false, false),
        (&v6[..], true, false),
    ] {
        let (mut manager, _primary, _) = fixture(0);
        let peer = receiver(1);
        let (tx, _out) = mpsc::channel(32);
        let mut up = test_peer_up(peer, 1, tx);
        let RibUpdate::PeerUp {
            sendable_families,
            per_client_best: best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        families.clone_into(sendable_families);
        *best = per_client_best;
        manager.handle_update(up);
        let prefix = prefixes(1)[1];
        manager.handle_update(test_routes_received(
            peer_v4(SOURCE),
            vec![route(prefix, SOURCE, 100)],
        ));
        drain_route_chunks(&mut manager);
        let old_group = manager.grouped_member_of(peer);
        let destination = deny_default_prefix_chain();
        let (reply, mut ack) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: vec![PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(destination.clone()),
            }],
            reply,
        });
        assert_eq!(
            manager.first_group_build.is_some(),
            paged,
            "{families:?}, per-client-best={per_client_best}"
        );
        if paged {
            assert!(matches!(
                ack.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            assert_eq!(manager.grouped_member_of(peer), old_group);
            assert!(manager.export_policy_for(peer).is_none());
            for _ in 0..64 {
                if manager.first_group_build.is_none() {
                    break;
                }
                manager.advance_first_group_build();
            }
        }
        // The build and the authoritative batch decide separately. The
        // batch cannot share a delta with a receiver of a private family.
        let expected: &[_] = if paged {
            &[]
        } else if !per_client_best {
            &[
                ("reload_build", "ineligible_shape", 1.0),
                ("authoritative_cohort", "ineligible_shape", 1.0),
            ]
        } else {
            &[("reload_build", "ineligible_shape", 1.0)]
        };
        crate::manager::tests::assert_paced_fallbacks(&manager.metrics, expected);
        let deferred = ack.try_recv().expect("one terminal reply").unwrap();
        if deferred.is_empty() {
            assert_eq!(manager.export_policy_for(peer), Some(&destination));
        } else {
            assert!(!paged);
            assert_eq!(deferred, [peer]);
            assert!(manager.export_policy_for(peer).is_none());
        }
    }
}

#[test]
fn absent_restore_targets_still_count_for_duplicates_and_receipts() {
    use crate::PeerExportPolicyRestoreReceipt::NotFound;

    let (mut manager, _primary, _) = fixture(1);
    let absent = receiver(2);
    let live = receiver(1);
    let _writer = join(&mut manager, live, 1, &[(Afi::Ipv4, Safi::Unicast)]);
    finish(&mut manager);
    assert!(manager.grouped_member_of(live).is_some());
    for peers in [vec![absent], vec![absent, live, absent]] {
        let duplicate = peers.len() > 1;
        let (reply, mut ack) = oneshot::channel();
        manager.handle_update(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements: peers
                .into_iter()
                .map(|peer| PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(deny_default_prefix_chain()),
                })
                .collect(),
            reply,
        });
        assert!(!manager.accepted_reload_build());
        let answer = ack.try_recv().unwrap();
        if duplicate {
            assert!(answer.unwrap_err().to_string().contains("duplicate peer"));
        } else {
            assert_eq!(answer.unwrap(), [NotFound { peer: absent }]);
        }
        assert!(manager.export_policy_for(live).is_none());
    }
}

#[test]
fn authoritative_batch_with_two_destinations_preserves_the_existing_handoff() {
    let (mut manager, _primary, _) = fixture(0);
    let peers = [receiver(1), receiver(2)];
    let _writers = peers.map(|peer| join(&mut manager, peer, 1, &[(Afi::Ipv4, Safi::Unicast)]));
    let old = manager.grouped_member_of(peers[0]).unwrap();
    assert_eq!(manager.grouped_member_of(peers[1]), Some(old));
    let prefix = prefixes(1)[0];
    manager.handle_update(test_routes_received(
        peer_v4(SOURCE),
        vec![route(prefix, SOURCE, 100)],
    ));
    drain_route_chunks(&mut manager);
    let policies = [deny_default_prefix_chain(), deny_prefixes_chain(&[prefix])];
    let (reply, mut ack) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: peers
            .into_iter()
            .zip(policies)
            .map(|(peer, chain)| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: Some(chain),
            })
            .collect(),
        reply,
    });
    assert!(manager.first_group_build.is_none());
    assert_eq!(ack.try_recv().unwrap().unwrap(), peers);
    for peer in peers {
        assert_eq!(manager.grouped_member_of(peer), Some(old));
        assert!(manager.export_policy_for(peer).is_none());
    }
}

// A batch that leaves every member's export policy as its group's already is
// moves nothing, so its one-turn completion counts no fallback.
#[test]
fn an_authoritative_batch_that_moves_nothing_counts_no_fallback() {
    let (mut manager, _primary, _) = fixture(0);
    let peer = receiver(1);
    let _writer = join(&mut manager, peer, 1, &[(Afi::Ipv4, Safi::Unicast)]);
    // An ORF receiver keeps a private Adj-RIB-Out, and keeps its installed
    // policy here too.
    let private = receiver(2);
    let (tx, _private_out) = mpsc::channel(32);
    let mut up = test_peer_up(private, 1, tx);
    let RibUpdate::PeerUp {
        negotiated_orf_recv,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    manager.handle_update(up);
    assert!(manager.grouped_member_of(private).is_none());
    assert!(manager.outbound_peers.contains_key(&private));
    let prefix = prefixes(1)[0];
    manager.handle_update(test_routes_received(
        peer_v4(SOURCE),
        vec![route(prefix, SOURCE, 100)],
    ));
    drain_route_chunks(&mut manager);
    let (reply, mut ack) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: [peer, private]
            .map(|peer| PeerExportPolicyReplacement {
                original_registration: None,
                peer,
                export_policy: None,
            })
            .into(),
        reply,
    });
    assert!(manager.first_group_build.is_none());
    ack.try_recv().expect("one terminal reply").unwrap();
    crate::manager::tests::assert_paced_fallbacks(&manager.metrics, &[]);
}
