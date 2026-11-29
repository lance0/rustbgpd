use super::*;
use crate::manager::tests::lifecycle::test_routes_received;
use crate::update::PeerExportPolicyReplacement;

async fn admit_policy(
    manager: &mut RibManager,
    primary: &mpsc::Sender<RibUpdate>,
    general: &mpsc::Sender<RibUpdate>,
    on_general: bool,
    update: RibUpdate,
) {
    if on_general {
        general.try_send(update).unwrap();
        manager.drain_queries(1);
    } else {
        primary.try_send(update).unwrap();
        assert!(manager.drain_ready_updates().await);
    }
}

// Check the entire prefix stream, including a forbidden announce followed by a withdrawal.
fn assert_marker(
    receiver: &mut mpsc::Receiver<OutboundRouteUpdate>,
    expected: &Route,
    announcements: usize,
) {
    let mut seen = 0;
    while let Ok(update) = receiver.try_recv().map(delivered) {
        assert!(
            update
                .unicast_withdrawals()
                .all(|(prefix, _)| *prefix != expected.prefix)
        );
        for (i, row) in update.announce.iter().enumerate() {
            if row.prefix == expected.prefix && update.announce_source_exclusion != Some(row.peer) {
                assert_eq!(row.peer, expected.peer);
                assert_eq!(row.path_id, expected.path_id);
                assert_eq!(row.next_hop, expected.next_hop);
                assert_eq!(row.attributes, expected.attributes);
                assert!(update.next_hop_override.get(i).is_none_or(Option::is_none));
                seen += 1;
            }
        }
    }
    assert_eq!(seen, announcements);
}

#[tokio::test]
async fn routes_pass_an_optional_prepare_and_follow_an_effective_policy_on_either_lane() {
    for restore in [false, true] {
        let (mut manager, peers, mut receivers) = rs_fixture(2, 8);
        let (primary, rx) = mpsc::channel(16);
        manager.rx = rx;
        let (general, rx) = mpsc::channel(16);
        manager.query_rx = rx;
        let active = one_prefix_chain(0xFDE8_2102);
        let (source, _) = complete_prestage(&mut manager, peers[0], &active);
        commit_fenced(&mut manager, &peers, &active);
        let (reply, mut prepared) = oneshot::channel();
        admit_policy(
            &mut manager,
            &primary,
            &general,
            !restore,
            RibUpdate::PrepareExportPolicyDestination {
                peer: peers[0],
                export_policy: Some(one_prefix_chain(0xFDE8_2101)),
                reply,
            },
        )
        .await;
        let before = source_route(40, 137, false);
        // The reload's deferred refresh replies put EoR on the primary FIFO.
        // Its source differs from the pending Prepare target.
        primary
            .try_send(RibUpdate::EndOfRib {
                peer: peers[1],
                session_id: 0,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            })
            .unwrap();
        primary
            .try_send(test_routes_received(before.peer, vec![before.clone()]))
            .unwrap();
        assert!(
            manager.drain_ready_updates().await,
            "the unrelated EoR was held"
        );
        assert!(
            manager.drain_ready_updates().await,
            "the marker waited behind the EoR"
        );
        drain_route_chunks(&mut manager);
        for receiver in &mut receivers {
            assert_marker(receiver, &before, 1);
        }
        assert_eq!(manager.transition_source_retiring(), Some(source));
        assert!(matches!(
            prepared.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        let after = source_route(41, 181, false);
        let deny = deny_chain(fixture_prefix(41));
        let replacements = vec![PeerExportPolicyReplacement {
            peer: peers[0],
            export_policy: Some(deny.clone()),
        }];
        let (reply, response) = oneshot::channel();
        let policy = if restore {
            RibUpdate::RestorePacedExportPolicies {
                replacements,
                cost: None,
                reply,
            }
        } else {
            RibUpdate::ApplyPacedExportPolicies {
                replacements,
                cost: None,
                reply,
            }
        };
        // A restore remains mandatory when the caller leaves.
        let forward = (!restore).then_some(response);
        admit_policy(&mut manager, &primary, &general, restore, policy).await;
        let later_eor = RibUpdate::EndOfRib {
            peer: peers[1],
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        };
        primary.try_send(later_eor).unwrap();
        primary
            .try_send(test_routes_received(after.peer, vec![after.clone()]))
            .unwrap();
        assert!(
            !manager.drain_ready_updates().await,
            "an effective policy orders the later EoR"
        );
        drain_route_chunks(&mut manager);
        let actor = tokio::spawn(manager.run_actor());
        let manager = finish_actor(primary, actor).await;
        if let Some(response) = forward {
            assert_eq!(response.await.unwrap().unwrap().applied, 1);
        }
        assert_eq!(manager.export_policy_for(peers[0]), Some(&deny));
        assert_marker(&mut receivers[0], &after, 0);
        assert_marker(&mut receivers[1], &after, 1);
    }
}
