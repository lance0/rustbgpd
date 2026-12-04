//! Compare two RS clients' complete TCP traces with a serially acknowledged control.
use super::*;
use rustbgpd_rib::{ExportPolicyCohortOutcome, PeerExportPolicyReplacement};

const CLIENT_AS: u32 = 65_002;
const OLD: u32 = 0xfde8_0011;
const NEW: u32 = 0xfde8_0022;
const SEED: u8 = 7;
const BEFORE: u8 = 8;
const AFTER: u8 = 9;
const REMOVED: u8 = 10;
const WITNESS_TAG: u32 = 0xfde8_1000;

fn policy(tag: u32, deny_after: bool) -> PolicyChain {
    let mut entries = vec![statement(
        PolicyAction::Permit,
        Some(Prefix::V4(v4_prefix(SEED))),
        None,
        RouteModifications {
            communities_add: vec![tag],
            ..RouteModifications::default()
        },
    )];
    if deny_after {
        entries.push(statement(
            PolicyAction::Deny,
            Some(Prefix::V4(v4_prefix(AFTER))),
            None,
            RouteModifications::default(),
        ));
    }
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn marker(n: u8) -> RibUpdate {
    tagged_marker(n, WITNESS_TAG)
}

fn tagged_marker(n: u8, tag: u32) -> RibUpdate {
    let mut route = make_sourced_route(C, v4_prefix(n), 65_100);
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.push(PathAttribute::Communities(vec![tag]));
    });
    RibUpdate::RoutesReceived {
        peer: PeerId::from_ipv4(C),
        session_id: 0,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

async fn established_clients(overlap: bool) -> Run {
    let mut run = Run::start(false);
    for addr in [A, B] {
        let mut peer = PeerConfig::new(LOCAL_ASN, CLIENT_AS, CLUSTER_ID);
        peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
        let mut config = TransportConfig::new(peer, SocketAddr::new(addr.into(), 179));
        config.route_server_client = true;
        config.rs_control_communities = true;
        run.establish(addr, config, policy(OLD, false)).await;
    }
    register_test_source(&run.rib_tx, PeerId::from_ipv4(C), 0).await;
    let mut seeded = vec![make_sourced_route(C, v4_prefix(SEED), 65_100)];
    if overlap {
        // 0:65002 suppresses these permitted table rows on both sockets.
        let mut filler = seeded[0].clone();
        AttrSet::edit(&mut filler.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![CLIENT_AS]));
        });
        seeded.extend((0..4_097).map(|i| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a40_0000_u32 + i), 32)),
            ..filler.clone()
        }));
    }
    run.routes(C, seeded, vec![]).await;
    run.settle().await;
    run
}

async fn stage_commit(
    run: &mut Run,
) -> oneshot::Receiver<Result<ExportPolicyCohortOutcome, String>> {
    let peers = [A, B].map(PeerId::from_ipv4);
    let (reply, prepared) = oneshot::channel();
    run.send(RibUpdate::PrepareExportPolicyDestination {
        preparation: None,
        peer: peers[0],
        export_policy: Some(policy(NEW, false)),
        reply,
    })
    .await;
    prepared.await.unwrap().unwrap();

    let (reply, committed) = oneshot::channel();
    run.rib_tx
        .try_send(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: peers
                .map(|peer| PeerExportPolicyReplacement {
                    original_registration: None,
                    peer,
                    export_policy: Some(policy(NEW, false)),
                })
                .into(),
            reply,
        })
        .unwrap();
    committed
}

async fn exercise(overlap: bool, restore: bool) -> BTreeMap<Ipv4Addr, WireTrace> {
    let mut run = Box::pin(established_clients(overlap)).await;
    let peers = [A, B].map(PeerId::from_ipv4);
    let initial = rustbgpd_rib::source_retirement_policy_deferrals();
    let mut committed = stage_commit(&mut run).await;
    if !overlap {
        assert_eq!(
            (&mut committed).await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::Committed
        );
    }
    let (reply, mut pending) = oneshot::channel();
    run.rib_tx
        .try_send(RibUpdate::PrepareExportPolicyDestination {
            preparation: None,
            peer: peers[0],
            export_policy: Some(policy(OLD, false)),
            reply,
        })
        .unwrap();
    if !overlap {
        (&mut pending).await.unwrap().unwrap();
    }
    run.rib_tx
        .try_send(RibUpdate::EndOfRib {
            peer: PeerId::from_ipv4(C),
            session_id: 0,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        })
        .unwrap();
    run.rib_tx.try_send(marker(BEFORE)).unwrap();
    if !overlap {
        run.settle().await;
    }
    let replacements = vec![PeerExportPolicyReplacement {
        original_registration: None,
        peer: peers[0],
        export_policy: Some(policy(NEW, true)),
    }];
    let (reply, mut applied) = oneshot::channel();
    let effective = if restore {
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
    run.rib_tx.try_send(effective).unwrap();
    if !overlap {
        assert_eq!((&mut applied).await.unwrap().unwrap().applied, 1);
    }
    run.rib_tx.try_send(marker(AFTER)).unwrap();
    if overlap {
        assert_eq!(
            committed.await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::Committed
        );
        assert_eq!(applied.await.unwrap().unwrap().applied, 1);
        assert_eq!(
            rustbgpd_rib::source_retirement_policy_deferrals() - initial,
            2
        );
    }
    run.settle().await;
    run.finish()
        .await
        .frames
        .into_iter()
        .map(|(peer, frames)| (peer, trace(&frames)))
        .collect()
}

#[tokio::test]
async fn effective_policy_waiting_for_retirement_preserves_per_receiver_tcp_updates() {
    for restore in [false, true] {
        let serial = Box::pin(exercise(false, restore)).await;
        let overlap = Box::pin(exercise(true, restore)).await;
        assert_eq!(
            overlap, serial,
            "per-prefix NLRI, attribute bytes, withdrawals and EoRs"
        );
        for (addr, wire) in overlap {
            let key = |n| ((1, 1), vec![24, 10, 200, n]);
            assert_eq!(wire.events.len(), if addr == A { 2 } else { 3 });
            assert!(wire.events.contains_key(&key(SEED)));
            let expected = [
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65_100])],
                }),
                PathAttribute::NextHop(C),
                PathAttribute::Communities(vec![WITNESS_TAG]),
            ];
            for n in [BEFORE, AFTER] {
                if addr == A && n == AFTER {
                    assert!(
                        !wire.events.contains_key(&key(n)),
                        "transient denied export"
                    );
                    continue;
                }
                let events = &wire.events[&key(n)];
                assert_eq!(events.len(), 1);
                let (nlri, attrs) = &events[0];
                assert_eq!(nlri, &key(n).1);
                let (raw, _) = attrs.as_ref().unwrap();
                let attrs =
                    rustbgpd_wire::attribute::decode_path_attributes(raw, true, &[]).unwrap();
                assert_eq!(attrs.len(), expected.len());
                assert!(
                    expected.iter().all(|attribute| attrs.contains(attribute)),
                    "{attrs:?}"
                );
            }
        }
    }
}

async fn chunk_intake_trace(overlap: bool) -> BTreeMap<Ipv4Addr, WireTrace> {
    let mut run = Box::pin(established_clients(overlap)).await;
    run.send(marker(REMOVED)).await;
    run.settle().await;
    let initial = rustbgpd_rib::source_retirement_policy_deferrals();
    let mut committed = stage_commit(&mut run).await;
    if !overlap {
        assert_eq!(
            (&mut committed).await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::Committed
        );
    }
    let eor = || RibUpdate::EndOfRib {
        peer: PeerId::from_ipv4(C),
        session_id: 0,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    };
    // Default native transport input: a FIFO EoR closes this one-row window.
    run.rib_tx.try_send(marker(BEFORE)).unwrap();
    run.rib_tx.try_send(eor()).unwrap();
    if !overlap {
        run.settle().await;
    }
    // Both replacements have the same source, key and value. Their exact
    // wire result is stable even if the ordinary elapsed window closes
    // between them. The actor test separately counts the coalescing seam.
    run.rib_tx
        .try_send(RibUpdate::WireRoutesReceived(
            rustbgpd_rib::update::WireRoutesReceived::new(
                tagged_marker(BEFORE, WITNESS_TAG + 2),
                0,
            ),
        ))
        .unwrap();
    run.rib_tx
        .try_send(tagged_marker(BEFORE, WITNESS_TAG + 2))
        .unwrap();
    run.rib_tx.try_send(eor()).unwrap();
    // A withdrawal can use the existing chunk budget with an effective
    // policy at the next FIFO slot. The policy only permits AFTER on B.
    run.routes(C, vec![], vec![Prefix::V4(v4_prefix(REMOVED))])
        .await;
    let (reply, mut applied) = oneshot::channel();
    run.rib_tx
        .try_send(RibUpdate::ApplyPacedExportPolicies {
            replacements: vec![PeerExportPolicyReplacement {
                original_registration: None,
                peer: PeerId::from_ipv4(A),
                export_policy: Some(policy(NEW, true)),
            }],
            cost: None,
            reply,
        })
        .unwrap();
    if !overlap {
        assert_eq!((&mut applied).await.unwrap().unwrap().applied, 1);
    }
    run.rib_tx.try_send(marker(AFTER)).unwrap();
    if overlap {
        assert_eq!(
            committed.await.unwrap().unwrap(),
            ExportPolicyCohortOutcome::Committed
        );
        assert_eq!(applied.await.unwrap().unwrap().applied, 1);
        // This barrier was held by the OLD owner after the paired input.
        assert_eq!(
            rustbgpd_rib::source_retirement_policy_deferrals() - initial,
            1
        );
    }
    run.settle().await;
    for receiver in &run.receivers {
        run.rib_tx
            .try_send(RibUpdate::RouteRefreshRequest {
                peer: PeerId::from_ipv4(receiver.addr),
                session_id: receiver.session.session_identity.id,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            })
            .unwrap();
    }
    run.settle().await;
    run.routes(C, vec![], vec![Prefix::V4(v4_prefix(BEFORE))])
        .await;
    run.settle().await;
    run.finish()
        .await
        .frames
        .into_iter()
        .map(|(peer, frames)| (peer, trace(&frames)))
        .collect()
}

#[tokio::test]
async fn single_chunk_retirement_intake_preserves_receiver_tcp_order() {
    let serial = Box::pin(chunk_intake_trace(false)).await;
    let overlap = Box::pin(chunk_intake_trace(true)).await;
    assert_eq!(
        overlap, serial,
        "per-receiver NLRI, raw attributes, withdrawal and EoR coverage"
    );
    let key = ((1, 1), vec![24, 10, 200, BEFORE]);
    assert_eq!(overlap.keys().copied().collect::<Vec<_>>(), vec![A, B]);
    let removed = ((1, 1), vec![24, 10, 200, REMOVED]);
    let later = ((1, 1), vec![24, 10, 200, AFTER]);
    for (receiver, wire) in &overlap {
        if *receiver == A {
            assert!(
                !wire.events.contains_key(&later),
                "later route transiently escaped the policy barrier"
            );
        } else {
            assert!(wire.state.contains_key(&later));
        }
        let removed_events = &wire.events[&removed];
        assert!(
            matches!(&removed_events[..], [(up,Some(_)),(down,None)] if up == &removed.1 && down == &removed.1)
        );
        assert!(!wire.state.contains_key(&removed));
        let events = &wire.events[&key];
        assert!(events.iter().all(|(nlri, _)| nlri == &key.1));
        let tags: Vec<_> = events
            .iter()
            .map(|(_, attrs)| {
                attrs.as_ref().map(|(raw, _)| {
                    rustbgpd_wire::attribute::decode_path_attributes(raw, true, &[])
                        .unwrap()
                        .into_iter()
                        .find_map(|a| {
                            if let PathAttribute::Communities(tags) = a {
                                Some(tags)
                            } else {
                                None
                            }
                        })
                        .unwrap()
                })
            })
            .collect();
        assert_eq!(
            tags,
            vec![
                Some(vec![WITNESS_TAG]),
                Some(vec![WITNESS_TAG + 2]),
                Some(vec![WITNESS_TAG + 2]),
                None
            ]
        );
        assert!(!wire.state.contains_key(&key));
        assert_eq!(
            wire.eors[&(1, 1)].last().unwrap().get(&key),
            Some(&3),
            "the refresh EoR follows the current replacement and precedes withdrawal"
        );
    }
}
