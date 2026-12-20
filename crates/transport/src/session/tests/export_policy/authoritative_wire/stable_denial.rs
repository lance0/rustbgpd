//! A clean reload keeps the same denied prefix through apply and rollback.
//! Compare every UPDATE on both client sockets with authoritative apply/restore.
use super::*;

const ADDRESSES: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)];
const DENIED: u8 = 3;

fn stable_policy(tag: u32) -> PolicyChain {
    let deny = retention_statement(Some(Prefix::V4(v4_prefix(DENIED))), PolicyAction::Deny);
    let mut permit = retention_statement(None, PolicyAction::Permit);
    permit.modifications.communities_add.push(tag);
    PolicyChain::new(vec![Policy {
        entries: vec![deny, permit],
        default_action: PolicyAction::Deny,
    }])
}

async fn register_rs(primary: &mpsc::Sender<RibUpdate>, address: Ipv4Addr) -> Member {
    let (mut session, socket) = shared_group_member(65001).await;
    session.rib_tx = primary.clone();
    session.peer_ip = address.into();
    session.publish_export_profile();
    primary
        .send(RibUpdate::SetPeerRsControl {
            peer: PeerId::from_ipv4(address),
            session_id: 1,
            rs_control_asn: Some(65001),
        })
        .await
        .unwrap();
    let mut exports = register_export_session(&session, 1, Some(stable_policy(OLD))).await;
    assert_eq!(
        next_export(&mut exports).await.end_of_rib,
        [(Afi::Ipv4, Safi::Unicast)]
    );
    Member {
        session,
        socket,
        exports,
    }
}

async fn change_routes(primary: &mpsc::Sender<RibUpdate>, withdraw: bool) {
    for (source, address) in ADDRESSES.into_iter().enumerate() {
        let i = u8::try_from(source).unwrap();
        let prefixes = std::iter::once(v4_prefix(i)).chain((i == 0).then(|| v4_prefix(DENIED)));
        let (announced, withdrawn) = if withdraw {
            (
                vec![],
                prefixes.map(|prefix| (Prefix::V4(prefix), 0)).collect(),
            )
        } else {
            (
                prefixes
                    .map(|p| make_sourced_route(address, p, 65100 + u32::from(i)))
                    .collect(),
                vec![],
            )
        };
        primary
            .send(RibUpdate::RoutesReceived {
                peer: PeerId::from_ipv4(address),
                session_id: 1,
                announced,
                withdrawn,
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
    }
    let (reply, count) = oneshot::channel();
    primary
        .send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    assert_eq!(count.await.unwrap(), if withdraw { 0 } else { 3 });
}

async fn capture_phase(members: &mut [Member; 2], tag: Option<u32>) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    for (member, source) in members.iter_mut().zip([1_u8, 0]) {
        while let Ok(update) = member.exports.try_recv() {
            member.session.test_drain_outbound(update).await;
        }
        member.session.enqueue_bulk(&Message::Keepalive).unwrap();
        let frame = read_single_raw_bgp_message(&mut member.socket).await;
        let mut buf = Bytes::copy_from_slice(&frame);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("the other member's route must appear before the marker");
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let expected = [Ipv4NlriEntry {
            path_id: 0,
            prefix: v4_prefix(source),
        }];
        if let Some(tag) = tag {
            assert_eq!(parsed.announced, expected);
            assert_eq!(parsed.withdrawn, [] as [rustbgpd_wire::Ipv4NlriEntry; 0]);
            let attributes = [
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65100 + u32::from(source)])],
                }),
                PathAttribute::NextHop(ADDRESSES[usize::from(source)]),
                PathAttribute::Communities(vec![tag]),
            ];
            assert_eq!(parsed.attributes.len(), attributes.len());
            assert!(
                attributes
                    .iter()
                    .all(|attr| parsed.attributes.contains(attr)),
                "{:?}",
                parsed.attributes
            );
        } else {
            assert_eq!(parsed.withdrawn, expected);
            assert!(parsed.announced.is_empty() && parsed.attributes.is_empty());
        }
        assert!(
            matches!(
                read_single_bgp_message(&mut member.socket).await,
                Message::Keepalive
            ),
            "unexpected extra frame"
        );
        frames.push(frame);
    }
    frames
}

async fn stable_denial_wire(clean: bool) -> Vec<Vec<Vec<u8>>> {
    let (primary, rx) = mpsc::channel(16);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let peers = ADDRESSES.map(PeerId::from_ipv4);
    let mut members = [
        register_rs(&primary, ADDRESSES[0]).await,
        register_rs(&primary, ADDRESSES[1]).await,
    ];
    change_routes(&primary, false).await;
    let mut phases = vec![capture_phase(&mut members, Some(OLD)).await];
    for tag in [NEW, OLD] {
        apply_policy(
            &primary,
            peers,
            stable_policy(tag),
            clean,
            tag == OLD && !clean,
        )
        .await;
        phases.push(capture_phase(&mut members, Some(tag)).await);
    }
    change_routes(&primary, true).await;
    phases.push(capture_phase(&mut members, None).await);
    drop((members, primary, query));
    actor.await.unwrap();
    phases
}

async fn apply_policy(
    primary: &mpsc::Sender<RibUpdate>,
    peers: [PeerId; 2],
    target: PolicyChain,
    clean: bool,
    restore: bool,
) {
    let replacements = peers.map(|peer| PeerExportPolicyReplacement {
        original_registration: None,
        peer,
        export_policy: Some(target.clone()),
    });
    if clean {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::PrepareExportPolicyDestination {
                preparation: None,
                peer: peers[0],
                export_policy: Some(target.clone()),
                reply,
            })
            .await
            .unwrap();
        result.await.unwrap().unwrap();
        if !restore {
            let (reply, result) = oneshot::channel();
            primary
                .send(RibUpdate::ReplacePeerExportPolicies {
                    preparation: None,
                    replacements: replacements.into(),
                    reply,
                })
                .await
                .unwrap();
            assert_eq!(
                result.await.unwrap().unwrap(),
                rustbgpd_rib::ExportPolicyCohortOutcome::Committed
            );
            return;
        }
    }
    if restore {
        let receipts = if clean {
            let (reply, result) = oneshot::channel();
            primary
                .send(RibUpdate::RestorePeerExportPolicies {
                    replacements: replacements.into(),
                    reply,
                })
                .await
                .unwrap();
            let rustbgpd_rib::ExportPolicyRestoreOutcome::Committed(receipts) =
                result.await.unwrap().unwrap()
            else {
                panic!("withdrawal-only rollback handed off");
            };
            receipts
        } else {
            let (reply, result) = oneshot::channel();
            primary
                .send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                    replacements: replacements.into(),
                    reply,
                })
                .await
                .unwrap();
            result.await.unwrap().unwrap()
        };
        assert_eq!(
            receipts,
            [peers[1], peers[0]].map(|peer| PeerExportPolicyRestoreReceipt::Restored {
                original_matched: false,
                peer
            })
        );
    } else {
        let (reply, result) = oneshot::channel();
        primary
            .send(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                replacements: replacements.into(),
                reply,
            })
            .await
            .unwrap();
        assert_eq!(result.await.unwrap().unwrap(), Vec::<PeerId>::new());
    }
}

/// Release just the denial, then restore the original filter. The source
/// must see neither UPDATE. The other socket must see exactly one of each.
async fn new_permit_wire(clean: bool) -> Vec<Vec<u8>> {
    let (primary, rx) = mpsc::channel(16);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let peers = ADDRESSES.map(PeerId::from_ipv4);
    let mut members = [
        register_rs(&primary, ADDRESSES[0]).await,
        register_rs(&primary, ADDRESSES[1]).await,
    ];
    change_routes(&primary, false).await;
    capture_phase(&mut members, Some(OLD)).await;
    let mut frames = vec![];
    for restore in [false, true] {
        let mut target = stable_policy(OLD);
        if !restore {
            let mut terms = target.policies;
            terms[0].policy.entries.remove(0);
            target = PolicyChain::from_named(terms);
        }
        apply_policy(&primary, peers, target, clean, restore).await;
        assert_eq!(members[0].read_delta().await, Delta::default());
        let receiver = &mut members[1];
        while let Ok(update) = receiver.exports.try_recv() {
            receiver.session.test_drain_outbound(update).await;
        }
        receiver.session.enqueue_bulk(&Message::Keepalive).unwrap();
        let frame = read_single_raw_bgp_message(&mut receiver.socket).await;
        let mut buf = Bytes::copy_from_slice(&frame);
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("missing permit or rollback UPDATE");
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let expected = [Ipv4NlriEntry {
            path_id: 0,
            prefix: v4_prefix(DENIED),
        }];
        if restore {
            assert_eq!(parsed.withdrawn, expected);
            assert_eq!(parsed.announced, []);
        } else {
            assert_eq!(parsed.announced, expected);
            assert_eq!(parsed.withdrawn, []);
            assert!(
                parsed
                    .attributes
                    .contains(&PathAttribute::Communities(vec![OLD]))
            );
        }
        assert!(matches!(
            read_single_bgp_message(&mut receiver.socket).await,
            Message::Keepalive
        ));
        frames.push(frame);
    }
    drop((members, primary, query));
    actor.await.unwrap();
    frames
}

/// Seed one winner per distribution pass: the old advertisement slots must
/// have the same order on both runs, independent of the affected-key hash seed.
async fn seed_withdrawals(primary: &mpsc::Sender<RibUpdate>, members: &mut [Member; 2]) {
    register_test_source(primary, PeerId::from_ipv4(SOURCE), 0).await;
    for i in 0..1024 {
        let prefix = Ipv4Prefix::new(Ipv4Addr::from(0x0a40_0000 + (i * 37 % 1024_u32)), 32);
        primary
            .send(RibUpdate::RoutesReceived {
                peer: PeerId::from_ipv4(SOURCE),
                session_id: 0,
                announced: vec![make_sourced_route(SOURCE, prefix, 65009)],
                withdrawn: vec![],
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
        for receiver in &mut *members {
            let update = next_export(&mut receiver.exports).await;
            receiver.session.test_drain_outbound(update).await;
            let Message::Update(frame) = read_single_bgp_message(&mut receiver.socket).await else {
                panic!("missing initial advertisement");
            };
            let parsed = frame.parse(true, false, &[]).unwrap();
            assert_eq!(parsed.announced, [Ipv4NlriEntry { path_id: 0, prefix }]);
            assert_eq!(parsed.withdrawn, []);
        }
    }
}

async fn split_withdrawals(clean: bool) -> Vec<Vec<Vec<u8>>> {
    let (primary, rx) = mpsc::channel(16);
    let (query, queries) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(rx, queries, None, None, BgpMetrics::new()).run(),
    );
    let mut members = [
        register_rs(&primary, ADDRESSES[0]).await,
        register_rs(&primary, ADDRESSES[1]).await,
    ];
    seed_withdrawals(&primary, &mut members).await;
    apply_policy(
        &primary,
        ADDRESSES.map(PeerId::from_ipv4),
        export_chain(PolicyAction::Deny),
        clean,
        false,
    )
    .await;

    let mut streams = Vec::new();
    for receiver in &mut members {
        while let Ok(update) = receiver.exports.try_recv() {
            receiver.session.test_drain_outbound(update).await;
        }
        receiver.session.enqueue_bulk(&Message::Keepalive).unwrap();
        let mut frames = Vec::new();
        let mut withdrawn = BTreeSet::new();
        loop {
            let frame = read_single_raw_bgp_message(&mut receiver.socket).await;
            let mut buf = Bytes::copy_from_slice(&frame);
            let message =
                rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap();
            let Message::Update(update) = message else {
                assert!(matches!(message, Message::Keepalive));
                break;
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            assert!(parsed.announced.is_empty() && parsed.attributes.is_empty());
            assert_ne!(parsed.withdrawn, []);
            for entry in parsed.withdrawn {
                assert_eq!(entry.path_id, 0);
                assert!(withdrawn.insert(entry.prefix), "duplicate withdrawal");
            }
            frames.push(frame);
        }
        // 1,024 /32s need 5,120 NLRI bytes before the message headers.
        assert!(frames.len() > 1);
        assert!(
            withdrawn
                .into_iter()
                .eq((0..1024_u32).map(|i| Ipv4Prefix::new(Ipv4Addr::from(0x0a40_0000 + i), 32)))
        );
        streams.push(frames);
    }
    drop((members, primary, query));
    actor.await.unwrap();
    streams
}

#[tokio::test]
async fn split_withdrawals_match_authoritative_wire() {
    let authoritative = Box::pin(split_withdrawals(false)).await;
    assert_eq!(Box::pin(split_withdrawals(true)).await, authoritative);
}

#[tokio::test]
async fn new_permit_and_restore_match_authoritative_wire() {
    let authoritative = Box::pin(new_permit_wire(false)).await;
    assert_eq!(Box::pin(new_permit_wire(true)).await, authoritative);
}

#[tokio::test]
async fn stable_denial_reload_and_rollback_match_authoritative_receiver_wire() {
    let authoritative = Box::pin(stable_denial_wire(false)).await;
    let clean = Box::pin(stable_denial_wire(true)).await;
    assert_eq!(clean, authoritative, "exact UPDATE bytes in receiver order");
}
