use super::*;
use rustbgpd_api::peer_types::ResolvedPeerPolicy;
use rustbgpd_policy::{NamedPolicy, rpol::compile_rpol, sets::SetStore};
use rustbgpd_wire::{Ipv4Prefix, PathAttribute};

fn targets(mgr: &PeerManager, addresses: &[IpAddr], med: u32) -> Vec<ResolvedPeerPolicy> {
    let policy = compile_rpol(
        &format!("policy out {{ term all {{ set med {med}; accept }} }}"),
        &mut SetStore::new(),
    )
    .unwrap();
    let export =
        PolicyChain::from_named(vec![NamedPolicy::from_rpol("out".into(), Arc::new(policy))]);
    addresses
        .iter()
        .map(|&address| ResolvedPeerPolicy {
            address,
            interface: None,
            vrf: None,
            import_policy: mgr.peers[&key(address)].import_policy.clone(),
            export_policy: Some(export.clone()),
        })
        .collect()
}

async fn client_med(client: &mut TcpStream, buf: &mut BytesMut, prefix: Ipv4Prefix) -> Option<u32> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let Message::Update(update) = super::collision::read_bgp_message(client, buf).await
            else {
                continue;
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            if parsed.announced.iter().any(|route| route.prefix == prefix) {
                return parsed.attributes.iter().find_map(|attr| match attr {
                    PathAttribute::Med(med) => Some(*med),
                    _ => None,
                });
            }
        }
    })
    .await
    .expect("the client receives the new route")
}

/// Before OPEN the reconnect's empty slot says nothing about the routes
/// retained under its previous identity, even if the RIB confirms it empty.
#[tokio::test]
async fn down_import_cannot_settle_against_an_unassigned_reconnect() {
    let (mut mgr, rib, task) = manager_with_rib();
    let prior = retained_member(&mut mgr, &rib, THEIRS).await;
    let _client = accept(&mut mgr).await;
    let member = key(MEMBER);
    assert_eq!(mgr.rib_peer_of(&member), PeerId::UNASSIGNED);
    let peer = mgr.peers.get_mut(&member).unwrap();
    peer.import_policy = Some(super::super::wait_sites::dataset_policy_chain());
    peer.pending_refresh = true;
    let mut work = vec![ResolvedPeerPolicy {
        address: MEMBER,
        interface: None,
        vrf: None,
        import_policy: peer.import_policy.clone(),
        export_policy: peer.export_policy.clone(),
    }];
    let candidate = mgr.current_config.clone();
    let result = mgr
        .prepare_dataset_dependents(&candidate, &["customers".into()], &mut work)
        .await;
    assert!(matches!(result, Err(ref e) if e.contains("(import)")));
    assert!(mgr.peers[&member].pending_refresh);
    assert_eq!(retention(&rib, prior).await.stale_routes, 3);
    task.abort();
}

/// NEW denies the route. Once the down source opens, a distinct TCP client
/// must receive its UPDATE under OLD, not merely see the old manager flags.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario is asserted step by step"
)]
async fn continuously_down_import_rollback_preserves_routes_and_incoming_refresh() {
    use super::super::collision::{peer_update, send_bgp_message};
    use crate::peer_manager::policy::PolicySnapshotFailureKind;

    let mut cases = vec![true, false];
    while let Some(owed) = cases.pop() {
        let (mut mgr, rib, rib_task) = manager_with_rib();
        let mut config = make_dynamic_manager_config();
        config.policy.definitions.insert(
            "permit".to_string(),
            toml::from_str(
                "[[statements]]\naction='permit'\nmatch_as_path_length_ge=0\nset_med=13",
            )
            .unwrap(),
        );
        let group = config.peer_groups.get_mut("ix-members").unwrap();
        group.import_policy_chain = vec!["permit".to_string()];
        group.export_policy_chain = vec!["permit".to_string()];
        mgr.replace_current_config(config);
        let mut source = accept(&mut mgr).await;
        let receiver = "127.0.0.10".parse().unwrap();
        let mut client = accept_at(&mut mgr, receiver).await;
        establish_at(&mut mgr, receiver, &mut client, 65003).await;
        let source_export = mgr.peers[&key(MEMBER)].export_policy.clone();
        let source_target = |import_policy| ResolvedPeerPolicy {
            address: MEMBER,
            interface: None,
            vrf: None,
            import_policy,
            export_policy: source_export.clone(),
        };
        if owed {
            // An earlier successful import change while down owes a refresh.
            let permit = targets(&mgr, &[MEMBER], 11).pop().unwrap().export_policy;
            mgr.apply_resolved_policy_snapshot_classified(vec![source_target(permit)], true)
                .await
                .unwrap();
        }
        let before = &mgr.peers[&key(MEMBER)];
        let old = before.import_policy.clone();
        assert_eq!(
            (before.pending_refresh, before.pending_export_apply),
            (owed, false)
        );
        let refusing = "192.0.2.3".parse().unwrap();
        let _ = install_import_recording_peer_at(&mut mgr, &key(refusing), false, 1, old.clone());
        let candidate = Some(deny_policy_chain());
        let started = tokio::time::Instant::now();
        let failure = mgr
            .apply_resolved_policy_snapshot_classified(
                vec![
                    source_target(candidate.clone()),
                    ResolvedPeerPolicy {
                        address: refusing,
                        interface: None,
                        vrf: None,
                        import_policy: candidate,
                        export_policy: None,
                    },
                ],
                true,
            )
            .await
            .unwrap_err();
        // Only a session that reports itself down in time proves that it
        // stayed down. Without that proof the refresh stays owed: run the
        // case again.
        if started.elapsed() >= super::super::super::PEER_QUERY_TIMEOUT
            && failure.kind == PolicySnapshotFailureKind::CompensationAmbiguous
        {
            assert!(mgr.peers[&key(MEMBER)].pending_refresh);
            rib_task.abort();
            cases.push(owed);
            continue;
        }
        assert_eq!(
            failure.kind,
            PolicySnapshotFailureKind::FullyCompensated,
            "{failure:?}"
        );
        let restored = &mgr.peers[&key(MEMBER)];
        assert_eq!(restored.import_policy, old);
        assert_eq!(
            (restored.pending_refresh, restored.pending_export_apply),
            (owed, false)
        );
        establish_from(&mut mgr, &mut source, MEMBER_ASN).await;
        send_bgp_message(&mut source, &peer_update([198, 51, 100, 0], None)).await;
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
        assert_eq!(
            client_med(&mut client, &mut BytesMut::new(), prefix).await,
            Some(13)
        );
        let (reply, result) = oneshot::channel();
        rib.send(RibUpdate::LookupBestPath {
            prefix: rustbgpd_wire::Prefix::V4(prefix),
            reply,
        })
        .await
        .unwrap();
        let route = result.await.unwrap().unwrap().best.unwrap();
        assert_eq!(
            route.med(),
            if owed { 11 } else { 13 },
            "source import before client export rewrites MED"
        );
        rib_task.abort();
    }
}

async fn hold_restore(
    mut commands: mpsc::Receiver<RibUpdate>,
    rib: &mpsc::Sender<RibUpdate>,
    assigned: PeerId,
    register: impl Future<Output = ()>,
) {
    while let Some(update) = commands.recv().await {
        if let RibUpdate::RestorePeerExportPoliciesAuthoritatively {
            replacements,
            reply,
        } = update
        {
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].peer, assigned);
            let (complete, actual) = oneshot::channel();
            rib.send(RibUpdate::RestorePeerExportPoliciesAuthoritatively {
                replacements,
                reply: complete,
            })
            .await
            .unwrap();
            register.await;
            let receipts = actual.await.unwrap().unwrap();
            assert_eq!(
                receipts,
                [rustbgpd_rib::PeerExportPolicyRestoreReceipt::Restored {
                    original_matched: false,
                    peer: assigned
                }]
            );
            reply.send(Ok(receipts)).unwrap();
            return;
        }
        rib.send(update).await.unwrap();
    }
    panic!("the sibling did not get a concrete restore");
}

#[expect(
    clippy::too_many_lines,
    reason = "one positive control follows three clients across compensation and readmission"
)]
/// Two peers without OPEN do not erase an established sibling's restore.
/// No failed command is needed: observe the successful forward walk on the
/// client and directly compensate the priors that same walk captured.
#[tokio::test]
async fn preregistration_preserves_the_registered_siblings_export_restore() {
    let (mut mgr, rib, rib_task) = manager_with_rib();
    let mut config = make_dynamic_manager_config();
    config.policy.definitions.insert(
        "old".to_string(),
        toml::from_str("[[statements]]\naction='permit'\nmatch_as_path_length_ge=0\nset_med=10")
            .unwrap(),
    );
    config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .export_policy_chain = vec!["old".to_string()];
    config
        .peer_groups
        .get_mut("ix-members")
        .unwrap()
        .import_policy_chain = vec!["old".into()];
    mgr.replace_current_config(config);
    let addresses = [
        MEMBER,
        "127.0.0.10".parse().unwrap(),
        "127.0.0.11".parse().unwrap(),
    ];
    let mut established = accept(&mut mgr).await;
    let mut early = Vec::new();
    for &addr in &addresses[1..] {
        early.push(accept_at(&mut mgr, addr).await);
    }
    let old = addresses.map(|addr| mgr.peers[&key(addr)].export_policy.clone());
    establish_from(&mut mgr, &mut established, MEMBER_ASN).await;
    let source = PeerId::from_addr("192.0.2.201".parse().unwrap());
    let (tx, _rx) = mpsc::channel(32);
    send_all(&rib, session(source, 7001, 65003, false, false, false, tx)).await;
    let prefix = |octet| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, octet), 32);
    rib.send(announce(source, 7001, [1])).await.unwrap();
    let mut buf = BytesMut::new();
    assert_eq!(
        client_med(&mut established, &mut buf, prefix(1)).await,
        Some(10)
    );
    let ids = addresses.map(|addr| mgr.peers[&key(addr)].session_id());
    let flags = addresses.map(|addr| {
        let peer = &mgr.peers[&key(addr)];
        (peer.pending_refresh, peer.pending_export_apply)
    });
    assert_eq!(flags, [(false, false); 3]);
    let assigned = mgr.rib_peer_of(&key(MEMBER));
    assert_ne!(assigned, PeerId::UNASSIGNED);
    for &addr in &addresses[1..] {
        assert_eq!(mgr.rib_peer_of(&key(addr)), PeerId::UNASSIGNED);
    }
    let mut next = targets(&mgr, &addresses, 11);
    // This down primary first registers under OLD while its sibling's
    // restore receipt is held. The NEW interval has already closed.
    next[1].import_policy = Some(deny_policy_chain());
    // Only manager commands pass through this lane. Sessions send their
    // real PeerUp directly to the RIB, independently of the restore reply.
    let (relay_tx, commands) = mpsc::channel(16);
    mgr.rib_tx = relay_tx;
    let mut during_buf = BytesMut::new();
    let registration = hold_restore(commands, &rib, assigned, async {
        exchange_open(&mut early[0], MEMBER_ASN).await;
        rib.send(announce(source, 7001, [4])).await.unwrap();
        assert_eq!(
            client_med(&mut early[0], &mut during_buf, prefix(4)).await,
            Some(10)
        );
    });
    let compensate = mgr.compensate_after_client_observation(next, async {
        rib.send(announce(source, 7001, [2])).await.unwrap();
        assert_eq!(
            client_med(&mut established, &mut buf, prefix(2)).await,
            Some(11)
        );
    });
    Box::pin(tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(compensate, registration);
    }))
    .await
    .expect("registration and restore both finish");
    mgr.rib_tx = rib.clone();
    assert_eq!(mgr.rib_peer_of(&key(MEMBER)), assigned);
    for (i, &addr) in addresses.iter().enumerate() {
        let peer = &mgr.peers[&key(addr)];
        assert_eq!(peer.session_id(), ids[i]);
        assert_eq!(peer.export_policy, old[i]);
        assert_eq!((peer.pending_refresh, peer.pending_export_apply), flags[i]);
    }
    assert_ne!(mgr.rib_peer_of(&key(addresses[1])), PeerId::UNASSIGNED);
    assert_eq!(mgr.rib_peer_of(&key(addresses[2])), PeerId::UNASSIGNED);
    establish_at(&mut mgr, addresses[2], &mut early[1], MEMBER_ASN).await;
    assert_ne!(mgr.rib_peer_of(&key(addresses[2])), PeerId::UNASSIGNED);
    rib.send(announce(source, 7001, [3])).await.unwrap();
    assert_eq!(
        client_med(&mut established, &mut buf, prefix(3)).await,
        Some(10)
    );
    for (client, buf) in early
        .iter_mut()
        .zip([&mut during_buf, &mut BytesMut::new()])
    {
        assert_eq!(client_med(client, buf, prefix(3)).await, Some(10));
    }

    // End the session with an administrative Cease. A dynamic member is
    // retired by its session notification, not by deleting a static neighbor.
    mgr.peers[&key(MEMBER)].handle().stop(None).await.unwrap();
    wait_until_member_leaves(&mut mgr).await;
    let mut returned = accept(&mut mgr).await;
    assert_ne!(mgr.peers[&key(MEMBER)].session_id(), ids[0]);
    establish_from(&mut mgr, &mut returned, MEMBER_ASN).await;
    let new_id = mgr.rib_peer_of(&key(MEMBER));
    assert_ne!(new_id, assigned);
    assert_ne!(new_id, PeerId::UNASSIGNED);
    rib.send(announce(source, 7001, [5])).await.unwrap();
    assert_eq!(
        client_med(&mut returned, &mut BytesMut::new(), prefix(5)).await,
        Some(10)
    );
    let peer = &mgr.peers[&key(MEMBER)];
    assert_eq!(peer.export_policy, old[0]);
    assert_eq!((peer.pending_refresh, peer.pending_export_apply), flags[0]);
    rib_task.abort();
}
