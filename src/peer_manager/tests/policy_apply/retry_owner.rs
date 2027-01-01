use super::*;
use crate::peer_manager::policy::PolicySnapshotFailureKind;
use rustbgpd_api::peer_types::ResolvedPeerPolicy;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Retry,
    Batch,
    Paced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AtHandling {
    Original,
    Unpublished,
    Absent,
    Closed,
    Successor,
    SameTaskReconnect,
    LostReply,
}

/// Interpose after manager admission but before the real RIB executes the
/// selected command. A successor deliberately starts on a distinguishable
/// chain. The unchanged retry must not touch it; authoritative compensation
/// of a changed export must restore OLD on it, without crediting the old debt.
async fn interpose(
    mut commands: mpsc::Receiver<RibUpdate>,
    rib: mpsc::Sender<RibUpdate>,
    owner: (PeerId, u64),
    registration: (
        rustbgpd_transport::handle::RibRegistrationState,
        mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
    ),
    step: Step,
    at: AtHandling,
    observed: oneshot::Sender<()>,
) {
    let (publisher, mut client) = registration;
    let mut observed = Some(observed);
    let mut _successor = None;
    while let Some(update) = commands.recv().await {
        let selected = match &update {
            RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: Some(id),
                ..
            } => {
                assert_eq!((*peer, id.session_id), owner);
                Step::Retry
            }
            RibUpdate::RestorePeerExportPoliciesAuthoritatively { replacements, .. }
                if replacements.iter().any(|r| r.peer == owner.0) =>
            {
                Step::Batch
            }
            RibUpdate::RestorePacedExportPolicies { replacements, .. }
                if replacements.iter().any(|r| r.peer == owner.0) =>
            {
                Step::Paced
            }
            _ => {
                rib.send(update).await.unwrap();
                continue;
            }
        };
        if selected == step
            && let Some(seen) = observed.take()
        {
            seen.send(()).unwrap();
            if at == AtHandling::Closed {
                client.close();
                rib.send(update).await.unwrap();
                continue;
            }
            if at == AtHandling::Original {
                rib.send(update).await.unwrap();
                continue;
            }
            assert_ne!(
                at,
                AtHandling::Unpublished,
                "no independent retry without captured registration"
            );
            if at == AtHandling::LostReply {
                lose_completed_reply(update, &rib).await;
                continue;
            }
            publisher
                .send_test_lifecycle(
                    &rib,
                    RibUpdate::PeerDown {
                        peer: owner.0,
                        session_id: owner.1,
                    },
                )
                .await
                .unwrap();
            if matches!(at, AtHandling::Successor | AtHandling::SameTaskReconnect) {
                let (new_id, publication) = if at == AtHandling::SameTaskReconnect {
                    (owner.1, publisher.clone())
                } else {
                    (
                        owner.1 + 100,
                        rustbgpd_transport::handle::RibRegistrationState::default(),
                    )
                };
                _successor = Some(
                    register_rib_session_as(
                        &rib,
                        owner.0.addr(),
                        new_id,
                        Some(validation_policy_chain(ImportValidationDependency::Rpki)),
                        &publication,
                        Vec::new(),
                    )
                    .await,
                );
            }
        }
        rib.send(update).await.unwrap();
    }
}

async fn lose_completed_reply(mut update: RibUpdate, rib: &mpsc::Sender<RibUpdate>) {
    let RibUpdate::ReplacePeerExportPolicy { reply, .. } = &mut update else {
        panic!("only the independent retry loses its reply")
    };
    let (applied, confirmed) = oneshot::channel();
    let caller = std::mem::replace(reply, applied);
    rib.send(update).await.unwrap();
    confirmed.await.unwrap().unwrap();
    drop(caller);
}

#[expect(
    clippy::too_many_lines,
    reason = "one scenario is asserted step by step"
)]
async fn check(step: Step, at: AtHandling) {
    let (mut mgr, _unused) = rfc8212_status_manager();
    let refuse = AtomicBool::new(true);
    let (rib, relay) = refusing_rib_relay(move |update| {
        matches!(update, RibUpdate::ReplacePeerExportPolicy { .. })
            && refuse.swap(false, Ordering::SeqCst)
    });
    mgr.rib_tx = rib.clone();
    let p = IpAddr::from([10, 0, 0, 2]);
    let q = IpAddr::from([10, 0, 0, 3]);
    insert_test_managed_peer(
        &mut mgr,
        p,
        acking_policy_handle(p, SessionState::Established),
        false,
    );
    let owner = (mgr.rib_peer_of(&key(p)), mgr.peers[&key(p)].session_id());
    let publisher = mgr.peers[&key(p)].handle().rib_registration_state();
    let publication = if at == AtHandling::Unpublished {
        rustbgpd_transport::handle::RibRegistrationState::default()
    } else {
        publisher.clone()
    };
    let client = register_rib_session_as(&rib, p, owner.1, None, &publication, Vec::new()).await;
    let old = deny_policy_chain();
    let next = validation_policy_chain(ImportValidationDependency::Rpki);
    let earlier = mgr
        .update_runtime_policies(p, None, Some(old.clone()))
        .await
        .unwrap_err();
    assert!(earlier.contains("replacement refused"), "{earlier}");
    let p_flags = |mgr: &PeerManager| {
        let peer = &mgr.peers[&key(p)];
        (peer.pending_refresh, peer.pending_export_apply)
    };
    assert_eq!(p_flags(&mgr), (false, true));
    let (tx, rx) = mpsc::channel(32);
    mgr.rib_tx = tx;
    let (seen, mut observed) = oneshot::channel();
    let intercept = tokio::spawn(interpose(
        rx,
        rib.clone(),
        owner,
        (publisher, client),
        step,
        at,
        seen,
    ));
    let _q = install_import_recording_peer_at(&mut mgr, &key(q), false, 1, Some(next.clone()));
    let target = |address, import_policy, export_policy| ResolvedPeerPolicy {
        address,
        interface: None,
        vrf: None,
        import_policy,
        export_policy,
    };
    let targets = vec![
        target(
            p,
            None,
            Some(if step == Step::Retry {
                old.clone()
            } else {
                next.clone()
            }),
        ),
        target(q, Some(old.clone()), None),
    ];
    let failure = mgr
        .apply_resolved_policy_snapshot_classified(targets, true)
        .await
        .unwrap_err();
    if at == AtHandling::Unpublished {
        assert!(matches!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
    } else {
        assert_eq!(
            observed.try_recv(),
            Ok(()),
            "{step:?}/{at:?}: {}",
            failure.message()
        );
    }
    assert_eq!(
        failure.kind,
        PolicySnapshotFailureKind::FullyCompensated,
        "{step:?}/{at:?}: {}",
        failure.message()
    );
    assert_eq!(
        p_flags(&mgr),
        (false, at != AtHandling::Original),
        "{step:?}/{at:?}"
    );
    assert_eq!(mgr.peers[&key(p)].export_policy.as_ref(), Some(&old));
    assert_installed(&rib, owner.0, step, at, &old, &next).await;
    intercept.abort();
    relay.abort();
}

async fn assert_installed(
    rib: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    step: Step,
    at: AtHandling,
    old: &PolicyChain,
    next: &PolicyChain,
) {
    let (reply, installed) = oneshot::channel();
    rib.send(RibUpdate::QueryInstalledExportChain { peer, reply })
        .await
        .unwrap();
    let installed = installed.await.unwrap();
    if at == AtHandling::Absent {
        assert!(installed.is_none());
    } else if at == AtHandling::Unpublished || (step == Step::Retry && at == AtHandling::Closed) {
        assert_eq!(installed.unwrap().chain, None);
    } else {
        let expected = if step == Step::Retry
            && matches!(at, AtHandling::Successor | AtHandling::SameTaskReconnect)
        {
            next
        } else {
            old
        };
        assert_eq!(
            installed.unwrap().chain,
            Some(expected.compiled_shared()),
            "{step:?}/{at:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn unconfirmed_original_export_stays_pending_without_blocking_successor_compensation() {
    for (step, at) in [
        (Step::Retry, AtHandling::Original),
        (Step::Retry, AtHandling::Unpublished),
        (Step::Retry, AtHandling::Closed),
        (Step::Batch, AtHandling::Closed),
        (Step::Batch, AtHandling::Original),
        (Step::Batch, AtHandling::SameTaskReconnect),
        (Step::Paced, AtHandling::Original),
        (Step::Retry, AtHandling::Absent),
        (Step::Retry, AtHandling::LostReply),
        (Step::Retry, AtHandling::Successor),
        (Step::Retry, AtHandling::SameTaskReconnect),
        (Step::Batch, AtHandling::Absent),
        (Step::Batch, AtHandling::Successor),
        (Step::Paced, AtHandling::Successor),
        (Step::Paced, AtHandling::SameTaskReconnect),
    ] {
        check(step, at).await;
    }
}
