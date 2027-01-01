use super::*;
use rustbgpd_rib::ImportRollbackTeardown as Observation;
use rustbgpd_transport::PeerCommandError;
use tokio::time::Instant;

pub(super) type RefreshHook = Box<
    dyn FnOnce(oneshot::Sender<Result<rustbgpd_transport::RefreshAnswer, PeerCommandError>>) + Send,
>;
pub(super) type DownHook = Box<dyn FnOnce(oneshot::Sender<Observation>) + Send>;

fn members() -> [PeerKey; 2] {
    ["10.0.0.2", "2001:db8::3"].map(|addr| key(addr.parse().unwrap()))
}

impl GenerationHarness {
    async fn change_members(&mut self, fixture: &RsFixture) -> ReloadGenerationOutcome {
        let (candidate, prepared) = prepare_dataset_candidate(fixture, &self.mgr.current_config);
        Box::pin(
            self.mgr
                .apply_reload_generation(candidate, Vec::new(), prepared),
        )
        .await
    }

    fn owe(&mut self, peer: &PeerKey) {
        self.mgr.peers.get_mut(peer).unwrap().pending_refresh = true;
    }

    fn assert_old(&self, peer: &PeerKey) {
        let live = self
            .mgr
            .current_config
            .policy
            .dataset_bindings
            .get("members")
            .unwrap();
        assert_eq!(live.pin().generation, 1);
        assert_eq!(live.pin().data.records(), 1);
        assert!(self.mgr.peers[peer].pending_refresh);
        for counters in self.counters.values() {
            assert_eq!(counters.import_installs.load(Ordering::SeqCst), 0);
            assert_eq!(counters.export_installs.load(Ordering::SeqCst), 0);
        }
    }
}

fn refused(outcome: &ReloadGenerationOutcome, reason: &str) {
    assert!(
        matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(error) if error.contains(reason)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn unrelated_data_never_probes_and_clean_down_never_needs_an_ordered_read() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let [owed, down] = members();
    h.owe(&owed);
    h.mgr
        .prepare_dataset_dependents(&prior, &["other".into()], &mut Vec::new())
        .await
        .unwrap();
    for c in h.counters.values() {
        assert_eq!(c.state_queries.load(Ordering::SeqCst), 0);
        assert_eq!(c.route_refreshes.load(Ordering::SeqCst), 0);
        assert_eq!(c.down_reads.load(Ordering::SeqCst), 0);
    }
    assert!(h.mgr.peers[&owed].pending_refresh);
    h.counters[&down.address]
        .states
        .lock()
        .unwrap()
        .push_back(SessionState::Idle);
    let outcome = h.change_members(&fixture).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(
        h.counters[&down.address].down_reads.load(Ordering::SeqCst),
        0
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn down_import_edit_then_reconnect_replays_installed_and_published_data() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let [peer, other] = members();
    let session = h.counters[&peer.address].clone();
    session.states.lock().unwrap().push_back(SessionState::Idle);
    // Only the import chain changes. Keep the export chain on the same binding.
    let file = fixture.dir.path().join("config.toml");
    let text = std::fs::read_to_string(&file).unwrap().replace(
        "import_policy_chain = [\"members-out\"]",
        "import_policy_chain = [\"members-in\"]",
    );
    std::fs::write(file, text).unwrap();
    std::fs::write(fixture.dir.path().join("members.rpol"), format!("{DATASET_RPOL}\npolicy members-in {{ term yes {{ if route.origin-as in members {{ set local-pref 200; accept }} }} term other {{ reject }} }}")).unwrap();
    let (candidate, actions, prepared) = prepare_binding_candidate(&fixture, &prior);
    let outcome = Box::pin(h.mgr.apply_reload_generation(candidate, actions, prepared)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(h.mgr.peers[&peer].pending_refresh);
    assert_eq!(session.route_refreshes.load(Ordering::SeqCst), 0);
    let installed = session.installed_import.lock().unwrap().clone().unwrap();
    let mut route = sample_route();
    route.origin_asn = Some(64999);
    assert_eq!(installed.evaluate(&route).action, PolicyAction::Deny);
    session.states.lock().unwrap().clear();
    let live = prior
        .policy
        .dataset_bindings
        .get("members")
        .unwrap()
        .clone();
    let (tx, rx) = oneshot::channel();
    *session.on_refresh.lock().unwrap() = Some(Box::new(move |reply| {
        tx.send(live.pin().generation).unwrap();
        reply
            .send(Ok(rustbgpd_transport::RefreshAnswer::Requested))
            .unwrap();
    }));
    let clean = h.counters[&other.address].clone();
    let before = clean.state_queries.load(Ordering::SeqCst);
    let outcome = h.change_members(&fixture).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(rx.await.unwrap(), 1, "first request preceded publication");
    assert_eq!(
        receipt.policy_updated, 0,
        "no reinstallation of equal chains"
    );
    let families = h.mgr.peers[&peer].transport_config.peer.families.len();
    assert_eq!(session.refresh_families.lock().unwrap().len(), 2 * families);
    assert_eq!(session.import_installs.load(Ordering::SeqCst), 1);
    assert!(!h.mgr.peers[&peer].pending_refresh);
    assert_eq!(installed.evaluate(&route).action, PolicyAction::Permit);
    assert_eq!(
        installed.evaluate(&route).modifications.set_local_pref,
        Some(200)
    );
    assert_eq!(
        clean.state_queries.load(Ordering::SeqCst) - before,
        3,
        "only the ordinary dataset probes"
    );
    assert_eq!(clean.down_reads.load(Ordering::SeqCst), 0);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn repairing_one_member_preserves_a_siblings_new_import_chain() {
    let fixture = dataset_generation_fixture();
    let [owed, changed] = members();
    std::fs::write(
        fixture.dir.path().join("members.rpol"),
        format!(
            "{DATASET_RPOL}\npolicy plain {{ term all {{ accept }} }}\n\
             policy sibling {{ term all {{ set local-pref 330; accept }} }}"
        ),
    )
    .unwrap();
    // The sibling reads no dataset, so the contents still change in place.
    let chains = |config: &mut Config, import: &str| {
        let sibling = (config.neighbors.all_mut())
            .find(|n| n.address == changed.address.to_string())
            .unwrap();
        sibling.import_policy_chain = vec![import.into()];
        sibling.export_policy_chain = vec!["plain".into()];
    };
    let mut prior = fixture.load();
    chains(&mut prior, "plain");
    let mut h = GenerationHarness::new(&prior);
    h.owe(&owed);
    let (mut candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
    chains(&mut candidate, "sibling");
    let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
    let outcome = Box::pin(h.mgr.apply_reload_generation(candidate, actions, prepared)).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}")
    };
    assert!(!h.mgr.peers[&owed].pending_refresh);
    assert_eq!(receipt.policy_updated, 1);
    let sibling = &h.counters[&changed.address];
    let chain = sibling.installed_import.lock().unwrap().clone().unwrap();
    assert_eq!(
        chain.evaluate(&sample_route()).modifications.set_local_pref,
        Some(330)
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn refused_sibling_keeps_only_unfinished_work_and_later_rollback_is_clean() {
    for failing in [0, 1] {
        let fixture = dataset_generation_fixture();
        let prior = fixture.load();
        let mut h = GenerationHarness::new(&prior);
        let keys = members();
        for peer in &keys {
            h.owe(peer);
        }
        let bad = &keys[failing];
        let reject = || PeerCommandError::SendFailed("writer refused".into());
        for _ in 0..2 {
            h.counters[&bad.address]
                .refresh_failures
                .lock()
                .unwrap()
                .push_back(reject());
            refused(&h.change_members(&fixture).await, "import");
            h.assert_old(bad);
            for (index, peer) in keys.iter().enumerate() {
                assert_eq!(h.mgr.peers[peer].pending_refresh, index >= failing);
                assert!(!h.mgr.peers[peer].pending_export_apply);
            }
        }
        // Now let OLD settle but refuse the first refresh under NEW.
        let first = &h.counters[&keys[0].address];
        if failing == 0 {
            h.mgr
                .peers
                .get_mut(&keys[0])
                .unwrap()
                .transport_config
                .peer
                .families = vec![(Afi::Ipv4, Safi::Unicast)];
            *first.on_refresh.lock().unwrap() = Some(Box::new(|reply| {
                reply
                    .send(Ok(rustbgpd_transport::RefreshAnswer::Requested))
                    .unwrap();
            }));
        }
        first.refresh_failures.lock().unwrap().push_back(reject());
        let outcome = h.change_members(&fixture).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{outcome:?}"
        );
        let live = prior.policy.dataset_bindings.get("members").unwrap();
        assert_eq!((live.pin().generation, live.pin().data.records()), (3, 1));
        for peer in keys {
            assert!(!h.mgr.peers[&peer].pending_refresh);
        }
        h.shutdown().await;
    }
}

#[tokio::test(start_paused = true)]
async fn missing_capability_unknown_chain_replacement_and_export_debt_still_reject() {
    for reason in ["capability", "unknown", "replacement", "export", "both"] {
        let fixture = dataset_generation_fixture();
        let prior = fixture.load();
        let mut h = GenerationHarness::new(&prior);
        let peer = &members()[0];
        let (mut candidate, prepared) = prepare_dataset_candidate(&fixture, &prior);
        let managed = h.mgr.peers.get_mut(peer).unwrap();
        managed.pending_refresh = reason != "export";
        let expected = match reason {
            "capability" => {
                h.counters[&peer.address]
                    .no_route_refresh
                    .store(true, Ordering::SeqCst);
                "no Route Refresh capability"
            }
            "unknown" => {
                managed.import_install_unknown = true;
                "import"
            }
            "replacement" => {
                candidate.peer_groups.get_mut("members").unwrap().hold_time = Some(60);
                "import"
            }
            _ => {
                managed.pending_export_apply = true;
                "export"
            }
        };
        let actions = plan_reload_peer_actions(&prior, &candidate).unwrap();
        let outcome = Box::pin(h.mgr.apply_reload_generation(candidate, actions, prepared)).await;
        refused(&outcome, expected);
        assert_eq!(h.mgr.peers[peer].pending_refresh, reason != "export");
        assert_eq!(h.mgr.peers[peer].pending_export_apply, expected == "export");
        assert_eq!(
            prior
                .policy
                .dataset_bindings
                .get("members")
                .unwrap()
                .pin()
                .generation,
            1
        );
        assert_eq!(
            h.counters[&peer.address]
                .route_refreshes
                .load(Ordering::SeqCst),
            0
        );
        h.shutdown().await;
    }
}

/// Either connection may win the collision, so the primary's repair could
/// settle the flag for a session that does not survive it.
#[tokio::test(start_paused = true)]
async fn collision_candidate_rejects_before_the_primary_is_repaired() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let peer = &members()[0];
    h.owe(peer);
    let (candidate, _counters) = generation_session(peer.address);
    let session_id = h.mgr.next_session_id;
    attach_test_pending_inbound(&mut h.mgr, peer.address, candidate, session_id);
    refused(&h.change_members(&fixture).await, "import");
    h.assert_old(peer);
    let session = &h.counters[&peer.address];
    // Rejected at once, before the qualification queries the session.
    assert_eq!(session.state_queries.load(Ordering::SeqCst), 0);
    assert_eq!(session.route_refreshes.load(Ordering::SeqCst), 0);
    assert_eq!(session.down_reads.load(Ordering::SeqCst), 0);
    h.shutdown().await;
}

/// An owed import refresh is unrelated to data only the export chain reads:
/// it neither needs a down read nor blocks the reload, and stays owed.
#[tokio::test(start_paused = true)]
async fn export_only_dependent_keeps_its_import_debt_without_a_repair() {
    let fixture = dataset_generation_fixture();
    let file = fixture.dir.path().join("config.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    let export_only = text.replace("import_policy_chain = [\"members-out\"]\n", "");
    assert_ne!(export_only, text);
    std::fs::write(file, export_only).unwrap();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let peer = &members()[0];
    h.owe(peer);
    let session = h.counters[&peer.address].clone();
    session.states.lock().unwrap().push_back(SessionState::Idle);
    let outcome = h.change_members(&fixture).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(h.mgr.peers[peer].pending_refresh);
    assert_eq!(session.down_reads.load(Ordering::SeqCst), 0);
    assert_eq!(session.route_refreshes.load(Ordering::SeqCst), 0);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn down_requires_exact_timely_empty_proof_only_for_matching_import_work() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let key = &members()[0];
    let session = h.counters[&key.address].clone();
    session.states.lock().unwrap().push_back(SessionState::Idle);
    let session_id = h.mgr.peers[key].session_id();
    let peer = h.mgr.rib_peer_of(key);
    let confirmed = Observation::Confirmed { peer, session_id };
    h.owe(key);
    for outcome in [
        Observation::Unconfirmed {
            peer,
            requested_session_id: session_id,
            families: [0; 7],
        },
        Observation::SessionPresent {
            peer,
            requested_session_id: session_id,
            session_id,
            families: [0; 7],
        },
        Observation::RowsRemain {
            peer,
            requested_session_id: session_id,
            families: [1; 7],
        },
        Observation::Confirmed {
            peer: h.mgr.rib_peer_of(&members()[1]),
            session_id,
        },
        Observation::Confirmed {
            peer,
            session_id: session_id + 1,
        },
    ] {
        *session.on_down_read.lock().unwrap() = Some(Box::new(move |reply| {
            reply.send(outcome).unwrap();
        }));
        refused(&h.change_members(&fixture).await, "import");
        h.assert_old(key);
    }
    // Dropped reply, then a reply held through the entire shared deadline.
    refused(&h.change_members(&fixture).await, "import");
    h.assert_old(key);
    let (capture, held) = oneshot::channel();
    *session.on_down_read.lock().unwrap() = Some(Box::new(move |reply| {
        capture.send(reply).unwrap();
    }));
    let start = Instant::now();
    refused(&h.change_members(&fixture).await, "import");
    assert_eq!(start.elapsed(), CLEAN_STATE_QUERY_WINDOW);
    assert!(held.await.unwrap().send(confirmed).is_err());
    h.assert_old(key);
    *session.on_down_read.lock().unwrap() = Some(Box::new(move |reply| {
        reply.send(confirmed).unwrap();
    }));
    let outcome = h.change_members(&fixture).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(!h.mgr.peers[key].pending_refresh);
    assert_eq!(session.down_reads.load(Ordering::SeqCst), 8);
    assert_eq!(session.route_refreshes.load(Ordering::SeqCst), 0);
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn silent_refresh_shares_one_window_serves_readiness_and_retries() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let [first, second] = members();
    let (ping, inbox) = mpsc::channel(1);
    h.mgr = h.mgr.with_readiness_queries(inbox);
    h.owe(&first);
    h.owe(&second);
    // Spend all but half a family-command timeout on the first peer's
    // empty proof. The second peer cannot restart either allowance.
    let peer = h.mgr.rib_peer_of(&first);
    let session_id = h.mgr.peers[&first].session_id();
    let down = &h.counters[&first.address];
    down.states.lock().unwrap().push_back(SessionState::Idle);
    *down.on_down_read.lock().unwrap() = Some(Box::new(move |reply| {
        tokio::spawn(async move {
            let delay = CLEAN_STATE_QUERY_WINDOW
                .checked_sub(PEER_LIFECYCLE_COMMAND_TIMEOUT / 2)
                .unwrap();
            tokio::time::sleep(delay).await;
            reply
                .send(Observation::Confirmed { peer, session_id })
                .unwrap();
        });
    }));
    let (capture, held) = oneshot::channel();
    *h.counters[&second.address].on_refresh.lock().unwrap() = Some(Box::new(move |reply| {
        capture.send(reply).unwrap();
    }));
    let start = Instant::now();
    let (outcome, late) = tokio::join!(h.change_members(&fixture), async {
        let late = tokio::time::timeout(CLEAN_STATE_QUERY_WINDOW, held)
            .await
            .unwrap()
            .unwrap();
        let (reply, ack) = oneshot::channel();
        ping.send(PeerManagerReadinessQuery::Ping { reply })
            .await
            .unwrap();
        tokio::time::timeout(PEER_QUERY_TIMEOUT, ack)
            .await
            .unwrap()
            .unwrap();
        late
    });
    refused(&outcome, "import");
    assert_eq!(start.elapsed(), CLEAN_STATE_QUERY_WINDOW);
    assert!(
        late.send(Ok(rustbgpd_transport::RefreshAnswer::Requested))
            .is_err()
    );
    h.assert_old(&second);
    assert!(!h.mgr.peers[&first].pending_refresh);
    let outcome = h.change_members(&fixture).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    h.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn incomplete_family_refresh_and_a_flap_during_ack_cannot_settle() {
    let fixture = dataset_generation_fixture();
    let prior = fixture.load();
    let mut h = GenerationHarness::new(&prior);
    let peer = &members()[0];
    h.owe(peer);
    let transport = &mut h.mgr.peers.get_mut(peer).unwrap().transport_config;
    transport.peer.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    let counters = transport.neighbor_counters.clone();
    let session = h.counters[&peer.address].clone();
    *session.on_refresh.lock().unwrap() = Some(Box::new(|reply| {
        reply
            .send(Ok(rustbgpd_transport::RefreshAnswer::Requested))
            .unwrap();
    }));
    session
        .refresh_failures
        .lock()
        .unwrap()
        .push_back(PeerCommandError::NotEstablished);
    refused(&h.change_members(&fixture).await, "import");
    h.assert_old(peer);
    assert_eq!(session.route_refreshes.load(Ordering::SeqCst), 2);
    *session.on_refresh.lock().unwrap() = Some(Box::new(move |reply| {
        counters.record_flap();
        reply
            .send(Ok(rustbgpd_transport::RefreshAnswer::Requested))
            .unwrap();
    }));
    refused(&h.change_members(&fixture).await, "import");
    h.assert_old(peer);
    h.shutdown().await;
}
