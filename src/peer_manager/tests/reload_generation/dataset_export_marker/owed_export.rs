//! Export work a dataset change finds owed. A swap whose state query went
//! unanswered leaves none; a lost export policy command leaves the marker,
//! and the next dataset change finishes it first or is refused.
use super::*;
use crate::peer_manager::{PEER_POLICY_UPDATE_TIMEOUT, RIB_BATCH_REPLY_TIMEOUT};

const OWING: &str = PAIR[0];
const UNSETTLED: &str = "has unsettled policy refresh work (export)";

fn routes(med: u32) -> BTreeMap<Prefix, Option<u32>> {
    BTreeMap::from([(ALLOWED, Some(med)), (CANDIDATE_ONLY, Some(med))])
}

impl RealRib {
    /// Every `moved` client's session accepts MED 20; the RIB command that
    /// installs it is lost.
    async fn lose_policy_commands(&mut self) {
        let (candidate, _) = self.candidate(20);
        let (closed, inbox) = mpsc::channel(1);
        drop(inbox);
        let live = std::mem::replace(&mut self.harness.mgr.rib_tx, closed);
        for (member, resolved) in self
            .members
            .clone()
            .iter()
            .zip(candidate.resolved_neighbors().unwrap())
        {
            if member.export == MOVED {
                self.harness
                    .mgr
                    .update_runtime_policies(addr(member.address), None, resolved.export_policy)
                    .await
                    .expect_err("FIXTURE: the RIB command is lost");
                assert!(self.marker(member.address), "FIXTURE");
            }
        }
        self.harness.mgr.rib_tx = live;
    }

    /// Delay each single export policy command, or never answer it.
    fn slow_policy_commands(&mut self, delay: Option<Duration>) -> mpsc::Sender<RibUpdate> {
        let (tx, mut rx) = mpsc::channel(64);
        let live = std::mem::replace(&mut self.harness.mgr.rib_tx, tx);
        let downstream = live.clone();
        tokio::spawn(async move {
            let mut unanswered = Vec::new();
            while let Some(update) = rx.recv().await {
                if matches!(update, RibUpdate::ReplacePeerExportPolicy { .. }) {
                    let Some(delay) = delay else {
                        unanswered.push(update);
                        continue;
                    };
                    tokio::time::sleep(delay).await;
                }
                let _ = downstream.send(update).await;
            }
        });
        live
    }

    async fn unregister(&self, address: &str) {
        let peer = key(addr(address));
        self.rib_tx
            .send(RibUpdate::PeerDown {
                peer: self.harness.mgr.rib_peer_of(&peer),
                session_id: self.harness.mgr.peers[&peer].session_id(),
            })
            .await
            .unwrap();
    }

    /// Register `address` again. Without `published`, its session still
    /// names the registration that this one replaced.
    async fn register(&mut self, address: &str, published: bool) {
        let peer = key(addr(address));
        let managed = &self.harness.mgr.peers[&peer];
        let (up, outbound) = generation_peer_up(
            self.harness.mgr.rib_peer_of(&peer),
            managed.session_id(),
            managed.export_policy.clone(),
        );
        self.rib_tx
            .send(RibUpdate::SetPeerExportEncoder {
                peer: self.harness.mgr.rib_peer_of(&peer),
                session_id: managed.session_id(),
                encoder: Arc::new(crate::test_support::AnyExport),
            })
            .await
            .unwrap();
        if published {
            managed
                .handle()
                .rib_registration_state()
                .send_test_lifecycle(&self.rib_tx, up)
                .await
                .unwrap();
        } else {
            self.rib_tx.send(up).await.unwrap();
        }
        self.clients.insert(
            addr(address),
            Client {
                outbound,
                routes: BTreeMap::new(),
                sent: BTreeSet::new(),
            },
        );
    }

    fn set_state(&self, address: &str, state: SessionState) {
        let mut states = self.harness.counters[&addr(address)].states.lock().unwrap();
        states.clear();
        states.push_back(state);
    }

    fn assert_refused(&self, case: &str, outcome: &ReloadGenerationOutcome) {
        assert!(
            matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(error)
                if error.contains(UNSETTLED) || error.contains("had no room")),
            "{case}: {outcome:?}"
        );
        let pin = self.live.pin();
        assert_eq!((pin.generation, pin.data.records()), (1, 1), "{case}");
    }

    async fn assert_applies(&mut self, case: &str) {
        let outcome = self.reload(30, Failure::None).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{case}: {outcome:?}"
        );
        self.read_clients().await;
        for member in self.members.clone() {
            assert!(!self.marker(member.address), "{case}: {}", member.address);
            if member.export == MOVED {
                let client = &self.clients[&addr(member.address)];
                assert_eq!(client.routes, routes(30), "{case}: {}", member.address);
            }
        }
    }
}

fn trio() -> Vec<Member> {
    PAIR.map(|address| member(address, MOVED, false, true))
        .to_vec()
}

/// The swap is live and the client's session answers the state query late.
/// Its routes still follow the new contents, and nothing blocks the next
/// dataset change.
#[tokio::test(start_paused = true)]
async fn a_late_state_answer_neither_delays_exports_nor_blocks_the_next_change() {
    let mut rig = RealRib::start_with(vec![
        member(OWING, MOVED, false, true),
        member(SLOW, KEPT, false, true),
        member(EXPORT_RISES, KEPT, false, false),
    ])
    .await;
    let (_, prepared) = rig.candidate(10);
    let _ = prepared.publish();
    // Neither answers in time. The second one is down.
    for late in [OWING, EXPORT_RISES] {
        rig.harness.counters[&addr(late)]
            .late_state_queries
            .lock()
            .unwrap()
            .insert(1);
    }
    let outcome = rig
        .harness
        .mgr
        .refresh_dataset_dependents(&["members".to_string()], &[])
        .await;
    rig.read_clients().await;
    assert_eq!(rig.clients[&addr(OWING)].routes, routes(10), "{outcome:?}");
    assert_eq!(rig.clients[&addr(SLOW)].routes, routes(5));
    assert_eq!(outcome, Ok(()), "no export work is left");
    assert!(!rig.marker(OWING) && !rig.marker(EXPORT_RISES));

    std::fs::write(rig.fixture.dir.path().join("members.list"), "64500\n").unwrap();
    let mut candidate = Config::load_with_diagnostics_and_staged_datasets(
        rig.fixture.config_path.to_str().unwrap(),
        &rig.prior.policy.dataset_bindings,
    )
    .unwrap();
    let prepared = candidate
        .prepare_staged_datasets(&rig.prior.policy.dataset_bindings)
        .prepare_generation(&rig.prior, &candidate)
        .unwrap();
    assert_eq!(prepared.changed_names(), ["members"], "FIXTURE");
    let outcome = Box::pin(rig.harness.mgr.apply_reload_generation(
        candidate,
        Vec::new(),
        prepared,
    ))
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let wrong = rig.differences_from_old("next change", |_| false).await;
    assert_no_differences("next change", &wrong);
    rig.shutdown().await;
}

/// The owed commands go out one by one before the contents change. The
/// clients then move to the candidate in one shared command.
#[tokio::test(start_paused = true)]
async fn owed_commands_finish_before_the_contents_change_and_members_batch_again() {
    let mut rig = RealRib::start_with(trio()).await;
    rig.lose_policy_commands().await;
    rig.commands.lock().unwrap().clear();
    rig.assert_applies("shared batch").await;
    let pair = PAIR.map(addr);
    assert_eq!(
        rig.policy_commands(),
        [vec![pair[0]], vec![pair[1]], vec![pair[2]], pair.to_vec()]
    );
    for client in rig.clients.values() {
        assert!(client.sent.contains(&(ALLOWED, Some(20))));
        assert!(!client.sent.contains(&(CANDIDATE_ONLY, Some(20))));
    }
    rig.shutdown().await;
}

/// The RIB has no room, or admits the command and never answers: the reload
/// is refused in bounded time and the work stays owed.
#[tokio::test(start_paused = true)]
async fn a_stalled_rib_refuses_the_change_and_keeps_the_work_owed() {
    for full in [true, false] {
        let case = format!("full {full}");
        let mut rig = RealRib::start_with(trio()).await;
        rig.lose_policy_commands().await;
        let queue = rig.harness.mgr.rib_tx.clone();
        let slots = if full {
            Some(queue.reserve_many(queue.max_capacity()).await.unwrap())
        } else {
            rig.slow_policy_commands(None);
            None
        };
        let started = tokio::time::Instant::now();
        let outcome = rig.reload(30, Failure::None).await;
        let limit = if full {
            PEER_POLICY_UPDATE_TIMEOUT
        } else {
            RIB_BATCH_REPLY_TIMEOUT
        };
        assert_eq!(started.elapsed(), limit, "{case}");
        rig.assert_refused(&case, &outcome);
        assert!(PAIR.iter().all(|peer| rig.marker(peer)), "{case}");
        drop(slots);
        rig.harness.mgr.rib_tx = queue;
        rig.assert_applies(&case).await;
        rig.shutdown().await;
    }
}

/// The last client's registration is gone, or another one took its place.
/// Neither can settle its marker; the clients before it stay settled.
#[tokio::test(start_paused = true)]
async fn only_the_owing_registration_settles_the_work() {
    for replaced in [false, true] {
        let case = format!("replaced {replaced}");
        let mut rig = RealRib::start_with(trio()).await;
        rig.lose_policy_commands().await;
        let last = PAIR[2];
        rig.unregister(last).await;
        if replaced {
            rig.register(last, false).await;
        }
        let outcome = rig.reload(30, Failure::None).await;
        rig.assert_refused(&case, &outcome);
        assert_eq!(
            PAIR.map(|peer| rig.marker(peer)),
            [false, false, true],
            "{case}"
        );
        rig.unregister(last).await;
        rig.register(last, true).await;
        rig.assert_applies(&case).await;
        rig.shutdown().await;
    }
}

/// A down client exports nothing, so its marker doesn't hold the change
/// back. Its next registration takes the policy its session accepted.
#[tokio::test(start_paused = true)]
async fn a_down_client_keeps_its_marker_and_the_change_applies() {
    let mut rig = RealRib::start_with(trio()).await;
    rig.lose_policy_commands().await;
    rig.unregister(OWING).await;
    rig.set_state(OWING, SessionState::Idle);
    // The candidate is the policy that the sessions already run.
    let outcome = rig.reload(20, Failure::None).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(receipt)
            if receipt.policy_updated == 1),
        "only the down client is left to update: {outcome:?}"
    );
    assert_eq!(PAIR.map(|peer| rig.marker(peer)), [true, false, false]);

    rig.register(OWING, true).await;
    rig.set_state(OWING, SessionState::Established);
    let unchanged = rig.harness.mgr.current_config.clone();
    let outcome = rig.harness.apply(&unchanged).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(!rig.marker(OWING));
    rig.read_clients().await;
    assert_eq!(rig.clients[&addr(OWING)].routes, routes(20));
    rig.shutdown().await;
}

/// Without a known installed policy, or with a second connection that can
/// still win, no command is sent.
#[tokio::test(start_paused = true)]
async fn an_unknown_policy_or_a_second_connection_is_refused_unsent() {
    for unknown in [false, true] {
        let case = format!("unknown {unknown}");
        let mut rig = RealRib::start_with(trio()).await;
        rig.lose_policy_commands().await;
        let mgr = &mut rig.harness.mgr;
        if unknown {
            let peer = mgr.peers.get_mut(&key(addr(OWING))).unwrap();
            peer.export_install_unknown = true;
        } else {
            let (second, _) = generation_session(addr(OWING));
            let session_id = mgr.next_session_id;
            attach_test_pending_inbound(mgr, addr(OWING), second, session_id);
        }
        let outcome = rig.reload(30, Failure::None).await;
        rig.assert_refused(&case, &outcome);
        assert!(PAIR.iter().all(|peer| rig.marker(peer)), "{case}");
        assert!(rig.policy_commands().is_empty(), "{case}");
        rig.shutdown().await;
    }
}

/// All owed commands share one deadline. The work finished before it ran out
/// is not repeated, so the next attempt gets through.
#[tokio::test(start_paused = true)]
async fn many_owing_clients_share_one_deadline_and_a_retry_resumes() {
    let members = (0..150)
        .map(|host| {
            let address: &'static str = Box::leak(format!("10.0.1.{host}").into_boxed_str());
            member(address, MOVED, false, true)
        })
        .collect();
    let mut rig = RealRib::start_with(members).await;
    rig.lose_policy_commands().await;
    let live = rig.slow_policy_commands(Some(Duration::from_secs(1)));
    let started = tokio::time::Instant::now();
    let outcome = rig.reload(30, Failure::None).await;
    assert_eq!(started.elapsed(), RIB_BATCH_REPLY_TIMEOUT);
    rig.assert_refused("150 clients", &outcome);
    let owing = rig
        .members
        .iter()
        .filter(|member| rig.marker(member.address))
        .count();
    assert!(
        (30..=31).contains(&owing),
        "{owing} still owe their command"
    );
    rig.harness.mgr.rib_tx = live;
    rig.assert_applies("retry").await;
    rig.shutdown().await;
}
