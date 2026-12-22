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
        let outcome = self.reload(20, Failure::None).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{case}: {outcome:?}"
        );
        self.read_clients().await;
        for member in self.members.clone() {
            assert!(!self.marker(member.address), "{case}: {}", member.address);
            if member.export == MOVED {
                let client = &self.clients[&addr(member.address)];
                assert_eq!(client.routes, routes(20), "{case}: {}", member.address);
            }
        }
    }
}

fn trio() -> Vec<Member> {
    PAIR.map(|address| member(address, MOVED, false, true))
        .to_vec()
}

/// The owed commands go out one by one before the contents change in place:
/// the candidate is the policy that the sessions already run.
#[tokio::test(start_paused = true)]
async fn owed_commands_finish_before_the_contents_change() {
    let mut rig = RealRib::start_with(trio()).await;
    rig.lose_policy_commands().await;
    rig.commands.lock().unwrap().clear();
    rig.assert_applies("shared batch").await;
    let pair = PAIR.map(addr);
    assert_eq!(rig.policy_commands(), pair.map(|peer| vec![peer]));
    rig.shutdown().await;
}

/// A candidate that changes the policy too brings the contents in a new
/// handle, so its own install settles the owed work: the lost chain never
/// reaches a client, with either contents.
#[tokio::test(start_paused = true)]
async fn a_policy_change_beside_the_contents_replaces_the_owed_work() {
    let mut rig = RealRib::start_with(trio()).await;
    rig.lose_policy_commands().await;
    rig.commands.lock().unwrap().clear();
    let outcome = rig.reload(30, Failure::None).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(receipt)
            if receipt.datasets.is_some()),
        "{outcome:?}"
    );
    rig.read_clients().await;
    let mut moved: Vec<_> = rig.policy_commands().into_iter().flatten().collect();
    moved.sort_unstable();
    assert_eq!(moved, PAIR.map(addr), "one install for each client");
    assert_eq!(rig.live.pin().generation, 1);
    for peer in PAIR {
        assert!(!rig.marker(peer));
        let client = &rig.clients[&addr(peer)];
        assert_eq!(client.routes, routes(30));
        assert!(client.sent.iter().all(|(_, med)| *med != Some(20)));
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
        let outcome = rig.reload(20, Failure::None).await;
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

/// A down client is checked with the RIB over the same queue, for up to two
/// minutes. With an up client that owes its command, the short wait for room
/// comes first. A down client that owes one sends nothing, so alone it makes
/// the reload neither wait for room nor fail.
#[tokio::test(start_paused = true)]
async fn the_short_wait_for_room_comes_before_the_check_of_a_down_client() {
    let [down, up, _] = PAIR;
    for owing in [down, up] {
        let case = format!("{owing} owes");
        let members = [down, up].map(|address| member(address, MOVED, false, true));
        let mut rig = RealRib::start_with(members.to_vec()).await;
        rig.lose_policy_commands().await;
        // The session ends its registration as it goes down.
        let peer = key(addr(down));
        let managed = &rig.harness.mgr.peers[&peer];
        let ended = RibUpdate::PeerDown {
            peer: rig.harness.mgr.rib_peer_of(&peer),
            session_id: managed.session_id(),
        };
        let registration = managed.handle().rib_registration_state();
        registration
            .send_test_lifecycle(&rig.rib_tx, ended)
            .await
            .unwrap();
        rig.set_state(down, SessionState::Idle);
        let settled = if owing == down { up } else { down };
        let peers = &mut rig.harness.mgr.peers;
        peers
            .get_mut(&key(addr(settled)))
            .unwrap()
            .pending_export_apply = false;
        let installs = PAIR[..2]
            .iter()
            .map(|peer| rig.harness.export_installs(peer));
        let installs: Vec<_> = installs.collect();

        let queue = rig.harness.mgr.rib_tx.clone();
        let slots = queue.reserve_many(queue.max_capacity()).await.unwrap();
        let started = tokio::time::Instant::now();
        if owing == down {
            let full_for = 4 * PEER_POLICY_UPDATE_TIMEOUT;
            let (outcome, ()) = tokio::join!(rig.reload(20, Failure::None), async {
                tokio::time::sleep(full_for).await;
                drop(slots);
            });
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{case}: {outcome:?}"
            );
            assert!(started.elapsed() >= full_for, "{case}");
        } else {
            let outcome = rig.reload(20, Failure::None).await;
            assert_eq!(started.elapsed(), PEER_POLICY_UPDATE_TIMEOUT, "{case}");
            rig.assert_refused(&case, &outcome);
            assert!(rig.marker(up), "{case}");
            assert!(rig.policy_commands().is_empty(), "{case}");
            let after = PAIR[..2]
                .iter()
                .map(|peer| rig.harness.export_installs(peer));
            assert_eq!(after.collect::<Vec<_>>(), installs, "{case}");
            drop(slots);
            let outcome = rig.reload(20, Failure::None).await;
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{case}: {outcome:?}"
            );
        }
        assert!(!rig.marker(up), "{case}");
        rig.read_clients().await;
        // Clearing the up client's marker by hand hid its lost command.
        let med = if owing == down { 10 } else { 20 };
        assert_eq!(rig.clients[&addr(up)].routes, routes(med), "{case}");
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
        let outcome = rig.reload(20, Failure::None).await;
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
        let outcome = rig.reload(20, Failure::None).await;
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
    let outcome = rig.reload(20, Failure::None).await;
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

/// A dataset that only a peer's import policy reads doesn't depend on the
/// export work the peer owes, so it neither sends nor requires that work.
#[tokio::test(start_paused = true)]
async fn an_import_only_dependent_keeps_its_owed_export_out_of_the_change() {
    let mut rig = RealRib::start_with(vec![member(RISES, None, true, true)]).await;
    let peer = key(addr(RISES));
    rig.harness
        .mgr
        .peers
        .get_mut(&peer)
        .unwrap()
        .pending_export_apply = true;
    let (candidate, prepared) = rig.candidate(10);
    let dependents = rig
        .harness
        .mgr
        .prepare_dataset_dependents(&candidate, &prepared.changed_names(), &mut Vec::new())
        .await
        .expect("the export work does not concern the dataset");
    assert_eq!(dependents.len(), 1);
    assert!(rig.marker(RISES));
    assert!(rig.policy_commands().is_empty(), "nothing is sent");
    rig.shutdown().await;
}

/// How an owed export outlives its edit: a reload keeps the installed chain
/// when only unused source sets moved, an honor-knob change then reinstalls
/// it, and the RIB never answers. The fan-out reports a partial result and
/// the daemon goes on.
#[tokio::test(start_paused = true)]
async fn an_unanswered_honor_change_leaves_export_work_that_a_dataset_reload_finishes() {
    let mut rig = RealRib::start_with(trio()).await;
    RealRib::write(&rig.fixture, &rig.members, 10);
    let path = rig.fixture.dir.path().join("members.rpol");
    let source = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        format!("prefix-set unused {{ 20.0.0.0/24 }}\n{source}"),
    )
    .unwrap();
    let mut unused = Config::load_with_diagnostics_and_staged_datasets(
        rig.fixture.config_path.to_str().unwrap(),
        &rig.prior.policy.dataset_bindings,
    )
    .unwrap();
    assert!(
        unused
            .prepare_staged_datasets(&rig.prior.policy.dataset_bindings)
            .is_empty(),
        "FIXTURE: the contents stay"
    );
    let outcome = rig.harness.apply(&unused).await;
    assert!(
        matches!(&outcome, ReloadGenerationOutcome::Applied(receipt)
            if receipt.policy_updated == 0),
        "FIXTURE: {outcome:?}"
    );

    let live = rig.slow_policy_commands(None);
    let enabled = !rig.prior.global.honor_graceful_shutdown;
    let partial = rig
        .harness
        .mgr
        .set_honor_graceful_shutdown(enabled, None)
        .await
        .expect_err("the RIB never answers");
    assert_eq!(partial.failed.len(), PAIR.len());
    rig.harness.mgr.rib_tx = live;
    assert!(PAIR.iter().all(|peer| rig.marker(peer)));

    rig.assert_applies("after the honor change").await;
    rig.shutdown().await;
}
