//! A rejected dataset reload must leave every conditional advertisement as
//! the restored configuration decides it, whatever arrived during the reload.
use super::*;

const SETTLE: u32 = 600;

/// Ask for a complete IPv4 table after settlement. A command reply alone
/// does not mean that a receiver has been sent its outstanding deltas.
async fn condition_refresh_table(
    rib: &mpsc::Sender<RibUpdate>,
    peer: PeerId,
    session_id: u64,
    rx: &mut mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
) -> std::collections::BTreeSet<(rustbgpd_wire::Prefix, u32)> {
    use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};

    rib.send(RibUpdate::RouteRefreshRequest {
        peer,
        session_id,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        queued: Arc::default(),
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut routes = std::collections::BTreeSet::new();
        let mut started = false;
        loop {
            let update = rx.recv().await.unwrap();
            let marker = |kind| {
                update
                    .refresh_markers
                    .contains(&(Afi::Ipv4, Safi::Unicast, kind))
            };
            started |= marker(BoRR);
            if !started {
                continue;
            }
            for key in update.unicast_withdrawals() {
                routes.remove(key);
            }
            for (index, row) in update.announce.iter().enumerate() {
                if update.announces(index) {
                    routes.insert((row.prefix, row.path_id));
                }
            }
            if marker(EoRR) {
                return routes;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing IPv4 refresh answer for {peer} session {session_id}"))
}

/// One rejected reload. The condition accepts 198.51.100.0/24 while `primary`
/// lists it; the candidate lists 203.0.113.0/24 instead.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent axis of the case matrix"
)]
struct Case {
    present: bool,
    settle: u32,
    /// The route change is a withdrawal by one of two sources. The other
    /// one's route keeps the condition present, 100 s into its settle time.
    withdraw: bool,
    /// Fail the session replacement after the re-observation, not the import
    /// refresh before it.
    late: bool,
    /// Also change another neighbor's export policy.
    policy: bool,
}

impl Case {
    fn all() -> Vec<Self> {
        let mut cases = Vec::new();
        for present in [false, true] {
            for settle in [0, SETTLE] {
                for flags in 0..8 {
                    cases.push(Self {
                        present,
                        settle,
                        withdraw: flags & 1 != 0,
                        late: flags & 2 != 0,
                        policy: flags & 4 != 0,
                    });
                }
            }
        }
        cases
    }

    fn write(self, fixture: &RsFixture, candidate: bool) {
        let (primary, asn) = match (candidate, self.late) {
            (false, _) => ("198.51.100.0/24\n", 65009),
            (true, false) => ("203.0.113.0/24\n", 65009),
            (true, true) => ("203.0.113.0/24\n", 65019),
        };
        write_condition_dataset_fixture(fixture, primary, asn);
        // The backup selector controls the whole table.
        let mut toml = std::fs::read_to_string(&fixture.config_path)
            .unwrap()
            .replace("default_action = \"deny\"", "default_action = \"permit\"")
            .replace(
                "condition_policy = \"primary-up\"",
                &format!(
                    "condition_policy = \"primary-up\"\nsettle_time = {}",
                    self.settle
                ),
            );
        if self.present {
            toml = toml.replace("advertise_if = \"absent\"", "advertise_if = \"present\"");
        }
        if !self.late {
            // Give an unrelated importer a refresh to refuse.
            toml = toml.replace(
                "hold_time = 180",
                "hold_time = 180\nimport_policy_chain = [\"primary-up\"]",
            );
        }
        if candidate && self.policy {
            toml = toml.replace(
                "remote_asn = 65003\n",
                "remote_asn = 65003\nexport_policy_chain = [\"backup-routes\"]\n",
            );
        }
        std::fs::write(&fixture.config_path, toml).unwrap();
    }
}

fn source(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, last)
}

/// 198.51.100.0/24 announced or withdrawn by 10.0.0.`last`.
fn change(last: u8, withdraw: bool) -> RibUpdate {
    let mut update = condition_route_update();
    let RibUpdate::RoutesReceived {
        peer,
        announced,
        withdrawn,
        ..
    } = &mut update
    else {
        unreachable!();
    };
    *peer = PeerId::from_addr(IpAddr::V4(source(last)));
    announced[0].peer = *peer;
    announced[0].next_hop = IpAddr::V4(source(last));
    announced[0].peer_router_id = source(last);
    if withdraw {
        withdrawn.push((announced.pop().unwrap().prefix, 0));
    }
    update
}

async fn statuses(
    rib: &mpsc::Sender<RibUpdate>,
) -> Vec<rustbgpd_rib::ConditionalAdvertisementStatus> {
    let (reply, response) = oneshot::channel();
    rib.send(RibUpdate::QueryConditionalAdvertisements { reply })
        .await
        .unwrap();
    response.await.unwrap()
}

/// What an operator and the receivers can see of the condition.
#[derive(Debug, PartialEq)]
struct Seen {
    tables: BTreeMap<IpAddr, std::collections::BTreeSet<(rustbgpd_wire::Prefix, u32)>>,
    observed: &'static str,
    applied: &'static str,
    settle_remaining: Option<Duration>,
}

type Receiver = (
    PeerId,
    u64,
    mpsc::Receiver<rustbgpd_rib::OutboundRouteUpdate>,
);

/// Register every session and both sources with a real RIB, and let the
/// startup observation settle.
async fn start(prior: &Config) -> (GenerationHarness, Vec<Receiver>) {
    let mut harness = GenerationHarness::new(prior);
    let receivers = native_batches::register_inventory(&mut harness).await;
    let receivers = harness
        .mgr
        .peers
        .iter()
        .zip(receivers)
        .map(|((key, managed), rx)| (harness.mgr.rib_peer_of(key), managed.session_id(), rx))
        .collect();
    for last in [50, 51] {
        let peer = PeerId::from_addr(IpAddr::V4(source(last)));
        let (mut up, _rx) = generation_peer_up(peer, 0, None);
        if let RibUpdate::PeerUp {
            peer_asn,
            sendable_families,
            ..
        } = &mut up
        {
            *peer_asn = 65050;
            sendable_families.clear();
        }
        harness.mgr.rib_tx.send(up).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(u64::from(SETTLE) + 1)).await;
    (harness, receivers)
}

/// Reject `case`'s reload with the route change either queued right ahead of
/// the first export evaluation after the publication, or sent once the
/// reload has been compensated.
async fn reject(case: Case, during: bool) -> Seen {
    let fixture = RsFixture::new();
    case.write(&fixture, false);
    let prior = fixture.load();
    let (mut harness, receivers) = Box::pin(start(&prior)).await;
    if case.withdraw {
        for last in [50, 51] {
            harness.mgr.rib_tx.send(change(last, false)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(100)).await;
    }
    case.write(&fixture, true);
    let (candidate, actions, prepared) = prepare_condition_dataset_candidate(&fixture, &prior);
    let importer = "10.0.0.9".parse::<IpAddr>().unwrap();
    if case.late {
        harness
            .mgr
            .inject_reconfigure_failures
            .insert(key(importer), 0);
    } else {
        harness.counters[&importer]
            .refresh_failures
            .lock()
            .unwrap()
            .push_back(rustbgpd_transport::PeerCommandError::SendFailed(
                "refresh refused".into(),
            ));
    }
    let (tx, mut rx) = mpsc::channel(64);
    let rib = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let relay = tokio::spawn({
        let rib = rib.clone();
        async move {
            while let Some(command) = rx.recv().await {
                // The first evaluation carries the published swaps.
                if during
                    && matches!(
                        &command,
                        RibUpdate::ReevaluatePeerExportPolicies { swaps: Some(_), .. }
                    )
                {
                    rib.send(change(50, case.withdraw)).await.unwrap();
                }
                rib.send(command).await.unwrap();
            }
        }
    });
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    let ReloadGenerationOutcome::FullyCompensated(CompensatedGeneration { error, .. }) = outcome
    else {
        panic!("{case:?}: {outcome:?}");
    };
    let step = if case.late {
        "session replace"
    } else {
        "dataset import refresh"
    };
    assert!(error.contains(step), "{case:?}: {error}");
    if !during {
        rib.send(change(50, case.withdraw)).await.unwrap();
    }
    let status = statuses(&rib).await.remove(0);
    let mut tables = BTreeMap::new();
    for (peer, session, mut rx) in receivers {
        tables.insert(
            peer.addr(),
            condition_refresh_table(&rib, peer, session, &mut rx).await,
        );
    }
    harness.shutdown().await;
    relay.await.unwrap();
    Seen {
        tables,
        observed: status.observed,
        applied: status.applied,
        settle_remaining: status.settle_remaining,
    }
}

/// An unchanged condition reads a dataset between its publication and the
/// rejection. After compensation the decision, its settle timer and every
/// receiver's table are the same as if the change came after the rollback.
#[tokio::test(start_paused = true)]
async fn a_rejected_dataset_reload_leaves_the_restored_configurations_decision() {
    let backup = "10.0.0.2".parse::<IpAddr>().unwrap();
    let mut wrong = Vec::new();
    for case in Case::all() {
        let after = Box::pin(reject(case, false)).await;
        // The control really exercises the case.
        assert_eq!(after.observed, "present", "{case:?}");
        let settled = case.settle == 0;
        let left = Duration::from_secs(if case.withdraw { 500 } else { 600 });
        assert_eq!(
            after.settle_remaining,
            (!settled).then_some(left),
            "{case:?}"
        );
        let advertise = case.present == settled;
        assert_eq!(after.applied == "advertise", advertise, "{case:?}");
        assert_eq!(after.tables[&backup].is_empty(), !advertise, "{case:?}");
        assert!(
            after.tables.values().any(|table| !table.is_empty()),
            "{case:?}"
        );
        let during = Box::pin(reject(case, true)).await;
        if during != after {
            wrong.push(format!(
                "{case:?}\n  after:  {after:?}\n  during: {during:?}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} cases:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// A dataset reload that succeeds and leaves the observation as it was sends
/// no route, keeps the settle deadline, and asks the RIB for one capture and
/// one re-observation.
#[tokio::test(start_paused = true)]
async fn an_applied_dataset_reload_keeps_the_settle_deadline_and_sends_nothing() {
    let case = Case {
        present: false,
        settle: SETTLE,
        withdraw: false,
        late: false,
        policy: false,
    };
    let fixture = RsFixture::new();
    case.write(&fixture, false);
    let prior = fixture.load();
    let (mut harness, mut receivers) = Box::pin(start(&prior)).await;
    let rib = harness.mgr.rib_tx.clone();
    rib.send(change(50, false)).await.unwrap();
    tokio::time::sleep(Duration::from_secs(100)).await;
    let before = statuses(&rib).await;
    assert_eq!(before[0].settle_remaining, Some(Duration::from_secs(500)));
    for (.., rx) in &mut receivers {
        while rx.try_recv().is_ok() {}
    }

    std::fs::write(
        fixture.dir.path().join("primary.list"),
        "198.51.100.0/24\n203.0.113.0/24\n",
    )
    .unwrap();
    let (candidate, actions, prepared) = prepare_condition_dataset_candidate(&fixture, &prior);
    let (tx, mut rx) = mpsc::channel(64);
    harness.mgr.rib_tx = tx;
    let relay = tokio::spawn({
        let rib = rib.clone();
        async move {
            let mut requests = Vec::new();
            while let Some(command) = rx.recv().await {
                match &command {
                    RibUpdate::ReobserveConditionalAdvertisements { datasets, .. } => {
                        requests.push(datasets.clone());
                    }
                    RibUpdate::InstallConditionalAdvertisements { .. }
                    | RibUpdate::RestoreConditionalAdvertisements { .. } => {
                        panic!("unexpected conditional request")
                    }
                    _ => {}
                }
                rib.send(command).await.unwrap();
            }
            requests
        }
    });
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(statuses(&rib).await, before);
    for (peer, _, rx) in &mut receivers {
        while let Ok(update) = rx.try_recv() {
            assert!(
                update.announce.is_empty() && update.unicast_withdrawals().next().is_none(),
                "{peer} was sent a route change"
            );
        }
    }
    harness.shutdown().await;
    assert_eq!(
        relay.await.unwrap(),
        [Vec::new(), vec!["primary".to_owned()]]
    );
}

/// The RIB drops the capture request. Nothing has been published, but a RIB
/// that loses a reply can't be trusted: the reload ends as uncertain.
#[tokio::test]
async fn an_unacknowledged_capture_is_ambiguous_and_publishes_nothing() {
    let fixture = RsFixture::new();
    write_condition_dataset_fixture(&fixture, "198.51.100.0/24\n", 65009);
    let prior = fixture.load();
    let mut harness = GenerationHarness::new(&prior);
    let (log, relay) = relay_conditional_to_real_rib(&mut harness);
    let (tx, mut rx) = mpsc::channel::<RibUpdate>(64);
    let relay_tx = std::mem::replace(&mut harness.mgr.rib_tx, tx);
    let drop_capture = tokio::spawn(async move {
        while let Some(command) = rx.recv().await {
            if !matches!(
                command,
                RibUpdate::ReobserveConditionalAdvertisements { .. }
            ) {
                relay_tx.send(command).await.unwrap();
            }
        }
    });
    let live = prior.policy.dataset_bindings.get("primary").unwrap();
    let generation = live.pin().generation;
    std::fs::write(fixture.dir.path().join("primary.list"), "203.0.113.0/24\n").unwrap();
    let (candidate, actions, prepared) = prepare_condition_dataset_candidate(&fixture, &prior);
    let outcome = Box::pin(
        harness
            .mgr
            .apply_reload_generation(candidate, actions, prepared),
    )
    .await;
    let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
        panic!("{outcome:?}");
    };
    assert!(
        error.contains("conditional advertisement capture"),
        "{error}"
    );
    assert_eq!(live.pin().generation, generation);
    assert!(harness.mgr.conditional_install_uncertain);
    assert!(harness.mgr.conditional_reconcile_fenced);
    assert_eq!(conditional_log(&log), Vec::<String>::new());
    harness.shutdown().await;
    drop_capture.await.unwrap();
    relay.abort();
}

/// A config transaction publishes no dataset contents. Refusing one, or
/// reverting it once applied (a commit-confirm timeout or a rollback), leaves
/// the same decision whether a route came before or after the revert.
#[tokio::test(start_paused = true)]
async fn a_reverted_transaction_leaves_the_restored_configurations_decision() {
    for flags in 0..8 {
        let [present, applied, edit] = [1, 2, 4].map(|flag| flags & flag != 0);
        let mut seen = Vec::new();
        for during in [false, true] {
            let fixture = RsFixture::new();
            Case {
                present,
                settle: 0,
                withdraw: false,
                late: true,
                policy: false,
            }
            .write(&fixture, false);
            let prior = fixture.load();
            let mut candidate = prior.clone();
            if edit {
                let definitions = &mut candidate.policy.conditional_advertisements;
                definitions.get_mut("backup").unwrap().settle_time = 7;
            }
            let (mut harness, _receivers) = Box::pin(start(&prior)).await;
            let live = prior.policy.dataset_bindings.get("primary").unwrap();
            let generation = live.pin().generation;
            let token = harness
                .mgr
                .stage_transaction_config(candidate, TransactionConfigScope::Full)
                .await
                .unwrap();
            let rib = harness.mgr.rib_tx.clone();
            if applied {
                commit_gate_stage(&mut harness.mgr).await;
            }
            if during {
                rib.send(change(50, false)).await.unwrap();
            }
            if applied {
                harness
                    .mgr
                    .stage_transaction_config(prior.clone(), TransactionConfigScope::FullRestore)
                    .await
                    .unwrap();
                commit_gate_stage(&mut harness.mgr).await;
            } else {
                harness.mgr.restore_transaction_config(token).await.unwrap();
            }
            if !during {
                rib.send(change(50, false)).await.unwrap();
            }
            let status = statuses(&rib).await.remove(0);
            assert_eq!(live.pin().generation, generation);
            seen.push((status.observed, status.applied, status.settle_remaining));
            harness.shutdown().await;
        }
        assert_eq!(seen[0].0, "present");
        assert_eq!(
            seen[1], seen[0],
            "present {present}, applied {applied}, edit {edit}"
        );
    }
}
