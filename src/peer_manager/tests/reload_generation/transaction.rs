//! Config transactions that run as a generation: the wait for the config file,
//! the undo from every step, and what an operator does between the two.

use super::*;

use rustbgpd_api::peer_types::{
    ConfiguredOwnerPublicationOperation as Publication,
    ConfiguredOwnerPublicationReceipt as Receipt, PeerManagerReadinessQuery,
};

use crate::config::{ReloadPeerActionKind as Kind, plan_transaction_peer_actions};
use crate::peer_manager::generation::{CONFIG_PUBLICATION_TIMEOUT, GenerationTransaction};

const KEPT: &str = "10.0.0.2";
const REPLACED: &str = "10.0.0.3";
const REMOVED: &str = "10.0.0.4";
const ADDED: &str = "10.0.0.5";
const OTHER: &str = "10.0.0.9";

/// Export MED and hold time of the group, and the neighbors with what each
/// sets itself.
fn config(med: u32, hold: u32, neighbors: &[(&str, &str)]) -> Config {
    let mut toml = format!(
        "[global]\nasn = 65001\nrouter_id = '10.0.0.1'\nlisten_port = 1179\n\
         [global.telemetry]\nlog_format = 'json'\n\
         [policy.definitions.out]\ndefault_action = 'permit'\n\
         [[policy.definitions.out.statements]]\naction = 'permit'\n\
         match_as_path_length_ge = 0\nset_med = {med}\n\
         [peer_groups.members]\nhold_time = {hold}\nexport_policy_chain = ['out']\n"
    );
    for (address, own) in neighbors {
        use std::fmt::Write as _;
        write!(
            toml,
            "[[neighbors]]\naddress = '{address}'\nremote_asn = 65002\n\
             peer_group = 'members'\n{own}\n"
        )
        .unwrap();
    }
    load_test_config(&toml)
}

fn before() -> Config {
    config(
        10,
        90,
        &[
            (KEPT, "description = 'old'"),
            (REPLACED, ""),
            (REMOVED, ""),
            (OTHER, "hold_time = 180"),
        ],
    )
}

/// Every kind of step: policy chains, an edit in place, a removal, a rebuild
/// (unless `replace` is off) and an addition.
fn after(replace: bool) -> Config {
    config(
        20,
        90,
        &[
            (KEPT, "description = 'new'"),
            (REPLACED, if replace { "hold_time = 60" } else { "" }),
            (ADDED, ""),
            (OTHER, "hold_time = 180"),
        ],
    )
}

/// An edit that holds the exports of the neighbors in `held` while it applies:
/// each changes an export setting in place beside a gate that changes for all.
fn gated(held: &[&str], edited: bool) -> Config {
    let own = if edited {
        "remove_private_as = 'all'"
    } else {
        ""
    };
    let mut neighbors: Vec<_> = held.iter().map(|address| (*address, own)).collect();
    neighbors.push((OTHER, ""));
    let mut config = config(10, 90, &neighbors);
    let gate = format!(
        "advertise_policy = 'out'\nadvertise_if = '{}'\ncondition_prefixes = ['0.0.0.0/0']",
        if edited { "absent" } else { "present" }
    );
    let gate = toml::from_str(&gate).unwrap();
    let gates = &mut config.policy.conditional_advertisements;
    gates.insert("backup".into(), gate);
    let other = config.neighbors.iter_mut().last().unwrap();
    other.conditional_advertisements = vec!["backup".into()];
    config
}

/// The size of each export hold that the RIB gets from now on.
fn record_holds(harness: &mut GenerationHarness) -> Arc<Mutex<Vec<usize>>> {
    let _ = relay_conditional_to_real_rib(harness);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let forward = std::mem::replace(&mut harness.mgr.rib_tx, rib_tx);
    let holds = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&holds);
    tokio::spawn(async move {
        while let Some(update) = rib_rx.recv().await {
            if let RibUpdate::SetExportReloadHolds { peers, .. } = &update {
                seen.lock().unwrap().push(peers.len());
            }
            if forward.send(update).await.is_err() {
                return;
            }
        }
    });
    holds
}

/// What the coordinator does when the generation asks for the config file.
#[derive(Clone, Copy, Debug, PartialEq)]
enum File {
    Publish,
    Refuse,
    Lose,
}

async fn transact(
    harness: &mut GenerationHarness,
    candidate: &Config,
    undo: bool,
    file: File,
) -> (ReloadGenerationOutcome, bool) {
    let (transaction, publication) = GenerationTransaction::new(undo);
    let apply = Box::pin(
        harness
            .mgr
            .apply_transaction_generation(candidate.clone(), transaction),
    );
    let coordinator = async {
        if publication.ready.await.is_err() {
            return false;
        }
        match file {
            File::Publish => publication.published.send(Ok(())).unwrap(),
            File::Refuse => (publication.published)
                .send(Err("rename: no space left".into()))
                .unwrap(),
            File::Lose => drop(publication.published),
        }
        true
    };
    tokio::join!(apply, coordinator)
}

async fn begin(harness: &mut GenerationHarness) -> Receipt {
    let begun = harness.mgr.configured_owner_publication(Publication::Begin);
    begun.await.unwrap()
}

async fn end(harness: &mut GenerationHarness, receipt: Receipt, applied: bool) {
    let operation = if applied {
        Publication::Publish(receipt)
    } else {
        Publication::Discard(receipt)
    };
    let ended = harness.mgr.configured_owner_publication(operation);
    ended.await.unwrap();
}

/// A confirmed transaction: applied, with its trial still open.
async fn on_trial(harness: &mut GenerationHarness, candidate: &Config) -> Receipt {
    let receipt = begin(harness).await;
    let (outcome, asked) = transact(harness, candidate, false, File::Publish).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert!(asked);
    end(harness, receipt, true).await;
    receipt
}

/// What each neighbor runs, and what an operator has set on it.
type State = BTreeMap<
    PeerKey,
    (
        (Option<u16>, String, Option<String>),
        (Option<PolicyChain>, Option<PolicyChain>),
        (bool, bool),
    ),
>;

fn state(harness: &GenerationHarness) -> State {
    let peers = harness.mgr.peers.iter().map(|(peer, managed)| {
        (
            peer.clone(),
            (
                (
                    managed.hold_time,
                    managed.description.clone(),
                    managed.peer_group.clone(),
                ),
                (managed.import_policy.clone(), managed.export_policy.clone()),
                (managed.enabled, managed.advertise_graceful_shutdown),
            ),
        )
    });
    peers.collect()
}

/// The state of a daemon that starts with `config`.
fn fresh(config: &Config) -> State {
    state(&GenerationHarness::new(config))
}

fn peer(address: &str) -> PeerKey {
    key(address.parse().unwrap())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Policy,
    InPlace,
    Replace,
    Add,
    File,
}

fn fail_at(harness: &mut GenerationHarness, step: Step) {
    match step {
        Step::Policy => harness.counters[&OTHER.parse::<IpAddr>().unwrap()]
            .reject_export_updates
            .store(1, Ordering::SeqCst),
        Step::InPlace => {
            harness.mgr.inject_hot_update_refusals.insert(peer(KEPT));
        }
        Step::Replace => {
            let failures = &mut harness.mgr.inject_reconfigure_failures;
            failures.insert(peer(REPLACED), 0);
        }
        Step::Add => harness.mgr.fail_next_peer_start = true,
        Step::File => {}
    }
}

fn clear_faults(harness: &mut GenerationHarness) {
    harness.mgr.inject_reconfigure_failures.clear();
    harness.mgr.inject_hot_update_refusals.clear();
    assert!(!harness.mgr.fail_next_peer_start, "the fault never fired");
}

/// Whatever step fails, the neighbors run what they ran before, and the next
/// attempt ends as a fresh start from its file does.
#[tokio::test]
async fn a_transaction_is_undone_from_every_step() {
    for step in [
        Step::Policy,
        Step::InPlace,
        Step::Replace,
        Step::Add,
        Step::File,
    ] {
        let prior = before();
        let mut harness = GenerationHarness::new(&prior);
        // An operator disabled one neighbor that the candidate removes and one
        // that it rebuilds.
        for address in [REMOVED, REPLACED] {
            let managed = harness.mgr.peers.get_mut(&peer(address)).unwrap();
            managed.enabled = false;
        }
        // The fault of the added session's start would hit a rebuilt one.
        let candidate = after(step != Step::Add);
        let started = state(&harness);
        fail_at(&mut harness, step);
        let receipt = begin(&mut harness).await;
        let (outcome, asked) = transact(&mut harness, &candidate, false, File::Refuse).await;
        end(&mut harness, receipt, false).await;
        assert_eq!(asked, step == Step::File, "{step:?}");
        assert!(
            matches!(
                outcome,
                ReloadGenerationOutcome::FullyCompensated(_)
                    | ReloadGenerationOutcome::RejectedNoEffect(_)
            ),
            "{step:?}: {outcome:?}"
        );
        assert_eq!(state(&harness), started, "{step:?}");
        assert_eq!(harness.mgr.current_config, prior, "{step:?}");
        let report = Box::pin(harness.mgr.finish_limit_trial(receipt, true)).await;
        assert_eq!(report, "", "{step:?}");
        assert!(harness.mgr.limit_trial.is_none());

        clear_faults(&mut harness);
        let receipt = on_trial(&mut harness, &candidate).await;
        Box::pin(harness.mgr.finish_limit_trial(receipt, false)).await;
        let mut wanted = fresh(&candidate);
        wanted.get_mut(&peer(REPLACED)).unwrap().2.0 = false;
        assert_eq!(state(&harness), wanted, "{step:?}");
        harness.shutdown().await;
    }
}

/// An undo that fails after its first step does not go back to the transaction
/// that it removes: the outcome is unknown, and the restart finishes the undo. A
/// session that refuses the edit in place is rebuilt instead.
#[tokio::test]
async fn an_undo_that_fails_never_goes_back_to_the_transaction() {
    for step in [Step::InPlace, Step::Replace, Step::Add, Step::File] {
        let prior = before();
        let mut harness = GenerationHarness::new(&prior);
        let candidate = after(step != Step::Add);
        let receipt = on_trial(&mut harness, &candidate).await;
        fail_at(&mut harness, step);
        let undo = begin(&mut harness).await;
        let file = if step == Step::InPlace {
            File::Publish
        } else {
            File::Refuse
        };
        let (outcome, asked) = transact(&mut harness, &prior, true, file).await;
        end(&mut harness, undo, step == Step::InPlace).await;
        assert_eq!(asked, matches!(step, Step::InPlace | Step::File));
        assert_eq!(harness.mgr.current_config, prior, "{step:?}");
        if step == Step::InPlace {
            let ReloadGenerationOutcome::Applied(done) = outcome else {
                panic!("{outcome:?}");
            };
            assert_eq!(done.rebuilt, [peer(KEPT)]);
            Box::pin(harness.mgr.finish_limit_trial(receipt, true)).await;
            assert_eq!(state(&harness), fresh(&prior), "{step:?}");
        } else {
            let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
                panic!("{step:?}: {outcome:?}");
            };
            assert!(error.contains("not completely back"), "{error}");
            let kept = &harness.mgr.peers[&peer(KEPT)];
            assert_eq!(kept.description, "old", "{step:?}");
            assert_eq!(harness.export_med_of(&peer(KEPT)), Some(10), "{step:?}");
        }
        harness.shutdown().await;
    }
}

/// The transaction rebuilds two neighbors. An undo that fails at the second
/// leaves the first on the earlier configuration, and one whose neighbor does
/// not start leaves no session with the transaction's settings there.
#[tokio::test]
async fn an_undo_that_fails_at_a_rebuild_keeps_the_neighbors_it_brought_back() {
    for fails_to_start in [false, true] {
        let own = |hold| [(KEPT, hold), (REPLACED, hold), (OTHER, "hold_time = 180")];
        let prior = config(10, 90, &own(""));
        let mut harness = GenerationHarness::new(&prior);
        on_trial(&mut harness, &config(10, 90, &own("hold_time = 60"))).await;
        assert_eq!(harness.mgr.peers[&peer(KEPT)].hold_time, Some(60));
        if fails_to_start {
            harness.mgr.fail_next_peer_start = true;
        } else {
            let failures = &mut harness.mgr.inject_reconfigure_failures;
            failures.insert(peer(REPLACED), 0);
        }
        begin(&mut harness).await;
        let (outcome, asked) = transact(&mut harness, &prior, true, File::Publish).await;
        assert!(!asked);
        let ReloadGenerationOutcome::CompensationAmbiguous(error) = &outcome else {
            panic!("start: {fails_to_start}, {outcome:?}");
        };
        assert!(error.contains("not completely back"), "{error}");
        let first = harness.mgr.peers.get(&peer(KEPT));
        let first = first.map(|managed| managed.hold_time);
        let wanted = (!fails_to_start).then(|| fresh(&prior)[&peer(KEPT)].0.0);
        assert_eq!(first, wanted, "start: {fails_to_start}");
        harness.shutdown().await;
    }
}

async fn operator(harness: &mut GenerationHarness, address: &str, enabled: bool) {
    let (reply, done) = oneshot::channel();
    let peer = peer(address);
    let command = if enabled {
        PeerManagerCommand::EnablePeer { peer, reply }
    } else {
        PeerManagerCommand::DisablePeer {
            peer,
            reason: None,
            reply,
        }
    };
    let _ = Box::pin(harness.mgr.dispatch_command(command)).await;
    done.await.unwrap().unwrap();
}

async fn drain_all(harness: &mut GenerationHarness, enabled: bool) {
    // The setting is stored. These sessions do not answer it.
    let _ = harness.mgr.set_graceful_shutdown(None, enabled).await;
}

/// What an operator does during the trial outlives its undo, and so does what
/// they did before it.
#[tokio::test]
async fn an_undo_keeps_what_an_operator_did_during_the_trial() {
    for disabled_before in [false, true] {
        for during in [None, Some(false), Some(true)] {
            for drained in [false, true] {
                let case = (disabled_before, during, drained);
                let prior = before();
                let mut harness = GenerationHarness::new(&prior);
                for session in harness.counters.values() {
                    session.outlives_stop.store(true, Ordering::SeqCst);
                }
                let mut wanted = fresh(&prior);
                if disabled_before {
                    for address in [KEPT, REPLACED, REMOVED] {
                        operator(&mut harness, address, false).await;
                        wanted.get_mut(&peer(address)).unwrap().2.0 = false;
                    }
                }
                let receipt = on_trial(&mut harness, &after(true)).await;
                if let Some(enabled) = during {
                    for address in [KEPT, REPLACED] {
                        operator(&mut harness, address, enabled).await;
                        wanted.get_mut(&peer(address)).unwrap().2.0 = enabled;
                    }
                }
                if drained {
                    drain_all(&mut harness, true).await;
                    for neighbor in wanted.values_mut() {
                        neighbor.2.1 = true;
                    }
                }
                let undo = begin(&mut harness).await;
                let (outcome, _) = transact(&mut harness, &prior, true, File::Publish).await;
                end(&mut harness, undo, true).await;
                assert!(
                    matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                    "{case:?}: {outcome:?}"
                );
                Box::pin(harness.mgr.finish_limit_trial(receipt, true)).await;
                assert_eq!(state(&harness), wanted, "{case:?}");
                harness.shutdown().await;
            }
        }
    }
}

/// The file's directory sync takes 30 s. Health checks and operator reads are
/// answered meanwhile, held exports have been released, and the transaction
/// then applies. One that takes too long leaves the file unknown, and nothing
/// is restored over it.
#[tokio::test(start_paused = true)]
async fn a_slow_directory_sync_holds_no_read_and_no_export() {
    for late in [false, true] {
        let prior = gated(&[KEPT], false);
        let mut harness = GenerationHarness::new(&prior);
        let holds = record_holds(&mut harness);
        let (operator_tx, operator_rx) = mpsc::channel(4);
        let (readiness_tx, readiness_rx) = mpsc::channel(4);
        harness.mgr = harness
            .mgr
            .with_operator_queries(operator_rx)
            .with_readiness_queries(readiness_rx);
        let candidate = gated(&[KEPT], true);
        let (transaction, publication) = GenerationTransaction::new(false);
        let receipt = begin(&mut harness).await;
        let apply = Box::pin(
            harness
                .mgr
                .apply_transaction_generation(candidate.clone(), transaction),
        );
        let coordinator = async {
            publication.ready.await.unwrap();
            let asked = tokio::time::Instant::now();
            assert_eq!(*holds.lock().unwrap(), [1, 0], "exports wait for the file");
            for second in 1..=30 {
                tokio::time::sleep_until(asked + Duration::from_secs(second)).await;
                let (reply, ready) = oneshot::channel();
                let ping = PeerManagerReadinessQuery::Ping { reply };
                readiness_tx.send(ping).await.unwrap();
                let (reply, peers) = oneshot::channel();
                let list = PeerManagerOperatorQuery::ListPeers { reply };
                operator_tx.send(list.into()).await.unwrap();
                let answers = async { (ready.await.unwrap(), peers.await.unwrap()) };
                let answers = tokio::time::timeout(Duration::from_millis(50), answers).await;
                assert_eq!(answers.expect("a read waits for the file").1.len(), 2);
            }
            if late {
                tokio::time::sleep_until(asked + CONFIG_PUBLICATION_TIMEOUT * 2).await;
                assert!(publication.published.send(Ok(())).is_err());
            } else {
                publication.published.send(Ok(())).unwrap();
            }
        };
        let (outcome, ()) = tokio::join!(apply, coordinator);
        end(&mut harness, receipt, !late).await;
        if late {
            let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
                panic!("{outcome:?}");
            };
            assert!(error.starts_with("config_publication_timeout"), "{error}");
        } else {
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
        }
        // The file may be the new one, so the sessions stay on it.
        assert_eq!(harness.mgr.current_config, candidate);
        harness.shutdown().await;
    }
}

/// A refused file puts the holds back before the unwind changes a session, and
/// a coordinator that is gone leaves the file unknown.
#[tokio::test]
async fn an_unwind_holds_exports_again_after_the_file_was_refused() {
    for file in [File::Refuse, File::Lose] {
        let prior = gated(&[KEPT], false);
        let mut harness = GenerationHarness::new(&prior);
        let holds = record_holds(&mut harness);
        let candidate = gated(&[KEPT], true);
        let (outcome, _) = transact(&mut harness, &candidate, false, file).await;
        if file == File::Refuse {
            let ReloadGenerationOutcome::FullyCompensated(undone) = outcome else {
                panic!("{outcome:?}");
            };
            assert_eq!(
                undone.error,
                "rename: no space left; prior generation restored"
            );
            assert_eq!(state(&harness), fresh(&prior));
        } else {
            let ReloadGenerationOutcome::CompensationAmbiguous(error) = outcome else {
                panic!("{outcome:?}");
            };
            assert!(error.starts_with("config_publication_unknown"), "{error}");
        }
        harness.shutdown().await;
        let wanted: &[usize] = if file == File::Refuse {
            &[1, 0, 1, 0]
        } else {
            &[1, 0]
        };
        assert_eq!(*holds.lock().unwrap(), wanted, "{file:?}");
    }
}

/// A neighbor without Route Refresh refuses a new import policy before any
/// effect. The undo of one that came up meanwhile resets the session instead.
#[tokio::test]
async fn an_undo_resets_a_neighbor_without_route_refresh() {
    let with_import = |med: u32| {
        let own = format!("import_policy_chain = ['in{med}']");
        let mut config = before();
        for med in [1, 2] {
            let definition = config.policy.definitions["out"].clone();
            config
                .policy
                .definitions
                .insert(format!("in{med}"), definition);
        }
        let definition = config.policy.definitions.get_mut("in2").unwrap();
        definition.statements[0].set_med = Some(77);
        config.neighbors[0].import_policy_chain = vec![own.split('\'').nth(1).unwrap().into()];
        config
    };
    let prior = with_import(1);
    let candidate = with_import(2);
    let mut harness = GenerationHarness::new(&prior);
    let session = Arc::clone(&harness.counters[&KEPT.parse::<IpAddr>().unwrap()]);
    session.no_route_refresh.store(true, Ordering::SeqCst);
    let (outcome, asked) = transact(&mut harness, &candidate, false, File::Publish).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::RejectedNoEffect(_)),
        "{outcome:?}"
    );
    assert!(!asked);
    assert_eq!(session.import_installs.load(Ordering::SeqCst), 0);

    session.no_route_refresh.store(false, Ordering::SeqCst);
    let receipt = on_trial(&mut harness, &candidate).await;
    session.no_route_refresh.store(true, Ordering::SeqCst);
    (session.refresh_failures.lock().unwrap())
        .push_back(rustbgpd_transport::PeerCommandError::RouteRefreshUnsupported);
    let undo = begin(&mut harness).await;
    let (outcome, _) = transact(&mut harness, &prior, true, File::Publish).await;
    end(&mut harness, undo, true).await;
    let ReloadGenerationOutcome::Applied(done) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(done.reset_sessions, [peer(KEPT)]);
    Box::pin(harness.mgr.finish_limit_trial(receipt, true)).await;
    assert_eq!(state(&harness), fresh(&prior));
    harness.shutdown().await;
}

/// The interface of a removed link-local neighbor is gone when the transaction
/// is undone. A start from the old file accepts that, so the undo does too. A
/// forward transaction does not.
#[tokio::test]
async fn an_undo_adds_a_neighbor_whose_interface_is_missing() {
    let link_local = ("fe80::1", "interface = 'no-such-if0'");
    let with = config(10, 90, &[(KEPT, ""), link_local]);
    let without = config(20, 90, &[(KEPT, "")]);
    let refused = plan_transaction_peer_actions(&without, &with, false);
    assert!(refused.is_err(), "{refused:?}");
    let mut harness = GenerationHarness::new(&without);
    let receipt = begin(&mut harness).await;
    harness.mgr.begin_limit_trial();
    end(&mut harness, receipt, true).await;
    let undo = begin(&mut harness).await;
    let (outcome, _) = transact(&mut harness, &with, true, File::Publish).await;
    end(&mut harness, undo, true).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let restored = scoped_key("fe80::1".parse().unwrap(), "no-such-if0");
    assert!(harness.mgr.peers[&restored].enabled);
    assert_eq!(harness.mgr.peers.len(), 2);
    harness.shutdown().await;
}

/// A transaction rebuilds a session for most edits that a reload applies in
/// place. It keeps it for the few that it can take back exactly, if the
/// neighbor has them itself, and for a policy, which no session holds.
#[test]
fn a_transaction_keeps_a_session_only_for_what_it_can_take_back() {
    let base = config(10, 90, &[(KEPT, "")]);
    let plan = |next: &Config| {
        let kinds = |actions: Result<Vec<ReloadPeerAction>, _>| {
            let actions = actions.unwrap().into_iter().map(|action| action.kind);
            actions.collect::<Vec<_>>()
        };
        (
            kinds(plan_reload_peer_actions(&base, next)),
            kinds(plan_transaction_peer_actions(&base, next, false)),
        )
    };
    let [nothing, hot, replace] = [vec![], vec![Kind::HotUpdate], vec![Kind::Replace]];
    for (own, reload, transaction) in [
        ("description = 'new'", &hot, &hot),
        ("gr_stale_routes_time = 77", &hot, &hot),
        ("remove_private_as = 'all'", &hot, &hot),
        ("import_policy_chain = ['out']", &nothing, &nothing),
        (
            "description = 'new'\nimport_policy_chain = ['out']",
            &hot,
            &hot,
        ),
        (
            "gr_stale_routes_time = 77\nimport_policy_chain = ['out']",
            &hot,
            &replace,
        ),
        ("max_prefixes = 7", &hot, &replace),
        ("admin_down = true", &hot, &replace),
        ("hold_time = 30", &replace, &replace),
    ] {
        let next = config(10, 90, &[(KEPT, own)]);
        let planned = plan(&next);
        assert_eq!(planned, (reload.clone(), transaction.clone()), "{own}");
    }
    let mut group = base.clone();
    let members = group.peer_groups.get_mut("members").unwrap();
    members.gr_stale_routes_time = Some(77);
    assert_eq!(plan(&group), (hot, replace));
    assert_eq!(
        plan(&config(20, 90, &[(KEPT, "")])),
        (nothing.clone(), nothing)
    );
}

/// The group gets another hold time, which one neighbor sets itself. That
/// neighbor's new description does not cost it the session, in the transaction
/// or in its undo, and the plan does not count it.
#[tokio::test]
async fn a_group_edit_that_a_neighbor_overrides_keeps_its_session() {
    let own = "hold_time = 180";
    let prior = config(10, 90, &[(KEPT, own), (OTHER, "")]);
    let renamed = format!("{own}\ndescription = 'new'");
    let next = config(10, 60, &[(KEPT, &renamed), (OTHER, ""), (ADDED, "")]);
    for (from, to) in [(&prior, &next), (&next, &prior)] {
        let mut diff = crate::config::diff_config(from, to);
        diff.expect_transaction_resets();
        assert_eq!(diff.session_reset_entries(), 1, "only the other member");
    }
    let mut harness = GenerationHarness::new(&prior);
    let sessions = |harness: &GenerationHarness| {
        [KEPT, OTHER].map(|address| harness.mgr.peers[&peer(address)].session_id())
    };
    let before = sessions(&harness);
    on_trial(&mut harness, &next).await;
    assert_eq!(state(&harness), fresh(&next));
    let during = sessions(&harness);
    assert_eq!(during[0], before[0]);
    assert_ne!(during[1], before[1]);
    begin(&mut harness).await;
    let (outcome, _) = transact(&mut harness, &prior, true, File::Publish).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_eq!(state(&harness), fresh(&prior));
    assert_eq!(sessions(&harness)[0], before[0]);
    harness.shutdown().await;
}

/// Each neighbor takes its policy once, however many there are. The roster is
/// published once, and exports are held and released together: once before the
/// wait for the file, and once more, for none, at the end.
#[tokio::test]
async fn a_transaction_does_each_shared_step_once() {
    for count in [8, 32] {
        let addresses: Vec<String> = (1..=count).map(|n| format!("10.0.1.{n}")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        let with = |med: u32, own: &str| {
            let neighbors: Vec<_> = (addresses.iter()).map(|address| (*address, own)).collect();
            config(med, 90, &neighbors)
        };
        for (prior, candidate, installs, held) in [
            (with(10, ""), with(20, "description = 'new'"), 1, vec![]),
            (
                gated(&addresses, false),
                gated(&addresses, true),
                0,
                vec![count, 0, 0],
            ),
        ] {
            let mut harness = GenerationHarness::new(&prior);
            let holds = record_holds(&mut harness);
            let roster = harness.mgr.import_roster();
            let version = roster.load().version();
            let (outcome, asked) = transact(&mut harness, &candidate, false, File::Publish).await;
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
            assert!(asked);
            assert_eq!(roster.load().version(), version + 1, "{count} neighbors");
            for address in &addresses {
                let session = &harness.counters[&address.parse::<IpAddr>().unwrap()];
                assert_eq!(session.export_installs.load(Ordering::SeqCst), installs);
            }
            harness.shutdown().await;
            assert_eq!(*holds.lock().unwrap(), held, "{count} neighbors");
        }
    }
}

/// Wait, bounded, for what a session or the manager does in its own time.
async fn until(done: impl Fn() -> bool) {
    let reached = async {
        while !done() {
            tokio::task::yield_now().await;
        }
    };
    (tokio::time::timeout(Duration::from_secs(10), reached).await).expect("not reached in time");
}

/// While the config file is written, a BFD Down stops BGP at once. The stop
/// holds through the commit and the unwind, forward and undo, and the next Up
/// starts the session once.
#[tokio::test]
async fn a_bfd_down_during_the_file_wait_stops_bgp() {
    use rustbgpd_bfd::SessionState::{Down, Up};
    for (undo, file) in [
        (false, File::Publish),
        (false, File::Refuse),
        (true, File::Publish),
    ] {
        let (_fixture, mut harness, states, candidate, peer) = bfd_walk_fixture();
        let prior = harness.mgr.current_config.clone();
        // The BFD actor reports the level of each session it is asked for.
        let (reload, mut commands) = mpsc::channel::<crate::bfd_runtime::BfdReloadCommand>(1);
        harness.mgr = harness.mgr.with_bfd_reload(reload);
        let failed = Arc::new(AtomicBool::new(false));
        let level = Arc::clone(&failed);
        tokio::spawn(async move {
            while let Some(command) = commands.recv().await {
                let sessions = command.desired.sessions.iter().map(|params| {
                    let mut change = if level.load(Ordering::SeqCst) {
                        down(params.peer)
                    } else {
                        up(params.peer)
                    };
                    change.revision = params.revision;
                    change
                });
                let _ = command.reply.send(sessions.collect());
            }
        });
        if undo {
            on_trial(&mut harness, &candidate).await;
        }
        let receipt = begin(&mut harness).await;
        let change = bfd_transition(&harness, peer, Down);
        let session = Arc::clone(&harness.counters[&peer]);
        let started = session.starts.load(Ordering::SeqCst);
        let (transaction, publication) = GenerationTransaction::new(undo);
        let next = if undo { &prior } else { &candidate };
        let apply = Box::pin(
            harness
                .mgr
                .apply_transaction_generation(next.clone(), transaction),
        );
        let coordinator = async {
            publication.ready.await.unwrap();
            failed.store(true, Ordering::SeqCst);
            states.send(change);
            until(|| session.bfd_downs.load(Ordering::SeqCst) == 1).await;
            let answer = match file {
                File::Publish => Ok(()),
                _ => Err("rename: no space left".into()),
            };
            publication.published.send(answer).unwrap();
        };
        let (outcome, ()) = tokio::join!(apply, coordinator);
        let applied = matches!(outcome, ReloadGenerationOutcome::Applied(_));
        assert_eq!(
            applied,
            file == File::Publish,
            "{undo} {file:?}: {outcome:?}"
        );
        assert!(
            applied || matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{undo} {file:?}: {outcome:?}"
        );
        assert!(harness.mgr.bfd_withholding(&peer), "{undo} {file:?}");
        assert_eq!(session.starts.load(Ordering::SeqCst), started);

        states.send(bfd_transition(&harness, peer, Up));
        let change = PeerManager::receive_bfd_state_change(&mut harness.mgr.bfd_coupling).await;
        harness.mgr.handle_bfd_state_change(change).await;
        until(|| session.starts.load(Ordering::SeqCst) == started + 1).await;
        assert!(!harness.mgr.bfd_withholding(&peer), "{undo} {file:?}");
        end(&mut harness, receipt, applied).await;
        harness.shutdown().await;
    }
}

/// A static neighbor's session that ends while the config file is written is
/// replaced and started at once. A dynamic neighbor's stays until the wait has
/// ended. Both the commit and the unwind settle the new session.
#[tokio::test]
async fn a_session_that_ends_during_the_file_wait_is_replaced() {
    for (undo, file) in [
        (false, File::Publish),
        (false, File::Refuse),
        (true, File::Publish),
    ] {
        let mut prior = before();
        let mut candidate = after(true);
        for config in [&mut prior, &mut candidate] {
            config.dynamic_neighbors = ranged(10, 90).dynamic_neighbors;
        }
        let mut harness = GenerationHarness::new(&prior);
        let member = harness.add_dynamic("10.9.0.2", "members", true);
        let mut started = state(&harness);
        started.remove(&member);
        if undo {
            on_trial(&mut harness, &candidate).await;
        }
        let receipt = begin(&mut harness).await;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ended = harness.session_id(OTHER);
        let managed = harness.mgr.peers.get_mut(&peer(OTHER)).unwrap();
        managed.transport_config.remote_addr = listener.local_addr().unwrap();
        let notices = harness.mgr.session_notify_tx.clone();
        let role = rustbgpd_transport::SessionRole::Primary;
        let exit = SessionNotification::TaskExited {
            session_id: ended,
            role,
            peer_addr: OTHER.parse().unwrap(),
            cause: "ended".into(),
        };
        let idle = SessionNotification::BackToIdle {
            session_id: harness.session_id("10.9.0.2"),
            role,
            peer_addr: member.address,
        };
        let (transaction, publication) = GenerationTransaction::new(undo);
        let next = if undo { &prior } else { &candidate };
        let apply = Box::pin(
            harness
                .mgr
                .apply_transaction_generation(next.clone(), transaction),
        );
        let coordinator = async {
            if publication.ready.await.is_err() {
                return;
            }
            notices.send(idle).unwrap();
            notices.send(exit).unwrap();
            assert!(dials(&listener).await, "{undo} {file:?}: not replaced");
            let answer = match file {
                File::Publish => Ok(()),
                _ => Err("rename: no space left".into()),
            };
            publication.published.send(answer).unwrap();
        };
        let (outcome, ()) = tokio::join!(apply, coordinator);
        let applied = matches!(outcome, ReloadGenerationOutcome::Applied(_));
        assert_eq!(
            applied,
            file == File::Publish,
            "{undo} {file:?}: {outcome:?}"
        );
        assert!(
            applied || matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_)),
            "{undo} {file:?}: {outcome:?}"
        );
        assert_ne!(harness.session_id(OTHER), ended);
        // An unwind settles the sessions itself and can take the notice.
        if let Ok(notice) = harness.mgr.session_notify_rx.try_recv() {
            harness.mgr.handle_session_notification(notice).await;
        }
        assert!(!harness.mgr.peers.contains_key(&member), "{undo} {file:?}");
        if undo == applied {
            assert_eq!(state(&harness), started, "{undo} {file:?}");
        } else {
            let med = harness.export_med_of(&peer(OTHER));
            assert_eq!(med, Some(20), "the new session runs the candidate");
        }
        end(&mut harness, receipt, applied).await;
        harness.shutdown().await;
    }
}

/// The neighbor and a dynamic range of the group.
fn ranged(med: u32, hold: u32) -> Config {
    let mut config = config(med, hold, &[(KEPT, "")]);
    config.dynamic_neighbors.push(
        toml::from_str("prefix = '10.9.0.0/24'\npeer_group = 'members'\nremote_asn = 65030")
            .unwrap(),
    );
    config
}

/// A dynamic neighbor keeps its policy and its session settings together,
/// forward and back, also when an earlier reload had left it on other settings.
#[tokio::test]
async fn a_member_is_left_alone_both_ways() {
    for lagging in [false, true] {
        let mut harness = GenerationHarness::new(&ranged(10, 90));
        let member = harness.add_dynamic("10.9.0.2", "members", true);
        let (prior, candidate) = if lagging {
            let outcome = harness.apply(&ranged(20, 60)).await;
            assert!(matches!(outcome, ReloadGenerationOutcome::Applied(_)));
            (ranged(20, 60), ranged(30, 90))
        } else {
            (ranged(10, 90), ranged(20, 60))
        };
        assert_eq!(harness.export_med_of(&member), Some(10));
        let receipt = on_trial(&mut harness, &candidate).await;
        assert_eq!(
            harness.export_med_of(&member),
            Some(10),
            "forward {lagging}"
        );
        let undo = begin(&mut harness).await;
        let (outcome, _) = transact(&mut harness, &prior, true, File::Publish).await;
        end(&mut harness, undo, true).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{outcome:?}"
        );
        assert_eq!(harness.export_med_of(&member), Some(10), "back {lagging}");
        Box::pin(harness.mgr.finish_limit_trial(receipt, true)).await;
        harness.shutdown().await;
    }
}

/// The reset after the commit takes the members from before it. One that the
/// range accepted in between already runs the new settings.
#[tokio::test]
async fn a_member_accepted_after_the_commit_is_not_reset() {
    let mut harness = GenerationHarness::new(&ranged(10, 90));
    harness.add_dynamic("10.9.0.2", "members", true);
    let receipt = on_trial(&mut harness, &ranged(10, 60)).await;
    harness.add_dynamic("10.9.0.3", "members", true);
    let (reply, outcome) = oneshot::channel();
    let reset = PeerManagerCommand::BounceDynamicRangePeers {
        ranges: vec![rustbgpd_api::peer_types::DynamicRangeTarget {
            addr: "10.9.0.0".parse().unwrap(),
            prefix_len: 24,
            peer_group: "members".into(),
        }],
        purge_ranges: Vec::new(),
        groups: vec!["members".into()],
        reply,
    };
    let _ = Box::pin(harness.mgr.dispatch_command(reset)).await;
    let outcome = outcome.await.unwrap();
    assert_eq!(outcome.signaled, 1, "{outcome:?}");
    assert_eq!(outcome.failures, [] as [String; 0]);
    Box::pin(harness.mgr.finish_limit_trial(receipt, false)).await;
    harness.shutdown().await;
}

/// What a disconnected dynamic neighbor was still owed ends with the static
/// neighbor that the transaction removes at its address, but an undo of the
/// transaction keeps it.
#[tokio::test]
async fn saved_work_at_a_removed_address_ends_only_with_the_trial() {
    for undone in [false, true] {
        let prior = before();
        let mut harness = GenerationHarness::new(&prior);
        let address: IpAddr = REMOVED.parse().unwrap();
        let mut owed = crate::peer_manager::dynamic::DeadLetteredPending::default();
        owed.refresh = true;
        harness.mgr.dead_lettered_pending.insert(address, owed);
        let receipt = on_trial(&mut harness, &after(true)).await;
        if undone {
            let undo = begin(&mut harness).await;
            let (outcome, _) = transact(&mut harness, &prior, true, File::Publish).await;
            end(&mut harness, undo, true).await;
            assert!(
                matches!(outcome, ReloadGenerationOutcome::Applied(_)),
                "{outcome:?}"
            );
        }
        Box::pin(harness.mgr.finish_limit_trial(receipt, undone)).await;
        let kept = harness.mgr.dead_lettered_pending.contains_key(&address);
        assert_eq!(kept, undone);
        harness.shutdown().await;
    }
}

/// A transaction refuses a new neighbor with settings that only startup and
/// SIGHUP can take back from the listener, so that it can always be undone.
#[tokio::test]
async fn an_added_neighbor_with_listener_settings_is_refused() {
    let prior = config(10, 90, &[(KEPT, "")]);
    for own in [
        "tcp_mss = 1000",
        "ttl_security = true",
        "md5_password = 'x'",
    ] {
        let candidate = config(20, 90, &[(KEPT, ""), (ADDED, own)]);
        let mut harness = GenerationHarness::new(&prior);
        let (outcome, asked) = transact(&mut harness, &candidate, false, File::Publish).await;
        let ReloadGenerationOutcome::RejectedNoEffect(error) = outcome else {
            panic!("{own}: {outcome:?}");
        };
        assert!(error.contains("SIGHUP"), "{own}: {error}");
        assert!(!asked);
        assert_eq!(state(&harness), fresh(&prior), "{own}");
        harness.shutdown().await;
    }
}

/// The listener keeps what it holds for a neighbor while a transaction edits the
/// neighbor's policy and session, and while it undoes that.
#[tokio::test]
async fn a_neighbor_with_listener_settings_is_edited_and_undone() {
    for own in [
        "tcp_mss = 1000",
        "ttl_security = true",
        "md5_password = 'x'",
    ] {
        let (prior, candidate) = (
            config(10, 90, &[(KEPT, own)]),
            config(20, 60, &[(KEPT, own)]),
        );
        let mut harness = GenerationHarness::new(&prior);
        let receipt = on_trial(&mut harness, &candidate).await;
        assert_eq!(state(&harness), fresh(&candidate), "{own}");
        let undo = begin(&mut harness).await;
        let (outcome, _) = transact(&mut harness, &prior, true, File::Publish).await;
        end(&mut harness, undo, true).await;
        assert!(
            matches!(outcome, ReloadGenerationOutcome::Applied(_)),
            "{own}: {outcome:?}"
        );
        Box::pin(harness.mgr.finish_limit_trial(receipt, true)).await;
        assert_eq!(state(&harness), fresh(&prior), "{own}");
        harness.shutdown().await;
    }
}
