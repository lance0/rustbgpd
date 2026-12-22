//! Changed dataset contents reach a session only with the policy, gate and
//! export settings of the configuration that loaded them.
use super::*;

/// The import tests' source must accept a changed import chain.
fn refreshing_open() -> OpenMessage {
    let mut open = graceful_open(SOURCE_ASN);
    open.capabilities.push(Capability::RouteRefresh);
    open
}

const TARGET: &str = "203.0.113.0/24";
const OTHER: &str = "198.51.100.0/24";
/// Exports everything outside the list.
const DENY_LISTED: &str = "dataset prefix-set primary
policy members-out {
  term selected { if route.prefix in primary { reject } }
  term rest { accept }
}";
/// Reads the same list and exports nothing.
const DENY_ALL: &str = "dataset prefix-set primary
policy members-out {
  term selected { if route.prefix in primary { reject } }
  term rest { reject }
}";

/// One configuration file whose policies read the dataset `primary`.
struct Lists {
    dir: tempfile::TempDir,
}

impl Lists {
    fn write(&self, rpol: &str, list: &str, sections: &str) {
        std::fs::write(self.dir.path().join("policy.rpol"), rpol).unwrap();
        std::fs::write(self.dir.path().join("primary.list"), list).unwrap();
        let toml = format!(
            "{BASE}\n[policy]\nrpol_files = [\"policy.rpol\"]\n\
             [policy.datasets.primary]\npath = \"primary.list\"\n{sections}"
        );
        std::fs::write(self.file(), tier_authorized_uds_test_config(&toml)).unwrap();
    }

    fn new(rpol: &str, list: &str, sections: &str) -> (Self, Config) {
        let dir = tempfile::tempdir().unwrap();
        let lists = Self { dir };
        lists.write(rpol, list, sections);
        let initial = Config::load_with_diagnostics(lists.file().to_str().unwrap()).unwrap();
        (lists, initial)
    }

    fn file(&self) -> std::path::PathBuf {
        self.dir.path().join("config.toml")
    }

    /// The current file, staged against `running` as SIGHUP stages it.
    fn stage(&self, running: &Config) -> (Config, PreparedDatasetGeneration) {
        let bindings = &running.policy.dataset_bindings;
        let mut next = Config::load_with_diagnostics_and_staged_datasets(
            self.file().to_str().unwrap(),
            bindings,
        )
        .unwrap();
        let staged = next.prepare_staged_datasets(bindings);
        let datasets = staged.prepare_generation(running, &next).unwrap();
        assert_eq!(datasets.changed_names(), ["primary"]);
        (next, datasets)
    }
}

fn exporter(extra: &str) -> String {
    format!("{CLIENT}\nexport_policy_chain = [\"members-out\"]\n{extra}")
}

async fn continuing(old: (&str, &str), next: (&str, &str)) -> Vec<AsPath> {
    let (lists, initial) = Lists::new(old.0, old.1, &exporter(""));
    let (mut f, mut socket) = Box::pin(client(&initial)).await;
    announce(&f, target()).await;
    lists.write(next.0, next.1, &exporter(""));
    let (candidate, datasets) = lists.stage(&initial);
    assert!(!Box::pin(reload(&mut f, candidate, datasets)).await);
    announce(&f, barrier()).await;
    let seen = read_exports(&mut socket, false).await;
    f.rib_task.abort();
    seen.paths
}

#[tokio::test]
async fn a_permitting_export_chain_sends_what_its_dataset_allows() {
    assert_eq!(
        Box::pin(continuing((DENY_ALL, TARGET), (DENY_LISTED, OTHER))).await,
        [path(vec![65001, OBSERVER_ASN])]
    );
    let both = format!("{TARGET}\n{OTHER}");
    let leaked = Box::pin(continuing((DENY_LISTED, TARGET), (DENY_LISTED, &both))).await;
    assert_eq!(leaked.len(), 0, "{leaked:?}");
}

#[tokio::test]
async fn a_new_export_chain_cannot_read_the_old_dataset() {
    assert_eq!(
        Box::pin(continuing((DENY_ALL, OTHER), (DENY_LISTED, TARGET))).await,
        Vec::<AsPath>::new()
    );
}

/// A gate whose advertise policy reads the dataset, on a session the reload
/// keeps or removes. Its export chain permits everything.
async fn gated(remove: bool) -> Vec<AsPath> {
    const GATE: &str = "dataset prefix-set primary
policy controlled {
  term selected { if route.prefix in primary { accept } }
  term rest { reject }
}";
    let sections = |keep: bool| {
        let neighbor = if keep {
            format!(
                "{CLIENT}\nexport_policy_chain = [\"pass\"]\nconditional_advertisements = [\"backup\"]"
            )
        } else {
            String::new()
        };
        format!(
            "[policy.conditional_advertisements.backup]\nadvertise_policy = \"controlled\"\n\
             advertise_if = \"present\"\ncondition_prefixes = [\"10.0.0.0/8\"]\n{neighbor}"
        )
    };
    let (lists, initial) = Lists::new(GATE, TARGET, &sections(true));
    let (mut f, mut socket) = Box::pin(client(&initial)).await;
    // The daemon seeds the RIB with the configured gates at startup.
    f.mgr.reconcile_conditional_advertisements().await;
    announce(&f, target()).await;
    await_loc_rib_count(&f.rib_tx, 2).await;
    assert_eq!(advertised_count(&f.rib_tx, f.source_peer).await, 0);
    lists.write(GATE, OTHER, &sections(!remove));
    let (next, datasets) = lists.stage(&initial);
    let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
    let outcome = Box::pin(f.mgr.apply_reload_generation(next, actions, datasets)).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(receipt.removed, usize::from(remove));
    assert_eq!(
        receipt.datasets.is_some(),
        remove,
        "a kept gate takes the contents in place"
    );
    if !remove {
        announce(&f, barrier()).await;
    }
    let seen = read_exports(&mut socket, remove).await;
    f.rib_task.abort();
    seen.paths
}

#[tokio::test]
async fn a_kept_session_follows_its_gate_dataset() {
    assert_eq!(
        Box::pin(gated(false)).await,
        [path(vec![65001, OBSERVER_ASN])]
    );
}

#[tokio::test]
async fn a_removed_session_cannot_follow_its_gate_dataset() {
    assert_eq!(Box::pin(gated(true)).await, Vec::<AsPath>::new());
}

/// Prefixes the source announces while the reload's export step is at the
/// RIB, after its session runs the new import chain, that the session accepts.
async fn accepted_during_reload(next_list: &str) -> Vec<Prefix> {
    // The fixture's first route and the marker are always accepted.
    let rpol = |import: &str, export: &str| {
        format!(
            "dataset prefix-set primary
policy members-in {{
  term first {{ if route.prefix == 198.51.100.0/24 {{ accept }} }}
  term marker {{ if route.prefix == 192.0.2.0/24 {{ accept }} }}
  term selected {{ if route.prefix in primary {{ reject }} }}
  term rest {{ {import} }}
}}
policy members-out {{ term all {{ {export} }} }}"
        )
    };
    let sections =
        CLIENT.replace("\"pass\"", "\"members-in\"") + "\nexport_policy_chain = [\"members-out\"]";
    let (lists, initial) = Lists::new(&rpol("reject", "reject"), OTHER, &sections);
    let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(initial.clone());
    let (proxy_tx, mut proxy_rx) = mpsc::channel(64);
    mgr.rib_tx = proxy_tx;
    let real = rib_tx.clone();
    let (arm, mut armed) = oneshot::channel::<TcpStream>();
    let proxy = tokio::spawn(async move {
        let mut accepted = Vec::new();
        while let Some(update) = proxy_rx.recv().await {
            let install = matches!(
                update,
                RibUpdate::ReplacePeerExportPolicy { .. }
                    | RibUpdate::ReplacePeerExportPolicies { .. }
                    | RibUpdate::ReplacePeerExportPoliciesAuthoritatively { .. }
            );
            if install && let Ok(mut socket) = armed.try_recv() {
                send_bgp_message(&mut socket, &peer_update([203, 0, 113, 0], None)).await;
                // Always accepted: it bounds the wait for the one before it.
                send_bgp_message(&mut socket, &peer_update([192, 0, 2, 0], None)).await;
                let marker = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
                while !accepted.contains(&marker) {
                    let next = tokio::time::timeout(Duration::from_secs(5), proxy_rx.recv());
                    let next = next.await.expect("the session accepts the marker").unwrap();
                    if let RibUpdate::SessionRoutes { routes, .. } = &next
                        && let RibUpdate::RoutesReceived { announced, .. } = &**routes
                    {
                        accepted.extend(announced.iter().map(|route| route.prefix));
                    }
                    real.send(next).await.unwrap();
                }
                accepted.retain(|prefix| *prefix != marker);
                real.send(update).await.unwrap();
                // Keep the connection, and forward the rest of the reload.
                while let Some(update) = proxy_rx.recv().await {
                    let _ = real.send(update).await;
                }
                drop(socket);
                return accepted;
            }
            real.send(update).await.unwrap();
        }
        panic!("the reload never replaced an export policy");
    });
    let cfg = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    let (mut f, socket) = Box::pin(established_source_on(
        mgr,
        rib_tx,
        rib_task,
        cfg,
        refreshing_open(),
    ))
    .await;
    arm.send(socket).unwrap();
    lists.write(&rpol("accept", "accept"), next_list, &sections);
    let (next, datasets) = lists.stage(&initial);
    let outcome = Box::pin(f.mgr.apply_reload_generation(next, Vec::new(), datasets)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    let handle = f.mgr.peers[&key(SOURCE)].handle().commands_sender();
    drop(f.mgr);
    drop(handle);
    let accepted = tokio::time::timeout(Duration::from_secs(5), proxy)
        .await
        .expect("the manager and its session release the RIB channel")
        .unwrap();
    f.rib_task.abort();
    accepted
}

#[tokio::test]
async fn a_new_import_chain_accepts_what_its_dataset_allows() {
    assert_eq!(
        Box::pin(accepted_during_reload("10.0.0.0/8")).await,
        [Prefix::V4(target())]
    );
}

#[tokio::test]
async fn a_new_import_chain_cannot_read_the_old_dataset() {
    assert_eq!(
        Box::pin(accepted_during_reload(TARGET)).await,
        Vec::<Prefix>::new()
    );
}

/// Binding an unchanged chain to the new contents keeps the counters
/// `GetPolicyStats` reads; changing the chain starts new ones.
#[tokio::test]
async fn binding_new_contents_keeps_an_unchanged_chains_counters() {
    let sections = |knob: &str| {
        CLIENT.replace("\"pass\"", "\"members-out\"")
            + "\nexport_policy_chain = [\"members-out\"]\n"
            + knob
    };
    let (lists, initial) = Lists::new(DENY_LISTED, TARGET, &sections(""));
    let (mgr, rib_tx, rib_task, exports) = manager_with_rib_and_roster_for(initial.clone());
    let cfg = PeerManager::peer_manager_config_from_resolved(
        initial.resolve_neighbor(&initial.neighbors[0]).unwrap(),
        false,
    );
    let open = refreshing_open();
    let (mut f, _socket) = Box::pin(established_source_on(mgr, rib_tx, rib_task, cfg, open)).await;
    announce(&f, target()).await;
    await_loc_rib_count(&f.rib_tx, 2).await;
    let imports = f.mgr.import_roster();
    let source = f.source_peer;
    let counters = async || {
        let rows = roster_import_rows(&imports).await.unwrap();
        let export = Arc::clone(exports.load().for_peer(source).unwrap());
        (rows[0].1.evals, (export.id(), export.evals()))
    };

    let before = counters().await;
    assert!(before.0 > 0 && before.1.1 > 0, "{before:?}");
    lists.write(DENY_LISTED, OTHER, &sections("remove_private_as = \"all\""));
    let (next, datasets) = lists.stage(&initial);
    let outcome = {
        let actions = plan_reload_peer_actions(&f.mgr.current_config, &next).unwrap();
        Box::pin(f.mgr.apply_reload_generation(next, actions, datasets)).await
    };
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    let bound = receipt
        .datasets
        .expect("a changed export setting binds new handles");
    let live = Arc::clone(bound.get("primary").unwrap());
    assert_eq!(live.pin().generation, 2);
    let rebound = counters().await;
    assert_eq!(rebound.1.0, before.1.0, "the export counters continue");
    assert!(
        rebound.0 >= before.0 && rebound.1.1 > before.1.1,
        "{before:?} {rebound:?}"
    );

    // The next contents change finds only live readers and goes in place.
    let running = f.mgr.current_config.clone();
    lists.write(
        DENY_LISTED,
        TARGET,
        &sections("remove_private_as = \"all\""),
    );
    let (next, datasets) = lists.stage(&running);
    let outcome = Box::pin(f.mgr.apply_reload_generation(next, Vec::new(), datasets)).await;
    let ReloadGenerationOutcome::Applied(receipt) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!((receipt.policy_updated, receipt.datasets), (0, None));
    assert_eq!(live.pin().generation, 3);
    assert_eq!(counters().await.1.0, before.1.0);

    let running = f.mgr.current_config.clone();
    lists.write(DENY_ALL, OTHER, &sections("remove_private_as = \"all\""));
    let (next, datasets) = lists.stage(&running);
    let outcome = Box::pin(f.mgr.apply_reload_generation(next, Vec::new(), datasets)).await;
    assert!(
        matches!(outcome, ReloadGenerationOutcome::Applied(_)),
        "{outcome:?}"
    );
    assert_ne!(counters().await.1.0, before.1.0, "a changed chain restarts");
    f.rib_task.abort();
}
