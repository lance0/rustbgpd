//! Seeded random walk of one real session between complete configurations,
//! while routes keep arriving. No route may leave that neither the old nor the
//! new configuration sends, and every step ends on the exact table of the
//! configuration in force.
mod interleavings;
use super::*;
use crate::peer_manager::TransactionConfigScope;
use rustbgpd_api::peer_types::{PeerManagerCommand, ResolvedPeerPolicy};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const SEEDS: std::ops::RangeInclusive<u64> = 1..=3;
const STEPS: usize = 60;
/// Route sets offered during one step, one per RIB command, and the set
/// offered before it.
const OFFERS: usize = 200;
const FIRST_OFFER: usize = 255;

const CHAINS: [&str; 4] = ["pass", "deny-listed", "only-listed", "block"];
const GATES: [&str; 5] = [
    "",
    "\"controlled\"",
    "\"inverse\"",
    "\"condition\"",
    "\"controlled\", \"condition\"",
];
const POLICIES: &str = "dataset prefix-set primary
policy deny-listed { term a { if route.prefix in primary { reject } } term z { accept } }
policy only-listed { term a { if route.prefix in primary { accept } } term z { reject } }
policy controlled { term a { if route.prefix in primary { accept } } term z { reject } }
policy inverse { term a { if route.prefix in primary { reject } } term z { accept } }";
/// The first two gates never open and withhold what they match. The third
/// withholds everything until its condition route is on the list.
const DEFINITIONS: &str = r#"
[policy.conditional_advertisements.controlled]
advertise_policy = "controlled"
advertise_if = "present"
condition_prefixes = ["172.20.0.0/16"]
settle_time = 0
[policy.conditional_advertisements.inverse]
advertise_policy = "inverse"
advertise_if = "present"
condition_prefixes = ["172.20.0.0/16"]
settle_time = 0
[policy.conditional_advertisements.condition]
advertise_policy = "pass"
advertise_if = "present"
condition_prefixes = ["172.16.0.0/24"]
condition_policy = "only-listed"
settle_time = 0
"#;

/// One configuration. Routes come in classes 1 to 3, the second octet of
/// their prefix; the dataset lists class `list`, which is 1 or 2.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Shape {
    chain: usize,
    gate: usize,
    list: u8,
    /// An unrelated export setting of the same session.
    knob: bool,
}

impl Shape {
    fn allows(self, class: u8) -> bool {
        self.allows_when(class, self.list == 2)
    }

    fn allows_when(self, class: u8, released: bool) -> bool {
        let listed = class == self.list;
        let chain = [true, !listed, listed, false][self.chain];
        let gate = [true, !listed, listed, released, !listed && released][self.gate];
        chain && gate
    }

    fn differs_in_contents_only(self, next: Self) -> bool {
        self.list != next.list
            && next
                == Self {
                    list: next.list,
                    ..self
                }
    }

    /// Write the configuration. `fails` adds a neighbor whose start is refused.
    fn write(self, dir: &Path, fails: bool) -> PathBuf {
        std::fs::write(dir.join("p.rpol"), POLICIES).unwrap();
        let mut list: Vec<String> = (0..=255)
            .map(|i| format!("10.{}.{i}.0/24\n", self.list))
            .collect();
        if self.list == 2 {
            list.push("172.16.0.0/24\n".to_owned());
        }
        std::fs::write(dir.join("primary.list"), list.concat()).unwrap();
        let toml = format!(
            "{BASE}\n[policy]\nrpol_files = [\"p.rpol\"]\n[policy.datasets.primary]\n\
             path = \"primary.list\"\n{DEFINITIONS}{CLIENT}\nexport_policy_chain = [\"{}\"]\n\
             conditional_advertisements = [{}]\n{}{}",
            CHAINS[self.chain],
            GATES[self.gate],
            if self.knob {
                "remove_private_as = \"all\"\n"
            } else {
                ""
            },
            if fails {
                "[[neighbors]]\naddress = \"127.0.0.90\"\nremote_asn = 65090\n"
            } else {
                ""
            },
        );
        let file = dir.join("config.toml");
        std::fs::write(&file, tier_authorized_uds_test_config(&toml)).unwrap();
        file
    }

    fn stage(
        self,
        dir: &Path,
        fails: bool,
        current: &Config,
    ) -> (Config, PreparedDatasetGeneration) {
        let file = self.write(dir, fails);
        let bindings = &current.policy.dataset_bindings;
        let mut next =
            Config::load_with_diagnostics_and_staged_datasets(file.to_str().unwrap(), bindings)
                .unwrap();
        let staged = next.prepare_staged_datasets(bindings);
        let datasets = staged.prepare_generation(current, &next).unwrap();
        (next, datasets)
    }
}

/// How a step moves to its next configuration.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Reload,
    Transaction,
    RolledBackTransaction,
    RolledBackReload,
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = (self.0)
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % n
    }
}

fn update(announced: &[Ipv4Prefix], withdrawn: &[Ipv4Prefix]) -> RibUpdate {
    let route = |prefix: &Ipv4Prefix| {
        let mut route = route_from_peer(
            Prefix::V4(*prefix),
            "10.0.0.3".parse().unwrap(),
            rustbgpd_rib::RouteOrigin::Ebgp,
            0,
            OBSERVER,
        );
        route.attributes = rustbgpd_rib::AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(path(vec![OBSERVER_ASN])),
        ]);
        route
    };
    RibUpdate::RoutesReceived {
        peer: observer_peer(),
        session_id: 1,
        announced: announced.iter().map(route).collect(),
        withdrawn: withdrawn.iter().map(|p| (Prefix::V4(*p), 0)).collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// One route of each class.
fn offer(i: usize) -> [Ipv4Prefix; 3] {
    let i = u8::try_from(i).unwrap();
    [1, 2, 3].map(|class| Ipv4Prefix::new(Ipv4Addr::new(10, class, i, 0), 24))
}

fn class(prefix: Ipv4Prefix) -> u8 {
    prefix.addr.octets()[1]
}

/// Counts shared with the relay in front of the RIB.
#[derive(Default)]
struct Relay {
    offering: AtomicBool,
    offers: AtomicUsize,
    gate_installs: AtomicUsize,
}

impl Relay {
    /// Forward every command, and offer new routes behind each one.
    fn start(self: Arc<Self>, mgr: &mut PeerManager) -> tokio::task::JoinHandle<()> {
        let (tx, mut rx) = mpsc::channel(64);
        let rib = std::mem::replace(&mut mgr.rib_tx, tx);
        tokio::spawn(async move {
            while let Some(command) = rx.recv().await {
                if matches!(command, RibUpdate::InstallConditionalAdvertisements { .. }) {
                    self.gate_installs.fetch_add(1, Ordering::SeqCst);
                }
                rib.send(command).await.unwrap();
                if self.offering.load(Ordering::SeqCst)
                    && self.offers.load(Ordering::SeqCst) < OFFERS
                {
                    let i = self.offers.fetch_add(1, Ordering::SeqCst);
                    rib.send(update(&offer(i), &[])).await.unwrap();
                }
            }
        })
    }
}

struct Walk {
    f: Retained,
    socket: TcpStream,
    buf: BytesMut,
    dir: tempfile::TempDir,
    random: Random,
}

impl Walk {
    /// Request a refresh. Returns everything announced until its end, even if
    /// withdrawn again, and the replayed table.
    async fn refresh(&mut self) -> (BTreeSet<Ipv4Prefix>, BTreeSet<Ipv4Prefix>) {
        use rustbgpd_wire::{RouteRefreshMessage, RouteRefreshSubtype};
        let request = RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast);
        send_bgp_message(&mut self.socket, &Message::RouteRefresh(request)).await;
        let (mut heard, mut table, mut replaying) = (BTreeSet::new(), BTreeSet::new(), false);
        loop {
            let next = read_bgp_message(&mut self.socket, &mut self.buf);
            let next = tokio::time::timeout(Duration::from_secs(10), next).await;
            match next.expect("the refresh is answered") {
                Message::RouteRefresh(marker) => match marker.subtype() {
                    RouteRefreshSubtype::BoRR => replaying = true,
                    RouteRefreshSubtype::EoRR => return (heard, table),
                    _ => {}
                },
                Message::Update(update) => {
                    let parsed = update.parse(true, false, &[]).unwrap();
                    let announced = parsed.announced.iter().map(|route| route.prefix);
                    let announced: Vec<_> = announced
                        .filter(|prefix| prefix.addr.octets()[0] == 10)
                        .collect();
                    heard.extend(&announced);
                    if replaying {
                        for route in &parsed.withdrawn {
                            table.remove(&route.prefix);
                        }
                        table.extend(announced);
                    }
                }
                Message::Notification(reason) => panic!("unexpected close: {reason:?}"),
                _ => {}
            }
        }
    }

    async fn install_chains(&mut self, config: &Config) -> Vec<ResolvedPeerPolicy> {
        let chains = config
            .effective_policy_for_neighbor(&config.neighbors[0], false)
            .unwrap();
        let (reply, applied) = oneshot::channel();
        let command = PeerManagerCommand::ApplyPolicyImpactSnapshot {
            static_targets: vec![ResolvedPeerPolicy {
                address: SOURCE,
                interface: None,
                vrf: None,
                import_policy: chains.import,
                export_policy: chains.export,
            }],
            dynamic_ranges: Vec::new(),
            reply,
        };
        let _ = Box::pin(self.f.mgr.dispatch_command(command)).await;
        let priors = applied.await.unwrap().unwrap();
        self.f.mgr.run_due_reconciles().await;
        priors
    }

    /// A stage nobody settles, superseded before its chains install.
    async fn abandon_stage(&mut self, running: Shape, current: &Config) {
        let other = Shape {
            chain: self.random.below(CHAINS.len()),
            gate: self.random.below(GATES.len()),
            ..running
        };
        let (other, _) = other.stage(self.dir.path(), false, current);
        let stage = (self.f.mgr).stage_transaction_config(other, TransactionConfigScope::Full);
        drop(Box::pin(stage).await.unwrap());
        self.f.mgr.run_due_reconciles().await;
    }

    async fn transaction(&mut self, candidate: Config, commit: bool) {
        let stage =
            (self.f.mgr).stage_transaction_config(candidate.clone(), TransactionConfigScope::Full);
        let rollback = Box::pin(stage).await.unwrap();
        self.f.mgr.run_due_reconciles().await;
        let priors = self.install_chains(&candidate).await;
        if commit {
            let (reply, committed) = oneshot::channel();
            let command = PeerManagerCommand::CommitConfigSnapshotStage { reply };
            let _ = Box::pin(self.f.mgr.dispatch_command(command)).await;
            committed.await.unwrap().unwrap();
        } else {
            let (reply, restored) = oneshot::channel();
            let command = PeerManagerCommand::RestoreResolvedPolicySnapshot {
                priors,
                dynamic_ranges: Vec::new(),
                reply,
            };
            let _ = Box::pin(self.f.mgr.dispatch_command(command)).await;
            restored.await.unwrap().unwrap();
            Box::pin(self.f.mgr.restore_transaction_config(rollback))
                .await
                .unwrap();
        }
    }

    async fn reload(
        &mut self,
        candidate: Config,
        datasets: PreparedDatasetGeneration,
        fails: bool,
    ) {
        let mgr = &mut self.f.mgr;
        let actions = plan_reload_peer_actions(&mgr.current_config, &candidate).unwrap();
        mgr.fail_next_peer_start = fails;
        let outcome = Box::pin(mgr.apply_reload_generation(candidate, actions, datasets)).await;
        let expected = if fails {
            matches!(outcome, ReloadGenerationOutcome::FullyCompensated(_))
        } else {
            matches!(outcome, ReloadGenerationOutcome::Applied(_))
        };
        assert!(expected, "{outcome:?}");
    }

    /// Refresh until the table is exactly `want`. While the closing install is
    /// owed, the previous gate may still withhold some of it. Returns what
    /// was announced on the way.
    async fn settle(
        &mut self,
        want: &BTreeSet<Ipv4Prefix>,
        owed: bool,
        label: &str,
    ) -> BTreeSet<Ipv4Prefix> {
        let mut announced = BTreeSet::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let (heard, table) = self.refresh().await;
            announced.extend(heard);
            if table == *want || (owed && table.is_subset(want)) {
                return announced;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{label}: the table has {} routes instead of {}",
                table.len(),
                want.len()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn next_shape(&mut self, running: Shape) -> (Shape, Change) {
        let next = Shape {
            chain: self.random.below(CHAINS.len()),
            gate: self.random.below(GATES.len()),
            list: if self.random.below(2) == 0 {
                running.list
            } else {
                1 + u8::try_from(self.random.below(2)).unwrap()
            },
            knob: self.random.below(4) == 0,
        };
        // The transaction steps drive chains and gates only.
        let changes = if next.list == running.list && next.knob == running.knob {
            &[
                Change::Reload,
                Change::Transaction,
                Change::RolledBackTransaction,
                Change::RolledBackReload,
            ][..]
        } else {
            &[Change::Reload, Change::RolledBackReload][..]
        };
        (next, changes[self.random.below(changes.len())])
    }
}

/// The announced routes that neither configuration sends.
fn mixed(announced: BTreeSet<Ipv4Prefix>, running: Shape, next: Shape) -> Vec<Ipv4Prefix> {
    let ends = [running, next];
    let allowed = |class| {
        ends.iter().any(|shape| {
            // An unchanged gate follows new contents through its ordinary
            // debounce, so either decision may meet either contents.
            shape.allows(class)
                || (running.differs_in_contents_only(next)
                    && (shape.allows_when(class, true) || shape.allows_when(class, false)))
        })
    };
    let mixed = announced
        .into_iter()
        .filter(|prefix| !allowed(class(*prefix)));
    mixed.collect()
}

async fn walk(seed: u64) {
    let dir = tempfile::tempdir().unwrap();
    let mut running = Shape {
        chain: 0,
        gate: 1,
        list: 1,
        knob: false,
    };
    let file = running.write(dir.path(), false);
    let initial = Config::load_with_diagnostics(file.to_str().unwrap()).unwrap();
    let (mut f, socket) = Box::pin(client(&initial)).await;
    f.mgr.reconcile_conditional_advertisements().await;
    let condition = Ipv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 24);
    f.rib_tx.send(update(&[condition], &[])).await.unwrap();
    let relay = Arc::new(Relay::default());
    let forward = Arc::clone(&relay).start(&mut f.mgr);
    let mut walk = Walk {
        f,
        socket,
        buf: BytesMut::new(),
        dir,
        random: Random(seed),
    };
    let mut was_owed = false;
    for step in 0..STEPS {
        let (next, change) = walk.next_shape(running);
        let label = format!("seed {seed} step {step} {change:?}: {running:?} -> {next:?}");
        let fails = change == Change::RolledBackReload;
        let current = walk.f.mgr.current_config.clone();
        let (candidate, datasets) = next.stage(walk.dir.path(), fails, &current);
        let installs = relay.gate_installs.load(Ordering::SeqCst);
        relay.offers.store(0, Ordering::SeqCst);
        let first = update(&offer(FIRST_OFFER), &[]);
        walk.f.rib_tx.send(first).await.unwrap();
        relay.offering.store(true, Ordering::SeqCst);
        // Sometimes the closing install stays owed, as after a failed one.
        let owed = walk.random.below(3) == 0;
        match change {
            Change::Reload | Change::RolledBackReload => {
                walk.reload(candidate, datasets, fails).await;
            }
            Change::Transaction | Change::RolledBackTransaction => {
                if walk.random.below(2) == 0 {
                    walk.abandon_stage(running, &current).await;
                }
                let commit = change == Change::Transaction;
                walk.transaction(candidate, commit).await;
            }
        }
        if !owed {
            walk.f.mgr.run_due_reconciles().await;
        }
        relay.offering.store(false, Ordering::SeqCst);
        // Answered only after the relay has finished its last offer.
        advertised_count(&walk.f.mgr.rib_tx, walk.f.source_peer).await;
        if running.differs_in_contents_only(next) && change == Change::Reload && !was_owed {
            let sent = relay.gate_installs.load(Ordering::SeqCst) - installs;
            assert_eq!(sent, 0, "{label}: new contents alone install no gate");
        }
        let settled = match change {
            Change::Reload | Change::Transaction => next,
            Change::RolledBackTransaction | Change::RolledBackReload => running,
        };

        let offers = relay.offers.load(Ordering::SeqCst);
        let routes: Vec<_> = (0..offers).chain([FIRST_OFFER]).flat_map(offer).collect();
        let want = routes.iter().copied();
        let want = want.filter(|prefix| settled.allows(class(*prefix)));
        let mut announced = walk.settle(&want.collect(), owed, &label).await;
        walk.f.rib_tx.send(update(&[], &routes)).await.unwrap();
        loop {
            let (heard, table) = walk.refresh().await;
            announced.extend(heard);
            if table.is_empty() {
                break;
            }
        }
        let mixed = mixed(announced, running, next);
        assert_eq!(mixed, [], "{label}: neither configuration sends these");
        running = settled;
        was_owed = owed;
    }
    forward.abort();
    walk.f.rib_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_configuration_changes_never_mix_two_configurations() {
    for seed in SEEDS {
        Box::pin(walk(seed)).await;
    }
}
