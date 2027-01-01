//! Random orders of table changes, busy turns, policy changes, complete and
//! undone reloads, reconnects and neighbor replacements. A session that is
//! held in the middle of a turn must end with the same routes as one that is
//! never busy, and as a model that judges every announced route by the last
//! tables and the last policy.
//! `BUSY_FIRST` and `BUSY_SEEDS` choose other seeds and more of them.

use super::*;
use crate::config::{PreparedDatasetGeneration, plan_reload_peer_actions};
use crate::peer_manager::generation::ReloadGenerationOutcome;
use crate::test_support::ReloadRandom as Random;
use rustbgpd_policy::PolicyChain;
use rustbgpd_rpki::{AspaRecord, AspaTable};
use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4NlriEntry, Origin, PathAttribute};
use std::sync::atomic::AtomicUsize;

const ROUTES: usize = 8;
const CHAINS: [&str; 5] = ["valid", "pass", "strict", "first", "aspa"];

#[derive(Clone, Copy, Debug)]
struct Shape {
    local: bool,
    retain: bool,
    route_refresh: bool,
}

/// What the tables say of each route: 0 nothing, 1 valid, 2 invalid.
#[derive(Clone, Debug, Default, PartialEq)]
struct Tables {
    rpki: [usize; ROUTES],
    aspa: [usize; ROUTES],
}

fn origin(route: usize) -> u32 {
    64500 + u32::try_from(route).unwrap()
}

fn address(route: usize) -> [u8; 4] {
    [198, 51, u8::try_from(100 + route).unwrap(), 0]
}

fn nlri(route: usize) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(address(route)), 24))
}

impl Tables {
    fn snapshot(&self) -> ValidationSnapshot {
        let of = |states: &[usize; ROUTES]| -> Vec<(usize, usize)> {
            states
                .iter()
                .copied()
                .enumerate()
                .filter(|&(_, state)| state != 0)
                .collect()
        };
        let vrps = of(&self.rpki).into_iter().map(|(route, state)| VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::from(address(route))),
            prefix_len: 24,
            max_len: 24,
            origin_asn: if state == 1 { origin(route) } else { 65099 },
        });
        let aspas = of(&self.aspa).into_iter().map(|(route, state)| AspaRecord {
            customer_asn: origin(route),
            provider_asns: vec![if state == 1 { SOURCE_ASN } else { 65099 }],
        });
        ValidationSnapshot::new(
            Some(Arc::new(VrpTable::new(vrps.collect()))),
            Some(Arc::new(AspaTable::new(aspas.collect()))),
        )
    }

    fn permits(&self, chain: usize, route: usize) -> bool {
        match CHAINS[chain] {
            "valid" => self.rpki[route] != 2,
            "pass" => true,
            "strict" => self.rpki[route] == 1,
            "first" => route != 0 && self.rpki[route] != 2,
            _ => self.aspa[route] != 2,
        }
    }
}

fn shaped(shape: Shape, chain: usize) -> Config {
    load_test_config(&format!(
        r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179
[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
[rpki]
local_revalidation = {}
[policy.definitions.pass]
default_action = "permit"
[policy.definitions.valid]
default_action = "permit"
[[policy.definitions.valid.statements]]
action = "deny"
match_rpki_validation = "invalid"
[policy.definitions.strict]
default_action = "deny"
[[policy.definitions.strict.statements]]
action = "permit"
match_rpki_validation = "valid"
[policy.definitions.first]
default_action = "permit"
[[policy.definitions.first.statements]]
action = "deny"
prefix = "198.51.100.0/24"
[[policy.definitions.first.statements]]
action = "deny"
match_rpki_validation = "invalid"
[policy.definitions.aspa]
default_action = "permit"
[[policy.definitions.aspa.statements]]
action = "deny"
match_aspa_validation = "invalid"
[[neighbors]]
address = "127.0.0.7"
remote_asn = 65002
retain_pre_policy = {}
families = ["ipv4_unicast", "ipv6_unicast"]
import_policy_chain = ["{}"]
export_policy_chain = ["pass"]
"#,
        shape.local, shape.retain, CHAINS[chain]
    ))
}

fn announce(route: usize) -> Message {
    Message::Update(UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::from(address(route)), 24),
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![SOURCE_ASN, origin(route)])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        ],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

fn withdraw(route: usize) -> Message {
    Message::Update(UpdateMessage::build(
        &[],
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::from(address(route)), 24),
        }],
        &[],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

const SPEECH: Speech = Speech {
    announce,
    withdraw,
    family: |_| (Afi::Ipv4, Safi::Unicast),
    end: || vec![restart_reconnect::end_of_rib()],
};

/// How a peer words its routes, and the family each one belongs to.
#[derive(Clone, Copy)]
pub(super) struct Speech {
    pub(super) announce: fn(usize) -> Message,
    pub(super) withdraw: fn(usize) -> Message,
    pub(super) family: fn(usize) -> (Afi, Safi),
    /// Ends the first table.
    pub(super) end: fn() -> Vec<Message>,
}

pub(super) enum Say {
    Announce(usize),
    Withdraw(usize),
    Close,
}

/// A peer that answers each Route Refresh with every route it has.
pub(super) async fn peer(
    speech: Speech,
    mut stream: TcpStream,
    mut table: BTreeSet<usize>,
    mut say: mpsc::UnboundedReceiver<Say>,
    refreshes: Arc<AtomicUsize>,
) {
    let mut buf = BytesMut::new();
    for &route in &table {
        send_bgp_message(&mut stream, &(speech.announce)(route)).await;
    }
    for end in (speech.end)() {
        send_bgp_message(&mut stream, &end).await;
    }
    loop {
        tokio::select! {
            said = say.recv() => match said {
                Some(Say::Announce(route)) => {
                    table.insert(route);
                    send_bgp_message(&mut stream, &(speech.announce)(route)).await;
                }
                Some(Say::Withdraw(route)) => {
                    table.remove(&route);
                    send_bgp_message(&mut stream, &(speech.withdraw)(route)).await;
                }
                Some(Say::Close) | None => return,
            },
            message = read_bgp_message(&mut stream, &mut buf) => {
                if let Message::RouteRefresh(refresh) = message {
                    refreshes.fetch_add(1, Ordering::SeqCst);
                    let asked = (refresh.afi_raw, refresh.safi_raw);
                    let asked = |route: &&usize| {
                        let (afi, safi) = (speech.family)(**route);
                        (afi as u16, safi as u8) == asked
                    };
                    for &route in table.iter().filter(asked) {
                        send_bgp_message(&mut stream, &(speech.announce)(route)).await;
                    }
                }
            }
        }
    }
}

struct Side {
    shape: Shape,
    mgr: PeerManager,
    rib: mpsc::Sender<RibUpdate>,
    rib_task: tokio::task::JoinHandle<()>,
    tables: Arc<tokio::sync::watch::Sender<ValidationSnapshot>>,
    say: mpsc::UnboundedSender<Say>,
    refreshes: Arc<AtomicUsize>,
    announced: BTreeSet<usize>,
    chain: usize,
}

struct Held {
    end: std::sync::mpsc::Sender<()>,
    publication: std::thread::JoinHandle<()>,
}

impl Side {
    async fn new(shape: Shape, chain: usize) -> Self {
        let (mut mgr, rib, rib_task) = manager_with_rib_for(shaped(shape, chain));
        let (tables, validation_rx) = tokio::sync::watch::channel(Tables::default().snapshot());
        mgr.validation_rx = Some(validation_rx);
        let mut side = Self {
            shape,
            mgr,
            rib,
            rib_task,
            tables: Arc::new(tables),
            say: mpsc::unbounded_channel().0,
            refreshes: Arc::default(),
            announced: (0..ROUTES / 2).collect(),
            chain,
        };
        side.add().await;
        side.connect().await;
        side
    }

    fn chain_policy(&self, chain: usize) -> (Option<PolicyChain>, Option<PolicyChain>) {
        let config = shaped(self.shape, chain);
        let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
        (resolved.import_policy, resolved.export_policy)
    }

    async fn add(&mut self) {
        let config = shaped(self.shape, self.chain);
        let resolved = config.resolve_neighbor(&config.neighbors[0]).unwrap();
        let neighbor = PeerManager::peer_manager_config_from_resolved(resolved, false);
        Box::pin(self.mgr.add_peer(neighbor)).await.unwrap();
    }

    async fn connect(&mut self) {
        let mut open = graceful_open(SOURCE_ASN);
        open.capabilities.push(Capability::MultiProtocol {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        if self.shape.route_refresh {
            open.capabilities.push(Capability::RouteRefresh);
        }
        let (stream, _) = Box::pin(establish_source_with(&mut self.mgr, open)).await;
        let (say, said) = mpsc::unbounded_channel();
        self.say = say;
        tokio::spawn(peer(
            SPEECH,
            stream,
            self.announced.clone(),
            said,
            Arc::clone(&self.refreshes),
        ));
    }

    async fn replace_neighbor(&mut self) {
        Box::pin(self.mgr.delete_peer(key(SOURCE), false))
            .await
            .unwrap();
        self.add().await;
        self.connect().await;
    }

    async fn reconnect(&mut self) {
        let id = self.mgr.peers[&key(SOURCE)].session_id();
        self.say.send(Say::Close).unwrap();
        await_back_to_idle(&mut self.mgr, id).await;
        self.connect().await;
    }

    fn announce(&mut self, route: usize) {
        self.announced.insert(route);
        self.say.send(Say::Announce(route)).unwrap();
    }

    fn withdraw(&mut self, route: usize) {
        self.announced.remove(&route);
        self.say.send(Say::Withdraw(route)).unwrap();
    }

    /// Hold the session in the middle of a turn while the tables change.
    async fn hold(&mut self, tables: &Tables, route: usize) -> Held {
        let (held_tx, held) = oneshot::channel();
        let (end, ends) = std::sync::mpsc::channel::<()>();
        let (sender, next) = (Arc::clone(&self.tables), tables.snapshot());
        let publication = std::thread::spawn(move || {
            sender.send_modify(|current| {
                *current = next;
                held_tx.send(()).unwrap();
                let _ = ends.recv_timeout(Duration::from_secs(20));
            });
        });
        held.await.unwrap();
        self.announce(route);
        let commands = self.mgr.peers[&key(SOURCE)].handle().commands_sender();
        while PeerHandle::query_state_with(commands.clone(), Duration::from_millis(20))
            .await
            .is_some()
        {}
        Held { end, publication }
    }

    async fn pass(&mut self, dependency: ImportValidationDependency) -> bool {
        let delta = match dependency {
            ImportValidationDependency::Rpki => rustbgpd_transport::ValidationDelta::Rpki(None),
            ImportValidationDependency::Aspa => rustbgpd_transport::ValidationDelta::Aspa(None),
        };
        if self.shape.local {
            self.mgr
                .revalidate_import_validation_dependents(delta)
                .await
        } else {
            self.mgr
                .soft_reset_import_validation_dependents(delta)
                .await
        }
        .is_ok()
    }

    /// Wait until the session can take another import policy: without Route
    /// Refresh that is from the peer's End-of-RIB on.
    async fn await_policy_change(&self) {
        if !self.shape.route_refresh {
            kept_input::await_end_of_rib(&self.mgr).await;
        }
    }

    async fn apply(&mut self, chain: usize) -> bool {
        let (import_policy, export_policy) = self.chain_policy(chain);
        let applied = Box::pin(
            self.mgr
                .apply_resolved_policy_snapshot(vec![ResolvedPeerPolicy {
                    address: SOURCE,
                    interface: None,
                    vrf: None,
                    import_policy,
                    export_policy,
                }]),
        )
        .await;
        if applied.is_ok() {
            self.chain = chain;
            self.mgr.current_config = shaped(self.shape, chain);
        }
        applied.is_ok()
    }

    /// Reload to `chain`. With `fails`, a neighbor that cannot start undoes
    /// the reload after its policy step. A session that can neither ask its
    /// peer nor read kept input refuses another import policy.
    async fn reload(&mut self, chain: usize, fails: bool) {
        let refused = !self.shape.route_refresh && !self.shape.retain && chain != self.chain;
        if self.shape.retain {
            self.await_policy_change().await;
        }
        let mut candidate = shaped(self.shape, chain);
        if fails {
            let added = "address = \"127.0.0.90\"\nremote_asn = 65090";
            candidate.neighbors.push(toml::from_str(added).unwrap());
        }
        let actions = plan_reload_peer_actions(&self.mgr.current_config, &candidate).unwrap();
        self.mgr.fail_next_peer_start = fails;
        let datasets = PreparedDatasetGeneration::default();
        let outcome =
            Box::pin((self.mgr).apply_reload_generation(candidate, actions, datasets)).await;
        self.mgr.fail_next_peer_start = false;
        match outcome {
            ReloadGenerationOutcome::RejectedNoEffect(_) if refused => {}
            ReloadGenerationOutcome::FullyCompensated(_) if fails && !refused => {}
            ReloadGenerationOutcome::Applied(_) if !fails && !refused => self.chain = chain,
            other => panic!("chain {chain}, fails {fails}: {other:?}"),
        }
    }

    async fn settles(&self, tables: &Tables, case: &str) {
        let want: BTreeSet<_> = self
            .announced
            .iter()
            .filter(|&&route| tables.permits(self.chain, route))
            .map(|&route| nlri(route))
            .collect();
        let mut got = BTreeSet::new();
        let settled = tokio::time::timeout(Duration::from_secs(5), async {
            let mut same = 0;
            while same < 3 {
                got = best_prefixes(&self.rib).await.into_iter().collect();
                same = if got == want { same + 1 } else { 0 };
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            settled.is_ok(),
            "{case}: under {} got {got:?}, want {want:?}, tables {tables:?}",
            CHAINS[self.chain]
        );
    }
}

fn change(random: &mut Random, tables: &mut Tables) -> ImportValidationDependency {
    let (states, dependency) = if random.chance(65) {
        (&mut tables.rpki, ImportValidationDependency::Rpki)
    } else {
        (&mut tables.aspa, ImportValidationDependency::Aspa)
    };
    for state in states {
        if random.chance(40) {
            *state = random.below(3);
        }
    }
    dependency
}

/// Free table changes, busy ones, policy changes, reconnects, neighbor
/// replacements, routes and reloads.
type Counts = [usize; 7];

async fn busy_change(
    random: &mut Random,
    counts: &mut Counts,
    tables: &Tables,
    dependency: ImportValidationDependency,
    busy: &mut Side,
    free: &mut Side,
) -> String {
    let policies = busy.shape.route_refresh || busy.shape.retain;
    let route = random.below(ROUTES);
    let held = busy.hold(tables, route).await;
    free.announce(route);
    let passes = 1 + random.below(2);
    let order = random.below(3);
    let policy = (policies && random.chance(35)).then(|| random.below(CHAINS.len()));
    let mut applied = None;
    if let (0, Some(chain)) = (order, policy) {
        applied = Some((chain, busy.apply(chain).await));
    }
    for _ in 0..passes {
        busy.pass(dependency).await;
    }
    if let (1, Some(chain)) = (order, policy) {
        applied = Some((chain, busy.apply(chain).await));
    }
    let closes = random.chance(15);
    let old = busy.mgr.peers[&key(SOURCE)].session_id();
    if closes {
        busy.say.send(Say::Close).unwrap();
    }
    let _ = held.end.send(());
    held.publication.join().unwrap();
    if closes {
        counts[3] += 1;
        await_back_to_idle(&mut busy.mgr, old).await;
        busy.connect().await;
    }
    if let (2, Some(chain)) = (order, policy) {
        applied = Some((chain, busy.apply(chain).await));
    }
    if let Some((chain, ok)) = applied {
        counts[2] += 1;
        // An edit whose undo could not be confirmed is repeated.
        if !ok && busy.mgr.peers[&key(SOURCE)].import_install_unknown {
            busy.await_policy_change().await;
            assert!(busy.apply(chain).await, "the repeated edit applies");
        }
        if busy.chain != free.chain {
            assert!(free.apply(busy.chain).await);
        }
    }
    format!(
        "{dependency:?} changes, busy with {route}, {passes} passes, policy {applied:?} order {order}, closes {closes}"
    )
}

async fn history(shape: Shape, seed: u64, steps: usize) -> Counts {
    let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let policies = shape.route_refresh || shape.retain;
    let mut tables = Tables::default();
    let start = [0, 2, 4][random.below(3)];
    let mut busy = Side::new(shape, start).await;
    let mut free = Side::new(shape, start).await;
    let awake = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let mut log = vec![format!("starts with {}", CHAINS[start])];
    let mut counts = [0; 7];
    for step in 0..steps {
        let what = match random.below(10) {
            0 => {
                counts[0] += 1;
                let dependency = change(&mut random, &mut tables);
                for side in [&mut busy, &mut free] {
                    side.tables.send_replace(tables.snapshot());
                    side.pass(dependency).await;
                }
                format!("{dependency:?} changes, free")
            }
            1..=4 => {
                counts[1] += 1;
                let dependency = change(&mut random, &mut tables);
                free.tables.send_replace(tables.snapshot());
                free.pass(dependency).await;
                Box::pin(busy_change(
                    &mut random,
                    &mut counts,
                    &tables,
                    dependency,
                    &mut busy,
                    &mut free,
                ))
                .await
            }
            5 | 6 if !policies || random.chance(70) => {
                counts[6] += 1;
                let (chain, fails) = (random.below(CHAINS.len()), random.chance(50));
                for side in [&mut busy, &mut free] {
                    side.reload(chain, fails).await;
                }
                format!("reload to {} fails {fails}", CHAINS[chain])
            }
            5 | 6 => {
                counts[2] += 1;
                let chain = random.below(CHAINS.len());
                for side in [&mut busy, &mut free] {
                    side.await_policy_change().await;
                    if !side.apply(chain).await {
                        assert!(side.apply(chain).await, "seed {seed} {log:?}");
                    }
                }
                format!("policy {}", CHAINS[chain])
            }
            7 => {
                counts[3] += 1;
                busy.reconnect().await;
                "reconnect".to_owned()
            }
            8 => {
                counts[4] += 1;
                Box::pin(busy.replace_neighbor()).await;
                "replace".to_owned()
            }
            _ => {
                counts[5] += 1;
                let route = random.below(ROUTES);
                let gone = busy.announced.contains(&route);
                for side in [&mut busy, &mut free] {
                    if gone {
                        side.withdraw(route);
                    } else {
                        side.announce(route);
                    }
                }
                format!("route {route} gone {gone}")
            }
        };
        log.push(what);
        // Now and then the next change arrives while this one is applied.
        if random.chance(70) || step + 1 == steps {
            let case = format!("{shape:?} seed {seed} step {step} {log:#?}");
            busy.settles(&tables, &format!("busy {case}")).await;
            free.settles(&tables, &format!("free {case}")).await;
        }
    }
    if !shape.route_refresh {
        assert_eq!(busy.refreshes.load(Ordering::SeqCst), 0);
    }
    awake.abort();
    busy.rib_task.abort();
    free.rib_task.abort();
    counts
}

async fn histories(local: bool, retain: bool, route_refresh: bool) {
    let shape = Shape {
        local,
        retain,
        route_refresh,
    };
    let read = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let (first, seeds) = (read("BUSY_FIRST", 1), read("BUSY_SEEDS", 2));
    let mut total = [0; 7];
    for seed in first..first + seeds {
        let counts = Box::pin(history(shape, seed, 10)).await;
        for (total, count) in total.iter_mut().zip(counts) {
            *total += count;
        }
    }
    println!(
        "{shape:?}: {seeds} histories; free changes, busy changes, policies, reconnects, replacements, routes, reloads: {total:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn busy_histories_refresh() {
    histories(false, false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn busy_histories_local() {
    histories(true, false, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn busy_histories_local_without_route_refresh() {
    histories(true, false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn busy_histories_kept_input_without_route_refresh() {
    histories(false, true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn busy_histories_local_and_kept_input() {
    histories(true, true, true).await;
}
