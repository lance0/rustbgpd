//! The same histories on a RIB that reads eight routes per turn.
//!
//! A table of 64 prefixes then takes at least eight turns to send, so the
//! operations land between the pages of first tables, member replays,
//! resyncs, forced refreshes, group builds and departures. These histories
//! also change the prefix list that an export policy reads, restart sources
//! gracefully, replay a client's table for an operator, and give clients
//! RFC 9234 roles.

use std::cell::{Cell, RefCell};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rustbgpd_policy::datasets::{DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::sets::PrefixSet;
use rustbgpd_wire::BgpRole;

use super::*;

const PAGE_ROWS: usize = 8;
const HISTORIES: u64 = 500;
/// A bit of a route's hide set: the route carries RFC 9234's attribute.
pub(super) const ONLY_TO_CUSTOMER: u8 = 1 << 5;
/// The export policy that accepts the prefixes of [`LIST`].
pub(super) const LISTED: u8 = POLICIES;
/// Longer than any history, so no retained route expires.
const RESTART_SECONDS: u16 = 60_000;

#[derive(Clone, Copy, Debug)]
pub(super) enum Op {
    /// Let the actor run this many turns.
    Turns(u8),
    /// Publish other contents of the prefix list.
    Swap(u8),
    /// A source restarts gracefully; its routes stay.
    Restart(usize),
    /// An operator asks for the client's table again.
    Replay(usize),
    /// A peer returns as a client of the reflector, or as a non-client.
    Role(usize),
    Wide(super::wide::Op),
    Limited(super::limited::Op),
}

thread_local! {
    static LIST: RefCell<Option<Arc<DatasetHandle>>> = const { RefCell::new(None) };
    /// Turns that found each of [`JOBS`] unfinished.
    static SEEN: Cell<[usize; JOBS.len()]> = const { Cell::new([0; JOBS.len()]) };
}

const JOBS: [&str; 5] = [
    "first table",
    "member replay",
    "resync or refresh",
    "group build",
    "source departure",
];

fn watch(manager: &RibManager) {
    let any = |test: &dyn Fn(PeerId) -> bool| (0..CLIENTS).any(|client| test(id(client)));
    let now = [
        any(&|peer| manager.loc_rib.first_table_open(peer)),
        any(&|peer| manager.is_initial_member_replay(peer) && !manager.is_member_reconcile(peer)),
        any(&|peer| manager.is_member_reconcile(peer)),
        manager.first_group_build.is_some(),
        manager.source_departure.is_some(),
    ];
    let mut seen = SEEN.get();
    for (count, now) in seen.iter_mut().zip(now) {
        *count += usize::from(now);
    }
    SEEN.set(seen);
}

pub(super) fn prepare(manager: &mut RibManager) {
    crate::loc_rib::TEST_PAGE_ROWS.set(PAGE_ROWS);
    LIST.take();
    manager.flush_poll_budget = Duration::ZERO;
    manager.retention_page_rows = PAGE_ROWS;
    manager.actor_turn_check = Some(watch);
}

fn retained_families() -> Vec<(Afi, Safi)> {
    [Fam::V4, Fam::V6, Fam::Vpn, Fam::Labeled]
        .map(Fam::afi_safi)
        .to_vec()
}

/// Negotiate graceful restart on a source's new session.
pub(super) fn keep_routes_across_a_restart(registration: &mut RibUpdate) {
    if let RibUpdate::SetPeerGracefulRestartContext {
        peer_gr_helper,
        peer_restart_time,
        peer_gr_families,
        ..
    } = registration
    {
        *peer_gr_helper = true;
        *peer_restart_time = RESTART_SECONDS;
        *peer_gr_families = preserved(retained_families());
    }
}

pub(super) async fn turns(count: u8) {
    for _ in 0..count {
        tokio::task::yield_now().await;
    }
}

fn listed(seed: u8) -> DatasetData {
    let four = (0..PREFIXES)
        .filter(|index| !(index.wrapping_mul(37) ^ seed).is_multiple_of(5))
        .map(|index| PrefixSetEntry::exact(Prefix::V4(v4(index))));
    let six = (0..FEW)
        .filter(|index| !(index + seed).is_multiple_of(3))
        .map(|index| PrefixSetEntry::exact(v6(index)));
    DatasetData::Prefix(PrefixSet::new(four.chain(six)))
}

fn list() -> Arc<DatasetHandle> {
    LIST.with_borrow_mut(|list| {
        Arc::clone(list.get_or_insert_with(|| {
            Arc::new(DatasetHandle::new(
                "allowed",
                DatasetKind::Prefix,
                listed(0),
            ))
        }))
    })
}

pub(super) fn listed_chain() -> PolicyChain {
    super::super::cursor_presize::dataset_chain(&list())
}

impl Harness {
    pub(super) async fn apply_paged(&mut self, op: Op) {
        match op {
            Op::Turns(count) => turns(count).await,
            Op::Swap(seed) => self.swap(seed).await,
            Op::Wide(op) => self.apply_wide(op).await,
            Op::Limited(_) => unreachable!("`apply` takes it"),
            Op::Role(peer) => {
                self.non_clients ^= 1 << peer;
                self.up(peer).await;
            }
            Op::Restart(source) => {
                let Some(session) = self.sessions[source].take() else {
                    return;
                };
                self.restarted.insert(source);
                self.send(RibUpdate::PeerGracefulRestart {
                    peer: id(source),
                    session_id: session.session_id,
                    restart_time: RESTART_SECONDS,
                    stale_routes_time: RESTART_SECONDS.into(),
                    gr_families: retained_families(),
                    peer_notification_gr: false,
                    peer_llgr_capable: false,
                    peer_llgr_families: vec![],
                    llgr_stale_time: 0,
                })
                .await;
            }
            Op::Replay(client) => {
                let Some(session) = &self.sessions[client] else {
                    return;
                };
                let session_id = session.session_id;
                let unicast = self.config.clients[client].families().into_iter();
                let families = unicast
                    .filter(|fam| matches!(fam, Fam::V4 | Fam::V6))
                    .map(Fam::afi_safi)
                    .collect();
                let (replay, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_secs(500));
                // A client whose registration still waits is refused.
                let _ = self
                    .ask(|reply| RibUpdate::ReplayPeerOutbound {
                        peer: id(client),
                        session_id,
                        families,
                        replay,
                        reply,
                    })
                    .await;
            }
        }
    }

    async fn swap(&mut self, seed: u8) {
        self.finish_reload().await;
        let handle = list();
        let prior = handle.pin();
        if handle.refresh(listed(seed)).is_none() {
            return;
        }
        let peers: Vec<_> = (0..CLIENTS)
            .filter(|&client| self.sessions[client].is_some() && self.policies[client] == LISTED)
            .map(id)
            .collect();
        if !peers.is_empty() {
            let swaps = Some(vec![crate::update::DatasetSwap { handle, prior }]);
            self.ask(|reply| RibUpdate::ReevaluatePeerExportPolicies {
                peers,
                swaps,
                reply,
            })
            .await
            .expect("live peers take the new list");
        }
    }
}

fn paged_event(rng: &mut Rng) -> super::Op {
    let source = rng.pick(&[CLIENTS, CLIENTS + 1]);
    let client = rng.index(CLIENTS);
    super::Op::Paged(match rng.below(20) {
        0..=2 => Op::Swap(rng.byte(200)),
        3 => Op::Restart(source),
        4 => Op::Replay(client),
        5..=6 => return super::Op::Up(client),
        7..=8 => return whole_table(source, rng.byte(4)),
        _ => Op::Turns(1 + rng.byte(12)),
    })
}

fn whole_table(peer: usize, pref: u8) -> super::Op {
    super::Op::Update {
        peer,
        fam: Fam::V4,
        announce: (0, PREFIXES),
        body: (pref, 0),
        withdraw: (0, 0),
    }
}

/// A client that keeps up asks for its table again, and routes that the
/// earlier pages sent change before the last page. The refresh sends the
/// table as it is, so nothing but the log of changes brings them.
fn refresh_ops(rng: &mut Rng, config: &mut Config) -> Vec<super::Op> {
    let victim = rng.index(CLIENTS);
    // Only a refresh of one family that can record what the client holds
    // reads the group's table in pages.
    config.paced_from = Some(1);
    config.proof_limit = None;
    let client = &mut config.clients[victim];
    client.families = 1;
    client.capacity = 64;
    client.add_path = 0;
    client.per_client_best = false;
    client.limit = 0;
    client.conditional = false;
    client.policy = 0;
    client.role = None;
    let read = super::Op::Read(victim, None);
    let mut ops = vec![
        whole_table(CLIENTS, 1),
        super::Op::Tick,
        read.clone(),
        super::Op::Tick,
        read.clone(),
    ];
    for _ in 0..=rng.below(2) {
        ops.push(super::Op::Refresh(victim));
        for _ in 0..=rng.below(2) {
            ops.push(super::Op::Paged(Op::Turns(1 + rng.byte(6))));
            let range = (rng.byte(PREFIXES), 1 + rng.byte(16));
            let withdraws = rng.one_in(2);
            ops.push(super::Op::Update {
                peer: CLIENTS,
                fam: Fam::V4,
                announce: if withdraws { (0, 0) } else { range },
                body: (3 + rng.byte(3), 0),
                withdraw: if withdraws { range } else { (0, 0) },
            });
        }
        ops.push(super::Op::Tick);
        ops.push(read.clone());
    }
    ops
}

pub(super) fn paged_history(seed: u64) -> (Config, Vec<super::Op>) {
    // Multiples of six stay free for histories with more than 1,024 routes.
    // Those take too many turns at this page size.
    let seed = seed / 5 * 6 + seed % 5 + 1;
    let (mut config, mut ops) = history(seed);
    let mut rng = Rng(!seed);
    config.small_pages = true;
    config.paced_from = rng.pick(&[Some(1), Some(1), Some(1), Some(32)]);
    let joined = config.clients.map(|client| {
        super::Client {
            capacity: config.clients[0].capacity,
            ..client
        } == config.clients[0]
    });
    for client in 0..CLIENTS {
        if client > 0 && joined[client] {
            config.clients[client] = config.clients[0];
        } else {
            let client = &mut config.clients[client];
            client.role = rng.pick(&[
                None,
                None,
                None,
                Some(BgpRole::RouteServer),
                Some(BgpRole::Provider),
                Some(BgpRole::Customer),
            ]);
            if rng.one_in(4) {
                client.policy = LISTED;
            }
        }
        config.clients[client].capacity = rng.pick(&[1, 2, 2, 3, 6, 64]);
    }
    if rng.one_in(4) {
        ops = refresh_ops(&mut rng, &mut config);
    } else {
        ops = ops
            .into_iter()
            .flat_map(|mut op| {
                if let super::Op::Update { body, .. } = &mut op
                    && rng.one_in(6)
                {
                    body.1 |= ONLY_TO_CUSTOMER;
                }
                [Some(op), rng.one_in(2).then(|| paged_event(&mut rng))]
            })
            .flatten()
            .collect();
    }
    (config, ops)
}

/// The histories of a route reflector whose peers change between client and
/// non-client. A source can do so with its routes kept, so only the role
/// says that some peers must gain or lose them.
pub(super) fn reflector_history(seed: u64) -> (Config, Vec<super::Op>) {
    let (mut config, ops) = paged_history(seed);
    let mut rng = Rng(!seed.rotate_left(32));
    config.ibgp = true;
    config.non_clients = rng.byte(1 << PEERS);
    for client in &mut config.clients {
        client.rs = false;
        client.per_client_best = false;
        client.role = None;
    }
    let ops = ops
        .into_iter()
        .flat_map(|op| {
            let source = rng.pick(&[CLIENTS, CLIENTS + 1]);
            let role = match rng.below(12) {
                0 => [None, Some(Op::Role(rng.index(CLIENTS)))],
                1 => [None, Some(Op::Role(source))],
                2..=4 => [Some(Op::Restart(source)), Some(Op::Role(source))],
                _ => [None, None],
            };
            std::iter::once(op).chain(role.into_iter().flatten().map(super::Op::Paged))
        })
        .collect();
    (config, ops)
}

#[test]
fn clients_whose_tables_go_out_in_pages_end_with_a_new_sessions_table() {
    check_histories(paged_history);
}

#[test]
fn reflector_peers_whose_roles_change_end_with_a_new_sessions_table() {
    check_histories(reflector_history);
}

pub(super) fn check_histories(history: fn(u64) -> (Config, Vec<super::Op>)) {
    check_histories_with(history, HISTORIES);
}

pub(super) fn check_histories_with(
    history: fn(u64) -> (Config, Vec<super::Op>),
    default_histories: u64,
) {
    let seeds = std::env::var("BEHIND_CLIENT_SEEDS").map_or(0..default_histories, |_| seeds());
    let threads = std::env::var("BEHIND_CLIENT_THREADS").map_or(2, |n| n.parse().unwrap());
    let next = AtomicU64::new(seeds.start);
    let reached = [const { AtomicUsize::new(0) }; JOBS.len()];
    let failures = Mutex::new(Vec::new());
    let relaxed = Ordering::Relaxed;
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, relaxed);
                    if seed >= seeds.end {
                        break;
                    }
                    let (config, ops) = history(seed);
                    if let Err(reason) = run(config, &ops) {
                        failures.lock().unwrap().push((seed, reason));
                    }
                }
                for (all, seen) in reached.iter().zip(SEEN.get()) {
                    all.fetch_add(seen, relaxed);
                }
            });
        }
    });
    let mut failures = failures.into_inner().unwrap();
    failures.sort();
    let histories = seeds.end - seeds.start;
    eprintln!("{histories} histories, {} failed", failures.len());
    let reached = reached.map(AtomicUsize::into_inner);
    for (job, turns) in JOBS.iter().zip(reached) {
        eprintln!("turns with an unfinished {job}: {turns}");
    }
    for (seed, reason) in &failures {
        eprintln!("seed {seed}: {reason}");
    }
    if let Some((seed, reason)) = failures.first() {
        let (config, ops) = history(*seed);
        let ops = shrink(config, ops, reason);
        let reason = run(config, &ops).expect_err("the shrunk history fails");
        panic!("seed {seed}: {reason}\n{config:#?}\n{ops:#?}");
    }
    // A default run that never finds a job between two pages checks nothing.
    assert!(histories < default_histories || reached.iter().all(|&turns| turns > 0));
}

/// A reload clears the export policy of a per-client-best member while its
/// resync could go out in pages.
#[test]
fn a_resync_beside_a_policy_removal_reaches_a_per_client_best_member() {
    let client = |capacity, rs, add_path, families, policy, limit| super::Client {
        capacity,
        rs,
        per_client_best: rs,
        add_path,
        enhanced: true,
        families,
        withheld: !rs,
        orr: false,
        policy,
        limit,
        conditional: false,
        role: None,
    };
    let config = Config {
        clients: [
            client(2, false, 8, 3, 3, 50),
            super::Client {
                role: Some(BgpRole::RouteServer),
                ..client(1, false, 2, 3, 3, 10)
            },
            client(3, true, 0, 1, 3, 0),
            super::Client {
                conditional: true,
                ..client(1, true, 0, 1, 0, 50)
            },
        ],
        ibgp: false,
        non_clients: 0,
        small_pages: true,
        proof_limit: None,
        paced_from: Some(1),
        filler: false,
        sole_client: None,
        sole_again: false,
        credit: Some(16),
        settle_ms: 2500,
        contract: None,
        limited: super::limited::Setup::default(),
    };
    let update = |announce, body| super::Op::Update {
        peer: 4,
        fam: Fam::V4,
        announce,
        body,
        withdraw: (0, 0),
    };
    let ops = [
        update((0, 64), (3, 0)),
        super::Op::Refresh(1),
        super::Op::Limit(3, 0),
        update((44, 8), (4, 34)),
        super::Op::Paged(Op::Turns(7)),
        update((55, 2), (2, 16)),
        super::Op::Reload(0),
        super::Op::Tick,
    ];
    run(config, &ops).unwrap();
}
