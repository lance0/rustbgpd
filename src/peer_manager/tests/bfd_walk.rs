//! Seeded histories: one busy neighbor with BFD and a link, through reloads that
//! commit or are undone.
use super::admin_down::forward_config;
use super::*;
use crate::bfd_runtime::{
    BfdReloadCommand, BfdRuntimeConfig, BfdStateChange, BfdStateChangeSender,
};
use rustbgpd_bfd::{Diagnostic, SessionState as Bfd};
use rustbgpd_transport::{ImportPolicyInstall, PeerCommand, PeerHandle};
use std::collections::HashMap;

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

/// Where the remote end lets the BFD session go.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Net {
    Up,
    Down,
    /// The remote is administratively down, which permits BGP.
    Admin,
    /// The handshake does not finish.
    Init,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Inner {
    Net(Net),
    Link(bool),
    Drain(usize),
    Tick,
    Seam,
    /// Other commands take every free slot of the queue.
    Fill,
    /// The prefix limit stops the session and latches the neighbor.
    Breach,
}

#[derive(Clone, Debug, PartialEq)]
enum Op {
    In(Inner),
    Handle,
    Sync,
    Settle,
    Operator(bool),
    /// A runtime change replaces the session; with `true` its first start
    /// fails and the previous peer is put back.
    Replace(bool),
    Reload {
        /// The generation replaces the session instead of a hot update.
        swap: bool,
        down: bool,
        bfd: Option<bool>,
        undone: bool,
        before: Vec<Inner>,
        middle: Vec<Inner>,
        after: Vec<Inner>,
    },
}

fn cfg(bfd: Option<bool>, down: bool) -> Config {
    let down = if down { "admin_down = true\n" } else { "" };
    let bfd = bfd.map_or(String::new(), |s| {
        format!("bfd = {{ profile = \"fast\", strict = {s} }}\n")
    });
    toml::from_str(&format!(
        "[global]\nasn = 65001\nrouter_id = \"10.0.0.1\"\nlisten_port = 179\n\
         [global.telemetry]\nlog_format = \"json\"\n\
         [[bfd_profiles]]\nname = \"fast\"\n\
         [[neighbors]]\naddress = \"127.0.0.2\"\nremote_asn = 65002\n{down}{bfd}"
    ))
    .unwrap()
}

struct Actor {
    net: Net,
    rev: Option<u64>,
    at: Net,
    /// This revision went from Up to Down and no permit followed.
    failed: bool,
    /// In seeded histories, coalescing can hide a brief remote permit.
    may_miss_permit: bool,
    tx: BfdStateChangeSender,
}

fn wire(at: Net) -> Bfd {
    match at {
        Net::Up => Bfd::Up,
        Net::Down | Net::Admin => Bfd::Down,
        Net::Init => Bfd::Init,
    }
}

impl Actor {
    fn change(&self, previous: Option<Bfd>, state: Bfd, revision: u64) -> BfdStateChange {
        BfdStateChange {
            scope_permit: None,
            revision,
            peer: PEER,
            state,
            diagnostic: Diagnostic::None,
            remote_admin_down: state == Bfd::Down && self.at == Net::Admin,
            previous,
        }
    }

    fn state(&self) -> Bfd {
        wire(self.at)
    }

    fn permits(&self) -> bool {
        matches!(self.at, Net::Up | Net::Admin)
    }

    fn sync(&mut self, desired: &BfdRuntimeConfig) {
        let want = desired
            .sessions
            .iter()
            .find(|s| s.enabled)
            .map(|s| s.revision);
        if self.rev != want {
            if let Some(old) = self.rev {
                self.tx
                    .send(self.change(Some(self.state()), Bfd::AdminDown, old));
            }
            (self.rev, self.at, self.failed) = (want, Net::Down, false);
        }
        if let Some(rev) = self.rev {
            self.tx.send(self.change(None, self.state(), rev));
        }
    }

    fn step(&mut self, to: Net) {
        if let Some(rev) = self.rev {
            let previous = wire(self.at);
            self.failed |= self.at == Net::Up && to == Net::Down;
            self.at = to;
            self.failed &= !self.permits();
            self.tx.send(self.change(Some(previous), wire(to), rev));
        }
    }

    fn settle(&mut self) {
        while self.rev.is_some() && self.at != self.net {
            self.step(match (self.at, self.net) {
                (Net::Up, Net::Init) => Net::Down,
                (Net::Admin, Net::Down) => Net::Init,
                (_, to) => to,
            });
        }
    }
}

struct World {
    mgr: PeerManager,
    queue: mpsc::Receiver<PeerCommand>,
    actor: Actor,
    desired: watch::Receiver<BfdRuntimeConfig>,
    reload: mpsc::Receiver<BfdReloadCommand>,
    links: bool,
    up: bool,
    wants: bool,
    bfd: Option<bool>,
    log: Vec<String>,
}

impl World {
    async fn new(strict: bool) -> Self {
        let mut mgr = test_peer_manager();
        // Not the ID that the test peer below gets.
        mgr.next_session_id = 100;
        let (commands, queue) = mpsc::channel(2);
        let handle = PeerHandle::from_parts(commands, tokio::spawn(std::future::pending()));
        insert_test_managed_peer_with_asn(&mut mgr, PEER, 65002, handle, false);
        mgr.current_config = cfg(Some(strict), false);
        let (desired_tx, desired) = watch::channel(BfdRuntimeConfig::default());
        let (tx, rx) = crate::bfd_runtime::state_change_channel();
        let mut configured: HashMap<_, _> = BfdRuntimeConfig::from_reload(
            &mgr.current_config,
            &mgr.current_config,
            &HashMap::new(),
        )
        .unwrap()
        .sessions
        .into_iter()
        .map(|p| (p.peer, p))
        .collect();
        configured.get_mut(&PEER).unwrap().revision = 1;
        let (reload_tx, reload) = mpsc::channel(1);
        let mut mgr = mgr
            .with_bfd_coupling(desired_tx, rx, configured)
            .with_bfd_reload(reload_tx);
        mgr.republish_bfd_desired();
        let actor = Actor {
            net: Net::Up,
            rev: None,
            at: Net::Down,
            failed: false,
            may_miss_permit: false,
            tx,
        };
        let mut w = Self {
            mgr,
            queue,
            actor,
            desired,
            reload,
            links: true,
            up: true,
            wants: true,
            bfd: Some(strict),
            log: Vec::new(),
        };
        w.sync();
        w.actor.settle();
        w.mgr.serve_bfd_events(8).await;
        w
    }

    async fn yields() {
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    async fn drain(&mut self, n: usize) {
        for _ in 0..n {
            Self::yields().await;
            let Ok(command) = self.queue.try_recv() else {
                break;
            };
            self.log
                .push(format!("{command:?}").chars().take(12).collect());
            match command {
                PeerCommand::Start => {
                    self.wants = true;
                    self.up |= self.links;
                }
                PeerCommand::Stop { .. } | PeerCommand::BfdDown => {
                    (self.wants, self.up) = (false, false);
                }
                PeerCommand::BfdWithhold => self.wants = false,
                PeerCommand::CheckLinks => self.up &= self.links,
                PeerCommand::PurgeReset => {}
                other => panic!("{other:?}"),
            }
        }
        Self::yields().await;
    }

    async fn inner(&mut self, op: Inner) {
        match op {
            Inner::Net(net) => {
                self.actor.net = net;
                self.actor.settle();
            }
            Inner::Link(up) => {
                if self.links != up {
                    self.links = up;
                    self.up |= up && self.wants;
                    self.mgr.handle_links_changed();
                }
            }
            Inner::Drain(n) => self.drain(n).await,
            Inner::Tick => {
                tokio::time::advance(Duration::from_millis(100)).await;
                let now = tokio::time::Instant::now();
                if self.mgr.link_check.retry_at.is_some_and(|at| at <= now) {
                    self.mgr.retry_link_checks();
                }
                if self.mgr.bfd_retry_deadline().is_some_and(|at| at <= now) {
                    self.mgr.retry_due_bfd_commands();
                }
            }
            Inner::Fill => {
                let commands = self.mgr.peers[&key(PEER)].handle().commands_sender();
                while commands.try_send(PeerCommand::PurgeReset).is_ok() {}
            }
            Inner::Breach => {
                self.drain(8).await;
                if self.mgr.peers[&key(PEER)].enabled && self.up {
                    (self.wants, self.up) = (false, false);
                    let session = self.mgr.peers[&key(PEER)].session_id();
                    self.mgr.peers.get_mut(&key(PEER)).unwrap().enabled = false;
                    self.mgr
                        .install_max_prefix_latch(key(PEER), session, "x".into(), None);
                    self.mgr.set_bfd_peer_disabled(PEER, true);
                }
            }
            Inner::Seam => {
                self.mgr.serve_bfd_events(8).await;
            }
        }
    }

    /// `false` where the daemon would fence and exit: a start found no room.
    async fn hot(
        &mut self,
        config: PeerManagerNeighborConfig,
        install: ImportPolicyInstall,
    ) -> bool {
        let mut window = super::super::policy::CleanStateQueryWindow::default();
        let served = OperatorReadAdmission::Served;
        let update =
            (self.mgr).hot_update_peer_in_place(config, install, false, &mut window, served);
        update.await.is_ok()
    }

    async fn replace(&mut self, config: PeerManagerNeighborConfig, fail: bool) -> bool {
        self.mgr.fail_next_peer_start = fail;
        let _ = self.mgr.reconfigure_peer(config).await;
        self.mgr.fail_next_peer_start = false;
        let Some(peer) = self.mgr.peers.get(&key(PEER)) else {
            return false;
        };
        // The new session is a real one: see whether it was started, then
        // let the simulated one stand in for it.
        let (id, commands) = (peer.session_id(), peer.handle().commands_sender());
        let state = PeerHandle::query_state_with(commands, Duration::from_secs(5)).await;
        self.wants = state.unwrap().fsm_state != SessionState::Idle;
        self.up = self.wants && self.links;
        let (commands, queue) = mpsc::channel(2);
        let handle = PeerHandle::from_parts(commands, tokio::spawn(std::future::pending()));
        let (old, _) = self
            .mgr
            .peers
            .replace_handle(&key(PEER), handle, id)
            .unwrap();
        let _ = old.shutdown().await;
        while self.mgr.session_notify_rx.try_recv().is_ok() {}
        self.queue = queue;
        self.log.push(format!("replaced, started {}", self.wants));
        true
    }

    fn sync(&mut self) {
        if self.desired.has_changed().unwrap() {
            self.actor.sync(&self.desired.borrow_and_update());
        }
    }

    async fn op(&mut self, op: &Op) -> bool {
        match op {
            Op::In(inner) => self.inner(*inner).await,
            Op::Handle => {
                self.mgr.serve_bfd_events(8).await;
            }
            Op::Sync => self.sync(),
            Op::Settle => self.actor.settle(),
            // Exercise explicit overrides separately: this model tracks BFD failures.
            Op::Operator(true) if self.mgr.peers[&key(PEER)].enabled => {}
            Op::Operator(true) => drop(self.mgr.enable_peer(key(PEER)).await),
            Op::Operator(false) => drop(self.mgr.disable_peer(key(PEER), None).await),
            Op::Replace(fail) => {
                let mut next = forward_config(&self.mgr, PEER);
                next.hold_time = Some(if next.hold_time == Some(45) { 90 } else { 45 });
                return self.replace(next, *fail).await;
            }
            Op::Reload {
                swap,
                down,
                bfd,
                undone,
                before,
                middle,
                after,
            } => {
                let candidate = cfg(*bfd, *down);
                let prepared = self.mgr.prepare_bfd_reload(&candidate).unwrap();
                for op in before {
                    self.inner(*op).await;
                }
                let prior_config = std::mem::replace(&mut self.mgr.current_config, candidate);
                let prior =
                    PeerManager::removed_peer_config(&key(PEER), &self.mgr.peers[&key(PEER)]);
                let mut next = forward_config(&self.mgr, PEER);
                next.admin_down = down.then(|| "m".into());
                if !(if *swap {
                    self.replace(next, false).await
                } else {
                    self.hot(next, ImportPolicyInstall::Change).await
                }) {
                    return false;
                }
                for op in middle {
                    // No policy walk runs between the edits.
                    if *op != Inner::Seam {
                        self.inner(*op).await;
                    }
                }
                if *undone {
                    self.mgr.restore_bfd_reload_lookup();
                    self.mgr.current_config = prior_config;
                    if !(if *swap {
                        self.replace(prior, false).await
                    } else {
                        self.hot(prior, ImportPolicyInstall::Restore).await
                    }) {
                        return false;
                    }
                    for op in after {
                        self.inner(*op).await;
                    }
                    self.mgr.abort_bfd_reload();
                    let enabled = self.mgr.peers[&key(PEER)].enabled;
                    // The report lists only a stop that a disable still waits for.
                    assert!(!(enabled && self.mgr.peers.late_stop_pending(&key(PEER))));
                } else {
                    let Self {
                        mgr,
                        actor,
                        desired,
                        reload,
                        ..
                    } = self;
                    tokio::select! {
                        biased;
                        result = mgr.commit_bfd_reload(prepared) => result.unwrap(),
                        () = async {
                            let command = reload.recv().await.unwrap();
                            desired.borrow_and_update();
                            actor.sync(&command.desired);
                            let states = actor.rev.map(|rev| {
                                actor.tx.pending_state(PEER)
                                    .unwrap_or_else(|| actor.change(None, actor.state(), rev))
                            });
                            let _ = command.reply.send(states.into_iter().collect());
                            std::future::pending::<()>().await;
                        } => unreachable!(),
                    }
                    self.bfd = *bfd;
                }
            }
        }
        true
    }

    async fn check(&mut self) -> Result<(), String> {
        for _ in 0..12 {
            self.sync();
            self.actor.settle();
            self.mgr.serve_bfd_events(8).await;
            self.drain(8).await;
            self.inner(Inner::Tick).await;
        }
        let enabled = self.mgr.peers[&key(PEER)].enabled;
        let held = self.mgr.bfd_withholding(&PEER);
        let permits = match self.bfd {
            None => true,
            Some(true) => self.actor.permits(),
            // The manager can miss a short remote AdminDown and its permit.
            Some(false) if self.actor.may_miss_permit && !self.actor.permits() => !held,
            Some(false) => self.actor.permits() || !self.actor.failed,
        };
        let run = enabled && permits;
        let left =
            self.mgr.bfd_retry_deadline().is_some() || self.mgr.link_check.retry_at.is_some();
        // Without a failure, an Established strict session outlives its permit.
        let survives = enabled && self.bfd == Some(true) && self.actor.at == Net::Init;
        if (self.up != (run && self.links) && !(survives && self.links))
            || self.wants != run
            || held != (enabled && !permits)
            || left
        {
            return Err(format!(
                "up {} wants {} held {held} left {left}; enabled {enabled} permits {permits} \
                 links {}; bfd {:?} at {:?} failed {}; log {:?}",
                self.up,
                self.wants,
                self.links,
                self.bfd,
                self.actor.at,
                self.actor.failed,
                self.log
            ));
        }
        self.log.clear();
        Ok(())
    }
}

struct Rng(u64, bool, bool);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = (self.0)
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % n
    }
    fn coin(&mut self) -> bool {
        self.below(2) == 0
    }
    fn inner(&mut self) -> Inner {
        match self.below(10) {
            8 if self.2 => Inner::Breach,
            8 | 9 => Inner::Fill,
            0 | 1 => Inner::Net(match self.below(if self.1 { 4 } else { 2 }) {
                0 => Net::Up,
                1 => Net::Down,
                2 => Net::Admin,
                _ => Net::Init,
            }),
            2 => Inner::Link(self.coin()),
            3 => Inner::Drain(1 + self.below(3)),
            4 | 5 => Inner::Tick,
            _ => Inner::Seam,
        }
    }
    fn inners(&mut self) -> Vec<Inner> {
        (0..self.below(4)).map(|_| self.inner()).collect()
    }
}

type Steps = Vec<(Op, bool)>;

fn history(seed: u64, detach: bool, strict_flips: bool, admin: bool) -> (bool, Steps) {
    let swaps = std::env::var("UW_SWAP").as_deref() != Ok("0");
    let r = &mut Rng(seed, admin, std::env::var("UW_BREACH").is_ok());
    let strict = r.coin();
    let mut bfd = Some(strict);
    let mut down = false;
    let steps = (0..14)
        .map(|_| {
            let op = match r.below(16) {
                0..=4 => Op::In(r.inner()),
                5 | 6 => Op::Handle,
                7 | 8 => Op::Sync,
                9 => Op::Settle,
                10 => Op::Operator(r.coin()),
                11 | 12 if swaps => Op::Replace(r.below(4) == 0),
                _ => {
                    let undone = r.below(4) > 0;
                    let next = match r.below(6) {
                        0 if strict_flips => Some(r.coin()),
                        1 if detach => None,
                        _ => bfd,
                    };
                    let next_down = if r.below(4) == 0 { down } else { !down };
                    if !undone {
                        (bfd, down) = (next, next_down);
                    }
                    Op::Reload {
                        swap: swaps && r.coin(),
                        down: next_down,
                        bfd: next,
                        undone,
                        before: r.inners(),
                        middle: r.inners(),
                        after: r.inners(),
                    }
                }
            };
            (op, r.below(5) == 0)
        })
        .collect();
    (strict, steps)
}

fn run(strict: bool, steps: &[(Op, bool)]) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut w = Box::pin(World::new(strict)).await;
        w.actor.may_miss_permit = std::env::var("UW_ADMIN").as_deref() == Ok("1");
        for (i, (op, check)) in steps.iter().enumerate() {
            if !Box::pin(w.op(op)).await {
                return Ok(());
            }
            if *check || i + 1 == steps.len() {
                Box::pin(w.check())
                    .await
                    .map_err(|e| format!("step {i}: {e}"))?;
            }
        }
        Ok(())
    })
}

fn parts(op: &mut Op) -> Vec<&mut Vec<Inner>> {
    match op {
        Op::Reload {
            before,
            middle,
            after,
            ..
        } => vec![before, middle, after],
        _ => Vec::new(),
    }
}

fn shorten(strict: bool, mut steps: Steps) -> Steps {
    loop {
        let start = steps.clone();
        let mut i = 0;
        while i < steps.len() {
            let mut fewer = steps.clone();
            fewer.remove(i);
            if !fewer.is_empty() && run(strict, &fewer).is_err() {
                steps = fewer;
                continue;
            }
            let lens: Vec<_> = parts(&mut steps[i].0).iter().map(|p| p.len()).collect();
            for (part, len) in lens.into_iter().enumerate() {
                for j in (0..len).rev() {
                    let mut fewer = steps.clone();
                    parts(&mut fewer[i].0)[part].remove(j);
                    if run(strict, &fewer).is_err() {
                        steps = fewer;
                    }
                }
            }
            i += 1;
        }
        if steps == start {
            return steps;
        }
    }
}

/// Include hot and replacing reloads, their compensation, and runtime
/// replacements. Set `UW_SEED` and `UW_SEEDS` to replay a larger range.
#[test]
fn random_histories_settle_after_reload() {
    let n = |name: &str, d: u64| std::env::var(name).map_or(d, |v| v.parse().unwrap());
    let (first, count) = (n("UW_SEED", 1), n("UW_SEEDS", 256));
    let (detach, flips) = (n("UW_DETACH", 1) == 1, n("UW_STRICT", 1) == 1);
    // A strict handshake failure can outlive strict mode. Keep strictness
    // fixed in the run with remote administrative shutdown and Init.
    let admin = n("UW_ADMIN", 0) == 1;
    for seed in first..first + count {
        let (strict, steps) = history(seed, detach, flips && !admin, admin);
        if let Err(error) = run(strict, &steps) {
            let short = shorten(strict, steps);
            panic!("seed {seed}, strict={strict}: {error}; reduced: {short:?}");
        }
    }
}

/// Strict mode was relaxed while the queue was full: the session is owed
/// its first Start whatever BFD does.
async fn relaxed() -> World {
    let mut w = Box::pin(World::new(true)).await;
    w.inner(Inner::Net(Net::Down)).await;
    w.mgr.disable_peer(key(PEER), None).await.unwrap();
    w.drain(8).await;
    w.mgr.enable_peer(key(PEER)).await.unwrap();
    w.check().await.unwrap();
    assert!(
        Box::pin(w.op(&Op::Reload {
            swap: false,
            down: false,
            bfd: Some(false),
            undone: false,
            before: vec![Inner::Fill],
            middle: Vec::new(),
            after: Vec::new(),
        }))
        .await
    );
    assert!(w.mgr.bfd_retry_deadline().is_some());
    assert!(!w.actor.failed);
    w
}

/// Undoing a later reload must not lose the Start, whether or not the
/// session took the reload's Stop.
#[tokio::test(start_paused = true)]
async fn relaxed_start() {
    for (reload, taken) in [(false, false), (true, false), (true, true)] {
        let mut w = Box::pin(relaxed()).await;
        if reload {
            assert!(
                Box::pin(w.op(&Op::Reload {
                    swap: false,
                    down: true,
                    bfd: Some(false),
                    undone: true,
                    before: vec![Inner::Fill],
                    middle: taken.then_some(Inner::Drain(8)).into_iter().collect(),
                    after: Vec::new(),
                }))
                .await
            );
        }
        w.check()
            .await
            .unwrap_or_else(|e| panic!("reload={reload} taken={taken}: {e}"));
    }
}

/// Remote `AdminDown` ends before the queue takes the Start it permits.
async fn ended_permit() -> World {
    let mut w = Box::pin(World::new(false)).await;
    for op in [
        Inner::Fill,
        Inner::Net(Net::Down),
        Inner::Seam,
        Inner::Net(Net::Admin),
        Inner::Seam,
        Inner::Net(Net::Init),
    ] {
        w.inner(op).await;
    }
    w.mgr.serve_bfd_events(8).await;
    w
}

#[tokio::test(start_paused = true)]
async fn permit_lost_without_a_reload() {
    let mut w = Box::pin(ended_permit()).await;
    w.mgr.republish_bfd_desired();
    w.sync();
    w.mgr.serve_bfd_events(8).await;
    w.check().await.unwrap();
    assert!(w.up && !w.mgr.bfd_withholding(&PEER));
}

#[tokio::test(start_paused = true)]
async fn replaced_with_a_waiting_start() {
    let mut w = Box::pin(relaxed()).await;
    assert!(Box::pin(w.op(&Op::Replace(false))).await);
    w.sync();
    w.mgr.serve_bfd_events(8).await;
    w.check().await.unwrap();
}

/// Turning BFD off while the queue is full leaves the neighbor held until its
/// `Start` retry gets through. A runtime change replaces the session first.
#[tokio::test(start_paused = true)]
async fn replaced_after_bfd_was_removed() {
    let mut w = Box::pin(World::new(false)).await;
    for op in [Inner::Net(Net::Down), Inner::Seam, Inner::Drain(8)] {
        w.inner(op).await;
    }
    w.check().await.unwrap();
    let detach = Op::Reload {
        swap: false,
        down: false,
        bfd: None,
        undone: false,
        before: vec![Inner::Fill],
        middle: Vec::new(),
        after: Vec::new(),
    };
    assert!(Box::pin(w.op(&detach)).await);
    assert!(w.mgr.bfd_retry_deadline().is_some());
    assert!(Box::pin(w.op(&Op::Replace(false))).await);
    let end = w.check().await;
    assert!(end.is_ok(), "{end:?}");
}

/// An explicit enable overrides non-strict BFD even after replacement.
#[tokio::test(start_paused = true)]
async fn enable_after_replacement_overrides_a_failure() {
    for replace in [false, true] {
        let mut w = Box::pin(World::new(false)).await;
        w.inner(Inner::Net(Net::Down)).await;
        w.check().await.unwrap();
        assert!(w.mgr.bfd_withholding(&PEER));
        if replace {
            assert!(Box::pin(w.op(&Op::Replace(false))).await);
            w.check().await.unwrap();
        }
        w.mgr.enable_peer(key(PEER)).await.unwrap();
        w.actor.failed = false;
        w.check().await.unwrap();
    }
}

/// Replace the session, as a runtime edit or a transaction does, and report
/// (held, session idle) once everything is settled.
async fn replaced(w: &mut World) -> (bool, bool) {
    let mut next = forward_config(&w.mgr, PEER);
    next.hold_time = Some(45);
    w.mgr.reconfigure_peer(next).await.unwrap();
    for _ in 0..12 {
        w.sync();
        w.actor.settle();
        w.mgr.serve_bfd_events(8).await;
        w.inner(Inner::Tick).await;
    }
    assert!(w.mgr.bfd_retry_deadline().is_none());
    let commands = w.mgr.peers[&key(PEER)].handle().commands_sender();
    let state = PeerHandle::query_state_with(commands, Duration::from_secs(1))
        .await
        .unwrap();
    (
        w.mgr.bfd_withholding(&PEER),
        state.fsm_state == rustbgpd_fsm::SessionState::Idle,
    )
}

#[tokio::test(start_paused = true)]
async fn replacement_after_relaxed_start() {
    let mut w = Box::pin(relaxed()).await;
    assert_eq!(replaced(&mut w).await, (false, false), "(held, idle)");
}

#[tokio::test(start_paused = true)]
async fn replacement_after_ended_permit() {
    let mut w = Box::pin(ended_permit()).await;
    assert_eq!(replaced(&mut w).await, (false, false), "(held, idle)");
}

#[tokio::test(start_paused = true)]
async fn replacement_of_failed_and_permitted() {
    for (strict, net, want) in [
        (false, Net::Down, (true, true)),
        (true, Net::Down, (true, true)),
        (false, Net::Up, (false, false)),
        (true, Net::Up, (false, false)),
    ] {
        let mut w = Box::pin(World::new(strict)).await;
        w.inner(Inner::Net(net)).await;
        w.mgr.serve_bfd_events(8).await;
        assert_eq!(replaced(&mut w).await, want, "strict {strict} {net:?}");
    }
}

/// Without strict mode an operator's enable overrides the hold until the next
/// failure, whether or not the session took the failure's stop. With strict
/// mode the hold stays.
#[tokio::test(start_paused = true)]
async fn enable_of_a_held_neighbor() {
    let mut ends = Vec::new();
    for (strict, waiting) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut w = Box::pin(World::new(strict)).await;
        if waiting {
            w.inner(Inner::Fill).await;
        }
        w.inner(Inner::Net(Net::Down)).await;
        w.mgr.serve_bfd_events(8).await;
        w.inner(Inner::Drain(8)).await;
        assert_eq!(w.mgr.bfd_retry_deadline().is_some(), waiting);
        assert!(w.mgr.bfd_withholding(&PEER));

        w.mgr.enable_peer(key(PEER)).await.unwrap();
        if !strict {
            w.actor.failed = false;
        }
        w.check().await.unwrap();
        let enabled = (w.mgr.bfd_withholding(&PEER), w.up);

        for net in [Net::Up, Net::Down] {
            w.inner(Inner::Net(net)).await;
            w.check().await.unwrap();
        }
        let failed_again = (w.mgr.bfd_withholding(&PEER), w.up);
        let want = ((strict, !strict), (true, false));
        if (enabled, failed_again) != want {
            ends.push((strict, waiting, enabled, failed_again));
        }
    }
    let shape = "(strict, stop waiting, (held, up) after enable, after the next failure)";
    assert!(ends.is_empty(), "{shape}: {ends:?}");
}
