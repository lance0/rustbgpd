//! Seeded random histories of one address that a static neighbor and members
//! of two ranges take turns to own. After every step the neighbor there must
//! be allowed to run, drained and held as `reference` says, and the next one
//! must start with what the operator left for it.
//!
//! `run_walk` checks the settings of a neighbor that stays. Here neighbors
//! come and go: by reload, config transaction and API call, failed, undone,
//! confirmed or not, and by a restart of the daemon.
mod groups;
mod owed;
mod reference;
mod retained;
mod scoped;

use super::*;
use reference::{Event, Fixed, Range, Shape, View, World};

#[derive(Clone, Copy, Debug)]
enum Edit {
    Fixed(Option<Fixed>),
    Range(Range, bool),
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum How {
    Reload,
    Transaction,
    Api,
}

#[derive(Clone, Debug)]
enum Step {
    Event(Event),
    Pass(Seconds),
    Change {
        how: How,
        edit: Edit,
        fails: bool,
        confirm: bool,
        /// Before a transaction writes its file.
        unsaved: Vec<Event>,
    },
    End(End),
    Restart,
}

fn event(random: &mut Random) -> Event {
    match random.below(14) {
        0..=3 => Event::Connect,
        4 => Event::Exceed,
        5 => Event::Close,
        6 => Event::Reset,
        7 | 8 => Event::Drain(random.below(4) > 0),
        9 => Event::DrainAll(random.below(3) > 0),
        10 => Event::Enable,
        11 | 12 => Event::Disable,
        _ => Event::Crash,
    }
}

fn edit(random: &mut Random) -> Edit {
    let flag = |random: &mut Random| random.below(4) == 0;
    match random.below(8) {
        0..=2 => Edit::Fixed(Some(Fixed {
            down: flag(random),
            hold: flag(random),
        })),
        3 | 4 => Edit::Fixed(None),
        5 | 6 => Edit::Range(Range::Wide, random.below(3) > 0),
        _ => Edit::Range(Range::Narrow, random.below(2) == 0),
    }
}

fn history(seed: u64, steps: usize) -> Vec<Step> {
    let random = &mut Random(seed);
    let mut step = || match random.below(20) {
        0..=9 => Step::Event(event(random)),
        10 => Step::Pass([10, 30, 60][random.below(3)]),
        11..=15 => {
            let how = [How::Reload, How::Transaction, How::Transaction, How::Api][random.below(4)];
            Step::Change {
                how,
                edit: edit(random),
                fails: how != How::Api && random.below(4) == 0,
                confirm: random.below(3) > 0,
                unsaved: (0..random.below(3)).map(|_| event(random)).collect(),
            }
        }
        16..=18 => Step::End([End::Confirm, End::Abort, End::Abort, End::Expire][random.below(4)]),
        _ => Step::Restart,
    };
    (0..steps).map(|_| step()).collect()
}

const UP: Fixed = Fixed {
    down: false,
    hold: false,
};

const START: Shape = Shape {
    fixed: None,
    wide: true,
    narrow: false,
};

fn prefix(range: Range) -> (&'static str, &'static str) {
    match range {
        Range::Wide => ("127.0.1.0/24", "edge"),
        Range::Narrow => ("127.0.1.0/28", "core"),
    }
}

/// `last` changes the last neighbor, whose new session a failing reload
/// cannot start.
fn config(shape: Shape, last: bool) -> Config {
    let settings = "max_prefixes_ipv4_unicast = 2\nhold_time = 30000\n";
    let restart = format!("max_prefix_restart_seconds = {}\n", reference::RESTART);
    let mut toml =
        format!("{BASE}[peer_groups.edge]\n{settings}{restart}[peer_groups.core]\n{settings}");
    for range in [Range::Wide, Range::Narrow] {
        let (prefix, group) = prefix(range);
        if shape.has(range) {
            write!(
                toml,
                "[[dynamic_neighbors]]\nprefix = \"{prefix}\"\nremote_asn = {SOURCE_ASN}\n\
                 peer_group = \"{group}\"\n"
            )
            .unwrap();
        }
    }
    if let Some(Fixed { down, hold }) = shape.fixed {
        let hold = if hold { 40_000 } else { 30_000 };
        write!(
            toml,
            "[[neighbors]]\naddress = \"{}\"\nremote_asn = {SOURCE_ASN}\npeer_group = \"edge\"\n\
             hold_time = {hold}\n{}",
            router().ip(),
            if down { "admin_down = true\n" } else { "" }
        )
        .unwrap();
    }
    let hold = if last { 40_000 } else { 50_000 };
    write!(
        toml,
        "[[neighbors]]\naddress = \"{LAST}\"\nremote_asn = {SOURCE_ASN}\nhold_time = {hold}\n"
    )
    .unwrap();
    load_test_config(&toml)
}

fn router() -> SocketAddr {
    address(DYNAMIC, 0)
}

struct Intent {
    daemon: Daemon,
    metrics: BgpMetrics,
    calls: ManagerCalls,
    link: Option<Link>,
    /// Every state the documents allow for what has happened so far.
    worlds: Vec<World>,
    shape: Shape,
    /// What an unconfirmed transaction would restore, and until when.
    pending: Option<(Shape, Seconds)>,
    now: Seconds,
    progress: Arc<AtomicUsize>,
    settles: Duration,
}

impl Intent {
    async fn new(
        shape: Shape,
        now: Seconds,
        progress: Arc<AtomicUsize>,
        settles: Duration,
    ) -> Self {
        Box::pin(Self::with_config(
            config(shape, false),
            shape,
            now,
            progress,
            settles,
        ))
        .await
    }

    async fn with_config(
        initial: Config,
        shape: Shape,
        now: Seconds,
        progress: Arc<AtomicUsize>,
        settles: Duration,
    ) -> Self {
        let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(initial.clone());
        let calls = take_calls(&mut mgr);
        add_neighbors(&mut mgr, &initial).await;
        let metrics = mgr.metrics.clone();
        let daemon = run_daemon(mgr, rib_tx, rib_task);
        Self {
            daemon,
            metrics,
            calls,
            link: None,
            worlds: vec![World::new(shape, now)],
            shape,
            pending: None,
            now,
            progress,
            settles,
        }
    }

    fn then(&mut self, next: impl Fn(World) -> Vec<World>) {
        let worlds = std::mem::take(&mut self.worlds);
        for world in worlds.into_iter().flat_map(next) {
            if !self.worlds.contains(&world) {
                self.worlds.push(world);
            }
        }
    }

    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> PeerManagerCommand) -> T {
        let (reply, answer) = oneshot::channel();
        self.daemon.peers.send(command(reply)).await.unwrap();
        answer.await.unwrap()
    }

    async fn call(&self, call: impl FnOnce(&mut PeerManager) + Send + 'static) {
        self.calls.lock().unwrap().push_back(Box::new(call));
        self.ask(|reply| PeerManagerCommand::Ping { reply }).await;
    }

    async fn view(&self) -> Checked<Option<View>> {
        let infos = self
            .ask(|reply| PeerManagerCommand::ListPeers { reply })
            .await;
        let up = self.link.as_ref().filter(|link| link.up());
        let info = infos.iter().find(|info| info.address == router().ip());
        let established = info.is_some_and(|info| info.state == SessionState::Established);
        if established != up.is_some() || up.is_some_and(|link| !link.traffic.delivered()) {
            return Err(format!(
                "listed: {}, client: {}",
                info.is_some(),
                up.is_some()
            ));
        }
        Ok(info.map(|info| View {
            member: info.is_dynamic,
            held: info.admin_down_reason.map(held),
            drained: info.graceful_shutdown_advertise_intent,
            up: established,
            restart_in: info
                .max_prefix_restart_remaining_millis
                .map(|ms| ms.div_ceil(1_000)),
        }))
    }

    /// Wait until the daemon is quiet in a state the documents allow.
    async fn settle(&mut self) -> Checked {
        let (mut waited, mut quiet) = (Duration::ZERO, 0);
        while quiet < 5 {
            let started = std::time::Instant::now();
            for _ in 0..20 {
                tokio::task::yield_now().await;
            }
            let view = self.view().await;
            waited += started.elapsed().min(Duration::from_millis(100));
            let agrees = |world: &World| view.as_ref().is_ok_and(|view| world.agrees(*view));
            if self.worlds.iter().any(agrees) {
                quiet += 1;
                if quiet == 5 {
                    self.worlds.retain(agrees);
                }
            } else if waited > self.settles {
                let worlds = &self.worlds;
                return Err(format!(
                    "second {}: {view:?}\nallowed: {worlds:?}",
                    self.now
                ));
            } else {
                quiet = 0;
            }
        }
        self.progress.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn event(&mut self, event: Event) -> Checked {
        let up = self.link.as_ref().is_some_and(Link::up);
        let peer = key(router().ip());
        match event {
            Event::Connect | Event::Exceed if !up => {
                let routes = if event == Event::Exceed { 3 } else { 1 };
                let peers = &self.daemon.peers;
                self.link = Some(Link::connect(peers, &self.metrics, router(), routes));
            }
            Event::Close if up => self.link = None,
            Event::Reset => {
                use rustbgpd_api::peer_types::PeerLifecycleError;

                let before = self.view().await?;
                let reset = self
                    .ask(|reply| PeerManagerCommand::ResetPeer {
                        peer,
                        reason: None,
                        reply,
                    })
                    .await;
                match (before, reset) {
                    (None, Err(PeerLifecycleError::NotFound(_))) => return self.settle().await,
                    (Some(view), Err(PeerLifecycleError::RestartRequired(_)))
                        if view.held.is_some() =>
                    {
                        return self.settle().await;
                    }
                    (Some(view), Ok(())) if view.held.is_none() => {}
                    (view, result) => return Err(format!("reset of {view:?}: {result:?}")),
                }
            }
            Event::Crash if up => {
                self.call(move |mgr| {
                    mgr.test_record_session_crashes(&peer, 2);
                    crash(mgr, &peer);
                })
                .await;
            }
            Event::Enable => {
                let _ = self
                    .ask(|reply| PeerManagerCommand::EnablePeer { peer, reply })
                    .await;
            }
            Event::Disable => {
                let command = |reply| PeerManagerCommand::DisablePeer {
                    peer,
                    reason: None,
                    reply,
                };
                let _ = self.ask(command).await;
            }
            Event::Drain(enabled) | Event::DrainAll(enabled) => {
                let command = |reply| PeerManagerCommand::SetGracefulShutdown {
                    peer: matches!(event, Event::Drain(_)).then_some(peer),
                    enabled,
                    reply,
                };
                let _ = self.ask(command).await;
            }
            _ => return Ok(()),
        }
        self.then(|world| world.event(event));
        self.settle().await
    }

    async fn pass(&mut self, seconds: Seconds) -> Checked {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        self.now += seconds;
        self.then(|world| world.pass(seconds));
        self.settle().await
    }

    async fn change(
        &mut self,
        how: How,
        edit: Edit,
        fails: bool,
        confirm: bool,
        unsaved: &[Event],
    ) -> Checked {
        if self.pending.is_some() {
            return Ok(());
        }
        let mut next = self.shape;
        match edit {
            Edit::Fixed(fixed) => next.fixed = fixed,
            Edit::Range(Range::Wide, there) => next.wide = there,
            Edit::Range(Range::Narrow, there) => next.narrow = there,
        }
        if next == self.shape {
            return Ok(());
        }
        // An API call cannot change a neighbor or add it with `admin_down`,
        // and adds a range after the others.
        let no_call = match edit {
            Edit::Fixed(Some(fixed)) => fixed.down || self.shape.fixed.is_some(),
            Edit::Range(Range::Wide, there) => there && self.shape.narrow,
            _ => false,
        };
        let how = if how == How::Api && no_call {
            How::Reload
        } else {
            how
        };
        let refused = self.worlds[0].refuses(next, how == How::Api);
        let done = match how {
            How::Reload => self.reload(next, fails && !refused, refused).await?,
            How::Api => self.api(edit, next, refused).await?,
            How::Transaction => {
                Box::pin(self.transaction(next, fails, confirm, unsaved, refused)).await?
            }
        };
        if done == (refused || fails) {
            return Err(format!("done: {done}, to be refused: {refused}"));
        }
        if done {
            self.shape = next;
        }
        self.settle().await
    }

    async fn reload(&mut self, next: Shape, fails: bool, refused: bool) -> Checked<bool> {
        let arm = move |mgr: &mut PeerManager| {
            mgr.inject_reconfigure_failures.clear();
            mgr.inject_reconfigure_failures
                .extend(fails.then(|| (key(LAST), 0)));
        };
        self.call(arm).await;
        let Daemon {
            peers,
            internal,
            rib_tx,
            ..
        } = &self.daemon;
        let done = Box::pin(super::reload(peers, internal, rib_tx, config(next, fails))).await?;
        self.call(|mgr| mgr.inject_reconfigure_failures.clear())
            .await;
        if !refused {
            self.then(|world| {
                let before = world.clone();
                let begun = world.begin(next, false).into_iter();
                if fails {
                    // It fails before it comes to this neighbor, or after.
                    let undone = begun.flat_map(|world| world.undo(false));
                    std::iter::once(before).chain(undone).collect()
                } else {
                    begun.flat_map(World::keep).collect()
                }
            });
        }
        Ok(done)
    }

    async fn api(&mut self, edit: Edit, next: Shape, refused: bool) -> Checked<bool> {
        let text = |range| {
            let (prefix, group) = prefix(range);
            (prefix.to_owned(), group.to_owned())
        };
        let mutation = match edit {
            Edit::Fixed(Some(fixed)) => {
                OwnedNeighborMutation::Add(Box::new(PresenceAwareNeighborCreate {
                    hold_time: Some(if fixed.hold { 40_000 } else { 30_000 }),
                    ..create(router().ip())
                }))
            }
            Edit::Fixed(None) => OwnedNeighborMutation::Delete(key(router().ip())),
            Edit::Range(range, true) => {
                let (prefix, peer_group) = text(range);
                OwnedNeighborMutation::DynamicAdd {
                    prefix,
                    peer_group,
                    remote_asn: SOURCE_ASN,
                    description: None,
                }
            }
            Edit::Range(range, false) => OwnedNeighborMutation::DynamicDelete {
                prefix: text(range).0,
            },
        };
        let command = |reply| PeerManagerCommand::OwnedNeighborMutation { mutation, reply };
        let done = match self.ask(command).await {
            OwnedNeighborMutationOutcome::Success => true,
            OwnedNeighborMutationOutcome::RejectedNoEffect(_) => false,
            outcome => return Err(format!("{outcome:?}")),
        };
        if !refused {
            self.then(|world| world.begin(next, true));
            self.then(World::keep);
        }
        Ok(done)
    }

    async fn transaction(
        &mut self,
        next: Shape,
        fails: bool,
        confirm: bool,
        unsaved: &[Event],
        refused: bool,
    ) -> Checked<bool> {
        let request = apply_request(&self.daemon, &config(next, false), confirm).await;
        let apply = tokio::spawn(self.daemon.controller.clone().apply(request));
        if refused {
            let applied = apply.await.unwrap();
            let committed = proto::ConfigTransactionPlanStatus::Committable as i32;
            return Ok(applied.is_ok_and(|response| response.status == committed));
        }
        let publish = self.staged().await?;
        self.then(|world| world.begin(next, true));
        self.settle().await?;
        for event in unsaved {
            self.event(*event).await?;
        }
        let _ = publish.send(if fails {
            ConfigPersistCommitOutcome::NotPublished("refused by the walk".into())
        } else {
            ConfigPersistCommitOutcome::PublishedDurable
        });
        let done = apply.await.unwrap().is_ok();
        if fails {
            self.then(|world| world.undo(false));
        } else if confirm {
            self.then(World::publish);
            self.pending = Some((self.shape, self.now + CONFIRM));
        } else {
            self.then(World::keep);
        }
        Ok(done)
    }

    /// Wait until every runtime change is made and the file is to be replaced.
    async fn staged(&mut self) -> Checked<oneshot::Sender<ConfigPersistCommitOutcome>> {
        let Some(ConfigEvent::ConfigTransactionCommitted {
            ack: Some(ConfigPersistAck::Staged { staged, commit, .. }),
            ..
        }) = self.daemon.persist.recv().await
        else {
            return Err("a transaction stages its candidate file".into());
        };
        let _ = staged.send(Ok(()));
        commit.await.map_err(|_| "the change ended early".into())
    }

    async fn end(&mut self, end: End) -> Checked {
        let Some((prior, deadline)) = self.pending else {
            return Ok(());
        };
        let confirm_id = "walk".to_owned();
        let controller = self.daemon.controller.clone();
        if end == End::Confirm {
            let request = proto::ConfirmConfigTransactionRequest { confirm_id };
            let confirmed = controller.confirm(request).await;
            confirmed.map_err(|error| format!("{error}"))?;
            self.pending = None;
            self.then(World::keep);
            return self.settle().await;
        }
        let abort = if end == End::Abort {
            let request = proto::AbortConfigTransactionRequest { confirm_id };
            Some(tokio::spawn(controller.clone().abort(request)))
        } else {
            self.pass(deadline - self.now - 1).await?;
            tokio::time::advance(Duration::from_secs(1)).await;
            self.now += 1;
            self.then(|world| world.pass(1));
            None
        };
        reverted(&controller, &mut self.daemon.persist, abort).await?;
        self.pending = None;
        self.shape = prior;
        self.then(|world| world.undo(true));
        self.settle().await
    }

    async fn step(&mut self, step: &Step) -> Checked {
        match step {
            Step::Event(event) => self.event(*event).await,
            Step::Pass(seconds) => match self.pending {
                Some((_, deadline)) if deadline <= self.now + seconds => {
                    self.end(End::Expire).await
                }
                _ => self.pass(*seconds).await,
            },
            Step::Change {
                how,
                edit,
                fails,
                confirm,
                unsaved,
            } => self.change(*how, *edit, *fails, *confirm, unsaved).await,
            Step::End(end) => self.end(*end).await,
            Step::Restart => {
                // An unconfirmed transaction ends with the daemon.
                let shape = self.pending.map_or(self.shape, |(prior, _)| prior);
                self.daemon.rib_task.abort();
                let progress = Arc::clone(&self.progress);
                *self = Box::pin(Self::new(shape, self.now, progress, self.settles)).await;
                self.settle().await
            }
        }
    }
}

fn walk(steps: &[Step], settles: Duration) -> Result<(), (usize, String)> {
    on_paused_clock(settles, async |progress, stuck| {
        let mut walk = Box::pin(Intent::new(START, 0, progress, settles)).await;
        for (index, step) in steps.iter().enumerate() {
            let result = tokio::select! {
                result = Box::pin(walk.step(step)) => result,
                () = stuck.notified() => Err("the step is stuck".into()),
            };
            result.map_err(|error| (index, error))?;
        }
        walk.daemon.rib_task.abort();
        Ok(())
    })
}

#[test]
fn an_address_keeps_what_the_operator_set_as_documented() {
    no_seed_fails(60, 40, |seed, steps| {
        let mut history = history(seed, steps);
        let (at, error) = walk(&history, SETTLE).err()?;
        history.truncate(at + 1);
        let shorter = shorten(history, |steps| walk(steps, SETTLE_AGAIN).is_err());
        let again = walk(&shorter, SETTLE)
            .err()
            .map_or(error, |(_, error)| error);
        Some(format!("seed {seed}: {shorter:?}\n{again}"))
    });
}

/// Only disabled dampening settings can be installed. Editing them must
/// neither reset a session nor release a prefix-limit shutdown.
#[test]
fn disabled_dampening_edits_leave_the_operator_in_control() {
    for event in [Event::Connect, Event::Exceed] {
        on_paused_clock(SETTLE, async |progress, stuck| {
            let mut walk = Box::pin(Intent::new(START, 0, progress, SETTLE)).await;
            let mut next = config(START, false);
            next.policy.route_flap_dampening =
                Some(crate::config::RouteFlapDampeningConfig::default());
            let history = async {
                walk.event(event).await.unwrap();
                walk.event(Event::Drain(true)).await.unwrap();
                let daemon = &walk.daemon;
                assert!(
                    Box::pin(reload(
                        &daemon.peers,
                        &daemon.internal,
                        &daemon.rib_tx,
                        next
                    ))
                    .await
                    .unwrap()
                );
                walk.settle().await.unwrap();
                walk.event(Event::Enable).await.unwrap();
                walk.event(Event::Connect).await.unwrap();
            };
            tokio::select! {
                () = history => {}
                () = stuck.notified() => panic!("dampening edit stuck after {event:?}"),
            }
            walk.daemon.rib_task.abort();
        });
    }
}

/// A change that succeeds.
fn change(how: How, edit: Edit) -> Step {
    Step::Change {
        how,
        edit,
        fails: false,
        confirm: true,
        unsaved: vec![],
    }
}

fn replay(events: &[Event], rest: &[Step]) {
    let events = events.iter().copied().map(Step::Event);
    let history: Vec<_> = events.chain(rest.iter().cloned()).collect();
    if let Err((at, error)) = walk(&history, SETTLE) {
        panic!("step {at} of {history:?}: {error}");
    }
}

#[test]
fn reset_preserves_a_drain_and_cannot_release_a_limit_hold() {
    for event in [Event::Connect, Event::Exceed] {
        replay(
            &[event, Event::Drain(true)],
            &[
                change(How::Transaction, Edit::Range(Range::Narrow, true)),
                Step::Event(Event::Reset),
                Step::End(End::Abort),
                Step::Event(Event::Connect),
                Step::Event(Event::Enable),
                Step::Event(Event::Connect),
            ],
        );
    }
}

/// A member's disable, latch and countdown stay while the range that a
/// transaction removed can come back, and end with the range.
#[test]
fn a_member_keeps_its_hold_until_the_removal_of_its_range_is_final() {
    let remove = change(How::Transaction, Edit::Range(Range::Wide, false));
    let holds: [&[Event]; 3] = [
        &[Event::Connect, Event::Disable],
        &[Event::Exceed],
        &[Event::Connect, Event::Crash],
    ];
    for events in holds {
        for end in [End::Abort, End::Expire, End::Confirm] {
            let connect = Step::Event(Event::Connect);
            let rest = [remove.clone(), Step::Pass(30), Step::End(end), connect];
            replay(events, &rest);
        }
    }
}

/// A member of a narrower range that a transaction adds does not use up what
/// waits for the next member of the wide one, and an operator's later word on
/// it counts for both.
#[test]
fn an_undone_range_returns_the_drain_saved_for_the_wider_one() {
    for since in [
        None,
        Some(Event::Drain(false)),
        Some(Event::DrainAll(false)),
    ] {
        let add = change(How::Transaction, Edit::Range(Range::Narrow, true));
        let since = since.map(Step::Event);
        let mut rest = vec![add, Step::Event(Event::Connect)];
        rest.extend(since);
        let connect = Step::Event(Event::Connect);
        rest.extend([Step::Event(Event::Close), Step::End(End::Abort), connect]);
        replay(&[Event::Connect, Event::Drain(true), Event::Close], &rest);
    }
}

/// A member latched after its range left goes at once, as a disabled one does.
#[test]
fn a_member_latched_without_its_range_is_released() {
    let remove = change(How::Api, Edit::Range(Range::Wide, false));
    for hold in [Event::Disable, Event::Crash] {
        replay(&[Event::Connect], &[remove.clone(), Step::Event(hold)]);
    }
}

/// A latched member stays, and its drain with it. Neither clearing the drain
/// there nor a static neighbor in its place leaves one for the next session.
#[test]
fn a_latched_member_leaves_no_second_drain() {
    let latched = [Event::Connect, Event::Drain(true), Event::Crash];
    let clear = [Event::Drain(false), Event::Enable, Event::Connect].map(Step::Event);
    replay(&latched, &clear);
    let add = change(How::Transaction, Edit::Fixed(Some(UP)));
    let connect = Step::Event(Event::Connect);
    replay(&latched, &[add, Step::End(End::Abort), connect]);
}

/// The final delete of a static neighbor ends the drain saved there before it.
#[test]
fn a_deleted_static_neighbor_leaves_no_earlier_drain() {
    for how in [How::Api, How::Reload, How::Transaction] {
        let steps = [
            change(How::Api, Edit::Fixed(Some(UP))),
            change(how, Edit::Fixed(None)),
            Step::End(End::Confirm),
            Step::Event(Event::Connect),
        ];
        replay(&[Event::Connect, Event::Drain(true), Event::Close], &steps);
    }
}
