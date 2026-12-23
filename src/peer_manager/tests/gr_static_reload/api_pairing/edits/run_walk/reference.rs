//! What each neighbor should do, from `docs/reference/reload-matrix.md`,
//! `operations.md`, `configuration.md` and `api.md`. Nothing here calls the
//! daemon's code. Where the documents allow more than one result, or an
//! event can land on either side of a change, a step returns every result
//! they allow, and the walk keeps those the daemon still agrees with.
use std::collections::{BTreeMap, BTreeSet};

/// Seconds since the walk began.
pub(super) type Seconds = u64;

pub(super) const CRASH_WINDOW: Seconds = 600;
const CRASHES: usize = 3;
/// How long routes above a new limit may take to leave when the import policy
/// that denies them changes with the limit.
const DRAIN: Seconds = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Shutdown,
    Warning,
    Block,
}

/// The settings of a neighbor that the walk varies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Settings {
    pub(super) limit: Option<u32>,
    pub(super) action: Action,
    pub(super) restart: Option<u32>,
    pub(super) hold: u16,
    pub(super) down: bool,
    /// The import policy accepts only the first route.
    pub(super) narrow: bool,
}

impl Settings {
    fn accepts(self, routes: u32) -> u32 {
        if self.narrow { routes.min(1) } else { routes }
    }

    /// The limit that stops the session.
    fn stops_at(self) -> Option<u32> {
        self.limit.filter(|_| self.action == Action::Shutdown)
    }
}

/// A neighbor stopped by its prefix limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Stop {
    /// The reported number of routes.
    count: u32,
    /// The timed restart: the earliest and latest second it is due.
    restart_at: Option<(Seconds, Seconds)>,
    /// Taking a change back can still arm the one timed restart of the stop.
    owed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Session {
    /// Routes the client announces, and those that count.
    routes: u32,
    pub(super) accepted: u32,
    /// Above a limit that has not stopped the session yet.
    excess: Option<Excess>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Excess {
    /// `max_prefixes` counts again at the next UPDATE.
    NextUpdate,
    /// A limit changed together with the import policy.
    Until(Seconds),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Neighbor {
    pub(super) settings: Settings,
    /// Disabled by the operator or by `admin_down`.
    off: bool,
    stop: Option<Stop>,
    crashes: Vec<Seconds>,
    crash_latched: bool,
    pub(super) session: Option<Session>,
}

/// Who holds the neighbor down, in the order `api.md` gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Held {
    Crash,
    Limit,
    Config,
    Operator,
}

/// What the daemon reports for a neighbor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct View {
    pub(super) held: Option<Held>,
    pub(super) limit: Option<u32>,
    pub(super) restart: Option<u32>,
    pub(super) hold: u16,
    /// `max_prefix_action` as `NeighborState` reports it.
    pub(super) action: String,
    pub(super) restart_in: Option<Seconds>,
    /// Routes counted by an Established session.
    pub(super) accepted: Option<u32>,
}

impl Neighbor {
    /// A neighbor that was just added.
    fn new(settings: Settings) -> Self {
        Self {
            settings,
            off: settings.down,
            stop: None,
            crashes: Vec::new(),
            crash_latched: false,
            session: None,
        }
    }

    pub(super) fn held(&self) -> Option<Held> {
        if self.crash_latched {
            Some(Held::Crash)
        } else if self.stop.is_some() {
            Some(Held::Limit)
        } else if self.off && self.settings.down {
            Some(Held::Config)
        } else {
            self.off.then_some(Held::Operator)
        }
    }

    /// The limit stopped the session with `count` routes counted.
    fn limit_stop(&self, count: u32, now: Seconds) -> Self {
        Self {
            session: None,
            stop: Some(Stop {
                count,
                restart_at: due(self.settings.restart, now),
                owed: true,
            }),
            ..self.clone()
        }
    }

    /// The client's routes were counted again, on an UPDATE or a refresh.
    fn counted(mut self, now: Seconds) -> Vec<Self> {
        let Some(session) = &mut self.session else {
            return vec![self];
        };
        let offered = self.settings.accepts(session.routes);
        session.excess = None;
        session.accepted = match (self.settings.action, self.settings.limit) {
            (Action::Block, Some(limit)) => offered.min(session.accepted.max(limit)),
            _ => offered,
        };
        match self.settings.stops_at() {
            // One UPDATE can carry several routes above the limit. The
            // documents do not say how many of them the report counts.
            Some(limit) if offered > limit => (limit + 1..=offered)
                .map(|count| self.limit_stop(count, now))
                .collect(),
            _ => vec![self],
        }
    }

    /// A new session, or the same session with other routes.
    fn announce(mut self, routes: u32, now: Seconds) -> Vec<Self> {
        let accepted = self.session.map_or(0, |session| session.accepted);
        self.session = Some(Session {
            routes,
            accepted,
            excess: None,
        });
        self.counted(now)
    }

    /// Take `next`, in place or with a new session. Administrative state
    /// follows `admin_down` only where that changes.
    fn edit(mut self, next: Settings, replace: bool, aggregate: bool, now: Seconds) -> Vec<Self> {
        let prev = std::mem::replace(&mut self.settings, next);
        if replace || prev.hold != next.hold {
            self.session = None;
            self = self.without_countdown();
        }
        if let Some(stop) = &mut self.stop
            && stop.restart_at.is_some()
            && prev.restart != next.restart
        {
            stop.restart_at = due(next.restart, now);
        }
        let mut ends = Vec::new();
        if prev.down != next.down {
            self.off = next.down;
            if next.down {
                // The new limit can stop the session just before the disable
                // does. `admin_down` cancels the countdown.
                let stopped = (self.clone().recount(prev, aggregate, now).into_iter())
                    .filter(|end| end.stop.is_some() && self.stop.is_none())
                    .map(Self::without_countdown);
                ends.extend(stopped);
                self.session = None;
                self = self.without_countdown();
            }
        }
        ends.extend(self.recount(prev, aggregate, now));
        ends
    }

    fn without_countdown(mut self) -> Self {
        if let Some(stop) = &mut self.stop {
            stop.restart_at = None;
        }
        self
    }

    /// A live session took its settings in place of `prev`.
    fn recount(self, prev: Settings, aggregate: bool, now: Seconds) -> Vec<Self> {
        let next = self.settings;
        let Some(session) = self.session else {
            return vec![self];
        };
        let limits = (prev.limit, prev.action) != (next.limit, next.action);
        let refreshed = prev.narrow != next.narrow;
        if !limits && !refreshed {
            return vec![self];
        }
        let above = (next.stops_at()).is_some_and(|limit| next.accepts(session.routes) > limit);
        if above && aggregate && !refreshed {
            let mut waits = self;
            waits.session.as_mut().unwrap().excess = Some(Excess::NextUpdate);
            return vec![waits];
        }
        let mut ends = self.clone().counted(now);
        if above && limits && refreshed {
            let mut waits = self;
            let session = waits.session.as_mut().unwrap();
            session.accepted = next.accepts(session.routes);
            session.excess = Some(Excess::Until(now + DRAIN));
            ends.push(waits);
        }
        ends
    }

    /// `now` is later than at the last step.
    fn passed(mut self, now: Seconds) -> Vec<Self> {
        self.crashes.retain(|crash| now < crash + CRASH_WINDOW);
        let mut ends = Vec::new();
        if let Some(Stop {
            restart_at: Some((earliest, latest)),
            ..
        }) = self.stop
            && earliest <= now
        {
            if now < latest {
                ends.push(self.clone());
            }
            self.stop = None;
        }
        if let Some(Excess::Until(until)) = self.session.and_then(|session| session.excess) {
            ends.extend(self.clone().counted(now));
            // Five more seconds for buffered replies.
            if now >= until + 5 {
                return ends;
            }
        }
        ends.push(self);
        ends
    }

    fn crash(mut self, now: Seconds) -> Self {
        self.session = None;
        self.crashes.push(now);
        self.crash_latched |= self.crashes.len() >= CRASHES;
        self
    }

    fn enable(mut self) -> Self {
        self.off = false;
        self.stop = None;
        self.crash_latched = false;
        self.crashes.clear();
        self
    }

    fn disable(mut self) -> Self {
        self.off = true;
        self.session = None;
        if let Some(stop) = &mut self.stop {
            stop.owed = false;
        }
        self.without_countdown()
    }

    fn take(self, event: Event, now: Seconds) -> Vec<Self> {
        match event {
            Event::Enable => vec![self.enable()],
            Event::Disable => vec![self.disable()],
            Event::Connect(routes) if self.session.is_none() && self.held().is_none() => {
                self.announce(routes, now)
            }
            Event::Announce(routes) if self.session.is_some() => self.announce(routes, now),
            Event::Close => vec![Self {
                session: None,
                ..self
            }],
            Event::Crash if self.session.is_some() => vec![self.crash(now)],
            _ => vec![self],
        }
    }

    /// `self` with the restart time the daemon reports, if they agree.
    fn seen(&self, view: &View, now: Seconds) -> Option<Self> {
        let mut seen = self.clone();
        // A crash latch hides the countdown it blocks.
        let armed = (self.stop.and_then(|stop| stop.restart_at)).filter(|_| !self.crash_latched);
        let configured = self.stop.is_none() && self.settings.restart.is_some();
        let action = match self.settings.action {
            Action::Block => "block",
            Action::Warning => "warning",
            Action::Shutdown if configured || armed.is_some() => "restart",
            Action::Shutdown => "shutdown",
        };
        // Open: whether a neighbor that is stopped already reports the stop
        // or an action configured since.
        let action = view.action == action || self.stop.is_some() && view.action == "shutdown";
        let timer = match (armed, view.restart_in.map(|seconds| now + seconds)) {
            (Some((earliest, latest)), Some(due)) => {
                seen.stop.as_mut().unwrap().restart_at = Some((due, due));
                (earliest..=latest).contains(&due)
            }
            (armed, due) => armed.is_none() && due.is_none(),
        };
        let agrees = timer
            && view.held == self.held()
            && action
            && (view.limit, view.restart, view.hold)
                == (
                    self.settings.limit,
                    self.settings.restart,
                    self.settings.hold,
                )
            && view.accepted == self.session.map(|session| session.accepted);
        agrees.then_some(seen)
    }
}

/// A restart `seconds` after `now`.
fn due(seconds: Option<u32>, now: Seconds) -> Option<(Seconds, Seconds)> {
    let at = now + Seconds::from(seconds?);
    Some((at, at))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// SIGHUP: settings with no session impact apply in place.
    Reload,
    /// A config transaction: a changed neighbor gets a new session.
    Transaction,
}

/// How a change is taken back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Undo {
    /// It failed before every neighbor had it.
    Failed,
    /// Its file could not be replaced.
    Refused,
    /// It was in force, then aborted or not confirmed in time.
    Reverted,
}

pub(super) type Candidate = BTreeMap<&'static str, Settings>;

/// A change that can still be taken back.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Trial {
    kind: Kind,
    before: BTreeMap<&'static str, Neighbor>,
    /// Each neighbor if the change never reaches it.
    untouched: BTreeMap<&'static str, Vec<Neighbor>>,
    /// Neighbors an operator enabled or disabled since.
    operator: BTreeSet<&'static str>,
    /// How often a limit stopped each neighbor since.
    stops: BTreeMap<&'static str, u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    Enable,
    Disable,
    /// The client connects if it can, and announces this many routes.
    Connect(u32),
    /// The connected client sends an UPDATE with this many routes.
    Announce(u32),
    /// The client closes its connection.
    Close,
    /// The session's task ends without being told to.
    Crash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct World {
    pub(super) now: Seconds,
    pub(super) neighbors: BTreeMap<&'static str, Neighbor>,
    /// The limit is `max_prefixes`, not the limit of one address family.
    aggregate: bool,
    trial: Option<Trial>,
}

impl World {
    pub(super) fn new(configured: &Candidate, aggregate: bool) -> Self {
        let neighbors =
            (configured.iter()).map(|(name, settings)| (*name, Neighbor::new(*settings)));
        Self {
            now: 0,
            neighbors: neighbors.collect(),
            aggregate,
            trial: None,
        }
    }

    /// The next second at which the clock alone changes something.
    pub(super) fn next_due(&self) -> Option<Seconds> {
        let due = (self.neighbors.values()).flat_map(|neighbor| {
            let restart = neighbor.stop.and_then(|stop| stop.restart_at);
            [
                restart.map(|(earliest, _)| earliest),
                restart.map(|(_, latest)| latest),
            ]
        });
        due.flatten().filter(|due| *due > self.now).min()
    }

    /// One world for each way `change` can end for `name`.
    fn split(
        self,
        name: &'static str,
        change: impl FnOnce(Neighbor) -> Vec<Neighbor>,
    ) -> Vec<Self> {
        let Some(neighbor) = self.neighbors.get(name).cloned() else {
            return vec![self];
        };
        let running = neighbor.stop.is_none();
        (change(neighbor).into_iter())
            .map(|neighbor| {
                let mut world = self.clone();
                if running
                    && neighbor.stop.is_some()
                    && let Some(trial) = &mut world.trial
                {
                    *trial.stops.entry(name).or_default() += 1;
                }
                world.neighbors.insert(name, neighbor);
                world
            })
            .collect()
    }

    pub(super) fn event(mut self, name: &'static str, event: Event) -> Vec<Self> {
        let now = self.now;
        if let Some(trial) = &mut self.trial {
            if matches!(event, Event::Enable | Event::Disable) {
                trial.operator.insert(name);
            }
            if let Some(untouched) = trial.untouched.get_mut(name) {
                let before = std::mem::take(untouched);
                untouched.extend(before.into_iter().flat_map(|n| n.take(event, now)));
            }
        }
        self.split(name, |neighbor| neighbor.take(event, now))
    }

    pub(super) fn pass(mut self, seconds: Seconds) -> Vec<Self> {
        self.now += seconds;
        let now = self.now;
        self.each(|world, name| world.split(name, |neighbor| neighbor.passed(now)))
    }

    fn each(self, change: impl Fn(Self, &'static str) -> Vec<Self>) -> Vec<Self> {
        let names: Vec<_> = self.neighbors.keys().copied().collect();
        names.into_iter().fold(vec![self], |worlds, name| {
            (worlds.into_iter())
                .flat_map(|world| change(world, name))
                .collect()
        })
    }

    /// Put `candidate` in force; it can still be taken back.
    pub(super) fn begin(mut self, candidate: &Candidate, kind: Kind) -> Vec<Self> {
        self.trial = Some(Trial {
            kind,
            before: self.neighbors.clone(),
            untouched: (self.neighbors.iter())
                .map(|(name, neighbor)| (*name, vec![neighbor.clone()]))
                .collect(),
            operator: BTreeSet::new(),
            stops: BTreeMap::new(),
        });
        self.neighbors
            .retain(|name, _| candidate.contains_key(name));
        for (name, settings) in candidate {
            (self.neighbors.entry(name)).or_insert_with(|| Neighbor::new(*settings));
        }
        let (now, aggregate) = (self.now, self.aggregate);
        for neighbor in self.neighbors.values_mut() {
            if let Some(stop) = &mut neighbor.stop {
                stop.owed = stop.restart_at.is_some();
            }
        }
        self.each(|world, name| {
            let next = candidate[name];
            world.split(name, |neighbor| {
                if neighbor.settings == next {
                    vec![neighbor]
                } else {
                    neighbor.edit(next, kind == Kind::Transaction, aggregate, now)
                }
            })
        })
    }

    /// The change stands.
    pub(super) fn keep(mut self) -> Self {
        self.trial = None;
        self
    }

    /// The change is taken back.
    pub(super) fn undo(mut self, undo: Undo) -> Vec<Self> {
        let trial = self.trial.take().expect("a change to take back");
        let current = std::mem::take(&mut self.neighbors);
        trial
            .before
            .iter()
            .fold(vec![self], |worlds, (name, before)| {
                let mut ends = Vec::new();
                for world in worlds {
                    let current = current.get(name).cloned();
                    let mut undone = world.undone(name, before, current, &trial, undo);
                    if undo == Undo::Failed {
                        undone.extend(trial.untouched[name].iter().cloned());
                    }
                    for neighbor in undone {
                        let mut world = world.clone();
                        world.neighbors.insert(name, neighbor);
                        ends.push(world);
                    }
                }
                ends
            })
    }

    fn undone(
        &self,
        name: &str,
        before: &Neighbor,
        current: Option<Neighbor>,
        trial: &Trial,
        undo: Undo,
    ) -> Vec<Neighbor> {
        let restored = before.settings;
        let Some(mut current) = current else {
            // The change deleted the neighbor.
            let fresh = Neighbor::new(restored);
            let prior = Neighbor {
                session: None,
                ..before.clone()
            };
            return match (undo, trial.kind) {
                (Undo::Reverted, _) => vec![fresh],
                (_, Kind::Reload) => vec![prior],
                // Open: whether a refused transaction gives a neighbor it
                // deleted its runtime state back.
                (_, Kind::Transaction) => vec![prior, fresh],
            };
        };
        if current.settings == restored {
            return vec![current];
        }
        let from = std::mem::replace(&mut current.settings, restored);
        let acted = trial.operator.contains(name);
        let mut offs = vec![current.off];
        if from.down != restored.down {
            if !acted {
                offs = vec![before.off];
            }
            if undo == Undo::Reverted {
                // Open: taking the `admin_down` change back enables or
                // disables the neighbor, or returns the toggle of before,
                // and what an operator did since counts or not.
                offs.push(restored.down);
            }
        }
        let stops = trial.stops.get(name).copied().unwrap_or(0);
        let stop_ends = self.undone_stop(before, &current, from, stops, acted, undo);
        let replaced = trial.kind == Kind::Transaction || from.hold != restored.hold;
        let mut ends = Vec::new();
        for off in offs {
            for stop in &stop_ends {
                let mut end = Neighbor {
                    off,
                    stop: *stop,
                    ..current.clone()
                };
                if replaced || end.held().is_some() {
                    end.session = None;
                }
                if off {
                    end = end.without_countdown();
                }
                ends.extend(end.recount(from, self.aggregate, self.now));
            }
        }
        ends
    }

    /// What becomes of the stop of `current` when the settings from `before`
    /// return in place of `from`.
    fn undone_stop(
        &self,
        before: &Neighbor,
        current: &Neighbor,
        from: Settings,
        stops: u32,
        acted: bool,
        undo: Undo,
    ) -> Vec<Option<Stop>> {
        let restored = before.settings;
        let Some(stop) = current.stop else {
            return vec![None];
        };
        let restart_at = if !stop.owed {
            None
        } else if stops == 0 && undo != Undo::Reverted {
            // The same incident as before the change.
            before.stop.and_then(|stop| stop.restart_at)
        } else if stop.restart_at.is_some() && from.restart == restored.restart {
            stop.restart_at
        } else {
            due(restored.restart, self.now)
        };
        let stays = Some(Stop { restart_at, ..stop });
        let released = stops == 1 && !acted && before.stop.is_none();
        let fits = restored.limit.is_none_or(|limit| stop.count <= limit);
        match restored.action {
            _ if !released => vec![stays],
            _ if fits => vec![None],
            Action::Shutdown => vec![stays],
            Action::Warning => vec![None],
            // Open: whether a count above a limit that only blocks fits.
            Action::Block => vec![None, stays],
        }
    }

    /// `self` as far as the daemon agrees with it.
    pub(super) fn seen(&self, views: &BTreeMap<&'static str, View>) -> Option<Self> {
        if !self.neighbors.keys().eq(views.keys()) {
            return None;
        }
        let mut world = self.clone();
        for (name, neighbor) in &mut world.neighbors {
            *neighbor = neighbor.seen(&views[name], self.now)?;
        }
        Some(world)
    }
}
