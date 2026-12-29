//! What each neighbor should do, from `docs/reference/reload-matrix.md`,
//! `operations.md`, `configuration.md` and `api.md`. Nothing here calls the
//! daemon's code. Where the documents allow more than one result, or an
//! event can land on either side of a change, a step returns every result
//! they allow, and the walk keeps those the daemon still agrees with.
use std::collections::BTreeMap;

/// Seconds since the walk began.
pub(super) type Seconds = u64;

/// The neighbor that a dynamic range accepts. Its settings are those of the
/// peer group.
pub(super) const DYNAMIC: &str = "member";
/// The interface-only neighbor.
pub(super) const PORT: &str = "port";

const CRASH_WINDOW: Seconds = 600;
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

    fn differs_in_policy_only(self, other: Self) -> bool {
        let narrow = other.narrow;
        Self { narrow, ..self } == other
    }

    fn limits(self) -> (Option<u32>, Action) {
        (self.limit, self.action)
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

/// A neighbor accepted from a dynamic range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Member {
    /// The daemon lists it while it is connected, disabled or latched.
    listed: bool,
    /// It left with a drain, which waits for its next connection.
    saved: bool,
    /// The settings of its peer group, for its next connection.
    group: Settings,
}

/// The address of an interface-only neighbor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Address {
    Bound,
    Lost,
    /// Found again while a transaction was not published.
    Found,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a separate fact that the documents name"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Neighbor {
    member: Option<Member>,
    port: Option<Address>,
    /// What a transaction gives an interface-only neighbor once published.
    staged: Option<Settings>,
    /// An operator had disabled it when it lost its address.
    disabled: bool,
    pub(super) settings: Settings,
    /// Disabled by the operator or by `admin_down`.
    off: bool,
    /// `rbgp gshut`, for this session or the next one.
    drained: bool,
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
    pub(super) drained: bool,
    /// `None` if it does not report its limit.
    #[expect(
        clippy::option_option,
        reason = "no limit and no report of the limit differ"
    )]
    pub(super) limit: Option<Option<u32>>,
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
    fn new(name: &str, settings: Settings) -> Self {
        let group = Member {
            listed: false,
            saved: false,
            group: settings,
        };
        Self {
            member: (name == DYNAMIC).then_some(group),
            port: (name == PORT).then_some(Address::Bound),
            staged: None,
            disabled: false,
            settings,
            off: settings.down,
            drained: false,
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
            // The report counts every route of the UPDATE.
            Some(limit) if offered > limit => vec![self.limit_stop(offered, now)],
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
        if replace || prev.hold != next.hold && self.port.is_none() {
            self.session = None;
            if self.port.is_none() {
                self = self.without_countdown();
            }
        }
        if let Some(stop) = &mut self.stop
            && stop.restart_at.is_some()
            && prev.restart != next.restart
        {
            stop.restart_at = due(next.restart, now);
        }
        let mut ends = Vec::new();
        if prev.down != next.down {
            // Without an address, `admin_down` hides an operator's disable
            // but does not end it.
            self.off = next.down || !self.bound() && self.disabled;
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

    /// It takes an operator's command by its address.
    fn known(&self) -> bool {
        self.bound() && self.member.is_none_or(|member| member.listed)
    }

    fn bound(&self) -> bool {
        self.port.is_none_or(|address| address == Address::Bound)
    }

    /// An interface-only neighbor takes `next`: any edit but a policy edit
    /// binds it again.
    fn edit_port(mut self, next: Settings, kind: Kind, aggregate: bool, now: Seconds) -> Vec<Self> {
        if self.settings == next {
            return vec![self];
        }
        if self.settings.differs_in_policy_only(next) {
            return self.edit(next, false, aggregate, now);
        }
        if kind == Kind::Reload {
            let bound = self.bound();
            return self.edit(next, bound, aggregate, now);
        }
        self.staged = Some(next);
        vec![self]
    }

    /// It has an address again, and a countdown that ended meanwhile starts it.
    fn binds(mut self, now: Seconds) -> Self {
        self.port = Some(Address::Bound);
        let due = self.stop.and_then(|stop| stop.restart_at);
        if due.is_some_and(|(_, latest)| latest <= now) {
            self.stop = None;
        }
        self
    }

    /// The transaction is published, or a change has ended.
    fn settled(mut self, aggregate: bool, now: Seconds) -> Vec<Self> {
        let bound = self.bound();
        let ends = match self.staged.take() {
            Some(next) => self.edit(next, bound, aggregate, now),
            None => vec![self],
        };
        let binds = |end: Self| match end.port {
            Some(Address::Found) => end.binds(now),
            _ => end,
        };
        ends.into_iter().map(binds).collect()
    }

    /// The member's peer group changes to `next`.
    fn edit_group(
        mut self,
        member: Member,
        next: Settings,
        kind: Kind,
        aggregate: bool,
        now: Seconds,
    ) -> Vec<Self> {
        let (prev, runs) = (member.group, self.settings);
        self.member = Some(Member {
            group: next,
            ..member
        });
        if !member.listed {
            self.settings = next;
            return vec![self];
        }
        if prev == next {
            return vec![self];
        }
        if self.session.is_none() {
            let hold = runs.hold;
            if kind == Kind::Reload {
                // A new hold time needs a new session, and what changes with
                // it waits as well, all but the restart time. The policy
                // waits no longer once the settings match again.
                if prev.hold != next.hold {
                    if (hold, runs.limits()) == (next.hold, next.limits()) {
                        self.settings.narrow = next.narrow;
                    }
                    return self.retimed(next, now);
                }
                let mut settings = Settings { hold, ..next };
                if hold != next.hold {
                    // The import policy still waits, and so do limits that
                    // came with it.
                    let paired = runs.narrow != next.narrow
                        && (prev.narrow != next.narrow || prev.limits() != runs.limits());
                    settings.narrow = runs.narrow;
                    if paired {
                        (settings.limit, settings.action) = runs.limits();
                    }
                }
                return Self { settings, ..self }.retimed_from(runs, now);
            }
            // Open: which settings a held member reports before the
            // publication, and whether its timer has moved.
            let mut waits = vec![self.clone()];
            waits.extend(self.clone().retimed(next, now));
            let narrow = runs.narrow;
            let hot = Settings { hold, ..next };
            for settings in [next, hot, Settings { narrow, ..hot }] {
                let taken = Self {
                    settings,
                    ..self.clone()
                };
                waits.extend(taken.retimed_from(runs, now));
            }
            return waits;
        }
        let policy = Settings {
            narrow: next.narrow,
            ..runs
        };
        if kind == Kind::Transaction {
            let takes = prev.differs_in_policy_only(next) && policy == next;
            let mut ends = vec![self.clone()];
            if takes {
                ends = self.edit(next, false, aggregate, now);
            }
            return ends;
        }
        if prev.hold == next.hold && runs.hold == next.hold {
            return self.edit(next, false, aggregate, now);
        }
        // The session keeps its settings until it reconnects, all but the
        // restart timer.
        let timed = Settings {
            restart: next.restart,
            ..runs
        };
        let policy = Settings {
            restart: next.restart,
            ..policy
        };
        if policy == next {
            return self.edit(next, false, aggregate, now);
        }
        let mut ends = Vec::new();
        if prev.hold == next.hold {
            // Open: whether an edit without a reset reaches a session that
            // still waits for an earlier one.
            let limits = Settings {
                hold: runs.hold,
                narrow: runs.narrow,
                ..next
            };
            ends.extend(self.clone().edit(limits, false, aggregate, now));
        }
        ends.extend(self.edit(timed, false, aggregate, now));
        ends
    }

    /// A held member takes another restart time from `next`.
    fn retimed(self, next: Settings, now: Seconds) -> Vec<Self> {
        let from = self.settings;
        let settings = Settings {
            restart: next.restart,
            ..from
        };
        Self { settings, ..self }.retimed_from(from, now)
    }

    fn retimed_from(mut self, from: Settings, now: Seconds) -> Vec<Self> {
        if let Some(stop) = &mut self.stop
            && stop.restart_at.is_some()
            && from.restart != self.settings.restart
        {
            stop.restart_at = due(self.settings.restart, now);
        }
        vec![self]
    }

    /// A transaction that changed the group's session settings is published.
    fn reset(mut self, reset: bool, now: Seconds) -> Vec<Self> {
        let Some(member) = self.member.filter(|member| member.listed && reset) else {
            return vec![self];
        };
        if self.session.is_some() {
            self.session = None;
            return vec![self.released()];
        }
        let from = self.settings;
        let mut ends = self.clone().retimed(member.group, now);
        self.settings = member.group;
        ends.extend(self.retimed_from(from, now));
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
            // Without an address it waits for one, and an edit still counts.
            && self.bound()
        {
            if now < latest {
                ends.push(self.clone());
            }
            self.stop = None;
            self = self.released();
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
        self.released()
    }

    /// A member with no session and nothing that holds it is removed.
    fn released(mut self) -> Self {
        if self.session.is_none()
            && self.held().is_none()
            && let Some(member) = &mut self.member
        {
            if member.listed {
                (member.listed, member.saved) = (false, self.drained);
            }
            self.settings = member.group;
        }
        self
    }

    fn enable(mut self) -> Self {
        self.off = false;
        self.stop = None;
        self.crash_latched = false;
        self.crashes.clear();
        self.released()
    }

    fn disable(mut self) -> Self {
        self.off = true;
        self.session = None;
        if let Some(stop) = &mut self.stop {
            stop.owed = false;
        }
        self.without_countdown()
    }

    fn take(mut self, event: Event, now: Seconds) -> Vec<Self> {
        match event {
            Event::Enable | Event::Disable if self.member.is_some_and(|m| !m.listed) => vec![self],
            Event::Enable | Event::Disable | Event::Connect(_) if !self.bound() => vec![self],
            Event::Lose => {
                if self.bound() {
                    self.disabled = self.off && !self.settings.down;
                }
                self.session = None;
                self.port = Some(Address::Lost);
                vec![self]
            }
            Event::Find => vec![self.binds(now)],
            Event::Enable => vec![self.enable()],
            Event::Disable => vec![self.disable()],
            Event::Connect(routes) if self.session.is_none() && self.held().is_none() => {
                if let Some(member) = &mut self.member {
                    (member.listed, member.saved) = (true, false);
                }
                self.announce(routes, now)
            }
            Event::Announce(routes) if self.session.is_some() => self.announce(routes, now),
            Event::Close => {
                self.session = None;
                vec![self.released()]
            }
            Event::Crash if self.session.is_some() => vec![self.crash(now)],
            Event::Drain { on, all } if all || self.known() => {
                self.drained = on;
                vec![self]
            }
            _ => vec![self],
        }
    }

    /// `self` with the restart time the daemon reports, if they agree.
    fn seen(&self, view: &View, now: Seconds) -> Option<Self> {
        // Without an address it reports what a transaction will give it.
        let mut shown = self.clone();
        if let Some(next) = self.staged.filter(|_| !self.bound()) {
            if next.down != shown.settings.down {
                shown.off = next.down || self.disabled;
            }
            shown.settings = next;
        }
        let settings = shown.settings;
        let mut seen = self.clone();
        // A crash latch hides the countdown it blocks.
        let armed = (self.stop.and_then(|stop| stop.restart_at)).filter(|_| !self.crash_latched);
        // A stopped neighbor reports its stop, not an action set since.
        let action = match (self.stop, settings.action) {
            (None, Action::Block) => "block",
            (None, Action::Warning) => "warning",
            (None, Action::Shutdown) if settings.restart.is_some() => "restart",
            (Some(_), _) if armed.is_some() => "restart",
            _ => "shutdown",
        };
        let timer = match (armed, view.restart_in.map(|seconds| now + seconds)) {
            (Some((_, latest)), Some(due)) if !self.bound() && latest <= now => due == now,
            (Some((earliest, latest)), Some(due)) => {
                seen.stop.as_mut().unwrap().restart_at = Some((due, due));
                (earliest..=latest).contains(&due)
            }
            (armed, due) => armed.is_none() && due.is_none(),
        };
        let held = view.held == shown.held();
        let agrees = timer
            && held
            && view.drained == self.drained
            && view.action == action
            && view.limit.is_none_or(|limit| limit == settings.limit)
            && (view.restart, view.hold) == (settings.restart, settings.hold)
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
    /// Neighbors an operator enabled or disabled since, and whether the last
    /// of these commands was a disable.
    operator: BTreeMap<&'static str, bool>,
    published: bool,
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
    /// The interface goes down.
    Lose,
    /// It is up again, with an address on the link.
    Find,
    /// Start or end a graceful-shutdown drain of this neighbor or of all.
    Drain {
        on: bool,
        all: bool,
    },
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
            (configured.iter()).map(|(name, settings)| (*name, Neighbor::new(name, *settings)));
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
        // A range accepts no connection while a transaction is not published.
        if name == DYNAMIC
            && matches!(event, Event::Connect(_))
            && self.trial.as_ref().is_some_and(|trial| !trial.published)
        {
            return vec![self];
        }
        if let Event::Drain { on, all: true } = event {
            // One that a change deleted can still come back.
            let deleted = self.trial.iter_mut().flat_map(|trial| {
                let untouched = trial.untouched.values_mut().flatten();
                trial.before.values_mut().chain(untouched)
            });
            for neighbor in self.neighbors.values_mut().chain(deleted) {
                neighbor.drained = on;
            }
            // Nothing waits for a member that left without a drain, unless it
            // still owed a refresh.
            let mut without = self.clone();
            let member = without.neighbors.get_mut(DYNAMIC);
            if let Some(gone) = member.filter(|n| n.member.is_some_and(|m| !m.listed && !m.saved)) {
                gone.drained = false;
                return vec![self, without];
            }
            return vec![self];
        }
        if let Some(trial) = &mut self.trial {
            // The daemon refuses both for a neighbor without an address, and
            // for a member it does not list.
            let known = self.neighbors.get(name).is_some_and(Neighbor::known);
            if known && matches!(event, Event::Enable | Event::Disable) {
                trial.operator.insert(name, event == Event::Disable);
            }
            if let Some(untouched) = trial.untouched.get_mut(name) {
                let before = std::mem::take(untouched);
                untouched.extend(before.into_iter().flat_map(|n| n.take(event, now)));
            }
        }

        let defers = event == Event::Find && self.trial.as_ref().is_some_and(|t| !t.published);
        self.split(name, |neighbor| {
            let mut ends = neighbor.clone().take(event, now);
            if defers {
                let mut waits = neighbor.clone();
                waits.port = Some(Address::Found);
                ends.push(waits);
            }
            ends
        })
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
            operator: BTreeMap::new(),
            published: false,
            stops: BTreeMap::new(),
        });
        self.neighbors
            .retain(|name, _| candidate.contains_key(name));
        for (name, settings) in candidate {
            (self.neighbors.entry(name)).or_insert_with(|| Neighbor::new(name, *settings));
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
                if let Some(member) = neighbor.member {
                    neighbor.edit_group(member, next, kind, aggregate, now)
                } else if neighbor.port.is_some() {
                    neighbor.edit_port(next, kind, aggregate, now)
                } else if neighbor.settings == next {
                    vec![neighbor]
                } else {
                    neighbor.edit(next, kind == Kind::Transaction, aggregate, now)
                }
            })
        })
    }

    /// The file is replaced. Only now does a transaction reset the members
    /// whose session settings it changed, and edit interface-only neighbors.
    pub(super) fn publish(mut self) -> Vec<Self> {
        let trial = self.trial.as_mut().expect("a change to publish");
        trial.published = true;
        let before = trial.before[DYNAMIC].member.expect("a member").group;
        let now = self.now;
        let worlds = self.split(DYNAMIC, |neighbor| {
            let group = neighbor.member.expect("a member").group;
            neighbor.reset(!before.differs_in_policy_only(group), now)
        });
        worlds.into_iter().flat_map(Self::settled).collect()
    }

    fn settled(self) -> Vec<Self> {
        let (aggregate, now) = (self.aggregate, self.now);
        self.split(PORT, |neighbor| neighbor.settled(aggregate, now))
    }

    /// The change stands.
    pub(super) fn keep(mut self) -> Vec<Self> {
        self.trial = None;
        self.settled()
    }

    /// The change is taken back.
    pub(super) fn undo(mut self, undo: Undo) -> Vec<Self> {
        let trial = self.trial.take().expect("a change to take back");
        let current = std::mem::take(&mut self.neighbors);
        let undone = trial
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
            });
        undone.into_iter().flat_map(Self::settled).collect()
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
        if let Some(member) = before.member {
            let current = current.expect("the walk keeps the range");
            return self.undone_member(name, before, member, current, trial, undo);
        }
        let Some(mut current) = current else {
            // The change deleted the neighbor. It comes back with its runtime
            // state, and its countdown went on.
            let prior = Neighbor {
                session: None,
                ..before.clone()
            };
            return prior.passed(self.now);
        };
        current.staged = None;
        if current.settings == restored {
            return vec![current];
        }
        let from = std::mem::replace(&mut current.settings, restored);
        let operator = trial.operator.get(name).copied();
        let acted = operator.is_some();
        let mut off = current.off;
        if from.down != restored.down {
            off = operator.unwrap_or(before.off);
            if undo == Undo::Reverted {
                // An operator's disable stays, but not an enable over
                // `admin_down`.
                off |= restored.down;
            }
        }
        if !restored.down {
            current.disabled = off;
        }
        let stops = trial.stops.get(name).copied().unwrap_or(0);
        let stop_ends = self.undone_stop(before, restored, &current, from, stops, acted, undo);
        let replaced = if current.port.is_some() {
            !from.differs_in_policy_only(restored)
        } else {
            trial.kind == Kind::Transaction || from.hold != restored.hold
        };
        let mut ends = Vec::new();
        for stop in stop_ends {
            let mut end = Neighbor {
                off,
                stop,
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
        ends
    }

    /// The peer group of a member gets its settings back.
    fn undone_member(
        &self,
        name: &str,
        before: &Neighbor,
        member: Member,
        mut current: Neighbor,
        trial: &Trial,
        undo: Undo,
    ) -> Vec<Neighbor> {
        let restored = member.group;
        let now_member = current.member.as_mut().expect("a member");
        let tried = std::mem::replace(&mut now_member.group, restored);
        if !now_member.listed {
            current.settings = restored;
            return vec![current];
        }
        if tried == restored {
            return vec![current];
        }
        let mut choices = vec![restored];
        if member.listed && before.settings != restored {
            // It ran older settings than its group had.
            choices.push(before.settings);
        }
        let from = current.settings;
        let mut ends = Vec::new();
        if current.session.is_some() {
            let policy_only = tried.differs_in_policy_only(restored);
            let resets = trial.kind == Kind::Transaction && !policy_only;
            if resets && (undo == Undo::Reverted || from != before.settings) {
                // A refused transaction keeps the session it found. The
                // documents leave open what happens to one accepted since.
                let gone = Neighbor {
                    session: None,
                    ..current.clone()
                };
                ends.push(gone.released());
            }
            if !(resets && undo == Undo::Reverted) {
                for settings in choices {
                    let end = Neighbor {
                        settings,
                        ..current.clone()
                    };
                    ends.extend(end.recount(from, self.aggregate, self.now));
                }
            }
            return ends;
        }
        let acted = trial.operator.contains_key(name);
        let stops = trial.stops.get(name).copied().unwrap_or(0);
        let stop_ends = choices.iter().flat_map(|settings| {
            let restored = Settings {
                restart: restored.restart,
                ..*settings
            };
            self.undone_stop(before, restored, &current, from, stops, acted, undo)
        });
        for stop in stop_ends {
            for settings in choices.iter().copied().chain([from]) {
                let end = Neighbor {
                    stop,
                    settings: Settings {
                        restart: restored.restart,
                        ..settings
                    },
                    ..current.clone()
                };
                ends.push(end.released());
            }
        }
        ends
    }

    /// What becomes of the stop of `current` when the settings from `before`
    /// return in place of `from`.
    #[expect(
        clippy::too_many_arguments,
        reason = "each one is a fact that the documents name"
    )]
    fn undone_stop(
        &self,
        before: &Neighbor,
        restored: Settings,
        current: &Neighbor,
        from: Settings,
        stops: u32,
        acted: bool,
        undo: Undo,
    ) -> Vec<Option<Stop>> {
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
        if restored.down && undo != Undo::Failed {
            // No automatic restart for a neighbor that is `admin_down` again,
            // even if an operator had enabled it. Only the countdown of a
            // session from before the change goes on.
            let held = Some(Stop {
                restart_at: None,
                ..stop
            });
            return match stops {
                0 if undo == Undo::Refused || stop.restart_at.is_some() => vec![stays],
                0 => vec![held],
                _ if before.session.is_some() => vec![held, stays],
                _ => vec![held],
            };
        }
        let released = stops == 1 && !acted && before.stop.is_none();
        let fits = restored.limit.is_none_or(|limit| stop.count <= limit);
        match restored.action {
            _ if !released => vec![stays],
            _ if fits => vec![None],
            Action::Shutdown => vec![stays],
            // Every count fits a limit that stops no session.
            Action::Warning | Action::Block => vec![None],
        }
    }

    /// `self` as far as the daemon agrees with it.
    pub(super) fn seen(&self, views: &BTreeMap<&'static str, View>) -> Option<Self> {
        let mut world = self.clone();
        let listed = (world.neighbors.iter_mut())
            .filter(|(_, neighbor)| neighbor.member.is_none_or(|member| member.listed));
        let mut count = 0;
        for (name, neighbor) in listed {
            *neighbor = neighbor.seen(views.get(name)?, self.now)?;
            count += 1;
        }
        (count == views.len()).then_some(world)
    }
}
