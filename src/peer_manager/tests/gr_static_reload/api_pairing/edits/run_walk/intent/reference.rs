//! What becomes of an address and of what an operator set there, from
//! `docs/reference/operations.md`, `reload-matrix.md`, `configuration.md` and
//! `api.md`. Nothing here calls the daemon's code. Where the documents allow
//! more than one result, a step returns all of them.
use super::super::reference::{Held, Seconds};

/// The timed restart of the static neighbor and of members of the wide range.
pub(super) const RESTART: Seconds = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Range {
    Wide,
    /// Inside the wide one, with another peer group.
    Narrow,
}

/// The settings of the static neighbor that a change can move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Fixed {
    pub(super) down: bool,
    pub(super) hold: bool,
}

/// What the configuration has at the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Shape {
    pub(super) fixed: Option<Fixed>,
    pub(super) wide: bool,
    pub(super) narrow: bool,
}

impl Shape {
    pub(super) fn has(self, range: Range) -> bool {
        match range {
            Range::Wide => self.wide,
            Range::Narrow => self.narrow,
        }
    }

    /// The range that accepts a new member.
    fn accepts(self) -> Option<Range> {
        let ranges = [Range::Narrow, Range::Wide];
        ranges.into_iter().find(|range| self.has(*range))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    Enable,
    Disable,
    /// `rbgp gshut` for this neighbor, or for all.
    Drain(bool),
    DrainAll(bool),
    Connect,
    /// Connect and exceed the prefix limit.
    Exceed,
    Close,
    /// An administrative reset ends the connection, not the admin override.
    Reset,
    /// The third crash of its session within ten minutes.
    Crash,
}

/// An absent listing is evidence of premature release, even if the abort
/// could later recreate an identical neighbor.
#[test]
fn an_undoable_range_removal_cannot_hide_a_held_member() {
    let start = super::START;
    let removed = Shape {
        wide: false,
        ..start
    };
    let mut world = World::new(start, 0);
    world.take(Event::Exceed);
    for staged in world.begin(removed, true) {
        assert!(!staged.agrees(None));
        for pending in staged.publish() {
            assert!(!pending.agrees(None));
            assert!(pending.keep().iter().all(|end| end.agrees(None)));
        }
    }
}

/// A listed neighbor.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a separate fact that the documents name"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Peer {
    /// The range that accepted it; `None` for the static neighbor.
    range: Option<Range>,
    down: bool,
    off: bool,
    /// Stopped by its prefix limit, and when that ends by itself.
    #[expect(
        clippy::option_option,
        reason = "no stop and a stop without a countdown differ"
    )]
    stop: Option<Option<Seconds>>,
    crashed: bool,
    drained: bool,
    pub(super) up: bool,
}

/// What waits for the next member after one left with a drain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Saved {
    range: Range,
    drained: bool,
    /// A change that can still be undone ends it.
    ending: bool,
}

/// What the daemon reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct View {
    pub(super) member: bool,
    pub(super) held: Option<Held>,
    pub(super) drained: bool,
    pub(super) up: bool,
    pub(super) restart_in: Option<Seconds>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct World {
    now: Seconds,
    shape: Shape,
    peer: Option<Peer>,
    saved: Option<Saved>,
    /// Until a change is final: how things would be without it, but with what
    /// the operator did since. And whether its file is written.
    undone: Option<(Box<World>, bool)>,
}

impl Peer {
    fn fixed(settings: Fixed) -> Self {
        Self {
            range: None,
            down: settings.down,
            off: settings.down,
            stop: None,
            crashed: false,
            drained: false,
            up: false,
        }
    }

    fn held(&self) -> Option<Held> {
        match self {
            Self { crashed: true, .. } => Some(Held::Crash),
            Self { stop: Some(_), .. } => Some(Held::Limit),
            Self { off: false, .. } => None,
            Self { down: true, .. } => Some(Held::Config),
            _ => Some(Held::Operator),
        }
    }

    fn disabled(mut self) -> Self {
        self.off = true;
        self.up = false;
        self.stop = self.stop.map(|_| None);
        self
    }
}

impl World {
    /// A static member's new session cancels the countdown, not the latch.
    pub(super) fn replace_session(&mut self) {
        let peer = self.peer.as_mut().expect("a static member");
        peer.up = false;
        peer.stop = peer.stop.map(|_| None);
    }

    /// A daemon that has just started with `shape`.
    pub(super) fn new(shape: Shape, now: Seconds) -> Self {
        Self {
            now,
            shape,
            peer: shape.fixed.map(Peer::fixed),
            saved: None,
            undone: None,
        }
    }

    fn admitted(&self) -> bool {
        let range = self.peer.and_then(|peer| peer.range);
        range.is_none_or(|range| self.shape.has(range))
    }

    /// The member's session has ended and nothing holds the member.
    fn leave(&mut self) {
        let member = self.peer.take().expect("a member leaves");
        if member.drained {
            self.saved = member.range.map(|range| Saved {
                range,
                drained: true,
                ending: false,
            });
        }
    }

    /// A member that nothing holds goes with its session. A held one goes with
    /// its range only once the change is final.
    fn released(mut self) -> Vec<Self> {
        let admitted = self.admitted();
        let Some(peer) = &mut self.peer else {
            return vec![self];
        };
        // A countdown cannot end another hold, and waits for the range.
        if admitted && peer.stop.flatten().is_some_and(|due| due <= self.now) {
            peer.stop = None;
        }
        if peer.range.is_some() && !peer.up {
            if peer.held().is_none() {
                self.leave();
            } else if !admitted && self.undone.is_none() {
                self.peer = None;
            }
        }
        vec![self]
    }

    fn connect(&mut self, exceed: bool) {
        if self.peer.is_none() {
            let range = self.shape.accepts();
            if range.is_none() || self.undone.as_ref().is_some_and(|(_, saved)| !saved) {
                return;
            }
            let ours = self.saved.filter(|s| !s.ending && Some(s.range) == range);
            self.peer = Some(Peer {
                range,
                drained: ours.is_some_and(|saved| saved.drained),
                ..Peer::fixed(Fixed {
                    down: false,
                    hold: false,
                })
            });
            // The next member has it or, from another range, has not.
            match &mut self.saved {
                Some(saved) if ours.is_none() && self.undone.is_some() => saved.ending = true,
                saved => *saved = None,
            }
        }
        let now = self.now;
        let Some(peer) = self.peer.as_mut().filter(|peer| peer.held().is_none()) else {
            return;
        };
        peer.up = !exceed;
        if exceed {
            peer.stop = Some((peer.range != Some(Range::Narrow)).then_some(now + RESTART));
        }
    }

    fn take(&mut self, event: Event) {
        match event {
            Event::Connect => self.connect(false),
            Event::Exceed => self.connect(true),
            Event::DrainAll(drained) => {
                if let Some(peer) = &mut self.peer {
                    peer.drained = drained;
                }
                if let Some(saved) = &mut self.saved {
                    saved.drained = drained;
                }
            }
            _ => {
                let admitted = self.admitted();
                let Some(peer) = &mut self.peer else {
                    return;
                };
                match event {
                    // Refused for a member that no range admits.
                    Event::Enable if !admitted => {}
                    Event::Enable => {
                        (peer.off, peer.stop, peer.crashed) = (false, None, false);
                    }
                    Event::Disable => *peer = peer.disabled(),
                    Event::Drain(drained) => peer.drained = drained,
                    Event::Crash => (peer.crashed, peer.up) = (true, false),
                    _ => peer.up = false,
                }
            }
        }
    }

    /// What `event`, taken by the neighbor now listed, does to things without
    /// the change.
    fn also(&self, event: Event, base: &World) -> Vec<World> {
        let mut base = base.clone();
        let range = |world: &World| world.peer.map(|peer| peer.range);
        let same = range(self) == range(&base)
            && (self.peer.is_some() || self.shape.accepts() == base.shape.accepts());
        let refused = match event {
            Event::Connect | Event::Exceed => {
                let mut next = self.clone();
                next.take(event);
                next == *self
            }
            Event::Enable => !self.admitted(),
            _ => false,
        };
        if matches!(event, Event::DrainAll(_)) || same && !refused {
            base.take(event);
        } else if !refused && let Some(Some(_)) = range(self) {
            // What an operator sets on a member is about the neighbor there.
            match event {
                Event::Drain(drained) => {
                    if let Some(saved) = &mut base.saved {
                        saved.drained = drained;
                    }
                    base.take(event);
                }
                Event::Enable | Event::Disable => base.take(event),
                _ => {}
            }
        }
        base.released()
    }

    pub(super) fn event(self, event: Event) -> Vec<Self> {
        let bases = self.undone.as_ref().map(|(base, _)| self.also(event, base));
        let mut next = self;
        next.take(event);
        let ends = next.released();
        let Some(bases) = bases else {
            return ends;
        };
        let with = |end: World, base: World| {
            let undone = end
                .undone
                .as_ref()
                .map(|(_, saved)| (Box::new(base), *saved));
            World { undone, ..end }
        };
        (ends.into_iter())
            .flat_map(|end| {
                bases
                    .iter()
                    .map(move |base| with(end.clone(), base.clone()))
            })
            .collect()
    }

    pub(super) fn pass(mut self, seconds: Seconds) -> Vec<Self> {
        self.now += seconds;
        let bases = self.undone.take();
        let Some((base, saved)) = bases else {
            return self.released();
        };
        let mut ends = Vec::new();
        for base in base.pass(seconds) {
            let undone = Some((Box::new(base), saved));
            ends.extend(
                Self {
                    undone,
                    ..self.clone()
                }
                .released(),
            );
        }
        ends
    }

    /// Whether the documents refuse a change to `next`: a static neighbor does
    /// not replace a member that an operator disabled, nor any by API.
    pub(super) fn refuses(&self, next: Shape, api: bool) -> bool {
        next.fixed.is_some() && (self.peer).is_some_and(|p| p.range.is_some() && (api || p.off))
    }

    /// Put `next` in force; it can still be undone.
    pub(super) fn begin(mut self, next: Shape, replaces: bool) -> Vec<Self> {
        self.undone = Some((Box::new(self.clone()), false));
        let prev = std::mem::replace(&mut self.shape, next);
        let mut ends = vec![self];
        match (prev.fixed, next.fixed) {
            (None, Some(settings)) => {
                let mut added = Peer::fixed(settings);
                added.drained = ends[0].peer.is_some_and(|member| member.drained);
                ends[0].peer = Some(added);
                // The member and what was set on it are gone for good.
                ends[0].undone.as_mut().unwrap().0.peer = None;
            }
            (Some(_), None) => {
                ends[0].peer = None;
                if let Some(saved) = &mut ends[0].saved {
                    saved.ending = true;
                }
            }
            (Some(from), Some(to)) if from != to => {
                let mut peer = ends[0].peer.expect("a static neighbor");
                if from.down != to.down {
                    (peer.down, peer.off) = (to.down, to.down);
                }
                if to.down && !from.down {
                    peer = peer.disabled();
                }
                peer.up &= !replaces && from.hold == to.hold;
                ends[0].peer = Some(peer);
                ends = ends.remove(0).retimed(None);
            }
            _ => {}
        }
        ends.into_iter().flat_map(Self::released).collect()
    }

    /// `run_walk` says what a changed neighbor's countdown does.
    fn retimed(self, before: Option<Seconds>) -> Vec<Self> {
        let Some(Peer { stop: Some(_), .. }) = self.peer else {
            return vec![self];
        };
        let again = Some(self.now + RESTART);
        ([
            self.peer.and_then(|p| p.stop).flatten(),
            None,
            again,
            before,
        ]
        .into_iter())
        .map(|due| {
            let mut end = self.clone();
            end.peer.as_mut().unwrap().stop = Some(due);
            end
        })
        .collect()
    }

    pub(super) fn publish(mut self) -> Vec<Self> {
        self.undone.as_mut().expect("a change").1 = true;
        self.released()
    }

    /// The change stands.
    pub(super) fn keep(mut self) -> Vec<Self> {
        self.undone = None;
        self.saved = self.saved.filter(|saved| !saved.ending);
        self.released()
    }

    /// The change is taken back: as before, with what the operator did since.
    pub(super) fn undo(self, reverted: bool) -> Vec<Self> {
        let (base, _) = self.undone.clone().expect("a change to undo");
        let mut end = World {
            now: self.now,
            ..*base
        };
        let changed = self.shape.fixed != end.shape.fixed;
        // A member that left since has the later word.
        if let Some(saved) = self.saved.filter(|saved| !saved.ending) {
            end.saved = Some(saved);
        }
        let mut ends = Vec::new();
        match (end.peer, self.peer) {
            (Some(before), Some(mut peer)) if before.range == peer.range => {
                if before.down != peer.down {
                    (peer.down, peer.off) = (before.down, before.off || reverted && before.down);
                }
                if peer.off {
                    peer = peer.disabled();
                }
                end.peer = Some(peer);
                let mut closed = end.clone();
                closed.peer.as_mut().unwrap().up = false;
                ends = if changed {
                    end.retimed(before.stop.flatten())
                } else {
                    vec![end]
                };
                if changed {
                    ends.extend(closed.retimed(before.stop.flatten()));
                } else if self.shape != closed.shape {
                    ends.push(closed);
                }
            }
            (Some(mut before), peer) => {
                before.up = false;
                if before.range.is_none()
                    && let Some(member) = peer
                {
                    before.drained |= member.drained;
                }
                end.peer = Some(before);
                ends.push(end);
            }
            // A member accepted since. Only the static neighbor goes for good.
            (None, Some(member)) if member.range.is_some() => {
                end.peer = Some(member);
                let mut closed = end.clone();
                closed.peer.as_mut().unwrap().up = false;
                ends.extend([end, closed]);
            }
            (None, _) => ends.push(end),
        }
        ends.into_iter().flat_map(Self::released).collect()
    }

    pub(super) fn agrees(&self, view: Option<View>) -> bool {
        let shown = self.peer.map(|peer| View {
            member: peer.range.is_some(),
            held: peer.held(),
            drained: peer.drained,
            up: peer.up,
            // A crash latch hides the countdown it blocks.
            restart_in: (peer.stop.flatten())
                .filter(|_| !peer.crashed)
                .map(|due| due.saturating_sub(self.now)),
        });
        shown == view
    }
}
