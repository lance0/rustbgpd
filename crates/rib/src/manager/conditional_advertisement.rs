//! ADR-0137 conditional-advertisement condition tracker.
//!
//! Each installed definition tracks an `observed` condition (present, absent,
//! or unknown) and an `applied` state (pending, advertise, or suppress).
//! Condition entries are prefix ranges (an exact prefix is the range
//! `len..=len`), indexed in a per-family trie by their base prefix. Each
//! definition keeps the in-range prefixes that are currently present or
//! unknown, so a selection pass's affected prefix costs one trie cover walk
//! plus that prefix's own candidates, and never walks the table or the
//! definition's other prefixes. A changed known observation must stay stable
//! for `settle_time` before it applies; `unknown` (a `condition_policy`
//! evaluation error) cancels the timer and holds the applied state.
//!
//! The tracker also owns the neighbor-keyed attachments the export gate reads:
//! one install carries both, so the gate never sees an attachment whose
//! definition is missing. The gate itself ([`ConditionalGate`]) runs last
//! before the export chain in every unicast export body.

use crate::{PeerEndpoint, PeerId};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_policy::sets::PrefixSetEntry;
use rustbgpd_policy::{
    PinnedFrame, PolicyAction, PolicyChain, PolicyEvaluation, PolicyResult, RouteContext,
};
use rustbgpd_wire::{Afi, Prefix, Safi};
use tokio::time::Instant;
use tracing::info;

use super::RibManager;
use super::helpers::{LOCAL_PEER, prefix_family};
use crate::prefix_map::FamilyPrefixMap;
use crate::route::Route;

/// Condition state in which a definition's controlled routes may be
/// advertised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionalAdvertiseIf {
    /// Advertise while a condition candidate is present.
    Present,
    /// Advertise while no condition candidate is present.
    Absent,
}

impl ConditionalAdvertiseIf {
    /// Configured label: `present` or `absent`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "absent",
        }
    }
}

/// One resolved conditional-advertisement definition (ADR-0137). Equality is
/// content identity: a reinstalled definition with equal content keeps its
/// tracker state.
#[derive(Clone, Debug, PartialEq)]
pub struct ConditionalAdvertisement {
    /// Configured definition name; the metric and log label.
    pub name: Arc<str>,
    /// Predicate selecting the controlled routes (consumed by the export gate).
    pub advertise_policy: PolicyChain,
    /// Condition state in which controlled routes may be advertised.
    pub advertise_if: ConditionalAdvertiseIf,
    /// Unicast prefix ranges (prefix-list `ge`/`le` semantics; neither bound
    /// means the exact prefix) whose candidates decide the condition.
    pub condition_prefixes: Vec<PrefixSetEntry>,
    /// Optional predicate over each condition candidate.
    pub condition_policy: Option<PolicyChain>,
    /// How long a changed known observation must stay stable to apply.
    pub settle_time: Duration,
    /// A retiring peer's copy of an installed definition that the
    /// configuration has since edited, installed under a name of its own
    /// until that peer's session is torn down. It is never evaluated: it
    /// holds the prior applied decision during a policy change, otherwise
    /// stays `pending`. It publishes no metrics and no status.
    pub retiring: bool,
}

impl ConditionalAdvertisement {
    fn dataset_generations(&self) -> impl Iterator<Item = u64> + '_ {
        self.condition_policy
            .iter()
            .flat_map(|policy| policy.compiled().referenced_datasets())
            .map(|slot| slot.handle.pin().generation)
    }
}

/// Observed condition of one definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConditionObservation {
    Present,
    Absent,
    /// A `condition_policy` evaluation error and no clean match.
    Unknown,
}

impl ConditionObservation {
    const fn label(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Absent => "absent",
            Self::Unknown => "unknown",
        }
    }
}

/// The state the export gate uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AppliedConditionalState {
    /// Not yet settled since install at startup; suppresses.
    Pending,
    Advertise,
    Suppress,
}

impl AppliedConditionalState {
    const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Advertise => "advertise",
            Self::Suppress => "suppress",
        }
    }
}

/// Most present prefixes one condition entry lists in the status view.
pub const CONDITION_STATUS_SAMPLE: usize = 8;

/// One condition entry's current observation, for the status view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionEntryStatus {
    /// The configured entry.
    pub entry: PrefixSetEntry,
    /// `present`, `absent`, or `unknown` (only evaluation errors in range).
    pub state: &'static str,
    /// How many prefixes in the entry's range are currently present.
    pub present_count: usize,
    /// The first eight of them (`CONDITION_STATUS_SAMPLE`), in address order.
    pub present_sample: Vec<Prefix>,
}

/// One installed definition's state, for `ListConditionalAdvertisements`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionalAdvertisementStatus {
    /// Configured definition name.
    pub name: Arc<str>,
    /// Condition state in which controlled routes may be advertised.
    pub advertise_if: ConditionalAdvertiseIf,
    /// Each condition entry with its own current observation.
    pub conditions: Vec<ConditionEntryStatus>,
    /// Tracked observation of the whole condition.
    pub observed: &'static str,
    /// Time since the tracked observation last changed, or since install.
    pub observed_for: Duration,
    /// Applied gate state: `pending`, `advertise`, or `suppress`.
    pub applied: &'static str,
    /// Configured settle interval.
    pub settle_time: Duration,
    /// Time left before an armed settle timer applies the observation.
    pub settle_remaining: Option<Duration>,
    /// RFC 4724 selection deferral holds a condition family.
    pub selection_deferred: bool,
    /// Static neighbors with this definition attached, in address then
    /// interface order: each one's address and, for a link-local neighbor,
    /// its interface.
    pub attached_neighbors: Vec<PeerEndpoint>,
}

/// One complete conditional-advertisement install (ADR-0137): every
/// definition some static neighbor attaches, and each such neighbor's
/// attachment names in configured order. Static neighbors only, so the
/// configured endpoint (address and, for a link-local neighbor, interface)
/// is the attachment key.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConditionalAdvertisementSet {
    /// Resolved definitions referenced by at least one attachment.
    pub definitions: Vec<ConditionalAdvertisement>,
    /// Attached definition names per static neighbor. Keyed by the configured
    /// endpoint, not a [`PeerId`]: configuration compares equal across
    /// reloads, and handles are runtime state.
    pub attachments: BTreeMap<PeerEndpoint, Vec<Arc<str>>>,
}

impl ConditionalAdvertisementSet {
    /// Whether an `advertise_policy` attached to `peer` references any of
    /// `datasets` (the dataset-refresh export dependency).
    #[must_use]
    pub fn advertise_policy_references(&self, peer: &PeerEndpoint, datasets: &[String]) -> bool {
        self.attachments.get(peer).is_some_and(|names| {
            self.definitions.iter().any(|definition| {
                names.contains(&definition.name)
                    && datasets
                        .iter()
                        .any(|name| definition.advertise_policy.references_dataset(name))
            })
        })
    }

    /// Whether any `condition_policy` references one of `datasets`.
    #[must_use]
    pub fn condition_policy_references(&self, datasets: &[String]) -> bool {
        self.definitions.iter().any(|definition| {
            definition
                .condition_policy
                .as_ref()
                .is_some_and(|policy| datasets.iter().any(|name| policy.references_dataset(name)))
        })
    }
}

/// One condition entry's in-range prefixes with a present or unknown
/// verdict. Absent prefixes are not stored.
#[derive(Clone, Debug, Default)]
struct EntryMatches {
    present: BTreeSet<Prefix>,
    unknown: BTreeSet<Prefix>,
}

/// One condition prefix's evaluation error, retained from the observation
/// that produced an `unknown` verdict so explain renders the same
/// attribution without re-evaluating a live policy.
#[derive(Clone, Debug)]
struct ConditionError {
    prefix: Prefix,
    failure: rustbgpd_policy::EvalError,
}

/// A definition's verdicts, kept per condition entry (in
/// `condition_prefixes` order) so the status view reads each entry's count
/// and sample without walking the others. The totals count set members
/// across entries, so the whole observation is O(1).
#[derive(Clone, Debug, Default)]
struct ConditionMatches {
    entries: Vec<EntryMatches>,
    /// Generations at the start of the last full scan. The peer manager can
    /// publish new handle contents before it submits the RIB refresh.
    dataset_generations: Box<[u64]>,
    /// One attribution for the current unknown state, in addition to the
    /// per-entry sets. Bounded to one error per definition.
    first_error: Option<ConditionError>,
    present: usize,
    unknown: usize,
}

impl ConditionMatches {
    fn new(entries: usize) -> Self {
        Self {
            entries: vec![EntryMatches::default(); entries],
            dataset_generations: Box::default(),
            first_error: None,
            present: 0,
            unknown: 0,
        }
    }

    /// Record `prefix`'s verdict (and its evaluation error when `unknown`)
    /// in every entry of `definition` whose range holds it.
    fn record(
        &mut self,
        definition: &ConditionalAdvertisement,
        prefix: Prefix,
        verdict: ConditionObservation,
        error: Option<rustbgpd_policy::EvalError>,
    ) {
        for (entry, matches) in definition.condition_prefixes.iter().zip(&mut self.entries) {
            if !entry.matches(prefix) {
                continue;
            }
            self.present -= usize::from(matches.present.remove(&prefix));
            self.unknown -= usize::from(matches.unknown.remove(&prefix));
            match verdict {
                ConditionObservation::Present => {
                    self.present += usize::from(matches.present.insert(prefix));
                }
                ConditionObservation::Unknown => {
                    self.unknown += usize::from(matches.unknown.insert(prefix));
                }
                ConditionObservation::Absent => {}
            }
        }
        // Keep one attribution per definition. When its prefix resolves, drop
        // it instead of walking the other unknown prefixes for another error;
        // exact attribution across independent prefix changes would need
        // per-prefix storage.
        if self.first_error.as_ref().is_none_or(|current| {
            prefix == current.prefix || (error.is_some() && prefix < current.prefix)
        }) {
            self.first_error = error.map(|failure| ConditionError { prefix, failure });
        }
    }

    /// Any clean match makes the condition present; otherwise any error
    /// makes it unknown.
    fn observation(&self) -> ConditionObservation {
        if self.present > 0 {
            ConditionObservation::Present
        } else if self.unknown > 0 {
            ConditionObservation::Unknown
        } else {
            ConditionObservation::Absent
        }
    }

    /// The lowest present prefix across entries.
    fn first_present(&self) -> Option<&Prefix> {
        self.entries
            .iter()
            .filter_map(|entry| entry.present.first())
            .min()
    }
}

#[derive(Clone, Debug)]
struct DefinitionState {
    definition: Arc<ConditionalAdvertisement>,
    /// Shared with any install capture; copied only when next changed.
    matches: Arc<ConditionMatches>,
    observed: ConditionObservation,
    observed_since: Instant,
    deadline: Option<Instant>,
    applied: AppliedConditionalState,
    /// Installed while the datasets its `condition_policy` reads still held
    /// the prior generation's contents. No observation runs until the
    /// post-publish re-observation clears it; a rollback discards it with
    /// the replaced state.
    held: bool,
    /// Applied against the partial tables of an open validation walk: its end
    /// applies a different observation without a settle interval.
    immediate: bool,
}

/// Tracker state owned by the RIB actor.
#[derive(Default)]
pub(super) struct ConditionalAdvertisementTracker {
    definitions: BTreeMap<Arc<str>, DefinitionState>,
    /// Attached definition names per static neighbor endpoint. Installed
    /// together with `definitions`; the only attachment state the gate reads.
    attachments: BTreeMap<PeerEndpoint, Vec<Arc<str>>>,
    /// Condition entries by base prefix, for the per-change cover walk.
    by_prefix: FamilyPrefixMap<Vec<(Arc<str>, PrefixSetEntry)>>,
    installed: bool,
    /// Selection progress is independent of compensated configuration state.
    selection_arms: HashMap<(Afi, Safi), u64>,
    /// Condition candidates visited, for the no-table-walk proof.
    #[cfg(test)]
    candidate_visits: std::sync::atomic::AtomicUsize,
    /// Present prefixes the status view visited, for its bounded-work proof.
    #[cfg(test)]
    status_prefix_visits: std::sync::atomic::AtomicUsize,
}

impl ConditionalAdvertisementTracker {
    /// Whether any conditional advertisement is defined, attached or not.
    pub(super) fn any_defined(&self) -> bool {
        !self.definitions.is_empty()
    }
}

/// Tracker state captured by an install, for generation compensation. The
/// restore reinstates it instead of evaluating the restored definitions again.
#[derive(Clone, Debug)]
pub struct ConditionalAdvertisementCapture {
    definitions: BTreeMap<Arc<str>, DefinitionState>,
    pub(super) attachments: BTreeMap<PeerEndpoint, Vec<Arc<str>>>,
    installed: bool,
    selection_arms: HashMap<(Afi, Safi), u64>,
}

enum CandidateVerdict {
    Match,
    Miss,
    Error(rustbgpd_policy::EvalError),
}

impl RibManager {
    /// [`Self::install_conditional_advertisements_holding`] with no dataset
    /// swap pending.
    #[cfg(test)]
    pub(super) fn install_conditional_advertisements(
        &mut self,
        definitions: Vec<ConditionalAdvertisement>,
    ) -> (ConditionalAdvertisementCapture, Vec<Arc<str>>) {
        self.install_conditional_advertisements_holding(definitions, &[])
    }

    /// Install a definition set (ADR-0137 Decision 6). The first install,
    /// at startup, leaves new definitions `pending` behind the debounce. A
    /// later install keeps the state of definitions with unchanged content
    /// and evaluates new or changed definitions immediately. Returns the
    /// prior state for compensation and the names whose applied state
    /// changed.
    ///
    /// A new or changed definition whose `condition_policy` reads one of
    /// `swapping` is not evaluated: those datasets still hold the prior
    /// contents, and the same generation publishes the candidate contents
    /// next. Such a definition keeps its prior applied state (a new one
    /// stays `pending`), so no gate flips and no peer resyncs on contents
    /// that belong to neither generation. The re-observation after the
    /// publish evaluates it immediately.
    fn install_conditional_advertisements_holding(
        &mut self,
        definitions: Vec<ConditionalAdvertisement>,
        swapping: &[String],
    ) -> (ConditionalAdvertisementCapture, Vec<Arc<str>>) {
        let now = Instant::now();
        let startup = !self.conditional_advertisements.installed;
        let capture = self.capture_conditional_advertisements();
        let mut prior = std::mem::take(&mut self.conditional_advertisements.definitions);
        let mut next = BTreeMap::new();
        let mut transitions = Vec::new();
        for definition in definitions {
            let name = Arc::clone(&definition.name);
            let previous = prior.remove(&name);
            if let Some(state) = previous
                .as_ref()
                .filter(|state| *state.definition == definition)
            {
                next.insert(name, state.clone());
                continue;
            }
            let definition = Arc::new(definition);
            if definition.retiring {
                let state = self.retiring_state(&name, previous, definition, now);
                next.insert(name, state);
                continue;
            }
            let held = definition
                .condition_policy
                .as_ref()
                .is_some_and(|policy| swapping.iter().any(|name| policy.references_dataset(name)));
            let (matches, observed) = if held {
                previous
                    .as_ref()
                    .filter(|state| {
                        state.definition.condition_prefixes == definition.condition_prefixes
                    })
                    .map_or_else(
                        || {
                            (
                                Arc::new(ConditionMatches::new(
                                    definition.condition_prefixes.len(),
                                )),
                                ConditionObservation::Unknown,
                            )
                        },
                        |state| (Arc::clone(&state.matches), state.observed),
                    )
            } else {
                let matches = self.scan_condition(&definition);
                let observed = matches.observation();
                (Arc::new(matches), observed)
            };
            let deferred = self.condition_deferred(&definition);
            let prior_applied = previous.as_ref().map(|state| state.applied);
            let mut state = DefinitionState {
                definition,
                matches,
                observed,
                observed_since: now,
                deadline: None,
                applied: prior_applied.unwrap_or(AppliedConditionalState::Pending),
                held,
                immediate: false,
            };
            if let Some(previous) = &previous
                && !previous.definition.retiring
                && previous.definition.advertise_if != state.definition.advertise_if
            {
                self.metrics.reap_conditional_advertisement_series(
                    &name,
                    previous.definition.advertise_if.label(),
                    true,
                );
            }
            if !held && observed != ConditionObservation::Unknown && !deferred {
                if startup {
                    self.arm_or_apply(&mut state, now, &mut transitions);
                } else {
                    state.immediate = self.validation_walk.is_some();
                    Self::apply_observation(&self.metrics, &mut state, &mut transitions);
                }
            }
            self.publish_conditional_metrics(&state);
            next.insert(name, state);
        }
        for (name, state) in prior {
            if !state.definition.retiring {
                self.metrics.reap_conditional_advertisement_series(
                    &name,
                    state.definition.advertise_if.label(),
                    false,
                );
            }
            if state.applied != AppliedConditionalState::Pending {
                transitions.push(name);
            }
        }
        self.conditional_advertisements.definitions = next;
        self.conditional_advertisements.installed = true;
        self.rebuild_conditional_index();
        (capture, transitions)
    }

    /// A retiring copy's state: `pending`, never evaluated. A configured
    /// definition the candidate dropped may have had its name: that
    /// definition's series go, as for any removed definition.
    fn retiring_state(
        &self,
        name: &Arc<str>,
        previous: Option<DefinitionState>,
        definition: Arc<ConditionalAdvertisement>,
        now: Instant,
    ) -> DefinitionState {
        if let Some(previous) = previous.filter(|previous| !previous.definition.retiring) {
            self.metrics.reap_conditional_advertisement_series(
                name,
                previous.definition.advertise_if.label(),
                false,
            );
        }
        DefinitionState {
            matches: Arc::new(ConditionMatches::new(definition.condition_prefixes.len())),
            definition,
            observed: ConditionObservation::Unknown,
            observed_since: now,
            deadline: None,
            applied: AppliedConditionalState::Pending,
            held: false,
            immediate: false,
        }
    }

    fn capture_conditional_advertisements(&self) -> ConditionalAdvertisementCapture {
        ConditionalAdvertisementCapture {
            definitions: self.conditional_advertisements.definitions.clone(),
            attachments: self.conditional_advertisements.attachments.clone(),
            installed: self.conditional_advertisements.installed,
            selection_arms: self.conditional_advertisements.selection_arms.clone(),
        }
    }

    /// Reinstate the state captured by [`Self::install_conditional_advertisements_holding`]
    /// (ADR-0137 Decision 6). Restored applied states stand; a current selection
    /// hold cancels captured deadlines, and a changed observation restarts the
    /// debounce from now. Returns the names whose applied state differs from
    /// the replaced set.
    ///
    /// A definition that the failed generation neither replaced nor published
    /// a dataset for keeps its live state: its own rules never changed, so
    /// everything it observed and applied meanwhile followed the routes. A
    /// retiring copy observes nothing, and an install can set its applied
    /// state, so the captured one always stands.
    pub(super) fn restore_conditional_advertisements(
        &mut self,
        mut capture: ConditionalAdvertisementCapture,
    ) -> Vec<Arc<str>> {
        let now = Instant::now();
        let mut names = Vec::new();
        for (name, state) in &mut capture.definitions {
            let scanned = state.matches.dataset_generations.iter().copied();
            match self.conditional_advertisements.definitions.get(name) {
                Some(live)
                    if Arc::ptr_eq(&live.definition, &state.definition)
                        && !live.definition.retiring
                        && live.definition.dataset_generations().eq(scanned) =>
                {
                    *state = live.clone();
                }
                _ => names.push(Arc::clone(name)),
            }
        }
        let captured_selection_arms = capture.selection_arms;
        let replaced = std::mem::replace(
            &mut self.conditional_advertisements.definitions,
            capture.definitions,
        );
        self.conditional_advertisements.installed = capture.installed;
        self.conditional_advertisements.attachments = capture.attachments;
        self.rebuild_conditional_index();
        for (name, state) in &replaced {
            // A retiring copy publishes nothing, so restoring one in place of
            // a published definition reaps it like a removal.
            let restored = self
                .conditional_advertisements
                .definitions
                .get(name)
                .filter(|restored| !restored.definition.retiring);
            if !state.definition.retiring
                && restored.is_none_or(|restored| {
                    restored.definition.advertise_if != state.definition.advertise_if
                })
            {
                self.metrics.reap_conditional_advertisement_series(
                    name,
                    state.definition.advertise_if.label(),
                    restored.is_some(),
                );
            }
        }
        // The restore itself changes `applied` back to the captured value:
        // that is a transition like any other, recorded before re-observation
        // so the captured deadline stands.
        for (name, state) in &self.conditional_advertisements.definitions {
            if let Some(previous) = replaced.get(name)
                && previous.applied != state.applied
            {
                Self::record_transition(&self.metrics, state, previous.applied);
            }
        }
        let mut transitions = Vec::new();
        for name in &names {
            self.replacement_checkpoint_at("conditional_restore_definition", false);
            let _ = self.reobserve_definition(name, now, &mut transitions);
            let Some(mut state) = self.conditional_advertisements.definitions.remove(name) else {
                continue;
            };
            let deferred = self.condition_deferred(&state.definition);
            let held_since_capture = state.definition.condition_prefixes.iter().any(|entry| {
                self.replacement_checkpoint_at("conditional_restore_condition", false);
                let family = prefix_family(&entry.prefix);
                captured_selection_arms.get(&family)
                    != self.conditional_advertisements.selection_arms.get(&family)
            });
            if deferred || held_since_capture {
                state.deadline = None;
            }
            if !deferred
                && state.deadline.is_none()
                && Self::target(&state).is_some_and(|target| target != state.applied)
            {
                // Release during the failed generation armed its state, so
                // a captured pending state needs a fresh interval as well.
                state.observed_since = now;
                self.arm_or_apply(&mut state, now, &mut transitions);
            }
            // Correct a provisional install first. If its walk has finished,
            // subsequent changes observe the ordinary settle interval.
            state.immediate &= self.validation_walk.is_some();
            self.publish_conditional_metrics(&state);
            self.conditional_advertisements
                .definitions
                .insert(Arc::clone(name), state);
        }
        let mut changed: BTreeSet<Arc<str>> = transitions.into_iter().collect();
        for (name, state) in &replaced {
            let restored = self
                .conditional_advertisements
                .definitions
                .get(name)
                .map(|state| state.applied);
            if restored != Some(state.applied) {
                changed.insert(Arc::clone(name));
            }
        }
        for (name, state) in &self.conditional_advertisements.definitions {
            if !replaced.contains_key(name) && state.applied != AppliedConditionalState::Pending {
                changed.insert(Arc::clone(name));
            }
        }
        // Undoing a settle timer can leave nothing to apply or to resync.
        self.offer_markers_behind_conditions(true);
        changed.into_iter().collect()
    }

    /// Recompute the observation of every definition indexed by an affected
    /// prefix. Called by each distribution pass, before deferral filtering,
    /// so held families keep observing while their timers stay unarmed.
    pub(super) fn observe_conditional_advertisement_prefixes<'a>(
        &mut self,
        affected: impl IntoIterator<Item = &'a Prefix>,
    ) -> Vec<Arc<str>> {
        if self.conditional_advertisements.definitions.is_empty() {
            return Vec::new();
        }
        let mut touched: BTreeMap<Arc<str>, BTreeSet<Prefix>> = BTreeMap::new();
        for prefix in affected {
            for (name, entry) in self
                .conditional_advertisements
                .by_prefix
                .cover(prefix)
                .flatten()
            {
                if entry.matches(*prefix) {
                    touched.entry(Arc::clone(name)).or_default().insert(*prefix);
                }
            }
        }
        let now = Instant::now();
        let mut transitions = Vec::new();
        let mut anew = false;
        for (name, prefixes) in touched {
            let Some(mut state) = self.conditional_advertisements.definitions.remove(&name) else {
                continue;
            };
            if state.held {
                self.conditional_advertisements
                    .definitions
                    .insert(name, state);
                continue;
            }
            let matches = Arc::make_mut(&mut state.matches);
            let prior = self.validation_walk.as_ref().map(|_| matches.observation());
            for prefix in prefixes {
                let (verdict, error) = self.observe_condition_prefix(&state.definition, &prefix);
                matches.record(&state.definition, prefix, verdict, error);
            }
            // An intermediate page can lose the only match before another
            // page supplies it. Only a real change between pages can restart
            // settling; don't mistake an unchanged partial result for one.
            let observed = matches.observation();
            if prior != Some(observed)
                && !self
                    .validation_walk
                    .as_ref()
                    .is_some_and(|walk| walk.publishing_page)
            {
                anew |= self.settle_observation(&mut state, observed, now, &mut transitions);
            }
            self.conditional_advertisements
                .definitions
                .insert(name, state);
        }
        self.offer_markers_behind_conditions(anew);
        self.mark_conditional_advertisement_peers_dirty(&transitions);
        transitions
    }

    /// A newly deferred family freezes applied state and cancels settling;
    /// release starts a full interval against the completed table.
    pub(super) fn suspend_conditional_advertisement_families(
        &mut self,
        families: &HashSet<(Afi, Safi)>,
    ) {
        let readiness = self.replacement_readiness.clone();
        let checkpoint = |stage| {
            super::replacement_readiness_checkpoint_at(&readiness, stage, false);
        };
        for &family in families {
            checkpoint("conditional_suspend_family");
            let arms = self
                .conditional_advertisements
                .selection_arms
                .entry(family)
                .or_default();
            *arms = arms.saturating_add(1);
        }
        for state in self.conditional_advertisements.definitions.values_mut() {
            checkpoint("conditional_suspend_definition");
            if state.definition.condition_prefixes.iter().any(|entry| {
                checkpoint("conditional_suspend_condition");
                families.contains(&prefix_family(&entry.prefix))
            }) {
                state.deadline = None;
            }
        }
    }

    /// Start a fresh settle interval at RFC 4724 selection release. Candidate
    /// changes update the range matches before selection filtering, even while
    /// held. Both End-of-RIB and timer expiry follow the admitted batch's observation
    /// flush. Only a published dataset still awaiting its RIB refresh can
    /// invalidate the accumulated observations.
    pub(super) fn release_conditional_advertisement_family(&mut self, family: (Afi, Safi)) {
        if self.conditional_advertisements.definitions.is_empty() {
            return;
        }
        let names: Vec<_> = self
            .conditional_advertisements
            .definitions
            .iter()
            .filter(|(_, state)| {
                state
                    .definition
                    .condition_prefixes
                    .iter()
                    .any(|entry| prefix_family(&entry.prefix) == family)
            })
            .map(|(name, _)| Arc::clone(name))
            .collect();
        let now = Instant::now();
        let mut transitions = Vec::new();
        for name in names {
            let Some(mut state) = self.conditional_advertisements.definitions.remove(&name) else {
                continue;
            };
            if state.held {
                self.conditional_advertisements
                    .definitions
                    .insert(name, state);
                continue;
            }
            let scanned = state.matches.dataset_generations.iter().copied();
            if !state.definition.retiring && state.definition.dataset_generations().ne(scanned) {
                let matches = self.scan_condition(&state.definition);
                state.observed = matches.observation();
                state.matches = Arc::new(matches);
            }
            state.observed_since = now;
            state.deadline = None;
            if state.observed != ConditionObservation::Unknown
                && !self.condition_deferred(&state.definition)
            {
                self.arm_or_apply(&mut state, now, &mut transitions);
            }
            self.publish_conditional_metrics(&state);
            self.conditional_advertisements
                .definitions
                .insert(name, state);
        }
        self.mark_conditional_advertisement_peers_dirty(&transitions);
    }

    /// Re-observe definitions whose `condition_policy` references a swapped
    /// dataset (ADR-0137 Decision 6), under the ordinary debounce. A held or
    /// `changed` definition was installed in the same generation without
    /// being evaluated against the prior dataset contents; it is evaluated
    /// now, against the published contents, and applies immediately, as its
    /// install would have. This clears its hold.
    pub(super) fn reevaluate_conditional_advertisement_datasets(
        &mut self,
        swapped: &[String],
        changed: &[Arc<str>],
    ) -> Vec<Arc<str>> {
        let names: Vec<_> = self
            .conditional_advertisements
            .definitions
            .iter()
            .filter(|(_, state)| {
                state
                    .definition
                    .condition_policy
                    .as_ref()
                    .is_some_and(|policy| {
                        swapped.iter().any(|name| policy.references_dataset(name))
                    })
            })
            .map(|(name, _)| Arc::clone(name))
            .collect();
        if names.is_empty() {
            return Vec::new();
        }
        // Each rescan walks the Adj-RIB-Ins under its ranges.
        self.with_ingest_readiness(|manager| {
            let now = Instant::now();
            let mut transitions = Vec::new();
            let mut anew = false;
            for name in &names {
                let held = manager
                    .conditional_advertisements
                    .definitions
                    .get(name)
                    .is_some_and(|state| state.held);
                if held || changed.contains(name) {
                    manager.evaluate_definition_now(name, now, &mut transitions);
                    anew = true;
                } else {
                    anew |= manager.reobserve_definition(name, now, &mut transitions);
                }
            }
            manager.offer_markers_behind_conditions(anew);
            manager.mark_conditional_advertisement_peers_dirty(&transitions);
            transitions
        })
    }

    /// Evaluate `name` the way a non-startup install evaluates a new or
    /// changed definition: observe and apply now, without a settle interval.
    fn evaluate_definition_now(&mut self, name: &Arc<str>, now: Instant, out: &mut Vec<Arc<str>>) {
        let Some(mut state) = self.conditional_advertisements.definitions.remove(name) else {
            return;
        };
        state.held = false;
        let matches = self.scan_condition(&state.definition);
        let observed = matches.observation();
        state.matches = Arc::new(matches);
        if observed != state.observed {
            state.observed = observed;
            state.observed_since = now;
        }
        state.deadline = None;
        if observed != ConditionObservation::Unknown && !self.condition_deferred(&state.definition)
        {
            state.immediate = self.validation_walk.is_some();
            Self::apply_observation(&self.metrics, &mut state, out);
        }
        self.publish_conditional_metrics(&state);
        self.conditional_advertisements
            .definitions
            .insert(Arc::clone(name), state);
    }

    /// Re-observe the definitions whose `condition_policy` sees `source` as
    /// the peer context of a current condition candidate, after that peer's
    /// policy context (its group) changed without any route churn.
    pub(super) fn reobserve_conditional_advertisement_source(
        &mut self,
        source: PeerId,
    ) -> Vec<Arc<str>> {
        if !self.ribs.contains_key(&source)
            || !self
                .conditional_advertisements
                .definitions
                .values()
                .any(|state| state.definition.condition_policy.is_some())
        {
            return Vec::new();
        }
        // The source's range walks and each rescan visit Adj-RIB-In rows.
        self.with_ingest_readiness(|manager| {
            let Some(rib) = manager.ribs.get(&source) else {
                return Vec::new();
            };
            let names: Vec<_> = manager
                .conditional_advertisements
                .definitions
                .iter()
                .filter(|(_, state)| {
                    state.definition.condition_policy.is_some()
                        && state.definition.condition_prefixes.iter().any(|entry| {
                            rib.prefixes_within(&entry.prefix)
                                .inspect(|_| manager.condition_scan_checkpoint())
                                .any(|prefix| entry.matches(prefix))
                        })
                })
                .map(|(name, _)| Arc::clone(name))
                .collect();
            let now = Instant::now();
            let mut transitions = Vec::new();
            let mut anew = false;
            for name in &names {
                anew |= manager.reobserve_definition(name, now, &mut transitions);
            }
            manager.offer_markers_behind_conditions(anew);
            manager.mark_conditional_advertisement_peers_dirty(&transitions);
            transitions
        })
    }

    pub(super) fn due_conditional_timers_have_receivers(&self, bound: Instant) -> bool {
        let conditions = &self.conditional_advertisements;
        if conditions.attachments.is_empty() {
            return false;
        }
        self.outbound_peers
            .keys()
            .filter_map(|peer| conditions.attachments.get(&peer.endpoint()?))
            .flatten()
            .any(|name| {
                conditions
                    .definitions
                    .get(name)
                    .and_then(|state| state.deadline)
                    .is_some_and(|due| due <= bound)
            })
    }

    /// Earliest armed settle deadline.
    pub(super) fn next_conditional_advertisement_deadline(&self) -> Option<Instant> {
        if self.validation_walk.is_some() {
            return None;
        }
        self.conditional_advertisements
            .definitions
            .values()
            .filter_map(|state| state.deadline)
            .min()
    }

    /// Apply every definition whose settle deadline is at or before `due`,
    /// marking the attached peers of each applied transition dirty. The run
    /// loop passes the time the timer's cutoff was captured, whose drained
    /// backlog covers every deadline at or before it; a later deadline waits
    /// for its own cutoff. Returns the names whose applied state changed.
    pub(super) fn fire_conditional_advertisement_timers(&mut self, due: Instant) -> Vec<Arc<str>> {
        if self.validation_walk.is_some() {
            return Vec::new();
        }
        self.with_replacement_readiness(|manager| {
            let fired: Vec<_> = manager
                .conditional_advertisements
                .definitions
                .iter()
                .inspect(|_| {
                    manager.replacement_checkpoint_at("conditional_timer_definition", false);
                })
                .filter(|(_, state)| state.deadline.is_some_and(|deadline| deadline <= due))
                .map(|(name, _)| Arc::clone(name))
                .collect();
            let mut transitions = Vec::new();
            for name in fired {
                let Some(mut state) = manager.conditional_advertisements.definitions.remove(&name)
                else {
                    continue;
                };
                state.deadline = None;
                if !manager.condition_deferred(&state.definition) {
                    Self::apply_observation(&manager.metrics, &mut state, &mut transitions);
                }
                manager
                    .conditional_advertisements
                    .definitions
                    .insert(name, state);
            }
            manager.mark_conditional_advertisement_peers_dirty(&transitions);
            transitions
        })
    }

    /// Re-observe under the debounce, and return whether the observation
    /// changed. A held definition is skipped: its datasets still hold the
    /// prior contents until the publish.
    #[must_use]
    fn reobserve_definition(
        &mut self,
        name: &Arc<str>,
        now: Instant,
        out: &mut Vec<Arc<str>>,
    ) -> bool {
        if self
            .conditional_advertisements
            .definitions
            .get(name)
            .is_none_or(|state| state.held)
        {
            return false;
        }
        let Some(mut state) = self.conditional_advertisements.definitions.remove(name) else {
            return false;
        };
        state.matches = Arc::new(self.scan_condition(&state.definition));
        // A rescan during validation sees only a partial table. Keep the
        // original deadline until finish_validation_conditions compares it.
        let anew = self.validation_walk.is_none() && {
            let observed = state.matches.observation();
            self.settle_observation(&mut state, observed, now, out)
        };
        self.conditional_advertisements
            .definitions
            .insert(Arc::clone(name), state);
        anew
    }

    /// Record a recomputed observation, and return whether it changed: that
    /// restarts the debounce, and the caller offers the markers behind the
    /// conditions once, after its last definition.
    #[must_use]
    fn settle_observation(
        &self,
        state: &mut DefinitionState,
        observed: ConditionObservation,
        now: Instant,
        out: &mut Vec<Arc<str>>,
    ) -> bool {
        let anew = observed != state.observed;
        if anew {
            state.observed = observed;
            state.observed_since = now;
            state.deadline = None;
            if observed != ConditionObservation::Unknown
                && !self.condition_deferred(&state.definition)
            {
                self.arm_or_apply(state, now, out);
            }
            self.publish_conditional_metrics(state);
        }
        anew
    }

    // A condition combines different exact keys. Hold ordinary changes until
    // the walk ends, preserving an unchanged observation's original timer.
    // A new definition applied immediately must also be corrected immediately.
    pub(super) fn finish_validation_conditions(&mut self) {
        let mut definitions = std::mem::take(&mut self.conditional_advertisements.definitions);
        let now = Instant::now();
        let mut transitions = Vec::new();
        let mut anew = false;
        for state in definitions.values_mut() {
            if !state.held && !state.definition.retiring {
                anew |= self.settle_observation(
                    state,
                    state.matches.observation(),
                    now,
                    &mut transitions,
                );
            }
            if !state.held
                && state.deadline.is_none()
                && Self::target(state).is_some_and(|target| target != state.applied)
                && !self.condition_deferred(&state.definition)
            {
                state.observed_since = now;
                self.arm_or_apply(state, now, &mut transitions);
                self.publish_conditional_metrics(state);
            }
            state.immediate = false;
        }
        self.conditional_advertisements.definitions = definitions;
        self.offer_markers_behind_conditions(anew);
        self.mark_conditional_advertisement_peers_dirty(&transitions);
    }

    fn arm_or_apply(&self, state: &mut DefinitionState, now: Instant, out: &mut Vec<Arc<str>>) {
        if state.definition.retiring || self.validation_walk.is_some() {
            return;
        }
        // The last page can change the observation during distribution,
        // before finish_validation_conditions sees it.
        if state.immediate || state.definition.settle_time.is_zero() {
            Self::apply_observation(&self.metrics, state, out);
        } else {
            state.deadline = Some(now + state.definition.settle_time);
        }
    }

    /// The applied state a known observation implies; `unknown` implies none.
    fn target(state: &DefinitionState) -> Option<AppliedConditionalState> {
        match (state.observed, state.definition.advertise_if) {
            (ConditionObservation::Unknown, _) => None,
            (ConditionObservation::Present, ConditionalAdvertiseIf::Present)
            | (ConditionObservation::Absent, ConditionalAdvertiseIf::Absent) => {
                Some(AppliedConditionalState::Advertise)
            }
            _ => Some(AppliedConditionalState::Suppress),
        }
    }

    /// Move `applied` to what a known observation implies. `unknown` holds.
    fn apply_observation(
        metrics: &rustbgpd_telemetry::BgpMetrics,
        state: &mut DefinitionState,
        out: &mut Vec<Arc<str>>,
    ) {
        if state.definition.retiring {
            return;
        }
        let Some(target) = Self::target(state) else {
            return;
        };
        if state.applied == target {
            return;
        }
        let from = state.applied;
        state.applied = target;
        Self::record_transition(metrics, state, from);
        out.push(Arc::clone(&state.definition.name));
    }

    /// Log and count a change of `applied` from `from` to its current value.
    fn record_transition(
        metrics: &rustbgpd_telemetry::BgpMetrics,
        state: &DefinitionState,
        from: AppliedConditionalState,
    ) {
        if state.definition.retiring {
            return;
        }
        info!(
            definition = %state.definition.name,
            from = ?from,
            to = ?state.applied,
            observed = state.observed.label(),
            advertise_if = state.definition.advertise_if.label(),
            "conditional advertisement transition"
        );
        metrics.record_conditional_advertisement_transition(&state.definition.name);
        metrics.set_conditional_advertisement_permitted(
            &state.definition.name,
            state.definition.advertise_if.label(),
            state.applied == AppliedConditionalState::Advertise,
        );
    }

    fn publish_conditional_metrics(&self, state: &DefinitionState) {
        if state.definition.retiring {
            return;
        }
        let name = &state.definition.name;
        self.metrics
            .set_conditional_advertisement_condition(name, state.observed.label());
        self.metrics.set_conditional_advertisement_permitted(
            name,
            state.definition.advertise_if.label(),
            state.applied == AppliedConditionalState::Advertise,
        );
    }

    fn condition_deferred(&self, definition: &ConditionalAdvertisement) -> bool {
        definition.condition_prefixes.iter().any(|entry| {
            self.replacement_checkpoint_at("conditional_condition_family", false);
            self.selection_deferred(prefix_family(&entry.prefix))
        })
    }

    fn rebuild_conditional_index(&mut self) {
        let tracker = &mut self.conditional_advertisements;
        tracker.by_prefix.clear();
        for (name, state) in &tracker.definitions {
            if state.definition.retiring {
                continue;
            }
            for entry in &state.definition.condition_prefixes {
                tracker
                    .by_prefix
                    .entry_or_default(entry.prefix)
                    .push((Arc::clone(name), *entry));
            }
        }
    }

    /// Every accepted Adj-RIB-In candidate for `prefix`, including one that
    /// selection skips (one with an invalid service SID): not
    /// `unicast_candidates`, which applies selection eligibility.
    fn condition_candidates<'a>(&'a self, prefix: &'a Prefix) -> impl Iterator<Item = &'a Route> {
        self.unicast_prefix_peers
            .peers(prefix)
            .filter_map(|peer| self.ribs.get(&peer))
            .flat_map(|rib| rib.iter_prefix(prefix))
    }

    /// Full rescan of a definition's condition: every prefix inside an
    /// entry's range that some Adj-RIB-In holds (a trie walk under each range
    /// root; an exact entry is one prefix), with its verdict. Any current
    /// candidate (received and import-accepted, stale, losing Add-Path, or
    /// locally injected) that satisfies the condition makes it present.
    fn scan_condition(&self, definition: &ConditionalAdvertisement) -> ConditionMatches {
        // A retiring copy is never evaluated, so no re-observation path
        // walks its ranges or runs its `condition_policy`.
        if definition.retiring {
            return ConditionMatches::new(definition.condition_prefixes.len());
        }
        let mut matches = ConditionMatches::new(definition.condition_prefixes.len());
        matches.dataset_generations = definition.dataset_generations().collect();
        let mut prefixes = BTreeSet::new();
        for entry in &definition.condition_prefixes {
            if entry.ge.is_none() && entry.le.is_none() {
                prefixes.insert(entry.prefix);
                continue;
            }
            for rib in self.ribs.values() {
                prefixes.extend(
                    rib.prefixes_within(&entry.prefix)
                        .inspect(|_| self.condition_scan_checkpoint())
                        .filter(|prefix| entry.matches(*prefix)),
                );
            }
        }
        for prefix in prefixes {
            self.condition_scan_checkpoint();
            let (verdict, error) = self.observe_condition_prefix(definition, &prefix);
            matches.record(definition, prefix, verdict, error);
        }
        matches
    }

    /// A rescan walks every Adj-RIB-In under each range's base, so its
    /// callers take the readiness lane and each visited prefix serves it.
    fn condition_scan_checkpoint(&self) {
        super::counted_checkpoint(
            &self.replacement_readiness,
            super::CONDITION_SCAN_ROW,
            false,
        );
    }

    /// One condition prefix's observation from its own candidates, with the
    /// first evaluation error when the verdict is `unknown`.
    fn observe_condition_prefix(
        &self,
        definition: &ConditionalAdvertisement,
        prefix: &Prefix,
    ) -> (ConditionObservation, Option<rustbgpd_policy::EvalError>) {
        let mut errored = None;
        for route in self.condition_candidates(prefix) {
            #[cfg(test)]
            self.conditional_advertisements
                .candidate_visits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(policy) = &definition.condition_policy else {
                return (ConditionObservation::Present, None);
            };
            match self.condition_candidate_verdict(policy, route) {
                CandidateVerdict::Match => return (ConditionObservation::Present, None),
                CandidateVerdict::Error(error) => {
                    if errored.is_none() {
                        errored = Some(error);
                    }
                }
                CandidateVerdict::Miss => {}
            }
        }
        if let Some(error) = errored {
            (ConditionObservation::Unknown, Some(error))
        } else {
            (ConditionObservation::Absent, None)
        }
    }

    /// Evaluate `condition_policy` for one candidate. A received candidate
    /// sees its source peer's address, configured ASN, and group; a locally
    /// injected one (`LOCAL_PEER`) has no peer context at all.
    fn condition_candidate_verdict(&self, policy: &PolicyChain, route: &Route) -> CandidateVerdict {
        let (peer_address, peer_asn, peer_group): (Option<IpAddr>, Option<u32>, Option<&str>) =
            if route.peer == LOCAL_PEER {
                (None, None, None)
            } else {
                (
                    Some(route.peer.addr()),
                    self.peer_asn.get(&route.peer).copied(),
                    self.peer_group.get(&route.peer).map(String::as_str),
                )
            };
        let aspath_str = if policy.requires_as_path_string() {
            route
                .as_path()
                .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string)
        } else {
            String::new()
        };
        let ctx = RouteContext {
            prefix: Some(route.prefix),
            next_hop: Some(route.next_hop),
            extended_communities: route.extended_communities(),
            communities: route.communities(),
            large_communities: route.large_communities(),
            as_path_str: &aspath_str,
            as_path: route.as_path(),
            as_path_len: route.as_path().map_or(0, rustbgpd_wire::AsPath::len),
            origin_asn: route.as_path().and_then(rustbgpd_wire::AsPath::origin_asn),
            validation_state: route.validation_state,
            aspa_state: route.aspa_state,
            peer_address,
            peer_asn,
            peer_group,
            route_type: Some(super::distribution::route_type(route.origin_type)),
            family: Some(super::helpers::unicast_route_family(&route.prefix)),
            evpn_route_type: None,
            local_pref: route.local_pref_attr(),
            med: route.med_attr(),
        };
        let (_, evaluation) = policy.evaluate_with_attribution(&ctx);
        if let Some(error) = evaluation.eval_error {
            self.metrics
                .record_policy_eval_error("condition", error.kind.label());
            CandidateVerdict::Error(error)
        } else if evaluation.action == PolicyAction::Permit {
            CandidateVerdict::Match
        } else {
            CandidateVerdict::Miss
        }
    }

    /// Install a complete definition and attachment set (ADR-0137 Decision 6,
    /// as amended: one address-keyed install the gate reads). Returns the
    /// capture that [`Self::handle_restore_conditional_advertisements`]
    /// reinstates on compensation.
    pub(super) fn handle_install_conditional_advertisements(
        &mut self,
        set: ConditionalAdvertisementSet,
        swapping: &[String],
    ) -> ConditionalAdvertisementCapture {
        self.install_paired_conditional_advertisements(set, swapping, &BTreeMap::new())
    }

    pub(super) fn install_paired_conditional_advertisements(
        &mut self,
        set: ConditionalAdvertisementSet,
        swapping: &[String],
        prior_gates: &BTreeMap<Arc<str>, Arc<str>>,
    ) -> ConditionalAdvertisementCapture {
        // A changed attachment regroups its peers, which can retire a group
        // table or build one from the whole Loc-RIB, so the install takes the
        // readiness lane (with the executor handoff).
        self.with_ingest_readiness(|manager| {
            let prior_attachments = manager.conditional_advertisements.attachments.clone();
            let prior_definitions = manager.conditional_definition_contents();
            let (capture, transitions) =
                manager.install_conditional_advertisements_holding(set.definitions, swapping);
            // Keep the old predicate at its last applied decision. The
            // configured name tracks the new predicate and its own timers.
            for (name, alias) in prior_gates {
                let Some(old) = capture.definitions.get(name) else {
                    continue;
                };
                if let Some(copy) = manager
                    .conditional_advertisements
                    .definitions
                    .get_mut(alias)
                {
                    copy.applied = old.applied;
                }
            }
            manager.conditional_advertisements.attachments = set.attachments;
            manager.settle_conditional_advertisement_change(
                &prior_attachments,
                &prior_definitions,
                &transitions,
                prior_gates,
            );
            capture
        })
    }

    /// Reinstate a captured install, respecting current selection holds;
    /// peers whose attachments or gate inputs change are resynced.
    pub(super) fn handle_restore_conditional_advertisements(
        &mut self,
        capture: ConditionalAdvertisementCapture,
    ) {
        self.with_replacement_readiness(|manager| {
            let prior_attachments = manager.conditional_advertisements.attachments.clone();
            let prior_definitions = manager.conditional_definition_contents();
            let transitions = manager.restore_conditional_advertisements(capture);
            manager.settle_conditional_advertisement_change(
                &prior_attachments,
                &prior_definitions,
                &transitions,
                &BTreeMap::new(),
            );
        });
    }

    /// Re-observe the definitions whose `condition_policy` references a
    /// swapped dataset, then resync the peers of any applied transition.
    /// Returns the prior state. With no `datasets` it does only that, for a
    /// generation about to publish a swap that it may have to roll back.
    pub(super) fn handle_reobserve_conditional_advertisement_datasets(
        &mut self,
        datasets: &[String],
        changed: &[Arc<str>],
    ) -> ConditionalAdvertisementCapture {
        let capture = self.capture_conditional_advertisements();
        let _ = self.reevaluate_conditional_advertisement_datasets(datasets, changed);
        capture
    }

    fn conditional_definition_contents(&self) -> BTreeMap<Arc<str>, Arc<ConditionalAdvertisement>> {
        self.conditional_advertisements
            .definitions
            .iter()
            .map(|(name, state)| (Arc::clone(name), Arc::clone(&state.definition)))
            .collect()
    }

    /// Regroup peers whose attachment presence changed and resync every
    /// registered peer whose gate inputs changed: its attachment list, the
    /// content of an attached definition, or an attached definition's
    /// applied state. A paired peer's resync waits for the closing install.
    fn settle_conditional_advertisement_change(
        &mut self,
        prior_attachments: &BTreeMap<PeerEndpoint, Vec<Arc<str>>>,
        prior_definitions: &BTreeMap<Arc<str>, Arc<ConditionalAdvertisement>>,
        transitions: &[Arc<str>],
        prior_gates: &BTreeMap<Arc<str>, Arc<str>>,
    ) {
        let current = self.conditional_definition_contents();
        let mut changed: BTreeSet<Arc<str>> = transitions.iter().cloned().collect();
        for name in prior_definitions.keys().chain(current.keys()) {
            if prior_definitions.get(name) != current.get(name) {
                changed.insert(Arc::clone(name));
            }
        }
        let attachments = &self.conditional_advertisements.attachments;
        let mut regroup = Vec::new();
        let mut dirty = BTreeSet::new();
        let mut gates_changed = false;
        // Attachments are keyed by configured endpoint; the registered
        // sessions at each endpoint are the peers they apply to.
        let mut registered: HashMap<PeerEndpoint, Vec<PeerId>> = HashMap::new();
        for &peer in self.outbound_peers.keys() {
            if let Some(endpoint) = peer.endpoint() {
                registered.entry(endpoint).or_default().push(peer);
            }
        }
        for address in prior_attachments.keys().chain(attachments.keys()) {
            let before = prior_attachments.get(address);
            let after = attachments.get(address);
            let peers = registered.get(address).map_or(&[][..], Vec::as_slice);
            let inputs_changed = before != after
                || before
                    .into_iter()
                    .chain(after)
                    .flatten()
                    .any(|name| changed.contains(name));
            gates_changed |= inputs_changed && !peers.is_empty();
            // The peer stays gated and ungrouped. New exports already
            // check both predicates; defer its one full resync until the
            // closing install (or restore), not once per install.
            if after.is_some_and(|names| prior_gates.values().any(|alias| names.contains(alias))) {
                continue;
            }
            if before.is_some() != after.is_some() {
                regroup.extend_from_slice(peers);
            }
            if inputs_changed {
                dirty.extend(peers.iter().copied());
            }
        }
        // A peer that lost its last definition may need no record of deleted
        // routes any more.
        if self.planned_restart_deadline.is_some() {
            self.schedule_release_helper_retirement();
        }
        // An explain reads the new gates before any resync.
        if gates_changed {
            self.advance_export_settings();
        }
        if dirty.is_empty() {
            return;
        }
        let mut regrouped = false;
        let mut evpn_feeds = std::collections::HashMap::new();
        for peer in regroup {
            if self.update_groups.members.contains_key(&peer) {
                if let Some(feed) = self.recompute_update_group_for_pass(peer) {
                    evpn_feeds.insert(peer, feed);
                }
                regrouped = true;
            }
        }
        for &peer in &dirty {
            let mut feed = evpn_feeds.remove(&peer);
            self.mark_outbound_dirty_with_evpn_feed(peer, &mut feed);
            if let Some(feed) = feed {
                evpn_feeds.insert(peer, feed);
            }
        }
        if regrouped {
            self.distribute_scoped_resync(dirty, evpn_feeds, true);
        }
    }

    /// Mark every registered peer attached to one of `names` outbound-dirty
    /// (ADR-0137 Decision 4): the bounded resync re-evaluates its whole
    /// Adj-RIB-Out through the gate, so nothing else writes Adj-RIB-Out.
    pub(super) fn mark_conditional_advertisement_peers_dirty(&mut self, names: &[Arc<str>]) {
        if names.is_empty() {
            return;
        }
        let attached: BTreeSet<&PeerEndpoint> = self
            .conditional_advertisements
            .attachments
            .iter()
            .filter(|(_, attached)| attached.iter().any(|name| names.contains(name)))
            .map(|(endpoint, _)| endpoint)
            .collect();
        let mut peers: Vec<PeerId> = self
            .outbound_peers
            .keys()
            .copied()
            .filter(|peer| peer.endpoint().is_some_and(|e| attached.contains(&e)))
            .collect();
        peers.sort_by(|a, b| a.cmp_selection(*b));
        if !peers.is_empty() {
            self.advance_export_settings();
        }
        for peer in peers {
            self.mark_outbound_dirty(peer);
        }
    }

    /// Whether any conditional-advertisement definition is installed.
    pub(super) fn has_conditional_advertisements(&self) -> bool {
        !self.conditional_advertisements.definitions.is_empty()
    }

    /// The definition names attached to `peer`, through its current
    /// endpoint. No peer-table read when nothing is attached anywhere.
    fn attached_names(&self, peer: PeerId) -> Option<&Vec<Arc<str>>> {
        let attachments = &self.conditional_advertisements.attachments;
        if attachments.is_empty() {
            return None;
        }
        attachments.get(&peer.endpoint()?)
    }

    /// Whether `peer` has any conditional advertisement attached.
    pub(super) fn peer_has_conditional_advertisements(&self, peer: PeerId) -> bool {
        self.attached_names(peer).is_some()
    }

    /// Whether a condition can hold End-of-RIB toward anyone: only during a
    /// planned restart's window.
    pub(super) fn condition_window_open(&self) -> bool {
        self.planned_restart_deadline.is_some()
            && !self.conditional_advertisements.attachments.is_empty()
    }

    /// Whether a condition can hold `family`'s End-of-RIB toward `peer`,
    /// connected or not.
    pub(super) fn conditions_may_hold(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        self.condition_window_open()
            && super::eor_hold::UNICAST.contains(&family)
            && self.peer_has_conditional_advertisements(peer)
    }

    /// The definitions that decide which `family` routes a helper is sent
    /// ahead of End-of-RIB.
    fn restart_conditions(
        &self,
        peer: PeerId,
        family: (Afi, Safi),
    ) -> impl Iterator<Item = &DefinitionState> {
        let holds = self.conditions_may_hold(peer, family) && self.peer_holds_stale_for_eor(peer);
        self.attached_names(peer)
            .filter(|_| holds)
            .into_iter()
            .flatten()
            .filter_map(|name| self.conditional_advertisements.definitions.get(name))
    }

    /// The families of the conditions behind `family`'s End-of-RIB toward
    /// `peer`: an observation is final only once their tables are in.
    pub(super) fn condition_families(
        &self,
        peer: PeerId,
        family: (Afi, Safi),
    ) -> impl Iterator<Item = (Afi, Safi)> {
        self.restart_conditions(peer, family)
            .flat_map(|state| &state.definition.condition_prefixes)
            .map(|entry| prefix_family(&entry.prefix))
    }

    /// Whether a condition behind `family`'s End-of-RIB toward `peer` has
    /// still to be applied, normally because its settle time runs, or to be
    /// observed once a data set is published. An `unknown` one has nothing
    /// to apply. A retiring copy stops routes until a policy change is
    /// complete or its session ends; the resync at the end of the change
    /// carries the marker.
    pub(super) fn conditions_unsettled(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        self.restart_conditions(peer, family).any(|state| {
            state.held
                || state.definition.retiring
                || Self::target(state).is_some_and(|target| target != state.applied)
        })
    }

    /// Conditions were observed `anew`, which may leave nothing to apply: offer
    /// the markers that may have waited for them. One that is still held stays
    /// owed. A changed gate needs no offer: its resync carries the markers.
    /// This walks every owed marker, so call it once per batch of definitions.
    fn offer_markers_behind_conditions(&mut self, anew: bool) {
        if anew && self.condition_window_open() {
            self.eor.queue_released_markers(&super::eor_hold::UNICAST);
        }
    }

    /// The `advertise_policy` of every installed definition attached to
    /// `peer`: the chains its export gate may evaluate.
    pub(super) fn attached_advertise_policies(
        &self,
        peer: PeerId,
    ) -> impl Iterator<Item = &PolicyChain> {
        self.attached_names(peer)
            .into_iter()
            .flatten()
            .filter_map(|name| self.conditional_advertisements.definitions.get(name))
            .map(|state| &state.definition.advertise_policy)
    }

    /// The export gate for `peer`. Live staging gets `None` when nothing is
    /// attached or every attached definition is advertising, so a peer in
    /// steady state evaluates no predicate. Explain always gets the attached
    /// entries, with their condition rendered.
    pub(super) fn conditional_gate(
        &self,
        peer: PeerId,
        explain: bool,
        export: Option<&PolicyChain>,
    ) -> Option<ConditionalGate> {
        let names = self.attached_names(peer)?;
        let entries: Vec<GateEntry> = names
            .iter()
            .map(|name| {
                let state = self.conditional_advertisements.definitions.get(name);
                let private = explain && state.is_some_and(|s| s.definition.retiring);
                GateEntry {
                    name: if private {
                        Arc::from("(prior policy)")
                    } else {
                        Arc::clone(name)
                    },
                    definition: state.map(|state| Arc::clone(&state.definition)),
                    applied: state.map_or(AppliedConditionalState::Pending, |state| state.applied),
                    condition: if private {
                        "holding the previous gate during a policy change".into()
                    } else if explain {
                        state.map_or_else(
                            || "definition is not installed; failing closed".to_string(),
                            Self::explain_condition,
                        )
                    } else {
                        String::new()
                    },
                }
            })
            .collect();
        if !explain
            && entries
                .iter()
                .all(|entry| entry.applied == AppliedConditionalState::Advertise)
        {
            return None;
        }
        // Pin once per peer pass, before any predicate, hit count or explain
        // attribution. A refresh can then affect only the next pass.
        let predicates = entries.iter().map(|entry| {
            if entry.applied == AppliedConditionalState::Advertise {
                return None;
            }
            Some(entry.definition.as_ref()?.advertise_policy.compiled())
        });
        let frames = PinnedFrame::pin_group(
            &std::iter::once(export.map(PolicyChain::compiled)).chain(predicates),
        );
        #[cfg(test)]
        super::slice_timing::record_work("conditional_dataset_frames", frames.len());
        Some(ConditionalGate { entries, frames })
    }

    /// Explain rendering of the condition behind a definition's applied
    /// state, plus any observation still waiting out `settle_time`.
    fn explain_condition(state: &DefinitionState) -> String {
        let definition = &state.definition;
        let mode = definition.advertise_if;
        let first_present = state.matches.first_present();
        let applied_basis = match state.applied {
            AppliedConditionalState::Pending => None,
            AppliedConditionalState::Advertise => Some(mode),
            AppliedConditionalState::Suppress => Some(match mode {
                ConditionalAdvertiseIf::Present => ConditionalAdvertiseIf::Absent,
                ConditionalAdvertiseIf::Absent => ConditionalAdvertiseIf::Present,
            }),
        };
        let mut detail = match applied_basis {
            None => "pending initial evaluation".to_string(),
            // In a settle window the current verdicts can contradict the
            // applied state; the detail then names what held when applied.
            Some(ConditionalAdvertiseIf::Present) => match first_present {
                Some(prefix) => format!(
                    "condition prefix {prefix} present (advertise if {})",
                    mode.label()
                ),
                None => format!(
                    "condition present when last applied (advertise if {})",
                    mode.label()
                ),
            },
            Some(ConditionalAdvertiseIf::Absent) => {
                let prefixes = definition
                    .condition_prefixes
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let noun = if definition.condition_prefixes.len() == 1 {
                    "prefix"
                } else {
                    "prefixes"
                };
                let when = if first_present.is_some() {
                    " when last applied"
                } else {
                    ""
                };
                format!(
                    "condition {noun} {prefixes} absent{when} (advertise if {})",
                    mode.label()
                )
            }
        };
        let applied_label = state.applied.label();
        if state.observed == ConditionObservation::Unknown {
            detail.push_str("; condition unknown: condition_policy");
            if let Some(ConditionError { failure, .. }) = &state.matches.first_error {
                let policy = failure.policy.as_deref().unwrap_or("inline");
                let term = failure.term.as_deref().unwrap_or("unnamed");
                let _ = write!(detail, " {policy} failed in term {term}");
            } else {
                detail.push_str(" evaluation failed");
            }
            let _ = write!(detail, "; holding {applied_label}");
        } else if state.deadline.is_some() {
            let observed = state.observed.label();
            let for_secs = Instant::now()
                .saturating_duration_since(state.observed_since)
                .as_secs();
            let _ = write!(
                detail,
                "; observed {observed} for {for_secs}s, applies after settle_time {}s",
                definition.settle_time.as_secs()
            );
        }
        detail
    }

    /// Serve `QueryConditionalAdvertisements`: every installed definition in
    /// name order, from the tracked per-prefix verdicts.
    pub(super) fn conditional_advertisement_status(&self) -> Vec<ConditionalAdvertisementStatus> {
        let now = Instant::now();
        let tracker = &self.conditional_advertisements;
        // One pass over the attachments; neighbors come out in address
        // then interface order.
        let mut attached: BTreeMap<&Arc<str>, Vec<&PeerEndpoint>> = BTreeMap::new();
        for (peer, names) in &tracker.attachments {
            for name in names {
                attached.entry(name).or_default().push(peer);
            }
        }
        tracker
            .definitions
            .values()
            .filter(|state| !state.definition.retiring)
            .map(|state| {
                let definition = &state.definition;
                ConditionalAdvertisementStatus {
                    name: Arc::clone(&definition.name),
                    advertise_if: definition.advertise_if,
                    conditions: definition
                        .condition_prefixes
                        .iter()
                        .zip(&state.matches.entries)
                        .map(|(entry, matches)| self.condition_entry_status(*entry, matches))
                        .collect(),
                    observed: state.observed.label(),
                    observed_for: now.saturating_duration_since(state.observed_since),
                    applied: state.applied.label(),
                    settle_time: definition.settle_time,
                    settle_remaining: state
                        .deadline
                        .map(|deadline| deadline.saturating_duration_since(now)),
                    selection_deferred: self.condition_deferred(definition),
                    attached_neighbors: attached
                        .remove(&definition.name)
                        .into_iter()
                        .flatten()
                        .cloned()
                        .collect(),
                }
            })
            .collect()
    }

    /// One entry's status from its own tracked verdicts: a count and at
    /// most [`CONDITION_STATUS_SAMPLE`] prefixes, whatever the range holds.
    #[cfg_attr(
        not(test),
        expect(
            clippy::unused_self,
            reason = "self carries the test-only status work counter"
        )
    )]
    fn condition_entry_status(
        &self,
        entry: PrefixSetEntry,
        matches: &EntryMatches,
    ) -> ConditionEntryStatus {
        let present_sample: Vec<Prefix> = matches
            .present
            .iter()
            .take(CONDITION_STATUS_SAMPLE)
            .copied()
            .collect();
        #[cfg(test)]
        self.conditional_advertisements
            .status_prefix_visits
            .fetch_add(present_sample.len(), std::sync::atomic::Ordering::Relaxed);
        let state = if !matches.present.is_empty() {
            ConditionObservation::Present
        } else if !matches.unknown.is_empty() {
            ConditionObservation::Unknown
        } else {
            ConditionObservation::Absent
        };
        ConditionEntryStatus {
            entry,
            state: state.label(),
            present_count: matches.present.len(),
            present_sample,
        }
    }

    #[cfg(test)]
    pub(super) fn conditional_advertisement_status_prefix_visits(&self) -> usize {
        self.conditional_advertisements
            .status_prefix_visits
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn conditional_advertisement_state(
        &self,
        name: &str,
    ) -> Option<(
        ConditionObservation,
        AppliedConditionalState,
        Option<Instant>,
    )> {
        self.conditional_advertisements
            .definitions
            .get(name)
            .map(|state| (state.observed, state.applied, state.deadline))
    }

    #[cfg(test)]
    pub(super) fn conditional_advertisement_candidate_visits(&self) -> usize {
        self.conditional_advertisements
            .candidate_visits
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Gate step name in the explain ladder.
pub(super) const CONDITIONAL_GATE: &str = "conditional_advertisement";

/// One attached definition as the export gate sees it.
pub(super) struct GateEntry {
    name: Arc<str>,
    /// `None` only if an attachment names a definition the install lacks,
    /// which the atomic install rules out; the gate then fails closed.
    definition: Option<Arc<ConditionalAdvertisement>>,
    applied: AppliedConditionalState,
    /// Explain-only rendering of the condition; empty on live paths.
    condition: String,
}

/// The conditional-advertisement gate for one target peer (ADR-0137
/// Decision 4): its attached definitions in configured order.
pub(super) struct ConditionalGate {
    entries: Vec<GateEntry>,
    /// Empty for dataset-free decisions. Otherwise export first, then
    /// one slot per entry in attachment order, including inactive entries.
    frames: Vec<PinnedFrame>,
}

/// One candidate's gate outcome.
pub(super) enum ConditionalVerdict<'g> {
    /// No conditional advertisement is attached to the target.
    NotAttached,
    /// No attached definition suppresses the route. Carries the first
    /// advertising definition, which explain names as the permit.
    Pass(Option<&'g GateEntry>),
    /// A non-advertising definition's `advertise_policy` selected the route.
    Suppressed(&'g GateEntry),
    /// A non-advertising definition's `advertise_policy` failed; fail closed.
    EvalError(&'g GateEntry, rustbgpd_policy::EvalError),
}

#[cfg(test)]
thread_local! {
    /// Publish after one advertise policy has decided, before the next walk.
    pub(super) static AFTER_ADVERTISE_POLICY: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

impl ConditionalGate {
    pub(super) fn export_frame(&self) -> Option<&PinnedFrame> {
        self.frames.first()
    }

    /// Live export keeps the installed chain's counters. Ungated peers
    /// use the ordinary policy walk without constructing any frames here.
    pub(super) fn evaluate_export(
        gate: Option<&Self>,
        export: Option<&PolicyChain>,
        ctx: &RouteContext<'_>,
    ) -> (PolicyResult, PolicyEvaluation) {
        if let (Some(frame), Some(chain)) = (gate.and_then(Self::export_frame), export) {
            frame.evaluate_with_attribution(chain.compiled(), ctx, Some(chain.hit_counters()))
        } else {
            rustbgpd_policy::evaluate_chain_with_attribution(export, ctx)
        }
    }

    /// Whether a predicate the gate may evaluate reads the AS-path string.
    pub(super) fn requires_as_path_string(gate: Option<&Self>) -> bool {
        gate.is_some_and(|gate| {
            gate.entries.iter().any(|entry| {
                entry.applied != AppliedConditionalState::Advertise
                    && entry.definition.as_ref().is_some_and(|definition| {
                        definition.advertise_policy.requires_as_path_string()
                    })
            })
        })
    }

    /// Evaluate the gate for one candidate. `ctx` is the export chain's
    /// context: the candidate's source attributes with the target peer's
    /// context. Advertising definitions are never evaluated; only a clean
    /// rejection by every other attached definition passes.
    pub(super) fn evaluate<'g>(
        gate: Option<&'g Self>,
        ctx: &RouteContext<'_>,
    ) -> ConditionalVerdict<'g> {
        let Some(gate) = gate else {
            return ConditionalVerdict::NotAttached;
        };
        for (index, entry) in gate.entries.iter().enumerate() {
            if entry.applied == AppliedConditionalState::Advertise {
                continue;
            }
            let Some(definition) = &entry.definition else {
                return ConditionalVerdict::Suppressed(entry);
            };
            let chain = definition.advertise_policy.compiled();
            let (_, evaluation) = match gate.frames.get(index + 1) {
                Some(frame) => frame.evaluate_with_attribution(chain, ctx, None),
                None => chain.evaluate_with_attribution(ctx),
            };
            #[cfg(test)]
            if let Some(publish) = AFTER_ADVERTISE_POLICY.take() {
                publish();
            }
            if let Some(error) = evaluation.eval_error {
                return ConditionalVerdict::EvalError(entry, error);
            }
            if evaluation.action == PolicyAction::Permit {
                return ConditionalVerdict::Suppressed(entry);
            }
        }
        ConditionalVerdict::Pass(
            gate.entries
                .iter()
                .find(|entry| entry.applied == AppliedConditionalState::Advertise),
        )
    }
}

impl ConditionalVerdict<'_> {
    /// Suppression is a silent withdraw, never a policy denial.
    pub(super) const fn suppresses(&self) -> bool {
        matches!(self, Self::Suppressed(_) | Self::EvalError(..))
    }

    pub(super) const fn code(&self) -> &'static str {
        match self {
            Self::Suppressed(_) => "conditional_advertisement_suppressed",
            Self::EvalError(..) => "conditional_advertisement_eval_error",
            Self::NotAttached | Self::Pass(_) => CONDITIONAL_GATE,
        }
    }

    pub(super) const fn verdict(&self) -> crate::update::ExportGateVerdict {
        use crate::update::ExportGateVerdict::{NotApplicable, Pass, Stop};
        match self {
            Self::Suppressed(_) | Self::EvalError(..) => Stop,
            Self::Pass(Some(_)) => Pass,
            Self::NotAttached | Self::Pass(None) => NotApplicable,
        }
    }

    pub(super) fn detail(&self) -> String {
        match self {
            Self::NotAttached => "no conditional advertisement attached".to_string(),
            Self::Pass(None) => "route not selected by any attached advertise policy".to_string(),
            Self::Pass(Some(entry)) => format!(
                "conditional advertisement {} permits: {}",
                entry.name, entry.condition
            ),
            Self::Suppressed(entry) => format!(
                "suppressed by conditional advertisement {}: {}",
                entry.name, entry.condition
            ),
            Self::EvalError(entry, error) => format!(
                "suppressed by conditional advertisement {}: advertise_policy {} failed in term {} \
                 (evaluation error); failing closed",
                entry.name,
                error.policy.as_deref().unwrap_or("inline"),
                error.term.as_deref().unwrap_or("unnamed"),
            ),
        }
    }

    /// Explain ladder step for this outcome.
    pub(super) fn step(&self) -> crate::update::ExportGateStep {
        crate::update::ExportGateStep {
            gate: CONDITIONAL_GATE,
            code: self.code(),
            verdict: self.verdict(),
            detail: self.detail(),
        }
    }
}
