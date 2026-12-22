//! Route sources whose return End-of-RIB waits for after a planned restart.
//!
//! RFC 4724 §4.2 has a Graceful Restart helper remove every route it still
//! holds stale from us at our End-of-RIB. A helper that returns before the
//! neighbor its routes came from would therefore lose them until that
//! neighbor has resent its table. While a configured Graceful Restart
//! neighbor of a family is still missing, or is back but has not sent its own
//! End-of-RIB, our End-of-RIB for the family waits
//! ([`EorHold::RouteSources`](super::eor_hold::EorHold::RouteSources)).
//! Selection, announcements and withdrawals do not wait.
//!
//! This is not the selection gate: the gate ignores a neighbor that is not
//! back yet, and stops tracking sessions once its family is released.
//!
//! A missing neighbor is waited for until [`EOR_SOURCE_RETURN_LIMIT`] after
//! daemon start; one that is back, until the restart-marker deadline. The
//! wait only shrinks: a neighbor that is done, or excluded, never rejoins it.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_wire::{Afi, Safi};
use tokio::time::Instant;
use tracing::{info, warn};

use super::eor_grace::EorGraceTarget;
use super::{PeerSelectionDeferralContext, RibManager, SelectionDeferralWaiterConfig};
use crate::PeerId;

/// How long after daemon start End-of-RIB waits for a configured neighbor
/// that has no session.
pub(super) const EOR_SOURCE_RETURN_LIMIT: Duration = Duration::from_secs(30);

/// Neighbors named in the log line at a limit.
const NAMED_SOURCES: usize = 16;

/// One family's awaited neighbors, and whether each has a session.
type Sources = HashMap<EorGraceTarget, bool>;

/// The wait, dropped once no family has a neighbor left in it.
#[derive(Debug)]
pub(super) struct EorSources {
    /// Limit for neighbors without a session; `None` once it has passed.
    return_by: Option<Instant>,
    /// The restart-marker deadline: ends the whole wait.
    deadline: Instant,
    /// Never holds an empty family.
    waiting: HashMap<(Afi, Safi), Sources>,
}

/// The name `peer` is waited for under, if it is.
fn target_of(sources: &Sources, peer: PeerId) -> Option<EorGraceTarget> {
    let addressed = EorGraceTarget::Peer(peer);
    if sources.contains_key(&addressed) {
        return Some(addressed);
    }
    peer.interface()
        .map(EorGraceTarget::Interface)
        .filter(|target| sources.contains_key(target))
}

fn warn_given_up(names: BTreeSet<String>) {
    let count = names.len();
    if count == 0 {
        return;
    }
    let names: Vec<String> = names.into_iter().take(NAMED_SOURCES).collect();
    warn!(
        count,
        neighbors = %names.join(","),
        "planned restart: End-of-RIB no longer waits for these Graceful Restart neighbors; when End-of-RIB reaches a helper, it removes the routes it still holds stale from before the restart"
    );
}

impl RibManager {
    /// Install the wait of a planned restart before the actor starts. A cold
    /// start installs none. `sources` are the configured Graceful Restart
    /// neighbors that may connect; `start` is daemon start.
    ///
    /// RT-Constrain is left out: a peer may hold its VPN routes back until
    /// our RT-Constrain End-of-RIB (RFC 4684 §6), which would delay routes.
    #[must_use]
    pub fn with_eor_source_wait(
        mut self,
        sources: impl IntoIterator<Item = SelectionDeferralWaiterConfig>,
        start: Instant,
        deadline: Instant,
    ) -> Self {
        let mut waiting: HashMap<(Afi, Safi), Sources> = HashMap::new();
        for source in sources {
            for family in source.families {
                if family != crate::route::RtcRibRouteKey::afi_safi() {
                    let sources = waiting.entry(family).or_default();
                    sources.insert(source.peer.clone(), false);
                }
            }
        }
        if !waiting.is_empty() {
            info!(
                return_limit_secs = EOR_SOURCE_RETURN_LIMIT.as_secs(),
                "planned restart: End-of-RIB toward Graceful Restart helpers waits for the configured Graceful Restart neighbors to return"
            );
            self.eor_sources = Some(EorSources {
                return_by: Some(start + EOR_SOURCE_RETURN_LIMIT),
                deadline,
                waiting,
            });
        }
        self
    }

    /// Apply `change` to every family, and release the markers of a family
    /// it leaves without an awaited neighbor: queued here, one step each, and
    /// sent by the paged marker ticks. Keys kept for deleted routes retire in
    /// pages after the last family, before that in each helper's next flush.
    fn change_eor_sources(&mut self, mut change: impl FnMut((Afi, Safi), &mut Sources)) {
        let Some(wait) = self.eor_sources.as_mut() else {
            return;
        };
        let mut released = Vec::new();
        wait.waiting.retain(|&family, sources| {
            change(family, sources);
            if sources.is_empty() {
                released.push(family);
            }
            !sources.is_empty()
        });
        if wait.waiting.is_empty() {
            self.eor_sources = None;
        }
        if !released.is_empty() {
            self.eor.queue_released_markers(&released);
            self.schedule_release_helper_retirement();
        }
    }

    /// Whether End-of-RIB (of `family`, when given) still waits for a source.
    pub(super) fn eor_sources_awaited(&self, family: Option<(Afi, Safi)>) -> bool {
        self.eor_sources
            .as_ref()
            .is_some_and(|wait| family.is_none_or(|family| wait.waiting.contains_key(&family)))
    }

    /// What the OPEN of `peer`'s current session said, if it was staged.
    fn eor_source_open(&self, peer: PeerId) -> Option<&PeerSelectionDeferralContext> {
        self.live_sessions.get(&peer)?.last()?.gr_context.as_ref()
    }

    /// Whether the wait holds `family`'s End-of-RIB toward `peer`: only a
    /// helper keeps stale routes, and one with Restart State set needs our
    /// End-of-RIB for its own route selection (RFC 4724 §4.1).
    pub(super) fn eor_sources_held(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        self.eor_sources_awaited(Some(family))
            && self
                .eor_source_open(peer)
                .is_some_and(|open| open.peer_gr_helper && !open.peer_restart_state)
    }

    /// Update `peer` in each family it is awaited in: `next` returns whether
    /// it has a session, or `None` to stop waiting for it.
    fn change_eor_source(
        &mut self,
        peer: PeerId,
        next: impl Fn((Afi, Safi), &EorGraceTarget, bool) -> Option<bool>,
    ) {
        self.change_eor_sources(|family, sources| {
            if let Some(target) = target_of(sources, peer) {
                match next(family, &target, sources[&target]) {
                    Some(up) => sources.insert(target, up),
                    None => sources.remove(&target),
                };
            }
        });
    }

    /// `peer` has a session: wait for its End-of-RIB, or stop waiting where
    /// none is owed (Restart State, or no Graceful Restart for the family).
    /// A collision survivor's End-of-RIB may be gone already, so it must be
    /// able to answer the refresh it is asked for. Without the staged OPEN
    /// the neighbor still counts as missing.
    pub(super) fn eor_source_up(&mut self, peer: PeerId, failback: bool) {
        if self.eor_sources.is_none() {
            return;
        }
        let Some(open) = self.eor_source_open(peer).cloned() else {
            return;
        };
        self.change_eor_source(peer, |family, _, _| {
            let refreshes =
                open.peer_enhanced_refresh && crate::route::requests_route_refresh(family);
            (!open.peer_restart_state
                && open.peer_gr_families.contains(&family)
                && (!failback || refreshes))
                .then_some(true)
        });
    }

    /// `peer`'s last session ended: it is missing again until the return
    /// limit, or no longer waited for once that has passed.
    pub(super) fn eor_source_down(&mut self, peer: PeerId) {
        let Some(wait) = &self.eor_sources else {
            return;
        };
        let before_limit = wait.return_by.is_some();
        let awaited = wait.waiting.values().filter(|_| !before_limit);
        let names = awaited.filter_map(|sources| Some(target_of(sources, peer)?.to_string()));
        let given_up = names.collect();
        self.change_eor_source(peer, |_, _, _| before_limit.then_some(false));
        warn_given_up(given_up);
    }

    /// `peer`'s current session has sent its whole `synced` table: its
    /// End-of-RIB, or the end of an enhanced refresh.
    pub(super) fn eor_source_synced(&mut self, peer: PeerId, synced: (Afi, Safi)) {
        self.change_eor_source(peer, |family, _, up| (family != synced).then_some(up));
    }

    /// Configuration removed `peer`. An interface-only neighbor that only
    /// lost its endpoint (`keep_series`) stays awaited.
    pub(super) fn eor_source_deleted(&mut self, peer: PeerId, keep_series: bool) {
        self.change_eor_source(peer, |_, target, up| {
            (keep_series && matches!(target, EorGraceTarget::Interface(_))).then_some(up)
        });
    }

    /// Configuration removed the interface-only neighbor on `interface`.
    pub(super) fn retire_eor_source_interface(&mut self, interface: &Arc<str>) {
        let target = EorGraceTarget::Interface(Arc::clone(interface));
        self.change_eor_sources(|_, sources| {
            sources.remove(&target);
        });
    }

    pub(super) fn next_eor_source_deadline(&self) -> Option<Instant> {
        self.eor_sources
            .as_ref()
            .map(|wait| wait.return_by.unwrap_or(wait.deadline).min(wait.deadline))
    }

    /// Stop waiting for whom a limit at or before `due` covers: neighbors
    /// without a session at the return limit, everyone at the marker deadline.
    pub(super) fn expire_eor_sources(&mut self, due: Instant) {
        let Some(wait) = self.eor_sources.as_mut() else {
            return;
        };
        let marker_over = wait.deadline <= due;
        if !marker_over && wait.return_by.is_none_or(|by| by > due) {
            return;
        }
        wait.return_by = None;
        let mut names = BTreeSet::new();
        self.change_eor_sources(|_, sources| {
            sources.retain(|target, up| {
                let keep = *up && !marker_over;
                if !keep {
                    names.insert(target.to_string());
                }
                keep
            });
        });
        warn_given_up(names);
    }
}
