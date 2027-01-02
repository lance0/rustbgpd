//! RFC 5882 BGP/BFD coupling (ADR-0067 step 4).
//!
//! `PeerManager` owns the desired BFD session set and consumes session state
//! changes; the BFD actor is a pure session-runner that reconciles the desired
//! set and never learns BGP internals. This module holds the coupling state and
//! the non-strict teardown / strict withhold logic.
//!
//! The coupling is **level-triggered**, not edge-triggered: a strict peer is
//! always added/enabled withheld (`bfd_should_withhold`), and the actor
//! re-confirms each session's current state on reconcile (an "ack",
//! with no previous state). A withhold is released only when BFD is confirmed
//! to permit BGP (Up, or a remote `AdminDown` per RFC 5882 §4.1) — via either a
//! real transition or an ack. So `PeerManager` never trusts a cached BFD state:
//! a strict re-enable advances the revision (restarting BFD so strict waits for
//! a fresh handshake) and an unchanged re-enable, startup registration, or
//! crash replacement never deadlocks waiting for an edge that won't come. The active-open lifecycle gates
//! on `bfd_should_withhold`; the passive/inbound path gates on the *current*
//! held state (`bfd_withholding`), including while an existing session survives
//! the end of a remote administrative permit.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use tokio::sync::{mpsc, oneshot, watch};
use tracing::{info, warn};

use rustbgpd_transport::link::BfdPermit;
use rustbgpd_transport::{LinkStateFeed, PeerCommand};

use crate::bfd_runtime::{
    BfdReloadCommand, BfdRuntimeConfig, BfdSessionParams, BfdStateChange, BfdStateChangeReceiver,
    PreparedRuntime, WAITING_INTERFACE_SCOPE, prepare_reload,
};

use super::{OperatorReadAdmission, PeerKey, PeerManager};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BfdIntent {
    Start,
    Withhold,
    Down,
}

impl BfdIntent {
    fn command(self, links: &LinkStateFeed) -> Option<PeerCommand> {
        match self {
            Self::Start => links.bfd_permits_start().then_some(PeerCommand::Start),
            Self::Withhold => Some(PeerCommand::BfdWithhold),
            Self::Down => Some(PeerCommand::BfdDown),
        }
    }
}

#[derive(Clone, Copy)]
struct BfdCommandRetry {
    session_id: u64,
    revision: Option<u64>,
    intent: BfdIntent,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BfdHold {
    /// Waiting for the first Start. No BGP session to stop, but it can keep
    /// routes of the session it replaced.
    Initial,
    /// Waiting for confirmation or for room to send Start. BGP may still
    /// be running: the previous stop may never have reached the session.
    Recheck,
    /// Strict admission only. An Established session may still need a Down.
    Admission,
    /// A failure survives relaxation of strict mode.
    Failure,
}

/// State for RFC 5882 coupling, owned by `PeerManager`.
pub(super) struct BfdCoupling {
    reload_tx: Option<mpsc::Sender<BfdReloadCommand>>,
    /// Socket families stay open after the last member leaves.
    pub(super) opened: BfdRuntimeConfig,
    next_revision: u64,
    /// During a generation, lifecycle mutations must not publish partial BFD membership.
    pub(super) reloading: bool,
    /// The startup registration operation resyncs unchanged membership once at its end.
    pub(super) registering: bool,
    #[cfg(test)]
    pub(super) desired_publications: usize,
    /// The next socket preflight's result, instead of opening real sockets.
    #[cfg(test)]
    pub(super) socket_preflight: Option<Result<Option<PreparedRuntime>, String>>,
    /// The next membership derivation's error, standing in for an interface
    /// scope that vanishes after the neighbor resolved.
    #[cfg(test)]
    pub(super) derivation_failure: Option<String>,
    /// Inner compensation must read accepted strict settings without losing
    /// the candidate needed to fence an uncertain rollback.
    rollback_lookup: bool,
    retries: BTreeMap<IpAddr, BfdCommandRetry>,
    retry_at: Option<tokio::time::Instant>,
    retry_cursor: Option<IpAddr>,
    pub(super) prior_held: HashMap<IpAddr, BfdHold>,
    pub(super) pending: Option<HashMap<IpAddr, BfdSessionParams>>,
    /// Publishes the desired session set to the actor (level-triggered).
    desired_tx: watch::Sender<BfdRuntimeConfig>,
    /// Session state changes from the actor (per-peer coalescing, latest state
    /// wins; a real transition is never masked by an ack). Read by the run
    /// loop and by a policy walk's seams.
    state_change_rx: Option<BfdStateChangeReceiver>,
    /// Accepted BFD membership; the published set overlays live admin state.
    pub(super) configured: HashMap<IpAddr, BfdSessionParams>,
    /// Configured peers whose BFD session should NOT run because the neighbor
    /// was administratively disabled or deleted. A configured peer's session is
    /// enabled by default — crucially, this is tracked explicitly rather than
    /// derived from `self.peers` membership, because static peers are added
    /// asynchronously after the run loop starts (deriving from membership would
    /// publish them disabled during that window and churn the actor). Cleared on
    /// enable / (re-)add.
    disabled: HashSet<IpAddr>,
    /// Peers whose BGP session is currently held down by a BFD-down event
    /// (non-strict) or withheld pending BFD permitting BGP (strict). The actor's
    /// reconcile "ack" (a level re-report of the current session state) or a
    /// fresh transition releases the hold once BFD permits BGP — so the strict
    /// withhold is level-triggered without `PeerManager` caching a (possibly
    /// stale) BFD state.
    pub(super) held_down: HashMap<IpAddr, BfdHold>,
    /// Members registered at runtime rather than derived from neighbor
    /// configuration: an interface-only neighbor's binding (ADR-0142) and a
    /// session accepted through a `[[dynamic_neighbors]]` range that runs
    /// BFD. A reload rebuilds them from the candidate; the binding, not the
    /// scope refresh, moves a binding's member.
    pub(super) bound: HashSet<IpAddr>,
    /// The bound members a staged reload settles on, applied with it.
    pending_bound: Option<HashSet<IpAddr>>,
    /// Range placeholders whose socket families a staged change opens,
    /// recorded as opened once the actor acknowledges it.
    pub(super) pending_probes: Vec<BfdSessionParams>,
}

/// Names a neighbor to the BFD roster, which knows neighbors by address and
/// holds those of the global table only: a neighbor in a VRF has no BFD
/// session, whatever a neighbor at the same address has.
pub(super) trait BfdPeer {
    fn bfd_address(self) -> Option<IpAddr>;
}

impl BfdPeer for &PeerKey {
    fn bfd_address(self) -> Option<IpAddr> {
        self.vrf.is_none().then_some(self.address)
    }
}

/// An address the roster itself holds.
impl BfdPeer for IpAddr {
    fn bfd_address(self) -> Option<IpAddr> {
        Some(self)
    }
}

impl BfdPeer for &IpAddr {
    fn bfd_address(self) -> Option<IpAddr> {
        Some(*self)
    }
}

impl PeerManager {
    /// Attach the BFD coupling channels (ADR-0067 step 4). Called once at
    /// startup, including when no neighbor yet configures BFD.
    #[must_use]
    pub fn with_bfd_coupling(
        mut self,
        desired_tx: watch::Sender<BfdRuntimeConfig>,
        state_change_rx: BfdStateChangeReceiver,
        mut configured: HashMap<IpAddr, BfdSessionParams>,
    ) -> Self {
        // Startup opened the families of the dynamic ranges that run BFD too.
        let probes = crate::bfd_runtime::dynamic_range_socket_probes(&self.current_config)
            .unwrap_or_default();
        let mut opened = BfdRuntimeConfig {
            sessions: configured.values().cloned().chain(probes).collect(),
        };
        opened
            .sessions
            .sort_by_key(|params| (params.peer.is_ipv6(), params.multihop));
        opened
            .sessions
            .dedup_by_key(|params| (params.peer.is_ipv6(), params.multihop));
        let next_revision = configured
            .values()
            .map(|params| params.revision)
            .max()
            .map_or(1, |rev| rev.saturating_add(1));
        // Startup params carry the resolved administrative state of each
        // configured neighbor. Seed the live admin overlay from it so the
        // manager's first publication does not start an administratively
        // down neighbor's BFD session before registration.
        let mut disabled = HashSet::new();
        for params in configured.values_mut() {
            seed_bfd_admin_state(params, &mut disabled);
        }
        self.bfd_coupling = Some(BfdCoupling {
            reload_tx: None,
            opened,
            next_revision,
            reloading: false,
            registering: false,
            #[cfg(test)]
            desired_publications: 0,
            #[cfg(test)]
            socket_preflight: None,
            #[cfg(test)]
            derivation_failure: None,
            rollback_lookup: false,
            retries: BTreeMap::new(),
            retry_at: None,
            retry_cursor: None,
            prior_held: HashMap::new(),
            pending: None,
            desired_tx,
            state_change_rx: Some(state_change_rx),
            configured,
            disabled,
            held_down: HashMap::new(),
            bound: HashSet::new(),
            pending_bound: None,
            pending_probes: Vec::new(),
        });
        self
    }

    /// Attach the actor's acknowledged reload channel, including when startup has no BFD.
    #[must_use]
    pub fn with_bfd_reload(mut self, reload_tx: mpsc::Sender<BfdReloadCommand>) -> Self {
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            coupling.reload_tx = Some(reload_tx);
        }
        self
    }

    /// Refuse a candidate that changes or removes a profile the running
    /// config uses. A session left over from a removed range is no user: it
    /// keeps the timers it registered.
    pub(super) fn check_bfd_profiles(
        &self,
        candidate: &crate::config::Config,
    ) -> Result<(), String> {
        let current = &self.current_config;
        let users = crate::config::BfdProfileDiff::between(current, candidate).users(current);
        if users.is_empty() {
            Ok(())
        } else {
            Err(crate::config::bfd_profile_message(&users))
        }
    }

    pub(super) fn prepare_bfd_reload(
        &mut self,
        candidate: &crate::config::Config,
    ) -> Result<Option<PreparedRuntime>, String> {
        self.check_bfd_profiles(candidate)?;
        let mut bound = self.rebuild_bound_bfd_sessions(candidate)?;
        bound.extend(self.rebuild_dynamic_bfd_sessions(candidate)?);
        let probes = crate::bfd_runtime::dynamic_range_socket_probes(candidate)
            .map_err(|error| error.to_string())?;
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return Ok(None);
        };
        let pending_bound = bound.iter().map(|params| params.peer).collect();
        let mut desired =
            BfdRuntimeConfig::from_reload(candidate, &self.current_config, &coupling.configured)
                .map_err(|error| error.to_string())?;
        // A binding's session is not in configuration: every live binding's
        // is rebuilt from the candidate, so enabling, disabling or editing
        // its BFD applies, and an unchanged one keeps its revision.
        desired.sessions.extend(bound);
        for params in &mut desired.sessions {
            if let Some(old) = coupling.configured.get(&params.peer) {
                params.revision = old.revision;
                // Strict is admission metadata, not BFD session identity.
                let mut prior = old.clone();
                prior.strict = params.strict;
                if prior == *params {
                    continue;
                }
            }
            params.revision = coupling.next_revision;
            coupling.next_revision = coupling
                .next_revision
                .checked_add(1)
                .ok_or("BFD session revision exhausted")?;
        }
        let sockets = BfdRuntimeConfig {
            sessions: desired
                .sessions
                .iter()
                .cloned()
                .chain(probes.clone())
                .collect(),
        };
        let prepared = coupling.preflight_sockets(&sockets)?;
        coupling.prior_held.clone_from(&coupling.held_down);
        coupling.pending = Some(
            desired
                .sessions
                .into_iter()
                .map(|params| (params.peer, params))
                .collect(),
        );
        // Staged only once preparation succeeds: a rejected one stages nothing.
        coupling.pending_bound = Some(pending_bound);
        coupling.pending_probes = probes;
        coupling.reloading = true;
        coupling.rollback_lookup = false;
        Ok(prepared)
    }

    /// Every live binding's session as `candidate` configures it, for the
    /// binding's endpoint; a neighbor that runs no BFD there has none.
    fn rebuild_bound_bfd_sessions(
        &self,
        candidate: &crate::config::Config,
    ) -> Result<Vec<BfdSessionParams>, String> {
        let mut sessions = Vec::new();
        for (interface, address, ifindex) in self.unnumbered_bindings() {
            let Some(neighbor) = candidate.neighbors.interface_only_on(&interface) else {
                continue;
            };
            if let Some(params) = crate::bfd_runtime::bound_session_params(
                candidate, neighbor, &interface, address, ifindex,
            )
            .map_err(|error| error.to_string())?
            {
                sessions.push(params);
            }
        }
        Ok(sessions)
    }

    /// Every live dynamic session's BFD session as `candidate`'s range for it
    /// configures it; a session whose range is gone or runs no BFD has none,
    /// nor has one whose address `candidate` gives to a static neighbor.
    fn rebuild_dynamic_bfd_sessions(
        &self,
        candidate: &crate::config::Config,
    ) -> Result<Vec<BfdSessionParams>, String> {
        let mut sessions = Vec::new();
        for (key, managed) in &self.peers {
            let Some(accepted) = managed
                .accepted_dynamic_range
                .as_ref()
                .filter(|_| managed.is_dynamic && key.vrf.is_none())
            else {
                continue;
            };
            if candidate.neighbor_record(key).is_some() {
                continue;
            }
            let Some(range) = accepted_range(candidate, accepted) else {
                // A removed range's sessions run on until they end, with
                // the BFD session they registered.
                if let Some(member) = self.bfd_coupling.as_ref().and_then(|coupling| {
                    coupling
                        .configured
                        .get(&key.address)
                        .filter(|_| coupling.bound.contains(&key.address))
                }) {
                    sessions.push(member.clone());
                }
                continue;
            };
            if let Some(params) =
                crate::bfd_runtime::dynamic_session_params(candidate, range, key.address)
                    .map_err(|error| error.to_string())?
            {
                sessions.push(params);
            }
        }
        Ok(sessions)
    }

    /// The BFD session a connection from `peer` accepted through `accepted`
    /// registers, or `None` when its range runs no BFD. Refused, before the
    /// session is spawned, when the session could not be registered without
    /// waiting on the BFD actor: a membership change is in progress, or the
    /// range's socket family is not open (startup and reloads open it). The
    /// caller drops the connection; the peer retries.
    pub(super) fn dynamic_bfd_admission(
        &self,
        accepted: &super::dynamic::AcceptedDynamicRange,
        peer: IpAddr,
    ) -> Result<Option<BfdSessionParams>, String> {
        let Some(params) = dynamic_bfd_params(&self.current_config, accepted, peer)? else {
            return Ok(None);
        };
        let coupling = self.bfd_coupling.as_ref().ok_or("BFD is not running")?;
        if coupling.reloading {
            return Err("a BFD membership change is in progress".into());
        }
        if !coupling
            .opened
            .sessions
            .iter()
            .any(|old| old.peer.is_ipv6() == peer.is_ipv6() && !old.multihop)
        {
            return Err("the range's BFD socket family is not open".into());
        }
        Ok(Some(params))
    }

    /// Register an accepted dynamic session's BFD session under a fresh
    /// revision. Published level-triggered, as an admin enable is: the
    /// accept never waits on the BFD actor, and a range runs no strict
    /// sessions whose admission would need its acknowledgement.
    pub(super) fn register_dynamic_bfd(&mut self, mut params: BfdSessionParams) {
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return;
        };
        let peer = params.peer;
        params.revision = coupling.next_revision;
        coupling.next_revision = coupling.next_revision.saturating_add(1);
        coupling.configured.insert(peer, params);
        coupling.bound.insert(peer);
        coupling.disabled.remove(&peer);
        // A new session starts with no BFD admission state.
        coupling.held_down.remove(&peer);
        self.republish_bfd_desired();
    }

    /// Open the BFD socket families of the ranges `candidate` adds, before a
    /// sequential SIGHUP's first effect: the membership is unchanged, and
    /// prepared sockets reach the actor through the acknowledged commit. A
    /// lost acknowledgement fences BFD as an uncertain generation does.
    pub(super) async fn open_dynamic_bfd_sockets(
        &mut self,
        candidate: &crate::config::Config,
    ) -> super::DynamicBfdSocketOutcome {
        use super::DynamicBfdSocketOutcome;
        match crate::bfd_runtime::dynamic_range_socket_probes(candidate) {
            Ok(probes) => self.open_bfd_sockets(probes).await,
            Err(error) => DynamicBfdSocketOutcome::Rejected(error.to_string()),
        }
    }

    /// Open the socket families `probes` need through the acknowledged
    /// commit, leaving the membership unchanged.
    async fn open_bfd_sockets(
        &mut self,
        probes: Vec<BfdSessionParams>,
    ) -> super::DynamicBfdSocketOutcome {
        use super::DynamicBfdSocketOutcome;
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return if probes.is_empty() {
                DynamicBfdSocketOutcome::Ready
            } else {
                DynamicBfdSocketOutcome::Rejected("BFD is not running".into())
            };
        };
        if coupling.reloading {
            return DynamicBfdSocketOutcome::Rejected(
                "a BFD membership change is in progress".into(),
            );
        }
        let prepared = match coupling.preflight_sockets(&BfdRuntimeConfig {
            sessions: probes.clone(),
        }) {
            Ok(Some(prepared)) => prepared,
            Ok(None) => return DynamicBfdSocketOutcome::Ready,
            Err(error) => return DynamicBfdSocketOutcome::Rejected(error),
        };
        coupling.prior_held.clone_from(&coupling.held_down);
        coupling.pending = Some(coupling.configured.clone());
        coupling.pending_bound = None;
        coupling.pending_probes = probes;
        coupling.reloading = true;
        coupling.rollback_lookup = false;
        match self.commit_bfd_reload(Some(prepared)).await {
            Ok(()) => DynamicBfdSocketOutcome::Ready,
            Err(error) => {
                self.fence_bfd_reload().await;
                DynamicBfdSocketOutcome::Ambiguous(error)
            }
        }
    }

    /// Open the socket family of `peer`'s member before the peer is added,
    /// when no session has needed it yet: a runtime-created neighbor can be
    /// the first in its family. A generation preflights its own sockets. An
    /// unacknowledged commit fences BFD, as an uncertain generation does.
    pub(super) async fn open_bfd_member_family(
        &mut self,
        peer: IpAddr,
    ) -> super::DynamicBfdSocketOutcome {
        let Some(member) = self
            .bfd_coupling
            .as_ref()
            .filter(|coupling| !coupling.reloading)
            .and_then(|coupling| coupling.configured.get(&peer))
            .cloned()
        else {
            return super::DynamicBfdSocketOutcome::Ready;
        };
        self.open_bfd_sockets(vec![member]).await
    }

    /// Follow a configuration snapshot change outside a generation (runtime
    /// neighbor create and delete; config transactions that would change BFD
    /// membership are rejected at plan time) with the static BFD
    /// membership it implies; a generation stages its own. A neighbor that
    /// now resolves BFD gets a session under a fresh revision, published
    /// level-triggered as at startup: adding the peer withholds a strict one
    /// until that revision reports Up. A neighbor that no longer resolves BFD
    /// loses its session and any BFD hold. Unchanged members keep their
    /// revision; runtime-registered members are not configuration's. A
    /// membership that cannot be derived (an interface scope that no longer
    /// resolves) is an error, and the membership is left unchanged.
    pub(super) fn follow_bfd_membership(
        &mut self,
        previous: &crate::config::Config,
    ) -> Result<(), String> {
        if self
            .bfd_coupling
            .as_ref()
            .is_none_or(|coupling| coupling.reloading)
        {
            return Ok(());
        }
        if !crate::config::bfd_member_attachments_changed(previous, &self.current_config) {
            return Ok(());
        }
        #[cfg(test)]
        if let Some(error) = self
            .bfd_coupling
            .as_mut()
            .and_then(|coupling| coupling.derivation_failure.take())
        {
            return Err(error);
        }
        let coupling = self.bfd_coupling.as_ref().expect("checked above");
        let sessions = |config| {
            BfdRuntimeConfig::from_reload(config, previous, &coupling.configured).map(|set| {
                set.sessions
                    .into_iter()
                    .map(|params| (params.peer, params))
                    .collect::<HashMap<_, _>>()
            })
        };
        let (old, mut new) = match (sessions(previous), sessions(&self.current_config)) {
            (Ok(old), Ok(new)) => (old, new),
            (Err(error), _) | (_, Err(error)) => return Err(error.to_string()),
        };
        // A timed-out binding can still own the address without a live
        // peer. Never skip a new static member and start it without BFD.
        if let Some(peer) = coupling
            .bound
            .iter()
            .find(|peer| new.contains_key(peer) && !old.contains_key(peer))
        {
            return Err(format!(
                "BFD registration at {peer} is still in use; retry after binding cleanup"
            ));
        }
        let changed: HashSet<IpAddr> = old
            .keys()
            .chain(new.keys())
            .copied()
            .filter(|peer| old.get(peer) != new.get(peer) && !coupling.bound.contains(peer))
            .collect();
        for peer in changed {
            if let Some(params) = new.remove(&peer) {
                self.set_config_bfd_member(params);
                continue;
            }
            let coupling = self.bfd_coupling.as_mut().expect("checked above");
            // Before the hold is released: a retried start keys on the member.
            coupling.configured.remove(&peer);
            coupling.disabled.remove(&peer);
            if let Err(error) = self.release_bgp_bfd_hold(peer, None) {
                warn!(%peer, %error, "BFD removed: failed to (re)start session");
            }
        }
        self.republish_bfd_desired();
        Ok(())
    }

    fn set_config_bfd_member(&mut self, mut params: BfdSessionParams) {
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return;
        };
        if let Some(old) = coupling.configured.get_mut(&params.peer) {
            // Strict is admission metadata, not BFD session identity.
            let mut prior = old.clone();
            prior.strict = params.strict;
            prior.revision = params.revision;
            if prior == params {
                old.strict = params.strict;
                return;
            }
        }
        params.revision = coupling.next_revision;
        coupling.next_revision = coupling.next_revision.saturating_add(1);
        coupling.configured.insert(params.peer, params);
    }

    /// Remove a dynamic session's BFD session once no dynamic peer at `peer`
    /// remains; a dynamic peer kept disabled keeps it, drained. A no-op for
    /// an address that registered none.
    pub(super) fn release_dynamic_bfd(&mut self, peer: impl BfdPeer) {
        let Some(peer) = peer.bfd_address() else {
            return;
        };
        let remaining = self
            .peers
            .get(&rustbgpd_api::peer_types::PeerKey::new(peer, None, None))
            .filter(|managed| managed.is_dynamic)
            .map(|managed| managed.enabled);
        if let Some(enabled) = remaining {
            if !enabled {
                self.set_bfd_peer_disabled(peer, true);
            }
            return;
        }
        self.cancel_bfd_retry(peer, None);
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return;
        };
        // A generation that first gives the session BFD stages it only in
        // `pending_bound`; its member must not outlive the session either.
        // (`pending_probes` holds range placeholders, not sessions.)
        let staged = coupling
            .pending_bound
            .as_mut()
            .is_some_and(|pending| pending.remove(&peer));
        if !coupling.bound.remove(&peer) && !staged {
            return;
        }
        coupling.configured.remove(&peer);
        coupling.disabled.remove(&peer);
        coupling.held_down.remove(&peer);
        // An aborted generation must not restore the ended session's holds.
        coupling.prior_held.remove(&peer);
        // A change staged now settles without it too. A generation that no
        // longer counts it as bound can hold the session of the static
        // neighbor that replaces it: that one stays.
        if (staged || coupling.pending_bound.is_none())
            && let Some(pending) = coupling.pending.as_mut()
        {
            pending.remove(&peer);
        }
        self.republish_bfd_desired();
    }

    /// Restore strict lookup before rollback re-adds peers, but keep publication suspended.
    pub(super) fn restore_bfd_reload_lookup(&mut self) {
        self.set_bfd_rollback_lookup(true);
    }

    /// Select accepted strict settings during compensation and return the
    /// previous lookup mode so an inner rollback can restore its caller's mode.
    pub(super) fn set_bfd_rollback_lookup(&mut self, enabled: bool) -> bool {
        self.bfd_coupling
            .as_mut()
            .is_some_and(|coupling| std::mem::replace(&mut coupling.rollback_lookup, enabled))
    }

    /// An uncertain generation must not let an old notification release a new strict hold.
    pub(super) async fn fence_bfd_reload(&mut self) {
        let strict: Vec<_> = self
            .bfd_coupling
            .as_ref()
            .map(|coupling| {
                coupling
                    .configured
                    .values()
                    .chain(coupling.pending.iter().flat_map(|pending| pending.values()))
                    .filter(|params| params.strict)
                    .map(|params| params.peer)
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default();
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            coupling.reloading = true;
            coupling
                .held_down
                .extend(strict.iter().map(|&peer| (peer, BfdHold::Failure)));
        }
        for peer in strict {
            if let Err(error) = self.hold_bgp_for_bfd(peer, BfdIntent::Down).await {
                warn!(%peer, %error, "failed to stop strict BGP peer after uncertain BFD reload");
            }
        }
    }

    fn cancel_bfd_retry(&mut self, peer: IpAddr, intent: Option<BfdIntent>) -> bool {
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return false;
        };
        let matches = coupling
            .retries
            .get(&peer)
            .is_some_and(|retry| intent.is_none_or(|intent| retry.intent == intent));
        if matches {
            coupling.retries.remove(&peer);
        }
        if coupling.retries.is_empty() {
            coupling.retry_at = None;
        }
        matches
    }

    pub(super) fn schedule_bfd_retry(&mut self, peer: IpAddr, intent: BfdIntent) {
        let Some(managed) = self
            .unique_peer_key_for_address(peer)
            .and_then(|key| self.peers.get(&key))
            .filter(|managed| managed.enabled)
        else {
            return;
        };
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            coupling.retries.insert(
                peer,
                BfdCommandRetry {
                    session_id: managed.session_id(),
                    revision: coupling.configured.get(&peer).map(|params| params.revision),
                    intent,
                },
            );
            coupling.retry_at.get_or_insert_with(|| {
                tokio::time::Instant::now() + std::time::Duration::from_millis(100)
            });
        }
    }

    pub(super) fn bfd_retry_deadline(&self) -> Option<tokio::time::Instant> {
        self.bfd_coupling
            .as_ref()
            .filter(|coupling| !coupling.reloading)
            .and_then(|coupling| coupling.retry_at)
    }

    /// Retry only failed enqueues, never a full BFD reconcile. Each turn visits
    /// at most 32 peers in address order, resuming after the previous batch.
    #[cfg(test)]
    pub(super) fn retry_bfd_commands(&mut self, events: Option<&BfdStateChangeReceiver>) {
        self.retry_bfd_commands_of(events, false);
    }

    /// The retry turn, deferring to this manager's own queued state changes.
    /// With `down_only` (a generation's seam), a `Start` retry is left for a
    /// later turn, as is every retry for a peer disabled inside it, and a
    /// `BfdDown` retry defers only to a queued change that permits BGP.
    fn retry_own_bfd_commands(&mut self, down_only: bool) {
        let events = self.take_bfd_state_change_rx();
        self.retry_bfd_commands_of(events.as_ref(), down_only);
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            coupling.state_change_rx = events;
        }
    }

    /// The run loop's BFD retry turn.
    pub(super) fn retry_due_bfd_commands(&mut self) {
        self.retry_own_bfd_commands(false);
    }

    fn retry_bfd_commands_of(&mut self, events: Option<&BfdStateChangeReceiver>, down_only: bool) {
        let Some(coupling) = self.bfd_coupling.as_ref() else {
            return;
        };
        let cursor = coupling
            .retry_cursor
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let attempts: Vec<_> = coupling
            .retries
            .range((
                std::ops::Bound::Excluded(cursor),
                std::ops::Bound::Unbounded,
            ))
            .chain(coupling.retries.range(..=cursor))
            .filter(|(_, retry)| !(down_only && retry.intent == BfdIntent::Start))
            .take(32)
            .map(|(peer, retry)| (*peer, *retry))
            .collect();
        for (peer, retry) in attempts {
            let managed = self
                .unique_peer_key_for_address(peer)
                .and_then(|key| self.peers.get(&key))
                .filter(|managed| managed.enabled && managed.session_id() == retry.session_id);
            let coupling = self.bfd_coupling.as_mut().expect("BFD retry owns coupling");
            coupling.retry_cursor = Some(peer);
            if retry.revision != coupling.configured.get(&peer).map(|params| params.revision) {
                coupling.retries.remove(&peer);
                continue;
            }
            let Some(managed) = managed else {
                // The generation's end decides about a peer it disabled.
                if !down_only {
                    coupling.retries.remove(&peer);
                }
                continue;
            };
            // Inside a generation an untaken change stays queued until it
            // ends; only one that permits BGP supersedes a `BfdDown`.
            if events.is_some_and(|rx| {
                rx.has_pending_where(peer, |change| !down_only || change.permits_bgp())
            }) {
                continue;
            }
            let Some(command) = retry.intent.command(&managed.transport_config.link_state) else {
                coupling.retries.remove(&peer);
                continue;
            };
            match managed.handle().commands_sender().try_send(command) {
                Ok(()) => {
                    coupling.retries.remove(&peer);
                    if retry.intent == BfdIntent::Start {
                        coupling.held_down.remove(&peer);
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    coupling.retries.remove(&peer);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
        let coupling = self.bfd_coupling.as_mut().expect("BFD retry owns coupling");
        coupling.retry_at = (!coupling.retries.is_empty())
            .then(|| tokio::time::Instant::now() + std::time::Duration::from_millis(100));
    }

    fn enqueue_bfd_command(&mut self, peer: IpAddr, intent: BfdIntent) -> Result<(), String> {
        let Some(managed) = self
            .unique_peer_key_for_address(peer)
            .and_then(|key| self.peers.get(&key))
            .filter(|managed| managed.enabled)
        else {
            return Ok(());
        };
        let Some(command) = intent.command(&managed.transport_config.link_state) else {
            return Err(format!("BFD registration for {peer} retired before start"));
        };
        match managed.handle().commands_sender().try_send(command) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(format!("BFD command for {peer}: session channel closed"))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.schedule_bfd_retry(peer, intent);
                Err(format!(
                    "BFD command for {peer}: session queue full; retry scheduled"
                ))
            }
        }
    }

    /// Tell the session that replaced `peer`'s crashed one that BFD failed,
    /// if nothing has ended that failure since.
    pub(super) fn repeat_bfd_down(&mut self, peer: impl BfdPeer) {
        let Some(peer) = peer.bfd_address() else {
            return;
        };
        if self.bfd_hold(peer) == Some(BfdHold::Failure)
            && self.bfd_event_peer(peer).is_some()
            && let Err(error) = self.enqueue_bfd_command(peer, BfdIntent::Down)
        {
            warn!(%peer, %error, "BFD down: failed to stop the replaced BGP session");
        }
    }

    // Existing transport clones can redial without asking the manager. Publish
    // the same restriction before issuing Start or queuing a stop.
    fn publish_bfd_scope(&self, peer: IpAddr, permit: Option<BfdPermit>) {
        if !matches!(peer, IpAddr::V6(ip) if ip.is_unicast_link_local()) {
            return;
        }
        let Some(key) = self.unique_peer_key_for_address(peer) else {
            return;
        };
        let pin = self
            .bfd_coupling
            .as_ref()
            .and_then(|c| c.configured.get(&peer))
            .filter(|params| params.strict && params.matches_interface(&key))
            .and_then(|params| params.scope_id);
        self.peers[&key]
            .transport_config
            .link_state
            .set_bfd_scope(pin, pin.and(permit));
    }

    /// Gate inbound admission before retiring the candidate. Only the primary
    /// session owner can decide whether an admission hold spares its connection.
    async fn hold_bgp_for_bfd(&mut self, peer: IpAddr, intent: BfdIntent) -> Result<(), String> {
        self.publish_bfd_scope(peer, None);
        self.cancel_bfd_retry(peer, None);
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            let hold = match intent {
                BfdIntent::Withhold => BfdHold::Admission,
                BfdIntent::Down => BfdHold::Failure,
                BfdIntent::Start => unreachable!("Start releases a hold"),
            };
            coupling.held_down.insert(peer, hold);
        }
        let Some(key) = self.unique_peer_key_for_address(peer) else {
            return Ok(());
        };
        let pending = self
            .peers
            .get_mut(&key)
            .and_then(|managed| managed.pending_inbound.take());
        let mut failure = None;
        if let Some(pending) = pending {
            let outcome = self
                .quiesce_retiring_session(
                    &key,
                    pending.session_id,
                    pending.handle,
                    "BFD down pending inbound",
                    true,
                )
                .await;
            if outcome == super::PeerShutdownOutcome::TimedOut {
                failure = Some(format!("BFD pending inbound stop for {peer} timed out"));
            } else {
                info!(%peer, "BFD down — shut down pending inbound collision candidate");
            }
        }
        if let Err(error) = self.enqueue_bfd_command(peer, intent) {
            failure = Some(error);
        }
        failure.map_or(Ok(()), Err)
    }

    fn release_bgp_bfd_hold(
        &mut self,
        peer: IpAddr,
        permit: Option<BfdPermit>,
    ) -> Result<(), String> {
        if let Some(params) = self
            .bfd_coupling
            .as_ref()
            .and_then(|c| c.configured.get(&peer))
            && params.strict
            && params.scope_id.is_some()
            && (self.link_check.bfd_retired.get(&peer) == Some(&params.revision)
                || permit.as_ref().is_none_or(|p| !p.live()))
        {
            return Ok(());
        }
        self.publish_bfd_scope(peer, permit);
        self.cancel_bfd_retry(peer, None);
        let Some(hold) = self
            .bfd_coupling
            .as_mut()
            .and_then(|c| c.held_down.get_mut(&peer))
        else {
            return Ok(());
        };
        // Permission ends the failure now, even if Start has to wait. Only
        // a new failure can revoke that permission in non-strict mode.
        *hold = BfdHold::Recheck;
        self.enqueue_bfd_command(peer, BfdIntent::Start)?;
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            coupling.held_down.remove(&peer);
        }
        Ok(())
    }

    /// A directly admitted Start also supersedes a command the session's
    /// queue refused earlier, including a Down overridden by operator enable.
    pub(super) fn bfd_start_admitted(&mut self, peer: &PeerKey) {
        if peer.vrf.is_none()
            && let Some(coupling) = self.bfd_coupling.as_mut()
            && coupling
                .configured
                .get(&peer.address)
                .is_none_or(|params| params.matches_interface(peer))
        {
            coupling.held_down.remove(&peer.address);
            self.cancel_bfd_retry(peer.address, None);
        }
    }

    pub(super) fn abort_bfd_reload(&mut self) {
        let mut relaxed = Vec::new();
        if let Some(coupling) = self.bfd_coupling.as_mut() {
            coupling.pending = None;
            coupling.pending_bound = None;
            coupling.pending_probes.clear();
            coupling.reloading = false;
            coupling.rollback_lookup = false;
            // Restore a real failure, not an old wait for queue space. An
            // undone disable may have canceled the retry or replaced its
            // session. Settle remaining holds just as a commit does.
            for (peer, hold) in coupling.prior_held.drain() {
                if hold == BfdHold::Failure
                    || (coupling.configured.get(&peer).is_some_and(|p| p.strict)
                        && coupling.held_down.get(&peer) != Some(&BfdHold::Recheck))
                {
                    coupling.held_down.insert(peer, hold);
                }
            }
            relaxed = coupling.releasable_holds(&coupling.configured);
            // A peer latched disabled while the generation suspended
            // publication (a max-prefix breach or a session-crash latch
            // served during its policy walk) has no entry yet. If an
            // incomplete rollback left a previously disabled peer enabled,
            // advance its revision too so its pre-generation drain cannot
            // hold it.
            let previously_disabled = std::mem::take(&mut coupling.disabled);
            coupling.disabled = disabled_from_peers(
                &self.peers,
                &coupling.configured,
                previously_disabled.clone(),
            );
            for peer in &previously_disabled {
                if !coupling.disabled.contains(peer)
                    && let Some(params) = coupling.configured.get_mut(peer)
                {
                    params.revision = coupling.next_revision;
                    coupling.next_revision = coupling.next_revision.saturating_add(1);
                }
            }
        }
        self.republish_bfd_desired();
        // A session the rollback already started ignores a second `Start`
        // (RFC 4271 §8.2.2); a removed or disabled peer gets none.
        for peer in relaxed {
            if let Err(error) = self.release_bgp_bfd_hold(peer, None) {
                warn!(%peer, %error, "aborted reload: failed to start the session its candidate withheld");
            }
        }
    }

    /// Keep `peer`'s hold across the replacement of its crashed session: the
    /// replacement gets no `Start` until BFD permits BGP. A `Start` the dead
    /// session never took moves to the replacement instead: a release whose
    /// delivery was still being retried, or a relaxed strict hold. Inside a
    /// generation its commit or abort settles the hold, and only the retry
    /// moves.
    pub(super) fn keep_bfd_hold_across_replacement(&mut self, peer: impl BfdPeer) {
        let Some(peer) = peer.bfd_address() else {
            return;
        };
        let Some(coupling) = self.bfd_coupling.as_ref() else {
            return;
        };
        let reloading = coupling.reloading;
        let relaxed = coupling.held_down.get(&peer) != Some(&BfdHold::Failure);
        // A retry is keyed to the session it was scheduled for.
        let retried = self.cancel_bfd_retry(peer, Some(BfdIntent::Start));
        if reloading {
            if retried {
                self.schedule_bfd_retry(peer, BfdIntent::Start);
            }
        } else if relaxed && let Err(error) = self.release_bgp_bfd_hold(peer, None) {
            warn!(%peer, %error, "BFD permits BGP: failed to start the replaced session");
        }
    }

    pub(super) async fn commit_bfd_reload(
        &mut self,
        prepared: Option<PreparedRuntime>,
    ) -> Result<(), String> {
        self.commit_bfd_reload_with_ack(prepared, false).await
    }

    /// A timed-out binding removal already committed its local roster. Re-send
    /// the current roster, including its admin overlay, until the actor confirms it.
    pub(super) async fn confirm_bound_bfd_removal(&mut self) -> Result<(), String> {
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return Ok(());
        };
        if coupling.reloading {
            return Err("a BFD membership change is in progress".into());
        }
        coupling.prior_held.clone_from(&coupling.held_down);
        coupling.pending = Some(coupling.configured.clone());
        coupling.reloading = true;
        coupling.rollback_lookup = false;
        self.commit_bfd_reload_with_ack(None, true).await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "commit keeps socket acknowledgement and strict admission settlement in one ordered flow"
    )]
    async fn commit_bfd_reload_with_ack(
        &mut self,
        prepared: Option<PreparedRuntime>,
        require_ack: bool,
    ) -> Result<(), String> {
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return Ok(());
        };
        let mut configured = coupling
            .pending
            .take()
            .ok_or("missing staged BFD membership")?;
        let previously_disabled = std::mem::take(&mut coupling.disabled);
        let disabled = disabled_from_peers(&self.peers, &configured, previously_disabled.clone());
        // A peer returning from disabled across a reload needs a fresh
        // revision just as an ordinary enable does, so a prior disable's
        // AdminDown cannot be preserved by the actor or hold the new session.
        for peer in &previously_disabled {
            if !disabled.contains(peer)
                && let Some(params) = configured.get_mut(peer)
                && coupling
                    .configured
                    .get(peer)
                    .is_some_and(|old| old.revision == params.revision)
            {
                params.revision = coupling.next_revision;
                coupling.next_revision = coupling.next_revision.saturating_add(1);
            }
        }
        let changed = coupling.configured != configured;
        let newly_strict: HashSet<_> = configured
            .values()
            .filter(|params| {
                params.strict
                    && coupling
                        .configured
                        .get(&params.peer)
                        .is_none_or(|old| !old.strict || old.revision != params.revision)
            })
            .map(|params| params.peer)
            .collect();
        let mut released = coupling.releasable_holds(&configured);
        // An already permitted peer has no hold to release on removal or
        // relaxation, but its running transport still has the old scope pin.
        let unpin: Vec<_> = coupling
            .configured
            .values()
            .filter(|old| {
                old.scope_id.is_some()
                    && old.strict
                    && configured.get(&old.peer).is_none_or(|p| !p.strict)
            })
            .map(|old| old.peer)
            .collect();
        coupling.configured = configured;
        if let Some(bound) = coupling.pending_bound.take() {
            coupling.bound = bound;
        }
        coupling.disabled = disabled;
        coupling.clear_disabled_holds();
        coupling.reloading = false;
        coupling.rollback_lookup = false;
        let desired = BfdRuntimeConfig {
            sessions: coupling
                .configured
                .values()
                .map(|params| BfdSessionParams {
                    enabled: !coupling.disabled.contains(&params.peer)
                        && !params.waits_for_interface(),
                    ..params.clone()
                })
                .collect(),
        };
        // Sockets prepared for a range with no session yet must still reach
        // the actor, so their family counts as open.
        if !require_ack
            && !changed
            && prepared.is_none()
            && coupling.configured.is_empty()
            && coupling.held_down.is_empty()
        {
            coupling.pending_probes.clear();
            coupling.prior_held.clear();
            coupling.desired_tx.send_replace(desired);
            return Ok(());
        }
        let reload_tx = coupling
            .reload_tx
            .clone()
            .ok_or("BFD reload channel unavailable")?;
        let (reply, applied) = oneshot::channel();
        let actor_desired = desired.clone();
        // Acknowledgement observes post-generation state; ordinary mutations
        // remain fenced while readiness and operator reads use the normal lane.
        let apply = async move {
            reload_tx
                .send(BfdReloadCommand {
                    prepared,
                    desired: actor_desired,
                    reply,
                })
                .await
                .map_err(|_| "BFD actor stopped before reload")?;
            applied.await.map_err(|_| "BFD actor stopped during reload")
        };
        let mut states = self
            .await_with_readiness_budget(
                apply,
                std::time::Duration::from_secs(5),
                OperatorReadAdmission::Served,
            )
            .await
            .ok_or("BFD reload acknowledgement timed out")??;
        let coupling = self
            .bfd_coupling
            .as_mut()
            .expect("BFD coupling remains attached during reload");
        let expected: HashSet<_> = desired
            .sessions
            .iter()
            .filter(|params| params.enabled)
            .map(|params| (params.peer, params.revision))
            .collect();
        let actual: HashSet<_> = states
            .iter()
            .map(|state| (state.peer, state.revision))
            .collect();
        if expected != actual || actual.len() != states.len() {
            return Err(
                "BFD actor acknowledgement did not match the desired session set".to_string(),
            );
        }
        // The actor runs no session for a peer that waits for its interface, so
        // it reports none. Settle a newly strict one as the Down a session that
        // just started would report: BGP is held from now on.
        states.extend(
            coupling
                .configured
                .values()
                .filter(|params| {
                    params.waits_for_interface()
                        && newly_strict.contains(&params.peer)
                        && !coupling.disabled.contains(&params.peer)
                })
                .map(|params| BfdStateChange {
                    scope_permit: None,
                    revision: params.revision,
                    peer: params.peer,
                    state: rustbgpd_bfd::SessionState::Down,
                    diagnostic: rustbgpd_bfd::Diagnostic::None,
                    remote_admin_down: false,
                    previous: None,
                }),
        );
        let probes = std::mem::take(&mut coupling.pending_probes);
        for params in desired.sessions.iter().chain(&probes) {
            if !coupling.opened.sessions.iter().any(|old| {
                old.peer.is_ipv6() == params.peer.is_ipv6() && old.multihop == params.multihop
            }) {
                coupling.opened.sessions.push(params.clone());
            }
        }
        coupling.desired_tx.send_replace(desired);
        coupling.prior_held.clear();
        for peer in unpin {
            self.publish_bfd_scope(peer, None);
        }
        // A real Down may have arrived while this generation owned the manager.
        // Preserve that failure hold before relaxing an initial strict gate.
        let coupling = self.bfd_coupling.as_ref().expect("acknowledged");
        for state in &states {
            if coupling
                .configured
                .get(&state.peer)
                .is_some_and(|params| state.is_genuine_down(params.strict))
            {
                released.retain(|peer| *peer != state.peer);
            }
        }
        // The exact actor acknowledgement settles BFD membership. BGP lifecycle
        // commands only acknowledge enqueue, not application; as in ordinary
        // BFD events, a busy peer warns and retains its gate without preventing
        // coupling for the remaining peers or recovery-fencing the daemon.
        for peer in released {
            if let Err(error) = self.release_bgp_bfd_hold(peer, None) {
                warn!(%peer, %error, "BFD permits BGP: failed to (re)start session");
            }
        }
        for state in states {
            if !state.permits_bgp() {
                let session_id = self
                    .unique_peer_key_for_address(state.peer)
                    .and_then(|key| self.peers.get(&key))
                    .map(super::ManagedPeer::session_id);
                let coupling = self
                    .bfd_coupling
                    .as_mut()
                    .expect("BFD acknowledgement owns coupling");
                if coupling.held_down.contains_key(&state.peer)
                    && let Some(retry) = coupling.retries.get_mut(&state.peer)
                    && retry.intent != BfdIntent::Start
                    && Some(retry.session_id) == session_id
                {
                    // Replacing only BFD must not discard an undelivered Stop
                    // still required by this same BGP session's retained hold.
                    retry.revision = Some(state.revision);
                }
            }
            if newly_strict.contains(&state.peer) && !state.permits_bgp() {
                let hold = self.bfd_hold(state.peer);
                let failed = state.is_genuine_down(true);
                if hold != Some(BfdHold::Failure)
                    && (failed || hold != Some(BfdHold::Initial))
                    && let Err(error) = self.hold_bgp_for_bfd(state.peer, BfdIntent::Down).await
                {
                    let peer = state.peer;
                    warn!(%peer, %error, "BFD down: failed to stop BGP session");
                }
                // A replacement's initial Down is not a failure, but it
                // cannot clear a failure that preceded the replacement.
                let reason = if failed || hold == Some(BfdHold::Failure) {
                    BfdHold::Failure
                } else {
                    BfdHold::Initial
                };
                self.bfd_coupling
                    .as_mut()
                    .expect("acknowledged")
                    .held_down
                    .insert(state.peer, reason);
                continue;
            }
            self.handle_bfd_state_change(state).await;
        }
        Ok(())
    }

    /// Mark a configured peer's BFD session enabled (`disabled = false`, e.g.
    /// neighbor enable / (re-)add) or disabled (`true`, e.g. disable / delete)
    /// and republish the desired set. Disable also retires a pending retry,
    /// except inside a generation: its undo can enable the same session again,
    /// which is then still owed what the full queue refused.
    pub(super) fn set_bfd_peer_disabled(&mut self, peer: impl BfdPeer, disabled: bool) {
        let Some(peer) = peer.bfd_address() else {
            return;
        };
        if disabled && !self.bfd_coupling.as_ref().is_some_and(|c| c.reloading) {
            self.cancel_bfd_retry(peer, None);
        }
        let relevant = self.bfd_coupling.as_mut().is_some_and(|c| {
            if c.reloading {
                return false;
            }
            if !c.configured.contains_key(&peer) {
                // Detach may have left Start queued for retry. Once canceled,
                // no BFD session remains to release the inbound hold.
                if disabled {
                    c.held_down.remove(&peer);
                }
                return false;
            }
            let changed = if disabled {
                c.disabled.insert(peer)
            } else {
                c.disabled.remove(&peer)
            };
            // Re-enabling starts a fresh session identity so a prior disable's
            // AdminDown (or stale Up) is filtered out and superseded by the new
            // reconcile ack instead of holding or releasing the re-enabled peer.
            if !disabled && changed {
                let params = c
                    .configured
                    .get_mut(&peer)
                    .expect("configured membership checked above");
                params.revision = c.next_revision;
                c.next_revision = c.next_revision.saturating_add(1);
            }
            // Actual admin transitions must reach the actor immediately, even
            // during registration. Outside that operation an unchanged enable
            // still needs a fresh reconcile ack to release a new strict hold.
            changed || !c.registering
        });
        if relevant {
            self.republish_bfd_desired();
        }
    }

    /// Whether starting BGP should be **withheld** when this peer is added or
    /// enabled: true for strict BFD or an unresolved failure during rollback.
    /// A strict peer starts pre-held. A reconcile ack or fresh transition releases
    /// it once BFD permits BGP (Up, or remote `AdminDown` per RFC 5882 §4.1).
    /// `PeerManager` never trusts a cached BFD state for this decision: a real
    /// disable→enable bumps the revision so BFD restarts for a fresh handshake,
    /// while an unchanged enable, startup registration, or crash replacement
    /// never deadlocks because the reconcile ack re-confirms an already-Up
    /// session.
    pub(super) fn bfd_should_withhold(&self, peer: &PeerKey) -> bool {
        self.bfd_coupling.as_ref().is_some_and(|c| {
            let members = if c.rollback_lookup {
                &c.configured
            } else {
                c.pending.as_ref().unwrap_or(&c.configured)
            };
            // Compensation restores enabled peers before abort restores
            // their holds. A Down level report will not stop them again.
            members.get(&peer.address).is_some_and(|params| {
                params.matches_interface(peer)
                    && (params.strict
                        || (c.rollback_lookup
                            && c.prior_held.get(&peer.address) == Some(&BfdHold::Failure)))
            })
        })
    }

    /// A new BGP actor inherits a failure only from the same BFD session.
    /// A staged profile change gets a fresh revision; removal has no member.
    pub(super) fn bfd_failure_holds_replacement(&self, peer: &PeerKey) -> bool {
        let Some(c) = &self.bfd_coupling else {
            return false;
        };
        peer.vrf.is_none()
            && c.held_down.get(&peer.address) == Some(&BfdHold::Failure)
            && c.configured.get(&peer.address).is_some_and(|current| {
                current.matches_interface(peer)
                    && (c.rollback_lookup
                        || c.pending.as_ref().is_none_or(|pending| {
                            pending
                                .get(&peer.address)
                                .is_some_and(|next| next.revision == current.revision)
                        }))
            })
    }

    /// Whether this peer's BGP is **currently** withheld/held by BFD (so an
    /// inbound connection must be dropped rather than establishing). Distinct
    /// from [`Self::bfd_should_withhold`] (the add/enable-time decision): an
    /// *established* strict peer can outlive its admission permit.
    pub(super) fn bfd_withholding<P>(&self, peer: &P) -> bool
    where
        for<'a> &'a P: BfdPeer,
    {
        (peer.bfd_address()).is_some_and(|peer| self.bfd_hold(peer).is_some())
    }

    fn bfd_hold(&self, peer: IpAddr) -> Option<BfdHold> {
        self.bfd_coupling.as_ref()?.held_down.get(&peer).copied()
    }

    pub(super) fn recheck_bfd_permission(&mut self, peer: impl BfdPeer) {
        let Some(peer) = peer.bfd_address() else {
            return;
        };
        self.publish_bfd_scope(peer, None);
        self.cancel_bfd_retry(peer, Some(BfdIntent::Start));
        if let Some(c) = self.bfd_coupling.as_mut() {
            c.held_down.entry(peer).or_insert(BfdHold::Recheck);
        }
    }

    /// Mark a strict peer's BGP session as withheld (pre-held) at add time so
    /// the first BFD Up releases it through the normal `handle_bfd_state_change`
    /// up→start path. No-op when coupling is off.
    pub(super) fn mark_bfd_withheld(&mut self, peer: impl BfdPeer) {
        let Some(peer) = peer.bfd_address() else {
            return;
        };
        self.publish_bfd_scope(peer, None);
        self.cancel_bfd_retry(peer, Some(BfdIntent::Start));
        if let Some(c) = self.bfd_coupling.as_mut() {
            // Replacement must not downgrade a failure.
            c.held_down.entry(peer).or_insert(BfdHold::Initial);
        }
    }

    // An enabled, current scoped session in local AdminDown has already
    // stopped transmitting. The link watch can coalesce the rename away
    // and back; even the same index needs a new revision.
    fn note_bfd_retirement(&mut self, change: &BfdStateChange) {
        if change.state == rustbgpd_bfd::SessionState::AdminDown
            && self
                .bfd_coupling
                .as_ref()
                .is_some_and(|c| c.configured[&change.peer].scope_id.is_some())
        {
            let prior = self
                .link_check
                .bfd_retired
                .insert(change.peer, change.revision);
            if prior != Some(change.revision)
                && self
                    .bfd_coupling
                    .as_ref()
                    .is_some_and(|c| c.bound.contains(&change.peer))
                && let Some(key) = self.unique_peer_key_for_address(change.peer)
                && let Some(interface) = key.interface.as_deref()
            {
                // Bound peers stay on the retired revision until the binding
                // moves. Warn once here, not on every subsequent link event.
                let links = &self.peers[&key].transport_config.link_state;
                if let Some(index) = links.resolve_interface(interface)
                    && links.scope_reassigned(interface, index)
                {
                    warn!(peer = %change.peer, %interface, index,
                        "BFD interface index conflicts with link monitor; awaiting link update");
                }
            }
            self.link_check.bfd_refresh_due = true;
        }
    }

    fn bfd_scope_updates(&self, coupling: &BfdCoupling) -> Vec<(IpAddr, u32)> {
        coupling
            .configured
            .values()
            .filter_map(|params| {
                let scope = params.scope_id?;
                let retired =
                    self.link_check.bfd_retired.get(&params.peer) == Some(&params.revision);
                let bound = coupling.bound.contains(&params.peer);
                if bound && !retired {
                    return None;
                }
                let key = self.unique_peer_key_for_address(params.peer)?;
                let interface = key.interface.as_deref()?;
                let links = &self.peers.get(&key)?.transport_config.link_state;
                // A kernel fallback can still name an index the monitor says
                // belongs to another link. The actor would immediately retire it.
                let current = links
                    .resolve_interface(interface)
                    .filter(|&index| {
                        if !links.scope_reassigned(interface, index) {
                            return true;
                        }
                        if !bound && !params.waits_for_interface() && (retired || links.scope_reassigned(interface, scope)) {
                            warn!(peer = %params.peer, %interface, index,
                                "BFD interface index conflicts with link monitor; awaiting link update");
                        }
                        false
                    })
                    .or_else(|| {
                        (retired || links.scope_reassigned(interface, scope))
                            .then_some(WAITING_INTERFACE_SCOPE)
                    })?;
                // A binding owns moves to a different index. We may only
                // restart its retired session on the original endpoint.
                if bound && current != scope {
                    return None;
                }
                (retired || current != scope).then_some((params.peer, current))
            })
            .collect()
    }

    /// Follow a recreated interface: re-resolve each scoped link-local BFD
    /// session's interface by name and, when its index changed, replace the
    /// session under a fresh revision. Driven by link-state changes,
    /// independently of TCP dialing, because strict BFD can hold a peer before
    /// any connect attempt. Missing alone changes nothing. Retire the old
    /// revision if its index is now known to belong to another interface.
    ///
    /// The replacement is staged as a BFD membership change and settled by
    /// [`Self::commit_bfd_reload`], exactly as a reload that replaces a session:
    /// the actor acknowledges the new set, a strict peer whose replacement is
    /// not yet Up is held again (stopping its BGP session and any pending
    /// inbound candidate), and an undelivered stop retry moves to the new
    /// revision.
    pub(super) async fn refresh_bfd_link_local_scopes(&mut self) {
        let Some(coupling) = self.bfd_coupling.as_ref() else {
            return;
        };
        if coupling.reloading {
            // A generation owns BFD membership now; look again afterwards.
            self.schedule_bfd_scope_retry();
            return;
        }
        let updates = self.bfd_scope_updates(coupling);
        self.link_check.bfd_retired.retain(|peer, revision| {
            coupling
                .configured
                .get(peer)
                .is_some_and(|p| p.revision == *revision)
        });
        for (peer, _) in &updates {
            self.link_check.bfd_retired.remove(peer);
        }
        if updates.is_empty() && self.link_check.bfd_unsettled.is_empty() {
            return;
        }
        let mut moving = std::mem::take(&mut self.link_check.bfd_unsettled);
        moving.extend(updates.iter().map(|(peer, _)| *peer));
        let coupling = self.bfd_coupling.as_mut().expect("checked above");
        coupling.prior_held.clone_from(&coupling.held_down);
        let strict: Vec<IpAddr> = moving
            .iter()
            .copied()
            .filter(|peer| {
                coupling
                    .configured
                    .get(peer)
                    .is_some_and(|params| params.strict)
            })
            .collect();
        // A strict peer must not admit BGP between staging the replacement
        // and the replacement's confirmed Up: hold it now, before waiting on
        // the actor. The Up acknowledgement at the new revision releases it,
        // on this attempt or a retry.
        for peer in &strict {
            if !matches!(
                self.bfd_hold(*peer),
                Some(BfdHold::Initial | BfdHold::Failure)
            ) && let Err(error) = self.hold_bgp_for_bfd(*peer, BfdIntent::Down).await
            {
                warn!(%peer, %error, "failed to stop strict BGP peer for a BFD scope move");
            }
        }
        let coupling = self.bfd_coupling.as_mut().expect("checked above");
        let mut configured = coupling.configured.clone();
        for (peer, ifindex) in updates {
            let Some(params) = configured.get_mut(&peer) else {
                continue;
            };
            let Ok(destination) =
                crate::bfd_runtime::bfd_destination(peer, Some(ifindex), params.multihop)
            else {
                continue;
            };
            info!(
                %peer,
                old_scope = params.scope_id.filter(|_| !params.waits_for_interface()),
                new_scope = (ifindex != WAITING_INTERFACE_SCOPE).then_some(ifindex),
                "BFD link-local interface scope changed"
            );
            params.scope_id = Some(ifindex);
            params.destination = destination;
            // Keep the same identity a reload derives for a waiting session.
            params.enabled = !params.waits_for_interface();
            params.revision = coupling.next_revision;
            coupling.next_revision = coupling.next_revision.saturating_add(1);
            // An undelivered stop for this peer's BGP session belongs to the
            // replacement too, whether or not the actor acknowledges it.
            if let Some(retry) = coupling.retries.get_mut(&peer)
                && retry.intent != BfdIntent::Start
            {
                retry.revision = Some(params.revision);
            }
        }
        coupling.pending = Some(configured);
        coupling.reloading = true;
        coupling.rollback_lookup = false;
        if let Err(error) = self.commit_bfd_reload(None).await {
            // Fail closed, as an uncertain reload does: the replacement is not
            // confirmed, so the strict peers held above stay held until a
            // later attempt settles it.
            warn!(
                %error,
                "BFD link-local scope move was not acknowledged; strict peers stay held and the \
                 move will be retried"
            );
            if let Some(coupling) = self.bfd_coupling.as_mut() {
                coupling
                    .held_down
                    .extend(strict.iter().map(|&peer| (peer, BfdHold::Failure)));
            }
            self.link_check.bfd_unsettled = moving;
            self.schedule_bfd_scope_retry();
        }
    }

    /// Register (`Some`) or remove (`None`) the BFD session of an
    /// interface-only neighbor's binding at `peer`, under a fresh revision,
    /// through the acknowledged replacement path a reload and a scope move
    /// use: the actor confirms the new set, and a strict peer that is not Up
    /// on it is held. Members left by bindings that no longer exist are
    /// pruned on the way. A no-op when nothing is registered or removed.
    pub(super) async fn set_bound_bfd_session(
        &mut self,
        peer: IpAddr,
        params: Option<BfdSessionParams>,
    ) -> Result<(), String> {
        let mut live = self.unnumbered_bound_addresses();
        // A dynamic session's member is runtime-registered too.
        live.extend(
            self.peers
                .iter()
                .filter(|(key, managed)| managed.is_dynamic && key.vrf.is_none())
                .map(|(key, _)| key.address),
        );
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return if params.is_some() {
                Err("BFD is not running".into())
            } else {
                Ok(())
            };
        };
        let mut bound = coupling.bound.clone();
        bound.retain(|member| *member == peer || live.contains(member));
        if params.is_none() && !bound.contains(&peer) && bound.len() == coupling.bound.len() {
            return Ok(());
        }
        if coupling.reloading {
            return Err("a BFD membership change is in progress".into());
        }
        let mut configured = coupling.configured.clone();
        configured.retain(|member, _| !coupling.bound.contains(member) || bound.contains(member));
        if let Some(mut params) = params {
            params.revision = coupling.next_revision;
            configured.insert(peer, params);
            bound.insert(peer);
        } else {
            configured.remove(&peer);
            bound.remove(&peer);
        }
        let desired = BfdRuntimeConfig {
            sessions: configured.values().cloned().collect(),
        };
        let prepared = prepare_reload(&desired, &coupling.opened)
            .map_err(|error| format!("BFD socket preflight: {error}"))?;
        coupling.next_revision = coupling
            .next_revision
            .checked_add(1)
            .ok_or("BFD session revision exhausted")?;
        if let Some(binding) = configured.get_mut(&peer) {
            seed_bfd_admin_state(binding, &mut coupling.disabled);
        }
        coupling.bound = bound;
        coupling.pending_bound = None;
        coupling.prior_held.clone_from(&coupling.held_down);
        coupling.pending = Some(configured);
        coupling.reloading = true;
        coupling.rollback_lookup = false;
        self.commit_bfd_reload(prepared).await
    }

    /// The address of the binding registration owned by the interface-only
    /// neighbor on `interface`, whether or not its peer was ever added.
    pub(super) fn bound_bfd_registration_on(&self, interface: &str) -> Option<IpAddr> {
        let coupling = self.bfd_coupling.as_ref()?;
        coupling.bound.iter().copied().find(|member| {
            coupling
                .configured
                .get(member)
                .is_some_and(|params| params.peer_interface == interface)
        })
    }

    fn schedule_bfd_scope_retry(&mut self) {
        self.link_check.bfd_retry_at.get_or_insert_with(|| {
            tokio::time::Instant::now() + super::link_failover::BFD_SCOPE_RETRY
        });
    }

    /// Take the BFD state-change receiver out for a call that also needs the
    /// manager; the caller puts it back.
    fn take_bfd_state_change_rx(&mut self) -> Option<BfdStateChangeReceiver> {
        self.bfd_coupling
            .as_mut()
            .and_then(|c| c.state_change_rx.take())
    }

    /// The run loop's BFD state-change arm: the next queued change. A closed
    /// channel is dropped, so the arm stops polling it.
    pub(super) async fn receive_bfd_state_change(
        coupling: &mut Option<BfdCoupling>,
    ) -> BfdStateChange {
        loop {
            let Some(events) = coupling
                .as_mut()
                .and_then(|coupling| coupling.state_change_rx.as_mut())
            else {
                return std::future::pending().await;
            };
            if let Some(change) = events.recv().await {
                return change;
            }
            if let Some(coupling) = coupling.as_mut() {
                coupling.state_change_rx = None;
            }
        }
    }

    /// Whether a queued change is one a generation's policy walk serves: a
    /// genuine Down of an accepted, pre-generation-enabled member whose enabled
    /// peer has no unresolved failure. A peer awaiting Start still qualifies.
    /// A peer in `coupling.disabled` (frozen across the generation) had its BFD
    /// session drained before the generation started, so any queued change at
    /// the pre-generation revision belongs to that drain rather than a peer
    /// re-enabled inside the generation. The full handler would stop BGP for
    /// exactly these.
    fn bfd_down_served_in_generation(&self, change: &BfdStateChange) -> bool {
        self.bfd_coupling.as_ref().is_some_and(|coupling| {
            !coupling.disabled.contains(&change.peer)
                && coupling.configured.get(&change.peer).is_some_and(|params| {
                    params.revision == change.revision && change.is_genuine_down(params.strict)
                })
                && coupling.held_down.get(&change.peer) != Some(&BfdHold::Failure)
        }) && self
            .bfd_event_peer(change.peer)
            .and_then(|key| self.peers.get(&key))
            .is_some_and(|managed| managed.enabled)
    }

    /// Serve at most `budget` queued BFD state changes, then the due command
    /// retries, at a seam of a policy walk that owns the actor. Returns the
    /// changes served.
    ///
    /// Outside a generation the ordinary handler runs. Inside one,
    /// [`Self::handle_bfd_state_change`] ignores every change, so only a
    /// genuine Down is taken from the queue: its BGP session is stopped and
    /// held now. The hold is also recorded as a prior one, so an aborted
    /// generation keeps it: the session has `BfdDown`, and only the BFD Up
    /// that releases the hold sends its `Start`. An Up, a release and every
    /// level report stay queued until the generation ends, and so does a
    /// `Start` retry.
    pub(super) async fn serve_bfd_events(&mut self, budget: usize) -> u64 {
        let reloading = self
            .bfd_coupling
            .as_ref()
            .is_some_and(|coupling| coupling.reloading);
        let mut served = 0;
        for _ in 0..budget {
            let change = if reloading {
                self.bfd_coupling
                    .as_ref()
                    .and_then(|coupling| coupling.state_change_rx.as_ref())
                    .and_then(|events| {
                        events.try_take_if(|change| self.bfd_down_served_in_generation(change))
                    })
            } else {
                self.bfd_coupling
                    .as_mut()
                    .and_then(|coupling| coupling.state_change_rx.as_mut())
                    .and_then(BfdStateChangeReceiver::try_recv)
            };
            let Some(change) = change else {
                break;
            };
            served += 1;
            if !reloading {
                self.handle_bfd_state_change(change).await;
                continue;
            }
            let peer = change.peer;
            self.note_bfd_retirement(&change);
            if let Err(error) = self.hold_bgp_for_bfd(peer, BfdIntent::Down).await {
                warn!(%peer, %error, "BFD down: failed to stop BGP session");
            } else {
                info!(%peer, diagnostic = ?change.diagnostic,
                    "BFD down during a reload generation — tearing down BGP session before the hold timer");
            }
            if let Some(coupling) = self.bfd_coupling.as_mut() {
                coupling.prior_held.insert(peer, BfdHold::Failure);
            }
        }
        // After the changes: a retry defers to a queued newer outcome, in a
        // generation only to one that permits BGP.
        if self.bfd_coupling.as_ref().is_some_and(|coupling| {
            coupling
                .retry_at
                .is_some_and(|at| at <= tokio::time::Instant::now())
        }) {
            self.retry_own_bfd_commands(reloading);
        }
        served
    }

    /// Overlay live admin state onto the accepted BFD membership. Publication is
    /// suspended during a generation so rollback cannot drain live sessions.
    pub(super) fn republish_bfd_desired(&mut self) {
        let Some(coupling) = self.bfd_coupling.as_mut() else {
            return;
        };
        if coupling.reloading {
            return;
        }
        #[cfg(test)]
        {
            coupling.desired_publications += 1;
        }
        coupling.clear_disabled_holds();
        let sessions: Vec<BfdSessionParams> = coupling
            .configured
            .values()
            .map(|params| BfdSessionParams {
                enabled: !coupling.disabled.contains(&params.peer) && !params.waits_for_interface(),
                ..params.clone()
            })
            .collect();
        // `send` only errors if the actor is gone (daemon shutting down).
        let _ = coupling.desired_tx.send(BfdRuntimeConfig { sessions });
    }

    // A timed-out bind can still own the BFD revision while a different
    // interface has the only live BGP session at this link-local address.
    fn bfd_event_peer(&self, peer: IpAddr) -> Option<PeerKey> {
        let params = self.bfd_coupling.as_ref()?.configured.get(&peer)?;
        self.unique_peer_key_for_address(peer)
            .filter(|key| params.matches_interface(key))
    }

    /// Handle one BFD session state change (ADR-0067 step 4). BFD **permits
    /// BGP** when it is Up *or* the remote signaled `AdminDown` (RFC 5882 §4.1 —
    /// an administratively-down BFD session is disabled, not failing, so the
    /// adjacency MUST be allowed, in both strict and non-strict mode); in that
    /// case any withhold/hold is released and the session started, otherwise an
    /// established session is left alone. A genuine **down** (detection timeout
    /// or a remote-signaled `Down`) tears the BGP session down before the hold
    /// timer and marks it held. Strict peers also require a permit for each
    /// new connection, including after the remote ends an administrative hold.
    pub(super) async fn handle_bfd_state_change(&mut self, change: BfdStateChange) {
        let peer = change.peer;
        let Some((hold, params)) = self.bfd_coupling.as_ref().and_then(|coupling| {
            coupling
                .configured
                .get(&peer)
                .filter(|params| {
                    !coupling.reloading
                        && params.revision == change.revision
                        && !params.waits_for_interface()
                })
                .map(|params| (coupling.held_down.get(&peer).copied(), params))
        }) else {
            return; // not a configured BFD peer (or coupling off)
        };
        let strict = params.strict;

        // Only act for a peer that is currently managed and admin-enabled. A
        // disabled/deleted peer's session is being drained on purpose (a local
        // operator action; the disable/delete lifecycle path stops BGP), so
        // ignore its changes and clear any stale hold.
        let Some(active) = self
            .bfd_event_peer(peer)
            .and_then(|key| self.peers.get(&key))
            .filter(|p| p.enabled)
        else {
            if let Some(c) = self.bfd_coupling.as_mut() {
                c.held_down.remove(&peer);
            }
            // A *deleted* peer's BFD session drains asynchronously, so
            // its final AdminDown transition re-creates
            // `bfd_session_up{peer}=0` after the delete-path reap. This
            // handler runs after the actor's metric write, so re-reaping
            // here makes removal the last word. A merely disabled peer
            // still exists (`peer_keys_for_address` non-empty) and keeps
            // its series.
            // A binding registers its session before its peer exists, and a
            // runtime create opens its neighbor's socket family before adding
            // the peer: neither acknowledgement is a deletion.
            let awaiting_peer = self
                .bfd_coupling
                .as_ref()
                .is_some_and(|c| c.bound.contains(&peer))
                || self.current_config.neighbors.iter().any(|neighbor| {
                    neighbor.vrf_name().is_none()
                        && neighbor.address.parse::<IpAddr>().ok() == Some(peer)
                });
            if self.peer_keys_for_address(peer, None).is_empty() && !awaiting_peer {
                // The session's own value: scoped for a link-local neighbor.
                let label = self
                    .bfd_coupling
                    .as_ref()
                    .and_then(|c| c.configured.get(&peer))
                    .map_or_else(|| peer.to_string(), |params| params.peer_label.clone());
                self.metrics.reap_peer_series(&label);
            }
            return;
        };

        // RFC 5882 §4.1/§4.2: BFD permits BGP when Up or when the remote is
        // AdminDown. Release any withhold/hold and (re)start the session; leave
        // an already-established (unheld) one alone. This applies equally to a
        // real transition and to a reconcile ack — an ack that finds BFD
        // permitting BGP releases a strict withhold when the BFD session stayed
        // Up with no new edge (startup registration, repeated enable, or
        // session-task crash replacement); a real disable→re-enable advances
        // the revision and restarts BFD for a fresh handshake.
        if change.permits_bgp() {
            // The monitor can report reassignment before we take its link event.
            if strict
                && hold.is_some()
                && let Some(scope) = params.scope_id
                && active
                    .transport_config
                    .link_state
                    .scope_reassigned(&params.peer_interface, scope)
            {
                // Request a fresh level even if a later snapshot coalesces the move away.
                self.link_check.bfd_unsettled.insert(peer);
                self.cancel_bfd_retry(peer, Some(BfdIntent::Start));
                return;
            }
            if let Err(error) = self.release_bgp_bfd_hold(peer, change.scope_permit) {
                warn!(%peer, %error, "BFD permits BGP: failed to (re)start session");
            } else if hold.is_some() && !self.bfd_withholding(&peer) {
                if change.remote_admin_down {
                    info!(%peer, "BFD remote AdminDown — allowing BGP (RFC 5882 §4.1)");
                } else {
                    info!(%peer, "BFD up — allowing BGP session to (re)establish");
                }
            }
            return;
        }

        self.note_bfd_retirement(&change);
        if !change.is_genuine_down(strict) {
            // Init after remote AdminDown and a fresh Down level report both
            // revoke strict admission without failing an established
            // adjacency. Send the withhold to the transport on every such
            // report, so a surviving session cannot redial after TCP loss.
            if strict
                && matches!(hold, None | Some(BfdHold::Recheck))
                && let Err(error) = self.hold_bgp_for_bfd(peer, BfdIntent::Withhold).await
            {
                warn!(%peer, %error, "BFD: failed to withhold new BGP sessions");
            }
            return;
        }
        // A session that waits for its first Start can still keep routes of the
        // one it replaced, and only the Down ends those.
        if hold == Some(BfdHold::Failure) {
            return;
        }
        if let Err(error) = self.hold_bgp_for_bfd(peer, BfdIntent::Down).await {
            warn!(%peer, %error, "BFD down: failed to stop BGP session");
        } else {
            info!(%peer, diagnostic = ?change.diagnostic,
                "BFD down — tearing down BGP session before the hold timer");
        }
    }
}

/// Before a peer exists, move its initial administrative state into the
/// live overlay. Keep it out of session identity on subsequent reloads.
fn seed_bfd_admin_state(params: &mut BfdSessionParams, disabled: &mut HashSet<IpAddr>) {
    if !params.waits_for_interface() {
        if params.enabled {
            disabled.remove(&params.peer);
        } else {
            disabled.insert(params.peer);
            params.enabled = true;
        }
    }
}

/// The members whose BFD session must not run: every managed peer that is
/// not enabled, and a member with no peer that was disabled before. Such a
/// member keeps its state: a membership change that configuration did not
/// make (a binding, a scope move) must not restart a session that a runtime
/// deletion drained.
fn disabled_from_peers(
    peers: &super::peer_table::PeerTable,
    configured: &HashMap<IpAddr, BfdSessionParams>,
    previously_disabled: HashSet<IpAddr>,
) -> HashSet<IpAddr> {
    peers
        .iter()
        .filter(|(key, managed)| !managed.enabled && key.vrf.is_none())
        .map(|(key, _)| key.address)
        .chain(previously_disabled.into_iter().filter(|peer| {
            configured.contains_key(peer)
                && !peers
                    .keys()
                    .any(|key| key.address == *peer && key.vrf.is_none())
        }))
        .collect()
}

/// The BFD session `config`'s range for an accepted dynamic session runs to
/// `peer`: the range with the session's accepted prefix and peer group.
fn dynamic_bfd_params(
    config: &crate::config::Config,
    accepted: &super::dynamic::AcceptedDynamicRange,
    peer: IpAddr,
) -> Result<Option<BfdSessionParams>, String> {
    let Some(range) = accepted_range(config, accepted) else {
        return Ok(None);
    };
    crate::bfd_runtime::dynamic_session_params(config, range, peer)
        .map_err(|error| error.to_string())
}

/// The range in `config` with a session's accepted prefix and peer group.
fn accepted_range<'a>(
    config: &'a crate::config::Config,
    accepted: &super::dynamic::AcceptedDynamicRange,
) -> Option<&'a crate::config::DynamicNeighborConfig> {
    config.dynamic_neighbors.iter().find(|range| {
        range.peer_group == accepted.peer_group
            && crate::config::effective_prefix_str(&range.prefix)
                == Some((accepted.addr, accepted.prefix_len))
    })
}

impl BfdSessionParams {
    fn matches_interface(&self, key: &PeerKey) -> bool {
        key.vrf.is_none() && self.peer_interface == key.interface.as_deref().unwrap_or_default()
    }
}

impl BfdCoupling {
    // Without strict mode only an unresolved failure can withhold Start.
    fn releasable_holds(&self, configured: &HashMap<IpAddr, BfdSessionParams>) -> Vec<IpAddr> {
        self.held_down
            .iter()
            .filter_map(|(&peer, &hold)| {
                configured
                    .get(&peer)
                    .is_none_or(|params| !params.strict && hold != BfdHold::Failure)
                    .then_some(peer)
            })
            .collect()
    }

    // Disabled sessions are drained and never report a level to release a hold.
    fn clear_disabled_holds(&mut self) {
        self.held_down
            .retain(|peer, _| !self.disabled.contains(peer));
    }

    /// Reserve the socket families `sockets` needs that the actor does not
    /// own yet; a family that cannot open is an error naming the preflight.
    fn preflight_sockets(
        &mut self,
        sockets: &BfdRuntimeConfig,
    ) -> Result<Option<PreparedRuntime>, String> {
        #[cfg(test)]
        if let Some(result) = self.socket_preflight.take() {
            return result.map_err(|error| format!("BFD socket preflight: {error}"));
        }
        prepare_reload(sockets, &self.opened)
            .map_err(|error| format!("BFD socket preflight: {error}"))
    }
}

/// A config transaction may not change which ranges run BFD or how: those
/// sessions are registered and removed by startup and SIGHUP, which own the
/// socket preflight and the acknowledged membership change.
pub(super) fn dynamic_range_bfd_unchanged(
    current: &crate::config::Config,
    candidate: &crate::config::Config,
) -> Result<(), String> {
    let inventory = |config: &crate::config::Config| {
        let mut ranges: Vec<String> = config
            .dynamic_neighbors
            .iter()
            .filter(|range| range.bfd.as_ref().is_some_and(|bfd| bfd.enabled))
            .map(|range| {
                format!(
                    "{:?} {} {:?}",
                    crate::config::effective_prefix_str(&range.prefix),
                    range.peer_group,
                    range.bfd
                )
            })
            .collect();
        ranges.sort();
        ranges
    };
    if inventory(current) == inventory(candidate) {
        Ok(())
    } else {
        Err(
            "[[dynamic_neighbors]] transaction changes a range's `bfd`; dynamic-range BFD is \
             applied only by startup or SIGHUP reload — apply this change through the config \
             file and SIGHUP"
                .to_string(),
        )
    }
}
