//! ADR-0137 conditional-advertisement install.
//!
//! The RIB holds the one copy of the definitions and the address-keyed
//! attachments that the export gate reads. This module installs it,
//! restores a captured install on compensation, and reconciles it after
//! config mutations that do not install it explicitly.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_api::peer_types::PeerKey;
use rustbgpd_rib::{ConditionalAdvertisementCapture, ConditionalAdvertisementSet, RibUpdate};
use tokio::sync::oneshot;
use tracing::{info, warn};

use super::{OperatorReadAdmission, PeerManager, RIB_REPLY_TIMEOUT};
use crate::config::Config;

/// First retry delay after a failed reconcile; doubles per failure.
const RECONCILE_RETRY_INITIAL: Duration = Duration::from_secs(1);
/// Ceiling on the reconcile retry delay.
const RECONCILE_RETRY_MAX: Duration = Duration::from_secs(60);

/// A committed install and the state that restores it.
pub(super) struct ConditionalAdvertisementPrior {
    capture: ConditionalAdvertisementCapture,
    set: ConditionalAdvertisementSet,
    /// Whether `set` was known not to match the RIB when captured: a restore
    /// brings back that doubt with the cache it restores.
    uncertain: bool,
}

/// How long a conditional-advertisement request waits for mailbox admission
/// and the RIB's reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ConditionalReplyWait {
    /// Mailbox admission bounded by `RIB_REPLY_TIMEOUT`, for a request whose
    /// refusal before dispatch is a clean no-effect outcome the caller can
    /// report (an install that cannot enter a full queue changes nothing);
    /// reply unbounded until the RIB answers. The RIB cannot cancel a dequeued
    /// request, so a reply timer could only misreport a slow but healthy
    /// completion as ambiguous; the owning operation's settlement budget
    /// bounds a RIB that never answers.
    Owned,
    /// Neither mailbox admission nor reply has a timer of its own, for a
    /// request that cannot be refused cleanly: a commit-confirmed revert,
    /// the undo in [`PeerManager::restore_conditional_advertisements`], or
    /// the capture before and the re-observation after a dataset swap. All
    /// must wait for a busy RIB queue to drain rather than fencing the daemon
    /// at 5 s. Readiness and operator reads stay served during the wait, a
    /// closed RIB channel still fails at once (`NotDispatched`), a dropped
    /// reply stays `Unacknowledged`, and the owning operation's settlement
    /// budget bounds a queue that never drains.
    UntilAdmitted,
    /// At most `RIB_REPLY_TIMEOUT` from the request, for a caller outside any
    /// settlement owner that retries: nothing else would bound the wait, and
    /// readiness is served during it.
    Retrying,
}

/// Why a conditional-advertisement request failed.
#[derive(Debug)]
pub(super) enum ConditionalRequestError {
    /// The request never reached the RIB: nothing changed.
    NotDispatched(String),
    /// The request was dispatched without an acknowledgement: the RIB may
    /// have applied it.
    Unacknowledged(String),
}

impl std::fmt::Display for ConditionalRequestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotDispatched(message) | Self::Unacknowledged(message) => {
                formatter.write_str(message)
            }
        }
    }
}

impl PeerManager {
    /// Send one request to the RIB and wait for its reply. For
    /// [`ConditionalReplyWait::Owned`] and [`ConditionalReplyWait::Retrying`],
    /// mailbox admission has a `RIB_REPLY_TIMEOUT` deadline so expiry is
    /// [`ConditionalRequestError::NotDispatched`] and leaves the install's
    /// certainty as it was. For [`ConditionalReplyWait::UntilAdmitted`], mailbox
    /// admission has no timer of its own (a closed RIB channel still fails at
    /// once with `NotDispatched`). `wait` also bounds the reply. A dropped or,
    /// for [`ConditionalReplyWait::Retrying`], late reply leaves the RIB
    /// outcome unknown.
    ///
    /// The request queues behind the RIB's primary-lane work, which can take
    /// seconds after a large export commit, so the wait serves readiness.
    /// It serves operator reads too: they report peer-table and session
    /// state, which the install does not change. The run-loop reconcile has
    /// nothing in flight, and reload and catalog changes already admit reads
    /// at the policy steps around this one.
    async fn conditional_rib_request<T>(
        &mut self,
        wait: ConditionalReplyWait,
        request: impl FnOnce(oneshot::Sender<T>) -> RibUpdate,
    ) -> Result<T, ConditionalRequestError> {
        use ConditionalRequestError::{NotDispatched, Unacknowledged};
        let (reply, response) = oneshot::channel();
        let deadline = tokio::time::Instant::now() + RIB_REPLY_TIMEOUT;
        let rib_tx = self.rib_tx.clone();
        let request = request(reply);
        let round_trip = async move {
            let send = rib_tx.send(request);
            match wait {
                ConditionalReplyWait::UntilAdmitted => Ok(send.await),
                ConditionalReplyWait::Owned | ConditionalReplyWait::Retrying => {
                    tokio::time::timeout_at(deadline, send).await
                }
            }
            .map_err(|_| {
                NotDispatched(
                    "RIB conditional-advertisement request timed out before dispatch".into(),
                )
            })?
            .map_err(|_| {
                NotDispatched("RIB unavailable for conditional-advertisement request".into())
            })?;
            let reply = match wait {
                ConditionalReplyWait::Owned | ConditionalReplyWait::UntilAdmitted => {
                    Ok(response.await)
                }
                ConditionalReplyWait::Retrying => tokio::time::timeout_at(deadline, response).await,
            };
            reply
                .map_err(|_| {
                    Unacknowledged("RIB conditional-advertisement acknowledgement timed out".into())
                })?
                .map_err(|_| {
                    Unacknowledged("RIB dropped conditional-advertisement acknowledgement".into())
                })
        };
        let result = self
            .await_with_readiness(round_trip, OperatorReadAdmission::Served)
            .await;
        if matches!(result, Err(Unacknowledged(_))) {
            self.conditional_install_uncertain = true;
            self.conditional_reconcile_fenced |= wait != ConditionalReplyWait::Retrying;
        }
        result
    }

    /// Install `set` unless the RIB already holds it. `Ok(None)` means
    /// nothing changed; `Ok(Some(prior))` restores the previous install.
    pub(super) async fn install_conditional_advertisements(
        &mut self,
        mut set: ConditionalAdvertisementSet,
        swapping_datasets: &[String],
        wait: ConditionalReplyWait,
    ) -> Result<Option<ConditionalAdvertisementPrior>, ConditionalRequestError> {
        if self.conditional_reconcile_fenced {
            return Err(ConditionalRequestError::NotDispatched(
                "conditional advertisements fenced after an uncertain mutation".into(),
            ));
        }
        let uncertain = self.conditional_install_uncertain;
        if !uncertain && set == self.conditional_advertisements {
            return Ok(None);
        }
        // Only a reconcile or binding installs the final set directly. Every
        // other install precedes its chains, forward or restoring, and must
        // freeze the displaced gates. The post-commit reconcile then installs
        // just the candidate; if it fails, the more restrictive intersection
        // stays in place until its retry.
        let prior_gates = match wait {
            ConditionalReplyWait::Retrying => BTreeMap::new(),
            ConditionalReplyWait::Owned | ConditionalReplyWait::UntilAdmitted => {
                let staged_from = self.staged_conditional_prior.as_ref();
                pair_gates(
                    &mut set,
                    &self.conditional_advertisements,
                    staged_from.map(|prior| &prior.set),
                )
            }
        };
        let capture = self
            .conditional_rib_request(wait, |reply| RibUpdate::InstallConditionalAdvertisements {
                set: set.clone(),
                prior_gates,
                swapping_datasets: swapping_datasets.to_vec(),
                reply,
            })
            .await?;
        self.conditional_install_uncertain = false;
        info!(
            definitions = set.definitions.len(),
            attached_peers = set.attachments.len(),
            "installed conditional advertisements"
        );
        let set = std::mem::replace(&mut self.conditional_advertisements, set);
        Ok(Some(ConditionalAdvertisementPrior {
            capture,
            set,
            uncertain,
        }))
    }

    /// Reinstate a captured install (generation compensation). Applied
    /// states and settle deadlines are restored, not evaluated again.
    pub(super) async fn restore_conditional_advertisements(
        &mut self,
        prior: ConditionalAdvertisementPrior,
    ) -> Result<(), ConditionalRequestError> {
        self.conditional_rib_request(ConditionalReplyWait::UntilAdmitted, |reply| {
            RibUpdate::RestoreConditionalAdvertisements {
                capture: prior.capture,
                reply,
            }
        })
        .await?;
        self.conditional_advertisements = prior.set;
        // The restored cache is as certain as it was when captured: one
        // that predates a lost acknowledgement may still name a gate the
        // RIB has removed.
        self.conditional_install_uncertain = prior.uncertain;
        Ok(())
    }

    /// `config`'s install, with the attachments of every live interface-only
    /// binding: a learned endpoint is not in configuration (ADR-0142).
    pub(super) fn conditional_set(
        &self,
        config: &Config,
    ) -> Result<ConditionalAdvertisementSet, crate::config::ConfigError> {
        self.conditional_set_with_bindings(config, &self.unnumbered_binding_endpoints())
    }

    /// [`Self::conditional_set`] for the interface-only `bindings` given.
    ///
    /// A peer whose own neighbor `config` no longer configures keeps the
    /// gate installed for it while it is still in the table: its session is
    /// torn down after this install, and dropping or changing the gate first
    /// could let the RIB export to it what the gate suppresses. Each
    /// definition it names stays as installed, unless `config` edits it:
    /// the retiring peer then gets a private copy of the old predicate.
    /// A bound interface awaiting replacement is also retiring: its policy
    /// chains and gate must follow the same session boundary. Deleting the
    /// peer asks for the reconcile that prunes the gate.
    pub(super) fn conditional_set_with_bindings(
        &self,
        config: &Config,
        bindings: &[(std::net::IpAddr, String)],
    ) -> Result<ConditionalAdvertisementSet, crate::config::ConfigError> {
        let mut set = config.conditional_advertisement_set_with_bindings(bindings)?;
        let installed = &self.conditional_advertisements;
        for (key, peer) in &self.peers {
            if peer.is_dynamic {
                // A gate at its address was a configured neighbor's.
                continue;
            }
            let endpoint = key.rib_endpoint();
            let rebind = peer.transport_config.interface_only
                && key
                    .interface
                    .as_deref()
                    .is_some_and(|name| self.binding_needs_replacement(name, config));
            if rebind {
                // A newly attached gate belongs to the next session only.
                set.attachments.remove(&endpoint);
            }
            let Some(names) = installed.attachments.get(&endpoint) else {
                continue;
            };
            if !rebind && owner_configured(config, key, peer.transport_config.interface_only) {
                continue;
            }
            let mut kept = Vec::with_capacity(names.len());
            for name in names {
                let Some(definition) = installed
                    .definitions
                    .iter()
                    .find(|definition| definition.name == *name)
                else {
                    kept.push(Arc::clone(name));
                    continue;
                };
                match set
                    .definitions
                    .iter()
                    .find(|candidate| candidate.name == *name)
                {
                    None => {
                        set.definitions.push(definition.clone());
                        kept.push(Arc::clone(name));
                    }
                    Some(candidate) if candidate == definition => kept.push(Arc::clone(name)),
                    Some(_) => {
                        let copy = retiring_copy(definition, &set.definitions);
                        kept.push(Arc::clone(&copy.name));
                        if !set.definitions.contains(&copy) {
                            set.definitions.push(copy);
                        }
                    }
                }
            }
            set.attachments.insert(endpoint, kept);
        }
        Ok(set)
    }

    /// Install `candidate`'s set ahead of a mutation that commits it.
    pub(super) async fn install_conditional_advertisements_for(
        &mut self,
        candidate: Option<&Config>,
        wait: ConditionalReplyWait,
    ) -> Result<Option<ConditionalAdvertisementPrior>, ConditionalRequestError> {
        let set = self
            .conditional_set(candidate.unwrap_or(&self.current_config))
            .map_err(|error| {
                ConditionalRequestError::NotDispatched(format!(
                    "conditional advertisements: {error}"
                ))
            })?;
        self.install_conditional_advertisements(set, &[], wait)
            .await
    }

    /// Bring the RIB install in line with `current_config` after a config
    /// replacement that did not install it itself, such as a neighbor
    /// removal dropping its attachments. A failure is retried from the run
    /// loop's `select!` after an exponential backoff, so an unresponsive or
    /// closed RIB costs one bounded attempt per backoff interval instead of
    /// one before every command.
    /// Until the closing install succeeds, the intersection can delay new
    /// announcements. An outstanding route suppressed only by the new gate
    /// can also remain advertised until that install resyncs the peer.
    pub(super) async fn reconcile_conditional_advertisements(&mut self) {
        self.conditional_reconcile_pending = false;
        let set = match self.conditional_set(&self.current_config) {
            Ok(set) => set,
            Err(error) => {
                warn!(%error, "conditional advertisements unresolvable; RIB install unchanged");
                self.conditional_reconcile_retry = None;
                return;
            }
        };
        match self
            .install_conditional_advertisements(set, &[], ConditionalReplyWait::Retrying)
            .await
        {
            Ok(_) => self.conditional_reconcile_retry = None,
            Err(error) => {
                let backoff = self
                    .conditional_reconcile_retry
                    .map_or(RECONCILE_RETRY_INITIAL, |(_, prior)| {
                        (prior * 2).min(RECONCILE_RETRY_MAX)
                    });
                warn!(
                    %error,
                    retry_in_ms = backoff.as_millis(),
                    "conditional advertisement reconcile failed; retrying after backoff"
                );
                self.conditional_reconcile_retry =
                    Some((tokio::time::Instant::now() + backoff, backoff));
            }
        }
    }

    /// Whether an `advertise_policy` attached to `peer` reads a swapped
    /// dataset (the peer then joins the export re-evaluation).
    pub(super) fn conditional_advertise_policy_references(
        &self,
        peer: &PeerKey,
        datasets: &[String],
    ) -> bool {
        self.conditional_advertisements
            .advertise_policy_references(&peer.rib_endpoint(), datasets)
    }

    /// Capture the tracker before the generation publishes `datasets`, when a
    /// `condition_policy` reads one. From the publication on, any route
    /// change can observe a condition against the new contents, so a later
    /// capture could already hold a decision of the rejected generation. The
    /// request re-observes nothing and changes nothing in the RIB.
    pub(super) async fn capture_conditional_advertisements_reading(
        &mut self,
        datasets: &[String],
    ) -> Result<Option<ConditionalAdvertisementPrior>, ConditionalRequestError> {
        if !self
            .conditional_advertisements
            .condition_policy_references(datasets)
        {
            return Ok(None);
        }
        let capture = self
            .reobserve_conditional_advertisements(Vec::new(), Vec::new())
            .await?;
        Ok(Some(ConditionalAdvertisementPrior {
            capture,
            set: self.conditional_advertisements.clone(),
            uncertain: self.conditional_install_uncertain,
        }))
    }

    /// Re-observe conditions whose `condition_policy` reads a swapped
    /// dataset, under the ordinary settle debounce; `changed` definitions,
    /// installed earlier in the same generation, apply immediately.
    pub(super) async fn reobserve_conditional_advertisement_datasets(
        &mut self,
        datasets: &[String],
        changed: Vec<Arc<str>>,
    ) -> Result<(), ConditionalRequestError> {
        if self
            .conditional_advertisements
            .condition_policy_references(datasets)
        {
            self.reobserve_conditional_advertisements(datasets.to_vec(), changed)
                .await?;
        }
        Ok(())
    }

    async fn reobserve_conditional_advertisements(
        &mut self,
        datasets: Vec<String>,
        changed: Vec<Arc<str>>,
    ) -> Result<ConditionalAdvertisementCapture, ConditionalRequestError> {
        self.conditional_rib_request(ConditionalReplyWait::UntilAdmitted, |reply| {
            RibUpdate::ReobserveConditionalAdvertisements {
                datasets,
                changed,
                reply,
            }
        })
        .await
    }
}

/// Whether `config` still configures the neighbor that owns the peer at
/// `key`: its interface-only neighbor for a learned endpoint, else its
/// static `[[neighbors]]` entry. Another kind of neighbor resolving the same
/// key, such as an interface-only neighbor replacing a static link-local
/// one on its interface, is a different owner.
fn owner_configured(config: &Config, key: &PeerKey, interface_only: bool) -> bool {
    if interface_only {
        return key
            .interface
            .as_deref()
            .is_some_and(|interface| config.neighbors.interface_only_on(interface).is_some());
    }
    let address = key.address.to_string();
    config
        .neighbors
        .iter()
        .any(|neighbor| neighbor.address == address && neighbor.interface == key.interface)
}

/// Attach a private copy of each displaced gate. All peers moving off
/// the same definition share the copy and its captured applied decision.
fn pair_gates(
    set: &mut ConditionalAdvertisementSet,
    installed: &ConditionalAdvertisementSet,
    staged_from: Option<&ConditionalAdvertisementSet>,
) -> BTreeMap<Arc<str>, Arc<str>> {
    let mut copies = BTreeMap::new();
    for (endpoint, names) in &installed.attachments {
        for name in names {
            let Some(old) = installed.definitions.iter().find(|d| d.name == *name) else {
                continue;
            };
            // In a superseding stage the sessions still run the original
            // chains. Carry their frozen gates, not the abandoned candidate.
            // After commit, by contrast, a leftover copy can be pruned.
            if old.retiring {
                if staged_from.is_some() {
                    let alias = copies.entry(Arc::clone(name)).or_insert_with(|| {
                        let copy = if set.definitions.iter().any(|d| d.name == *name && d != old) {
                            retiring_copy(old, &set.definitions)
                        } else {
                            old.clone()
                        };
                        let alias = Arc::clone(&copy.name);
                        if !set.definitions.contains(&copy) {
                            set.definitions.push(copy);
                        }
                        alias
                    });
                    let next = set.attachments.entry(endpoint.clone()).or_default();
                    if !next.contains(alias) {
                        next.push(Arc::clone(alias));
                    }
                }
                continue;
            }
            if let Some(original) = staged_from
                && (!original.definitions.contains(old)
                    || !original
                        .attachments
                        .get(endpoint)
                        .is_some_and(|names| names.contains(name)))
            {
                continue;
            }
            let next = set.attachments.entry(endpoint.clone()).or_default();
            if next.contains(name) && set.definitions.contains(old) {
                continue;
            }
            let copy = copies.entry(Arc::clone(name)).or_insert_with(|| {
                let copy = retiring_copy(old, &set.definitions);
                let alias = Arc::clone(&copy.name);
                if !set.definitions.contains(&copy) {
                    set.definitions.push(copy);
                }
                alias
            });
            if !next.contains(copy) {
                next.push(Arc::clone(copy));
            }
        }
    }
    copies
}

/// The retiring copy of an installed `definition` whose name the candidate
/// `definitions` give an edited definition: the same content, marked
/// `retiring`, under a name no other entry of `definitions` uses. The name is
/// derived only from `definition` and `definitions`, so reinstalling an
/// unchanged candidate yields the same copy and the RIB keeps its state.
fn retiring_copy(
    definition: &rustbgpd_rib::ConditionalAdvertisement,
    definitions: &[rustbgpd_rib::ConditionalAdvertisement],
) -> rustbgpd_rib::ConditionalAdvertisement {
    let mut copy = definition.clone();
    copy.retiring = true;
    let mut name = format!("{} (retiring)", definition.name);
    loop {
        copy.name = Arc::from(name.as_str());
        if definitions
            .iter()
            .all(|other| other.name != copy.name || *other == copy)
        {
            return copy;
        }
        name.push('\'');
    }
}
