//! Unlike a hot reload, a transaction replaces the session that reported
//! the breach. The publication identifies the trial; the latch's source
//! identifies the incident even when a port carries it to another address.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use rustbgpd_api::peer_types::ConfiguredOwnerPublicationReceipt as Receipt;
use rustbgpd_transport::SessionNotification;

use super::{
    Afi, ImportLimitPair, ImportLimits, LimitReport, MaxPrefixAction, PeerKey, PeerManager,
    PeerManagerNeighborConfig, PrefixRestart, Safi,
};
use crate::config::Config;
use crate::peer_manager::MaxPrefixLatch;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Owner {
    Peer(PeerKey),
    Port(String),
}

struct Breach {
    source: u64,
    limits: ImportLimits,
    family: Option<(Afi, Safi)>,
    received: bool,
    bound: u32,
    count: usize,
    bfd_failure: bool,
}

impl Breach {
    fn covered_by(&self, restore: ImportLimits) -> bool {
        ImportLimitPair {
            change: self.limits,
            restore,
        }
        .covers(self.family, self.received, self.bound, self.count)
    }
}

/// What the trial did to one owner, for the restart the rollback requests at
/// once. The timed restart is separate (`MaxPrefixLatch::settle_deadline`).
enum Incident {
    First(Breach),
    /// No restart for the rest of the trial, even across an explicit enable
    /// or a second shutdown on the same session.
    Excluded,
    /// Excluded, and an operator disabled it. A stop reported later is not
    /// owed a timed restart either, and the rollback keeps the disable.
    Disabled,
}

pub(in crate::peer_manager) struct LimitTrial {
    receipt: Receipt,
    first_session: u64,
    incidents: BTreeMap<Owner, Incident>,
    /// Once an undo is staged: its first new session and the interface-only
    /// neighbors whose session settings it changes. The session number
    /// separates stops during this attempt from earlier stops of the trial.
    undone_ports: Option<(u64, BTreeSet<String>)>,
    /// The priors of the neighbors the trial deleted, for whichever undo adds
    /// them back. An abort or expiry adds them from the configuration, which
    /// has no operator state and no holds.
    pub(super) deleted: BTreeMap<PeerKey, PeerManagerNeighborConfig>,
}

impl LimitTrial {
    fn disabled(&self, owner: &Owner) -> bool {
        matches!(self.incidents.get(owner), Some(Incident::Disabled))
    }
}

/// The interface-only neighbors of `restored` whose session settings differ
/// from those that `tried` gives them.
fn changed_ports(tried: &Config, restored: &Config) -> BTreeSet<String> {
    let settings = |config: &Config, name: &str| {
        let port = config.neighbors.interface_only_on(name)?;
        config.bind_time_settings(port)
    };
    let ports = restored.neighbors.interface_only().iter();
    ports
        .filter_map(|port| port.interface.clone())
        .filter(|name| settings(tried, name) != settings(restored, name))
        .collect()
}

impl PeerManager {
    fn trial_owner(&self, peer: &PeerKey) -> Owner {
        if let Some(name) = &peer.interface
            && self.unnumbered_bound_peer(name).as_ref() == Some(peer)
        {
            return Owner::Port(name.clone());
        }
        Owner::Peer(peer.clone())
    }

    pub(in crate::peer_manager) fn begin_limit_trial(&mut self) {
        // A stop that already waits for an explicit enable keeps waiting.
        for latch in self.max_prefix_latches.values_mut() {
            latch.restart_owed &= latch.deadline.is_some();
        }
        for (_, latch, ..) in self.held_latches() {
            latch.restart_owed &= latch.deadline.is_some();
        }
        self.limit_trial = self.configured_owners.pending_receipt().map(|receipt| {
            let disabled = self.peers.iter().filter(|(_, peer)| !peer.enabled);
            let disabled = disabled.map(|(peer, _)| {
                let incident = if self.max_prefix_latches.contains_key(peer) {
                    Incident::Excluded
                } else {
                    Incident::Disabled
                };
                (self.trial_owner(peer), incident)
            });
            let unbound = self
                .operator_disabled_unbound_ports()
                .map(|name| (Owner::Port(name.to_owned()), Incident::Disabled));
            Box::new(LimitTrial {
                receipt,
                first_session: self.next_session_id,
                incidents: disabled.chain(unbound).collect(),
                undone_ports: None,
                deleted: BTreeMap::new(),
            })
        });
    }

    /// Keep what a transaction's delete returned until the trial ends.
    pub(in crate::peer_manager) fn note_trial_deletion(
        &mut self,
        prior: &PeerManagerNeighborConfig,
    ) {
        if let Some(trial) = &mut self.limit_trial {
            let peer = prior.key();
            trial.deleted.insert(peer, prior.clone());
        }
    }

    /// Give a neighbor the trial deleted and `config` adds back the runtime
    /// state of its prior, whether `config` is that prior or configuration: an
    /// all-peers toggle since the delete reached only the copy here. The entry
    /// stays: a failed rollback can be retried.
    pub(in crate::peer_manager) fn with_trial_deletion(
        &self,
        mut config: PeerManagerNeighborConfig,
    ) -> PeerManagerNeighborConfig {
        let peer = config.key();
        if let Some(prior) = (self.limit_trial.as_ref()).and_then(|trial| trial.deleted.get(&peer))
        {
            config.restore_admin_enabled = prior.restore_admin_enabled;
            config.restore_graceful_shutdown = prior.restore_graceful_shutdown;
            (config.restore_deleted_incidents).clone_from(&prior.restore_deleted_incidents);
        }
        config
    }

    /// An all-peers graceful-shutdown toggle reaches the neighbors the trial
    /// deleted, so an abort does not undo it.
    pub(in crate::peer_manager) fn note_trial_graceful_shutdown(&mut self, enabled: bool) {
        if let Some(trial) = &mut self.limit_trial {
            for prior in trial.deleted.values_mut() {
                prior.restore_graceful_shutdown = enabled;
            }
        }
        self.unnumbered_runtime
            .set_trial_deleted_graceful_shutdown(enabled);
    }

    pub(in crate::peer_manager) fn exclude_trial_restart(&mut self, peer: &PeerKey) {
        self.note_trial_incident(peer, Incident::Excluded);
    }

    /// An operator's enable or disable owns the neighbor from here on.
    pub(in crate::peer_manager) fn note_trial_admin(&mut self, peer: &PeerKey, enabled: bool) {
        // A new range member can occupy a deleted neighbor's address.
        if let Some(prior) = self
            .limit_trial
            .as_mut()
            .and_then(|trial| trial.deleted.get_mut(peer))
        {
            super::set_saved_admin(prior, enabled);
        }
        if enabled {
            self.exclude_trial_restart(peer);
        } else {
            self.forfeit_max_prefix_restart(peer);
            self.note_trial_incident(peer, Incident::Disabled);
        }
    }

    /// A disable lasts until the configuration enables the neighbor again: a
    /// stop after that is owed its timed restart like any other.
    pub(in crate::peer_manager) fn end_trial_disable(&mut self, peer: &PeerKey) {
        if self.trial_disabled(peer) && self.peers.get(peer).is_some_and(|peer| peer.enabled) {
            self.exclude_trial_restart(peer);
        }
    }

    fn note_trial_incident(&mut self, peer: &PeerKey, incident: Incident) {
        let owner = self.trial_owner(peer);
        if let Some(trial) = &mut self.limit_trial {
            trial.incidents.insert(owner, incident);
        }
    }

    /// Whether an operator disabled `peer` before the stop now reported.
    pub(in crate::peer_manager) fn trial_disabled(&self, peer: &PeerKey) -> bool {
        self.limit_trial
            .as_ref()
            .is_some_and(|trial| trial.disabled(&self.trial_owner(peer)))
    }

    /// The rollback of the trial from `tried` to the running configuration is
    /// staged.
    pub(in crate::peer_manager) fn begin_trial_undo(&mut self, tried: &Config) {
        if let Some(trial) = &mut self.limit_trial {
            let ports = changed_ports(tried, &self.current_config);
            trial.undone_ports = Some((self.next_session_id, ports));
        }
    }

    /// The rollback of the trial from the running configuration to `restored`
    /// begins. `restored` replaces the running configuration later.
    pub(in crate::peer_manager) fn begin_trial_undo_to(&mut self, restored: &Config) {
        if let Some(trial) = &mut self.limit_trial {
            let ports = changed_ports(&self.current_config, restored);
            trial.undone_ports = Some((self.next_session_id, ports));
        }
    }

    /// The staged rollback failed. Its trial goes on, including the
    /// incident history needed by a retry. Only stops from the attempted
    /// restore are new: earlier countdowns belong to the trial.
    pub(in crate::peer_manager) async fn cancel_trial_undo(&mut self, restored: bool) {
        let Some((first, _)) = self
            .limit_trial
            .as_mut()
            .and_then(|trial| trial.undone_ports.take())
        else {
            return;
        };
        if restored && first != self.next_session_id {
            let mut trial = self.limit_trial.take().expect("staged undo");
            let report = self.settle_trial_limits(&trial, Some(first)).await;
            // A stop lifted by this settlement cannot turn a later breach
            // into a repeat. Earlier stops and operator exclusions still count.
            trial.incidents.retain(|owner, incident| {
                let Incident::First(breach) = incident else {
                    return true;
                };
                breach.source < first
                    || match owner {
                        Owner::Peer(peer) => self.max_prefix_latches.contains_key(peer),
                        Owner::Port(name) => {
                            self.held_latch(name).is_some()
                                || self
                                    .unnumbered_bound_peer(name)
                                    .is_some_and(|peer| self.max_prefix_latches.contains_key(&peer))
                        }
                    }
            });
            self.limit_trial = Some(trial);
            if !report.is_empty() {
                tracing::info!(%report, "settled prefix limits after failed transaction rollback");
            }
        }
    }

    /// Whether a rollback that clears the `admin_down` of `peer` leaves it
    /// disabled: an operator had disabled it before the trial or since. A
    /// neighbor `admin_down` before the trial counts as disabled too, but
    /// then the rollback does not clear the key.
    pub(in crate::peer_manager) fn undo_keeps_disabled(&self, peer: &PeerKey) -> bool {
        self.undoing_trial()
            .is_some_and(|trial| trial.disabled(&self.trial_owner(peer)))
    }

    /// [`Self::undo_keeps_disabled`] for the interface-only neighbor on `name`.
    pub(in crate::peer_manager) fn undo_keeps_port_disabled(&self, name: &str) -> bool {
        self.undoing_trial()
            .is_some_and(|trial| trial.disabled(&Owner::Port(name.to_owned())))
    }

    pub(in crate::peer_manager) fn undoing_trial(&self) -> Option<&LimitTrial> {
        (self.limit_trial.as_deref()).filter(|trial| trial.undone_ports.is_some())
    }

    pub(in crate::peer_manager) fn note_trial_breach(
        &mut self,
        peer: &PeerKey,
        notice: &SessionNotification,
        bfd_failure: bool,
    ) {
        let SessionNotification::MaxPrefixExceeded {
            session_id,
            family,
            received,
            bound,
            count,
            ..
        } = *notice
        else {
            return;
        };
        // A pre-stage session can still have a terminal notice in flight.
        if self
            .limit_trial
            .as_ref()
            .is_none_or(|trial| session_id < trial.first_session)
        {
            return;
        }
        let limits = self
            .peers
            .get(peer)
            .filter(|managed| managed.session_id() == session_id)
            .map(|managed| ImportLimits::from(&managed.transport_config))
            .or_else(|| {
                self.detached_registrations
                    .get(peer)
                    .filter(|old| old.session_id == session_id)
                    .map(|old| old.limits)
            });
        let Some(limits) =
            limits.filter(|limits| limits.max_prefix_action == MaxPrefixAction::Shutdown)
        else {
            return;
        };
        let owner = self.trial_owner(peer);
        if let Some(trial) = &mut self.limit_trial {
            trial
                .incidents
                .entry(owner)
                .and_modify(|entry| {
                    if matches!(entry, Incident::First(_)) {
                        *entry = Incident::Excluded;
                    }
                })
                .or_insert(Incident::First(Breach {
                    source: session_id,
                    limits,
                    family,
                    received,
                    bound,
                    count,
                    bfd_failure,
                }));
        }
    }

    fn restored_trial_peer(
        &mut self,
        owner: &Owner,
        breach: &Breach,
        report: &mut LimitReport<'_>,
    ) -> Option<PeerKey> {
        let name = match owner {
            Owner::Peer(peer) => return Some(peer.clone()),
            Owner::Port(name) => name,
        };
        if let Some(peer) = self.unnumbered_bound_peer(name) {
            if self.binding_needs_replacement(name, &self.current_config) {
                if let Some(latch) = self.max_prefix_latches.get(&peer)
                    && latch.source_session_id == breach.source
                {
                    report.stopped(&peer, latch, format_args!(": binding not restored"));
                }
                return None;
            }
            return Some(peer);
        }
        if let Some(neighbor) = self.current_config.neighbors.interface_only_on(name)
            && let Ok(resolved) = self
                .current_config
                .resolve_unbound_interface_neighbor(neighbor)
        {
            if resolved.admin_down.is_none()
                && breach.covered_by(ImportLimits::from(&resolved.transport_config))
                && self.release_held_trial_limit(name, breach.source)
            {
                report.entry(format_args!(
                    "{name} stopped by rolled-back limit, waiting for a binding"
                ));
            } else if let Some(latch) = self
                .held_latch(name)
                .filter(|latch| latch.source_session_id == breach.source)
            {
                report.stopped(name, latch, format_args!(": an enable needs a binding"));
            }
        }
        None
    }

    /// Settle every countdown from the restored settings. A stop is owed one
    /// automatic restart whatever came before it, and even if the rollback
    /// itself must not restart it. A neighbor restored to `admin_down` is owed
    /// none: it only keeps the countdown of a session from before the trial,
    /// of one that an operator enabled over the restored key, or the one it
    /// has if the rollback did not touch the neighbor.
    fn settle_restored_timers(
        &mut self,
        first_session: u64,
        undo: Option<&(u64, BTreeSet<String>)>,
        failed_undo: Option<u64>,
    ) {
        let undone_port = |name: &str| undo.is_some_and(|(_, ports)| ports.contains(name));
        // Until the undo is committed, a port's new sessions still have the
        // trial's settings. A stop of a later session is not the trial's,
        // unless the port kept its old binding.
        let committed = self.sessions_before_commit;
        let since_undo =
            |latch: &MaxPrefixLatch| undo.is_some() && latch.source_session_id >= committed;
        let settle = |latch: &mut MaxPrefixLatch, undone: bool, admin_down: bool, seconds| {
            if failed_undo.is_some_and(|first| latch.source_session_id < first) {
                return;
            }
            if undone && admin_down && latch.source_session_id >= first_session {
                latch.deadline = None;
            }
            latch.settle_deadline(admin_down, seconds);
        };
        let latched: Vec<PeerKey> = self.max_prefix_latches.keys().cloned().collect();
        for peer in latched {
            let Some(managed) = self.peers.get(&peer) else {
                continue;
            };
            // For restored admin_down, abort and expiry already canceled
            // the static timer at replacement. A refused save can leave it
            // running; the new session identifies the replaced neighbor.
            let session = managed.session_id();
            let mut undone = undo.is_none()
                && (self.max_prefix_latches.get(&peer))
                    .is_some_and(|latch| latch.source_session_id != session);
            let (admin_down, seconds) = if let Owner::Port(name) = self.trial_owner(&peer) {
                // The port can still be bound with the trial settings.
                undone = undone_port(&name)
                    && (self.binding_needs_replacement(&name, &self.current_config)
                        || !self.max_prefix_latches.get(&peer).is_some_and(since_undo));
                let Some(restored) = self
                    .current_config
                    .neighbors
                    .interface_only_on(&name)
                    .and_then(|port| {
                        (self.current_config.resolve_unbound_interface_neighbor(port)).ok()
                    })
                else {
                    continue;
                };
                (
                    restored.admin_down.is_some(),
                    restored.max_prefix_restart_seconds,
                )
            } else {
                // The same checks as when a dynamic member's countdown ends.
                let current = !managed.is_dynamic
                    || (self.dynamic_peer_still_allowed_by_current_ranges(managed)
                        && self.dynamic_restart_policy_still_current(managed));
                let seconds = managed.max_prefix_restart_seconds.filter(|_| current);
                (managed.admin_down.is_some(), seconds)
            };
            if let Some(latch) = self.max_prefix_latches.get_mut(&peer) {
                settle(latch, undone, admin_down, seconds);
            }
        }
        for (name, latch, admin_down, seconds) in self.held_latches() {
            let undone = undone_port(name) && !since_undo(latch);
            settle(latch, undone, admin_down, seconds);
        }
        self.recompute_next_max_prefix_restart_deadline();
    }

    /// Outside a trial, a deleted port's state stays only while the port is
    /// configured, which is while it waits for discovery to start.
    pub(in crate::peer_manager) fn settle_trial_deleted_ports(&mut self) {
        let neighbors = &self.current_config.neighbors;
        self.unnumbered_runtime
            .retain_trial_deleted(|name| neighbors.interface_only_on(name).is_some());
    }

    pub(in crate::peer_manager) async fn finish_limit_trial(
        &mut self,
        receipt: Receipt,
        restore: bool,
    ) -> String {
        if self
            .limit_trial
            .as_ref()
            .is_none_or(|trial| trial.receipt != receipt)
        {
            return String::new();
        }
        // The retained-member sweep during the trial cleared this flag
        // without releasing disabled members. Check them against the winner.
        self.retention.admission_dirty = true;
        self.settle_dead_lettered_pending(restore);
        if !restore {
            self.limit_trial = None;
            self.settle_trial_deleted_ports();
            self.end_holds_without_neighbor();
            return String::new();
        }
        // The stage can have committed before the run loop rebinds a port.
        // Retire the old session (including its last notices) before Start.
        if self.unnumbered_runtime.config_due {
            self.reconcile_unnumbered().await;
        }
        self.drain_ready_session_lifecycle_notifications();
        if let Ok(notice) = self.session_notify_rx.try_recv() {
            Box::pin(self.handle_session_notification(notice)).await;
        }
        let trial = self.limit_trial.take().expect("matching trial");
        self.settle_trial_deleted_ports();
        self.end_holds_without_neighbor();
        self.settle_trial_limits(&trial, None).await
    }

    async fn settle_trial_limits(
        &mut self,
        trial: &LimitTrial,
        failed_undo: Option<u64>,
    ) -> String {
        self.settle_restored_timers(
            trial.first_session,
            trial.undone_ports.as_ref(),
            failed_undo,
        );
        let mut message = String::new();
        let mut report = LimitReport {
            message: &mut message,
            start: 0,
            omitted: 0,
        };
        let mut due = Vec::new();
        for (owner, incident) in &trial.incidents {
            let Incident::First(breach) = incident else {
                continue;
            };
            if failed_undo.is_some_and(|first| breach.source < first) {
                continue;
            }
            let Some(peer) = self.restored_trial_peer(owner, breach, &mut report) else {
                continue;
            };
            let Some(latch) = self
                .max_prefix_latches
                .get(&peer)
                .filter(|latch| latch.source_session_id == breach.source)
            else {
                continue;
            };
            let Some(managed) = self.peers.get(&peer) else {
                continue;
            };
            let restored = if managed.is_dynamic {
                // Disabled members missed the bounce. They still carry the
                // trial settings, but passive Start retires them without a dial.
                let Some(next) = self
                    .readmitting_range(&peer, managed)
                    .filter(|range| Some(range) == managed.accepted_dynamic_range.as_ref())
                    .and_then(|_| self.resolve_next_accept(&peer, managed))
                    .filter(|next| next.admin_down.is_none())
                else {
                    report.stopped(&peer, latch, format_args!(": no matching enabled range"));
                    continue;
                };
                ImportLimits::from(&next.transport_config)
            } else {
                ImportLimits::from(&managed.transport_config)
            };
            if managed.admin_down.is_none() && breach.covered_by(restored) {
                due.push(PrefixRestart {
                    peer,
                    generation: latch.generation,
                    restore_bfd_failure: breach.bfd_failure,
                });
            } else {
                report.stopped(&peer, latch, format_args!(""));
            }
        }
        if !due.is_empty() {
            self.restart_max_prefix_peers(due, tokio::time::Instant::now(), Some(&mut report))
                .await;
        }
        if report.omitted > 0 {
            let _ = write!(report.message, "; and {} more", report.omitted);
        }
        message
    }
}
