//! Unlike a hot reload, a transaction replaces the session that reported
//! the breach. The publication identifies the trial; the latch's source
//! identifies the incident even when a port carries it to another address.
use std::collections::BTreeMap;
use std::fmt::Write as _;

use rustbgpd_api::peer_types::ConfiguredOwnerPublicationReceipt as Receipt;
use rustbgpd_transport::SessionNotification;

use super::{
    Afi, ImportLimitPair, ImportLimits, LimitReport, MaxPrefixAction, PeerKey, PeerManager,
    PrefixRestart, Safi,
};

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

pub(in crate::peer_manager) struct LimitTrial {
    receipt: Receipt,
    first_session: u64,
    // None excludes the owner for the rest of the trial, even across an
    // explicit enable or a second shutdown on the same session.
    incidents: BTreeMap<Owner, Option<Breach>>,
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
        self.limit_trial = self
            .configured_owners
            .pending_receipt()
            .map(|receipt| LimitTrial {
                receipt,
                first_session: self.next_session_id,
                incidents: self
                    .peers
                    .iter()
                    .filter(|(_, peer)| !peer.enabled)
                    .map(|(peer, _)| (self.trial_owner(peer), None))
                    .collect(),
            });
    }

    pub(in crate::peer_manager) fn exclude_trial_restart(&mut self, peer: &PeerKey) {
        if self.limit_trial.is_some() {
            let owner = self.trial_owner(peer);
            if let Some(trial) = &mut self.limit_trial {
                trial.incidents.insert(owner, None);
            }
        }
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
                .and_modify(|entry| *entry = None)
                .or_insert(Some(Breach {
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
        owner: Owner,
        breach: &Breach,
        report: &mut LimitReport<'_>,
    ) -> Option<PeerKey> {
        let name = match owner {
            Owner::Peer(peer) => return Some(peer),
            Owner::Port(name) => name,
        };
        if let Some(peer) = self.unnumbered_bound_peer(&name) {
            if self.binding_needs_replacement(&name, &self.current_config) {
                if let Some(latch) = self.max_prefix_latches.get(&peer)
                    && latch.source_session_id == breach.source
                {
                    report.stopped(&peer, latch, format_args!(": binding not restored"));
                }
                return None;
            }
            return Some(peer);
        }
        #[cfg(target_os = "linux")]
        if let Some(neighbor) = self.current_config.neighbors.interface_only_on(&name)
            && let Ok(resolved) = self
                .current_config
                .resolve_unbound_interface_neighbor(neighbor)
            && resolved.admin_down.is_none()
            && breach.covered_by(ImportLimits::from(&resolved.transport_config))
            && self.release_held_trial_limit(&name, breach.source)
        {
            report.entry(format_args!(
                "{name} stopped by rolled-back limit, waiting for a binding"
            ));
        }
        None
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
        if !restore {
            self.limit_trial = None;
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
        let mut message = String::new();
        let mut report = LimitReport {
            message: &mut message,
            start: 0,
            omitted: 0,
        };
        let mut due = Vec::new();
        for (owner, breach) in trial.incidents {
            let Some(breach) = breach else { continue };
            let Some(peer) = self.restored_trial_peer(owner, &breach, &mut report) else {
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
            let (restored, restart_seconds) = if managed.is_dynamic {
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
                (
                    ImportLimits::from(&next.transport_config),
                    next.max_prefix_restart_seconds,
                )
            } else {
                (
                    ImportLimits::from(&managed.transport_config),
                    managed.max_prefix_restart_seconds,
                )
            };
            let start = managed.admin_down.is_none();
            let latch = self
                .max_prefix_latches
                .get_mut(&peer)
                .expect("the latch was matched above");
            // Arm no new countdown for a neighbor restored to disabled.
            if start || latch.deadline.is_some() {
                latch.settle_deadline(restart_seconds);
            }
            if start && breach.covered_by(restored) {
                due.push(PrefixRestart {
                    peer,
                    generation: latch.generation,
                    restore_bfd_failure: breach.bfd_failure,
                });
            } else {
                report.stopped(&peer, latch, format_args!(""));
            }
        }
        self.recompute_next_max_prefix_restart_deadline();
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
