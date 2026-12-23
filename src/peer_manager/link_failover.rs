//! Fast external failover: poke eligible sessions when the kernel link state
//! changes.
//!
//! Delivery is level-triggered. The link monitor publishes its current
//! snapshot on a `watch` channel; every published change wakes the manager,
//! which asks each eligible session (operator knob on, administratively
//! enabled, not known to be iBGP) to `CheckLinks`. The session re-reads the
//! *current* snapshot through its transport config and judges its own
//! connections, so nothing per event is queued here: a session whose mailbox
//! is full keeps a single pending flag until the retry delivers, and any
//! number of link changes in between collapse into that one check.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_transport::{LinkSnapshot, LinkStateFeed, PeerCommand};
use tokio::sync::{mpsc, watch};
use tracing::debug;

use super::{ManagedPeer, ManagedPeerState, PeerKey, PeerManager};

const LINK_CHECK_RETRY: Duration = Duration::from_millis(100);
/// How often an unacknowledged link-local BFD scope move is re-attempted.
pub(super) const BFD_SCOPE_RETRY: Duration = Duration::from_secs(1);
/// How often link-local BFD scopes are re-resolved by interface name when no
/// link monitor reports changes.
// A fixed poll; a recreated interface is followed within this
// bound instead of at once, which the monitor path does on Linux.
pub(super) const BFD_SCOPE_POLL: Duration = Duration::from_secs(5);

/// The monitor's snapshot feed and the sessions whose check did not fit their
/// mailbox: one entry per session id, so at most one per live session.
///
/// Link checks never wait on BFD. A link change dispatches checks and arms
/// their retry at once; moving link-local BFD sessions to a recreated
/// interface's index is a separate run-loop step (`bfd_refresh_due`), and
/// the long waits inside it keep servicing link changes and check retries.
#[derive(Default)]
pub(super) struct LinkCheckDelivery {
    pub(super) state: Option<watch::Receiver<Arc<LinkSnapshot>>>,
    /// The run loop's (and long waits') "links changed" receiver.
    pub(super) changes: Option<watch::Receiver<Arc<LinkSnapshot>>>,
    pub(super) pending: BTreeMap<u64, mpsc::Sender<PeerCommand>>,
    pub(super) retry_at: Option<tokio::time::Instant>,
    /// Re-resolve link-local BFD scopes at the top of the next run-loop turn.
    pub(super) bfd_refresh_due: bool,
    /// BFD peers whose scope move the actor has not acknowledged yet.
    pub(super) bfd_unsettled: BTreeSet<IpAddr>,
    /// The actor retired these revisions before we saw the link change.
    pub(super) bfd_retired: BTreeMap<IpAddr, u64>,
    /// When to re-attempt an unacknowledged move.
    pub(super) bfd_retry_at: Option<tokio::time::Instant>,
    /// Link changes handled so far. A wait inside the run loop's own work
    /// before it parks can handle one; the loop then takes another turn for
    /// the BFD scope refresh and reconcile it made due.
    pub(super) handled: u64,
}

impl PeerManager {
    /// Attach the fast-external-failover link state. Without it (non-Linux, or
    /// the monitor could not open its netlink socket) sessions keep relying on
    /// the hold timer and BFD.
    #[must_use]
    pub fn with_link_failover(mut self, state: watch::Receiver<Arc<LinkSnapshot>>) -> Self {
        self.link_check.changes = Some(state.clone());
        self.link_check.state = Some(state);
        self
    }

    /// The read handle a session's transport config carries, with the
    /// neighbor's resolved `fast_external_failover` setting.
    pub(crate) fn link_state_feed(&self, enabled: bool) -> LinkStateFeed {
        let feed = self
            .link_check
            .state
            .clone()
            .map(|state| LinkStateFeed::new(state, enabled))
            .unwrap_or_default();
        feed.set_enabled(enabled);
        feed
    }

    /// Wait for the next published link-state change. `false` when the
    /// monitor has exited (the receiver is then dropped).
    pub(super) async fn receive_link_change(
        changes: &mut Option<watch::Receiver<Arc<LinkSnapshot>>>,
    ) -> bool {
        let alive = match changes.as_mut() {
            Some(rx) => rx.changed().await.is_ok(),
            None => std::future::pending().await,
        };
        if !alive {
            *changes = None;
        }
        alive
    }

    /// Run the BFD scope refresh a link change or retry asked for.
    pub(super) async fn run_due_bfd_scope_refresh(&mut self) {
        if std::mem::take(&mut self.link_check.bfd_refresh_due) {
            self.refresh_bfd_link_local_scopes().await;
        }
    }

    /// When the BFD scope refresh is next due on a timer: an unacknowledged
    /// move's retry, or, with no link monitor to report a recreated interface
    /// (it could not open, or has exited), a periodic re-resolution by name
    /// while any configured BFD session is link-local. Both run the same
    /// acknowledged refresh.
    pub(super) fn bfd_scope_deadline(&mut self) -> Option<tokio::time::Instant> {
        if self.link_check.bfd_retry_at.is_none()
            && self.link_check.changes.is_none()
            && self.bfd_coupling.as_ref().is_some_and(|coupling| {
                // A binding's session follows its binding, never this poll.
                coupling.configured.values().any(|params| {
                    params.scope_id.is_some() && !coupling.bound.contains(&params.peer)
                })
            })
        {
            self.link_check.bfd_retry_at = Some(tokio::time::Instant::now() + BFD_SCOPE_POLL);
        }
        self.link_check.bfd_retry_at
    }

    /// The unacknowledged BFD scope move is due for another attempt.
    pub(super) fn bfd_scope_retry_due(&mut self) {
        self.link_check.bfd_retry_at = None;
        self.link_check.bfd_refresh_due = true;
    }

    /// The link state changed: ask every eligible session to check, without
    /// waiting on anything. A session already waiting for mailbox space keeps
    /// its single pending flag. Link-local BFD scopes are reconciled
    /// afterwards, as their own run-loop step.
    pub(super) fn handle_links_changed(&mut self) {
        self.link_check.handled = self.link_check.handled.wrapping_add(1);
        self.feed_unnumbered_links();
        self.link_check.bfd_refresh_due = true;
        let targets = self.link_check_targets();
        debug!(
            candidate_sessions = targets.len(),
            "fast external failover: link state changed; asking sessions to check"
        );
        for (session_id, commands) in targets {
            if self.link_check.pending.contains_key(&session_id) {
                continue;
            }
            if let Err(mpsc::error::TrySendError::Full(_)) =
                commands.try_send(PeerCommand::CheckLinks)
            {
                self.link_check.pending.insert(session_id, commands);
            }
        }
        // Keep an armed deadline: changes arriving faster than the retry
        // interval must not postpone delivery indefinitely.
        if self.link_check.retry_at.is_none() {
            self.schedule_link_check_retry();
        }
    }

    /// Retry checks that found a full mailbox. Eligibility is re-read now: a
    /// session that exited, was replaced, or is no longer eligible (opted
    /// out, disabled) is dropped; a still-full one waits for the next retry.
    pub(super) fn retry_link_checks(&mut self) {
        let eligible: std::collections::HashSet<u64> = self
            .link_check_targets()
            .into_iter()
            .map(|(session_id, _)| session_id)
            .collect();
        self.link_check.pending.retain(|session_id, commands| {
            eligible.contains(session_id)
                && matches!(
                    commands.try_send(PeerCommand::CheckLinks),
                    Err(mpsc::error::TrySendError::Full(_))
                )
        });
        self.schedule_link_check_retry();
    }

    /// Ask the sessions of `peer` to check at the next retry. Checks skip a
    /// disabled or opted-out peer, so one whose change was undone without a
    /// restart can have missed a link change.
    pub(super) fn owe_link_check(&mut self, peer: &PeerKey) {
        if let Some(managed) = self.peers.get(peer) {
            self.link_check.pending.extend(check_senders(managed));
        }
        if self.link_check.retry_at.is_none() {
            self.schedule_link_check_retry();
        }
    }

    /// Every eligible session, collision candidates included.
    fn link_check_targets(&self) -> Vec<(u64, mpsc::Sender<PeerCommand>)> {
        self.peers
            .values()
            .filter(|managed| fast_external_failover_eligible(managed))
            .flat_map(check_senders)
            .collect()
    }

    fn schedule_link_check_retry(&mut self) {
        self.link_check.retry_at = (!self.link_check.pending.is_empty())
            .then(|| tokio::time::Instant::now() + LINK_CHECK_RETRY);
    }
}

/// The primary session of a peer and its collision candidate.
fn check_senders(
    managed: &ManagedPeer,
) -> impl Iterator<Item = (u64, mpsc::Sender<PeerCommand>)> + use<> {
    let pending = managed
        .pending_inbound
        .as_ref()
        .map(|pending| (pending.session_id, pending.handle.commands_sender()));
    std::iter::once((managed.session_id(), managed.handle().commands_sender())).chain(pending)
}

/// Knob on, administratively enabled, and not known to be iBGP. A remote ASN
/// of 0 is an accept-any dynamic child whose ASN the manager has not learned
/// yet; classification is deferred to the session, which checks the
/// negotiated ASN before stopping anything.
fn fast_external_failover_eligible(managed: &ManagedPeerState) -> bool {
    managed.enabled
        && managed.transport_config.fast_external_failover
        && managed.remote_asn != managed.transport_config.peer.local_asn
}
