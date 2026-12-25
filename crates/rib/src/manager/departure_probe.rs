//! Phase observations for the in-process source-departure harness.

use std::collections::HashSet;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::RibManager;
use crate::{OutboundRouteUpdate, PeerId};
use rustbgpd_policy::{
    NeighborSetMatch, Policy, PolicyAction, PolicyChain, PolicyStatement, RouteModifications,
};
use rustbgpd_wire::Prefix;

/// Actor observations in nanoseconds from the probe's single monotonic origin.
#[derive(Clone, Copy, Debug, Default)]
pub struct SourceDepartureSnapshot {
    /// Time the driver started the measured interval.
    pub armed_ns: Option<u64>,
    /// The actual GR stale-timer fire. The expiry window starts here, not at
    /// the graceful-restart request that armed the timer.
    pub expiry_fired_ns: Option<u64>,
    /// Enqueue time of the unrelated UPDATE the fire hook submitted.
    pub update_queued_ns: Option<u64>,
    /// The fire hook could not enqueue the unrelated UPDATE; fail closed.
    pub gr_expiry_update_failed: bool,
    /// The departing source starts leaving the input indexes.
    pub detach_started_ns: Option<u64>,
    /// The measured family's changed best paths have been selected.
    pub selection_finished_ns: Option<u64>,
    /// The expected source was observed as the installed sentinel winner.
    pub applied_ns: Option<u64>,
    /// Completion of the enqueue that reached the expected withdrawal total.
    pub last_withdraw_published_ns: Option<u64>,
    /// Withdrawal rows enqueued for the measured receivers and family.
    pub published_withdrawals: u64,
    /// Longest physical actor poll beginning in the measured interval.
    pub max_rib_poll_ns: u64,
    /// Most measured withdrawal rows published within one physical poll: a
    /// lower bound on the receiver-keys that poll inspected.
    pub max_withdrawals_per_poll: u64,
}

/// A prebuilt unrelated UPDATE plus the wakeup for the trial driver. The timer
/// hook submits the UPDATE synchronously into the real primary FIFO and only
/// then wakes the driver; nothing waits on a task.
struct GrExpiryHook {
    update: Box<dyn FnOnce() -> bool + Send>,
    fired: tokio::sync::oneshot::Sender<()>,
}

/// Whether one physical poll belongs to the GR expiry window.
///
/// The window opens with the poll that contains the actual timer fire and
/// closes with the poll that enqueues the final expected withdrawal. Polls
/// before the fire (stale marking, restart-time wait) and later cleanup polls
/// therefore cannot inflate the reported actor slice.
fn poll_in_gr_expiry_window(
    start_ns: u64,
    end_ns: u64,
    fired_ns: u64,
    last_published_ns: Option<u64>,
) -> bool {
    end_ns >= fired_ns && last_published_ns.is_none_or(|finished_ns| start_ns <= finished_ns)
}

/// An opt-in observer for one trial. The harness supplies the source, independent
/// winner and receiver roster before starting the actor.
pub struct SourceDepartureProbe {
    epoch: Instant,
    departed: PeerId,
    sentinel: Prefix,
    origin: PeerId,
    receivers: HashSet<PeerId>,
    flowspec: bool,
    expected_withdrawals: u64,
    counting_withdrawals: AtomicBool,
    published_withdrawals: AtomicU64,
    observations: Mutex<SourceDepartureSnapshot>,
    gr_expiry_hook: Mutex<Option<GrExpiryHook>>,
}

impl SourceDepartureProbe {
    /// Create one unarmed trial observer.
    #[must_use]
    pub fn new(
        departed: PeerId,
        sentinel: Prefix,
        origin: PeerId,
        receivers: Vec<PeerId>,
        flowspec: bool,
        expected_withdrawals: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            epoch: Instant::now(),
            departed,
            sentinel,
            origin,
            receivers: receivers.into_iter().collect(),
            flowspec,
            expected_withdrawals,
            counting_withdrawals: AtomicBool::new(false),
            published_withdrawals: AtomicU64::new(0),
            observations: Mutex::default(),
            gr_expiry_hook: Mutex::default(),
        })
    }

    /// Install the one-shot GR-expiry hook before the actor starts.
    ///
    /// `update` is called inside the actual stale-timer fire, before any
    /// detach in the same actor poll. It must enqueue the unrelated UPDATE
    /// through the real primary sender and report whether that succeeded.
    /// The returned receiver wakes the driver only after the UPDATE is in the
    /// FIFO, so the driver can wait for the fire without blocking the actor.
    ///
    /// # Panics
    ///
    /// Panics on a second installation or if another observer poisoned the
    /// mutex.
    pub fn install_gr_expiry_update(
        &self,
        update: impl FnOnce() -> bool + Send + 'static,
    ) -> tokio::sync::oneshot::Receiver<()> {
        let (fired, fired_rx) = tokio::sync::oneshot::channel();
        let mut hook = self.gr_expiry_hook.lock().unwrap();
        assert!(
            hook.replace(GrExpiryHook {
                update: Box::new(update),
                fired,
            })
            .is_none(),
            "GR expiry update already installed"
        );
        fired_rx
    }

    /// Convert an instant from the driver or receiver to this trial's clock.
    #[must_use]
    pub fn timestamp_ns(&self, at: Instant) -> u64 {
        u64::try_from(at.duration_since(self.epoch).as_nanos()).unwrap_or(u64::MAX)
    }

    /// Sample this trial's clock.
    #[must_use]
    pub fn now_ns(&self) -> u64 {
        self.timestamp_ns(Instant::now())
    }

    /// Start after initial convergence, immediately before enqueuing the pair.
    ///
    /// # Panics
    ///
    /// Panics on a second start or if another observer poisoned the mutex.
    pub fn arm(&self) -> u64 {
        let mut state = self.observations.lock().unwrap();
        let now = self.now_ns();
        assert!(state.armed_ns.replace(now).is_none(), "trial already armed");
        now
    }

    /// Read the observed boundaries. Unseen events retain `None`.
    ///
    /// # Panics
    ///
    /// Panics if another observer poisoned the mutex.
    #[must_use]
    pub fn snapshot(&self) -> SourceDepartureSnapshot {
        let state = self.observations.lock().unwrap();
        SourceDepartureSnapshot {
            published_withdrawals: self.published_withdrawals.load(Ordering::Relaxed),
            ..*state
        }
    }

    /// Time each physical poll of the actual RIB future.
    ///
    /// # Panics
    ///
    /// Panics if the actor panics or another observer poisoned the mutex.
    pub async fn observe_polls<F: Future>(&self, actor: F) -> F::Output {
        let mut actor = pin!(actor);
        poll_fn(|context| {
            let published = self.published_withdrawals.load(Ordering::Relaxed);
            let start = Instant::now();
            let result = actor.as_mut().poll(context);
            let end = Instant::now();
            let rows = self.published_withdrawals.load(Ordering::Relaxed) - published;
            // The hook is present until the fire and the fire timestamp
            // remains afterwards, so either identifies a GR-expiry trial.
            let gr_pending = self.gr_expiry_hook.lock().unwrap().is_some();
            let mut state = self.observations.lock().unwrap();
            let gr_expiry = gr_pending || state.expiry_fired_ns.is_some();
            if state
                .armed_ns
                .is_some_and(|armed| armed <= self.timestamp_ns(start))
                && (!gr_expiry
                    || state.expiry_fired_ns.is_some_and(|fired| {
                        poll_in_gr_expiry_window(
                            self.timestamp_ns(start),
                            self.timestamp_ns(end),
                            fired,
                            state.last_withdraw_published_ns,
                        )
                    }))
            {
                let elapsed = u64::try_from((end - start).as_nanos()).unwrap_or(u64::MAX);
                state.max_rib_poll_ns = state.max_rib_poll_ns.max(elapsed);
                state.max_withdrawals_per_poll = state.max_withdrawals_per_poll.max(rows);
            }
            result
        })
        .await
    }

    /// Record the actor's actual GR stale-timer fire and submit the unrelated
    /// UPDATE inside the same actor poll.
    ///
    /// The prebuilt UPDATE goes straight into the real primary FIFO with no
    /// task handoff and no wait, so `fire <= update enqueue < detach` holds
    /// even when one poll runs the whole expiry. The driver is woken only
    /// after the UPDATE is enqueued; only one GR peer has a timer, so a
    /// duplicate fire cannot consume a second UPDATE. Stale marking and the
    /// restart-time wait emit no observation of their own.
    ///
    /// # Panics
    ///
    /// Panics if another observer poisoned the mutex.
    pub(super) fn gr_expiry_fired(&self) {
        // Only the installed GR-expiry hook admits a fire observation.
        if self.gr_expiry_hook.lock().unwrap().is_none() {
            return;
        }
        {
            let mut state = self.observations.lock().unwrap();
            if state.armed_ns.is_none() || state.expiry_fired_ns.is_some() {
                return;
            }
            state.expiry_fired_ns = Some(self.now_ns());
            // The synchronous fallback publishes withdrawals before the
            // teardown hook runs, so count from the fire, not from detach.
            self.counting_withdrawals.store(true, Ordering::Relaxed);
        }
        let hook = self.gr_expiry_hook.lock().unwrap().take();
        let Some(GrExpiryHook { update, fired }) = hook else {
            return;
        };
        let queued = self.now_ns();
        let sent = update();
        let mut state = self.observations.lock().unwrap();
        if sent {
            state.update_queued_ns = Some(queued);
        } else {
            state.gr_expiry_update_failed = true;
        }
        drop(state);
        // Wake the driver after the enqueue and before any detach in this poll.
        let _ = fired.send(());
    }

    pub(super) fn source_detaching(&self, peer: PeerId) {
        if peer == self.departed {
            let mut state = self.observations.lock().unwrap();
            if state.armed_ns.is_some() {
                state.detach_started_ns.get_or_insert_with(|| self.now_ns());
                self.counting_withdrawals.store(true, Ordering::Relaxed);
            }
        }
    }

    pub(super) fn selection_finished(&self, flowspec: bool) {
        if flowspec == self.flowspec {
            let mut state = self.observations.lock().unwrap();
            if state.detach_started_ns.is_some() {
                state
                    .selection_finished_ns
                    .get_or_insert_with(|| self.now_ns());
            }
        }
    }

    pub(super) fn winner_installed(&self, prefix: Prefix, source: Option<PeerId>) {
        if prefix == self.sentinel && source == Some(self.origin) {
            let mut state = self.observations.lock().unwrap();
            if state.detach_started_ns.is_some() {
                state.applied_ns.get_or_insert_with(|| self.now_ns());
            }
        }
    }

    pub(super) fn withdrawals_for_receiver(
        &self,
        peer: PeerId,
        update: &OutboundRouteUpdate,
    ) -> usize {
        let rows = if self.flowspec {
            update.flowspec_withdraw.len()
        } else {
            update.shared_withdraw.len() + update.withdraw.len()
        };
        if rows != 0 && self.receivers.contains(&peer) {
            rows
        } else {
            0
        }
    }

    pub(super) fn withdrawals_published(&self, rows: usize) {
        if rows == 0 || !self.counting_withdrawals.load(Ordering::Relaxed) {
            return;
        }
        // Only the actor writes this count. Snapshot readers also need the
        // boundary timestamp at the expected total, even if later sends exceed it.
        let total = self.published_withdrawals.load(Ordering::Relaxed)
            + u64::try_from(rows).expect("withdrawal count fits u64");
        if total == self.expected_withdrawals {
            let mut state = self.observations.lock().unwrap();
            state.last_withdraw_published_ns = Some(self.now_ns());
            self.published_withdrawals.store(total, Ordering::Relaxed);
        } else {
            self.published_withdrawals.store(total, Ordering::Relaxed);
        }
    }
}

impl SourceDepartureProbe {
    /// The neighbor-set-private export chain. A real neighbor set excludes it
    /// from shared unicast export; every fixture receiver (ASN 64512) reaches
    /// its permit.
    #[must_use]
    pub fn private_export_policy() -> PolicyChain {
        PolicyChain::new(vec![Policy {
            entries: vec![PolicyStatement {
                action: PolicyAction::Deny,
                match_neighbor_set: Some(
                    NeighborSetMatch {
                        addresses: vec![],
                        remote_asns: vec![65099],
                        peer_groups: vec![],
                    }
                    .into(),
                ),
                prefix: None,
                ge: None,
                le: None,
                match_community: vec![],
                match_as_path: None,
                match_route_type: None,
                match_evpn_route_type: None,
                match_rpki_validation: None,
                match_aspa_validation: None,
                match_as_path_length_ge: None,
                match_as_path_length_le: None,
                match_local_pref_ge: None,
                match_local_pref_le: None,
                match_med_ge: None,
                match_med_le: None,
                match_next_hop: None,
                modifications: RouteModifications::default(),
            }],
            default_action: PolicyAction::Permit,
        }])
    }
}

impl RibManager {
    /// Observe source teardown, installed winners and actual writer admission.
    #[must_use]
    pub fn with_bench_source_departure(mut self, probe: Arc<SourceDepartureProbe>) -> Self {
        self.departure_probe = Some(probe);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use crate::test_support::{make_flowspec_route, peer_v4};
    use rustbgpd_wire::Ipv4Prefix;

    #[test]
    fn boundaries_require_the_measured_source_and_installed_winner() {
        let departed = peer_v4(Ipv4Addr::new(192, 0, 2, 1));
        let origin = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 254), 32));
        let wrong = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 253), 32));
        let probe = SourceDepartureProbe::new(departed, prefix, origin, vec![], true, 1);
        probe.source_detaching(departed);
        let start = probe.arm();
        probe.source_detaching(origin);
        probe.winner_installed(prefix, Some(origin));
        assert_eq!(probe.snapshot().detach_started_ns, None);
        assert_eq!(probe.snapshot().applied_ns, None);

        probe.source_detaching(departed);
        probe.selection_finished(false);
        assert_eq!(probe.snapshot().selection_finished_ns, None);
        probe.selection_finished(true);
        probe.winner_installed(prefix, Some(departed));
        probe.winner_installed(wrong, Some(origin));
        probe.winner_installed(prefix, None);
        assert_eq!(probe.snapshot().applied_ns, None);
        probe.winner_installed(prefix, Some(origin));
        let state = probe.snapshot();
        assert!(start <= state.detach_started_ns.unwrap());
        assert!(state.detach_started_ns.unwrap() <= state.selection_finished_ns.unwrap());
        assert!(state.selection_finished_ns.unwrap() <= state.applied_ns.unwrap());
    }

    #[test]
    fn publication_counts_both_unicast_inventories_and_only_the_selected_family() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(address);
        let receiver = peer_v4(Ipv4Addr::new(192, 0, 2, 2));
        let prefix = Prefix::V4(Ipv4Prefix::new(address, 32));
        let update = OutboundRouteUpdate {
            shared_withdraw: Arc::new(vec![(prefix, 1), (prefix, 2)]).into(),
            withdraw: vec![(prefix, 3)],
            flowspec_withdraw: vec![make_flowspec_route(address).selection_key()],
            ..Default::default()
        };
        for (flowspec, expected) in [(false, 3), (true, 1)] {
            let expected_total = 2 * expected as u64;
            let probe = SourceDepartureProbe::new(
                peer,
                prefix,
                peer,
                vec![receiver],
                flowspec,
                expected_total,
            );
            probe.arm();
            probe.withdrawals_published(100);
            assert_eq!(probe.snapshot().published_withdrawals, 0);
            probe.source_detaching(peer);
            assert_eq!(probe.withdrawals_for_receiver(peer, &update), 0);
            let counted = probe.withdrawals_for_receiver(receiver, &update);
            assert_eq!(counted, expected);
            assert_eq!(probe.snapshot().last_withdraw_published_ns, None);
            probe.withdrawals_published(counted);
            assert_eq!(probe.snapshot().last_withdraw_published_ns, None);
            probe.withdrawals_published(counted);
            let state = probe.snapshot();
            assert_eq!(state.published_withdrawals, expected_total);
            assert!(state.last_withdraw_published_ns.is_some());
            probe.withdrawals_published(1);
            let excess = probe.snapshot();
            assert_eq!(excess.published_withdrawals, expected_total + 1);
            assert_eq!(
                excess.last_withdraw_published_ns,
                state.last_withdraw_published_ns
            );
        }
    }

    #[tokio::test]
    async fn per_poll_withdrawals_count_only_rows_published_inside_one_poll() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(address);
        let prefix = Prefix::V4(Ipv4Prefix::new(address, 32));
        let probe = SourceDepartureProbe::new(peer, prefix, peer, vec![peer], false, 11);
        probe.arm();
        probe.source_detaching(peer);
        // Outside any observed poll: never part of a per-poll maximum.
        probe.withdrawals_published(9);
        let mut polls = 0;
        probe
            .observe_polls(poll_fn(|context| {
                polls += 1;
                probe.withdrawals_published([1, 4, 2][polls - 1]);
                if polls == 3 {
                    return std::task::Poll::Ready(());
                }
                context.waker().wake_by_ref();
                std::task::Poll::Pending
            }))
            .await;
        let state = probe.snapshot();
        assert_eq!(state.published_withdrawals, 16);
        assert_eq!(state.max_withdrawals_per_poll, 4);
    }

    #[test]
    fn overshooting_the_target_counts_every_row_without_a_completion_timestamp() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(address);
        let prefix = Prefix::V4(Ipv4Prefix::new(address, 32));
        let probe = SourceDepartureProbe::new(peer, prefix, peer, vec![peer], false, 5);
        probe.arm();
        probe.source_detaching(peer);
        probe.withdrawals_published(3);
        probe.withdrawals_published(3);
        let state = probe.snapshot();
        assert_eq!(state.published_withdrawals, 6);
        assert_eq!(state.last_withdraw_published_ns, None);
    }

    #[test]
    fn gr_expiry_counts_withdrawals_only_from_the_timer_fire() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(address);
        let prefix = Prefix::V4(Ipv4Prefix::new(address, 32));
        let probe = SourceDepartureProbe::new(peer, prefix, peer, vec![peer], false, 2);
        let _fire = probe.install_gr_expiry_update(|| true);
        probe.arm();
        // Stale marking and the restart-time wait publish no withdrawal; a
        // withdrawal seen before the fire is not part of the expiry window.
        probe.withdrawals_published(1);
        assert_eq!(probe.snapshot().published_withdrawals, 0);
        assert_eq!(probe.snapshot().expiry_fired_ns, None);
        probe.gr_expiry_fired();
        let fired = probe.snapshot().expiry_fired_ns.unwrap();
        probe.gr_expiry_fired();
        assert_eq!(probe.snapshot().expiry_fired_ns, Some(fired));
        probe.withdrawals_published(2);
        let state = probe.snapshot();
        assert_eq!(state.published_withdrawals, 2);
        assert!(state.last_withdraw_published_ns.is_some());
    }

    #[test]
    fn gr_expiry_hook_enqueues_the_update_inside_the_fire() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(address);
        let prefix = Prefix::V4(Ipv4Prefix::new(address, 32));
        let probe = SourceDepartureProbe::new(peer, prefix, peer, vec![], false, 0);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let mut fired = probe.install_gr_expiry_update(move || tx.try_send(7).is_ok());
        probe.arm();
        probe.gr_expiry_fired();
        let state = probe.snapshot();
        assert!(state.expiry_fired_ns.is_some());
        assert!(state.expiry_fired_ns.unwrap() <= state.update_queued_ns.unwrap());
        assert!(!state.gr_expiry_update_failed);
        assert_eq!(rx.try_recv().unwrap(), 7);
        // The one-shot hook and its wakeup are consumed exactly once.
        assert!(fired.try_recv().is_ok());
        probe.gr_expiry_fired();
        assert!(fired.try_recv().is_err());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn gr_expiry_hook_fails_closed_when_the_update_cannot_be_enqueued() {
        let address = Ipv4Addr::new(192, 0, 2, 1);
        let peer = peer_v4(address);
        let prefix = Prefix::V4(Ipv4Prefix::new(address, 32));
        let probe = SourceDepartureProbe::new(peer, prefix, peer, vec![], false, 0);
        let mut fired = probe.install_gr_expiry_update(|| false);
        probe.arm();
        probe.gr_expiry_fired();
        assert!(probe.snapshot().gr_expiry_update_failed);
        assert!(fired.try_recv().is_ok());
    }

    #[test]
    fn gr_expiry_poll_window_opens_at_fire_and_closes_at_completion() {
        // Before the fire, including the stale-marking poll.
        assert!(!poll_in_gr_expiry_window(10, 20, 30, None));
        // The poll containing the fire, which may have started before it.
        assert!(poll_in_gr_expiry_window(25, 40, 30, None));
        // The poll that publishes the final expected withdrawal.
        assert!(poll_in_gr_expiry_window(40, 60, 30, Some(50)));
        // A later cleanup poll that starts after completion.
        assert!(!poll_in_gr_expiry_window(60, 70, 30, Some(50)));
    }
}
