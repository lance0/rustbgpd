//! Timer and read service between actor-owned pages.
use super::{ExpiryTimer, RibManager, RibUpdate};
use super::{
    distribution::CleanPolicyTransitionPollKind, first_group_order::HeldHead, prefix_family,
};
use rustbgpd_telemetry::metrics::RibActorTurnKind;
use tokio::time::Instant;

pub(super) enum PacedService {
    CaughtUp,
    MoreWork,
    YieldForExpiry,
}

#[cfg(test)]
thread_local! {
    static SERVICE_EXPIRY_DECISION_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(super) fn set_service_expiry_decision_hook(hook: Option<Box<dyn FnMut()>>) {
    SERVICE_EXPIRY_DECISION_HOOK.with_borrow_mut(|slot| *slot = hook);
}

impl RibManager {
    pub(super) fn service_due(&self) -> bool {
        self.service_deadline
            .is_some_and(|deadline| deadline <= Instant::now())
    }

    pub(super) fn remaining_poll_budget(&self) -> std::time::Duration {
        self.service_deadline.map_or(self.flush_poll_budget, |due| {
            self.flush_poll_budget
                .min(due.saturating_duration_since(Instant::now()))
        })
    }

    pub(super) fn poll_budget_spent(&self, started: std::time::Instant) -> bool {
        started.elapsed() >= self.flush_poll_budget || self.service_due()
    }

    pub(super) fn service_read(query: &RibUpdate) -> bool {
        super::intake::operation(query).actor_turn_kind() == RibActorTurnKind::Query
    }

    pub(super) fn can_observe_page_cutoff(&self) -> bool {
        self.pending_route_batches.is_empty()
            && !self.distribution_window_open()
            && self.first_group_deferred_intents.is_empty()
            && matches!(self.first_group_held_head, HeldHead::Open)
            && !self.departure_page_open()
    }

    // A due checkpoint cannot capture a narrower FIFO while an older owner
    // still holds the actor. Capture only when expiry can fire in this turn.
    fn service_expiry_bound(
        &self,
        timer: ExpiryTimer,
        earliest: Instant,
        now: Instant,
        backlog: usize,
    ) -> Option<Instant> {
        if !self.can_observe_page_cutoff() {
            return None;
        }
        if let Some(bound) = self.expiry_cutoffs.captured_at(timer)
            && earliest <= bound
        {
            return (self.expiry_cutoffs.remaining(timer) == 0).then_some(bound);
        }
        (backlog == 0).then_some(now)
    }

    pub(super) fn departure_read_allowed(&self, query: &RibUpdate) -> bool {
        let query = super::intake::operation(query);
        if let Some(expiry) = self.stale_expiry {
            // Pending owners can affect other families, not just the current
            // source's. An unrelated installed writer's policy is independent.
            return matches!(query, RibUpdate::QueryInstalledExportChain { peer, .. }
                if !self.stale_expiry_covers(expiry, *peer)
                    && self.source_departure.as_ref().is_none_or(|work| work.source != *peer));
        }
        let Some(work) = &self.source_departure else {
            return true;
        };
        match query {
            RibUpdate::QueryInstalledExportChain { peer, .. } => {
                work.after.is_none() || work.source != *peer
            }
            RibUpdate::LookupBestPath { prefix, .. }
            | RibUpdate::ExplainBestPath {
                prefix, peer: None, ..
            } => {
                !work.holds_family(prefix_family(prefix))
                    && (work.after.is_none() || !self.expiry_cutoffs.any_exhausted())
            }
            _ => false,
        }
    }

    fn offer_service_reads(&mut self) -> bool {
        if self.accepted_reload_build() || !self.can_receive_first_group_general() {
            return self.query_rx.is_empty()
                && self.parked_general.is_none()
                && self.release_general_reads.is_empty();
        }
        if let Some(query) = self.take_released_general() {
            self.serve_general_query(query);
        } else if !self.release_general_reads.is_empty()
            || self
                .parked_general
                .as_deref()
                .is_some_and(|head| !Self::service_read(head) || !self.departure_read_allowed(head))
        {
            return false;
        } else if let Some(query) = self.try_recv_general() {
            if !Self::service_read(&query) || !self.departure_read_allowed(&query) {
                self.parked_general = Some(Box::new(query));
                return false;
            }
            self.serve_general_query(query);
        }
        self.query_rx.is_empty()
            && self.parked_general.is_none()
            && self.release_general_reads.is_empty()
    }

    #[cfg(test)]
    pub(super) fn offer_paced_service(&mut self) -> bool {
        matches!(self.offer_paced_service_inner(None), PacedService::CaughtUp)
    }

    pub(super) fn offer_paced_service_with_run(
        &mut self,
        primary_run: &mut super::PrimaryRunBudget,
    ) -> PacedService {
        self.offer_paced_service_inner(Some(primary_run))
    }

    fn offer_paced_service_inner(
        &mut self,
        mut primary_run: Option<&mut super::PrimaryRunBudget>,
    ) -> PacedService {
        if self.dampening_history.notice_failed()
            || self.orr_rebuild_owed_updates > 0
            || self.departure_page_open()
            || self
                .pending_clean_policy_transition
                .as_ref()
                .is_some_and(|p| matches!(p.poll_kind(), CleanPolicyTransitionPollKind::Commit))
        {
            return PacedService::MoreWork;
        }
        if self.release_delivery_pending() {
            // Offer one general read, never a timer or a mutation. Leave
            // service due: the batch still owes the expiry check at its end.
            self.offer_service_reads();
            return PacedService::MoreWork;
        }
        if self.source_departure.is_none() && self.stale_expiry.is_none() {
            self.settle_eor_after_pass();
            self.publish_export_roster();
        }

        let now = Instant::now();
        let mut blocked = false;
        let deadlines = self.protocol_deadlines();
        if (self.stale_expiry.is_some()
            || self
                .source_departure
                .as_ref()
                .is_some_and(|work| work.after.is_some()))
            && self.can_observe_page_cutoff()
        {
            self.observe_page_cutoffs(deadlines, now);
        }
        let reads_caught_up = self.offer_service_reads();
        if self.stale_expiry.is_some() {
            return PacedService::MoreWork;
        }
        for (timer, deadline) in deadlines {
            let Some(earliest) = deadline.filter(|due| *due <= now) else {
                continue;
            };
            let backlog = self.primary_backlog();
            let Some(bound) = self.service_expiry_bound(timer, earliest, now, backlog) else {
                blocked = true;
                continue;
            };
            if !self.service_timer_allowed(timer, bound) {
                blocked = true;
                continue;
            }
            #[cfg(test)]
            SERVICE_EXPIRY_DECISION_HOOK.with_borrow_mut(|slot| {
                if let Some(hook) = slot.as_mut() {
                    hook();
                }
            });
            if primary_run
                .as_deref_mut()
                .is_some_and(|run| run.take_owed_run(self))
            {
                // Preserve eligible FIFO cutoffs using the backlog sampled for
                // this decision so arrivals before or during the handoff cannot
                // enlarge them.
                self.observe_page_cutoffs_with_backlog(deadlines, now, backlog);
                return PacedService::YieldForExpiry;
            }
            if matches!(timer, ExpiryTimer::GrStale | ExpiryTimer::LlgrStale) {
                // Only now is it safe to start expiry: no retained writer,
                // route chunks or older owner can shorten these cutoffs.
                // Admission may resume between this peer's departure pages;
                // a sibling timer already due must keep *this* FIFO boundary.
                self.observe_page_cutoffs_with_backlog(deadlines, now, backlog);
            }
            self.expiry_cutoffs.clear(timer);
            self.fire_protocol_expiry(timer, bound);
            // A timer can create new work or invalidate another timer's deadline.
            // Recheck those owners before doing more service.
            return PacedService::MoreWork;
        }
        if self.source_departure.is_none() {
            self.drain_summary_budget(1);
        }
        if !blocked
            && reads_caught_up
            && self
                .summary_rx
                .as_ref()
                .is_none_or(tokio::sync::mpsc::Receiver::is_empty)
        {
            PacedService::CaughtUp
        } else {
            PacedService::MoreWork
        }
    }

    pub(super) fn protocol_deadlines(
        &mut self,
    ) -> [(ExpiryTimer, Option<Instant>); ExpiryTimer::COUNT] {
        [
            (ExpiryTimer::RtcEor, self.next_eor_hold_deadline()),
            (
                ExpiryTimer::Conditional,
                self.next_conditional_advertisement_deadline(),
            ),
            (ExpiryTimer::GrStale, self.next_gr_deadline()),
            (ExpiryTimer::LlgrStale, self.next_llgr_deadline()),
            (ExpiryTimer::RefreshWindow, self.next_refresh_deadline()),
            (
                ExpiryTimer::SelectionDeferral,
                self.next_selection_deferral_deadline(),
            ),
        ]
    }

    pub(super) fn observe_page_cutoffs(
        &mut self,
        deadlines: [(ExpiryTimer, Option<Instant>); ExpiryTimer::COUNT],
        now: Instant,
    ) {
        let backlog = self.primary_backlog();
        self.observe_page_cutoffs_with_backlog(deadlines, now, backlog);
    }

    fn observe_page_cutoffs_with_backlog(
        &mut self,
        deadlines: [(ExpiryTimer, Option<Instant>); ExpiryTimer::COUNT],
        now: Instant,
        backlog: usize,
    ) {
        for (timer, due) in deadlines {
            // This cutoff was already drained and owns all of its remaining peers.
            if self
                .stale_expiry
                .is_some_and(|expiry| expiry.timer() == timer)
            {
                continue;
            }
            self.expiry_cutoffs
                .observe(timer, due.filter(|&d| d <= now), now, backlog);
        }
    }

    fn service_timer_allowed(&mut self, timer: ExpiryTimer, bound: Instant) -> bool {
        let departure = self.source_departure.is_some();
        if departure
            || self.pending_clean_policy_transition.is_some()
            || self.first_group_commit_remaining == Some(0)
        {
            return match timer {
                ExpiryTimer::RtcEor => {
                    self.eor
                        .next_rt_membership_cap()
                        .is_none_or(|due| due > bound)
                        && self.orf_eor_hold.min().is_none_or(|due| due > bound)
                        && self.grace_expiry_keeps_wire_held(bound)
                }
                ExpiryTimer::Conditional => !self.due_conditional_timers_have_receivers(bound),
                _ => false,
            };
        }
        true
    }

    pub(super) fn fire_protocol_expiry(&mut self, timer: ExpiryTimer, bound: Instant) {
        match timer {
            ExpiryTimer::RtcEor => self.expire_eor_holds(bound),
            ExpiryTimer::Conditional => {
                self.fire_conditional_advertisement_timers(bound);
            }
            ExpiryTimer::GrStale => {
                // The bench witness is the actual timer fire, not the request
                // that armed it or the stale marking that preceded it.
                #[cfg(feature = "bench-internals")]
                if let Some(probe) = &self.departure_probe {
                    probe.gr_expiry_fired();
                }
                self.stale_expiry = Some(super::graceful_restart::StaleExpiry::Gr(bound));
            }
            ExpiryTimer::LlgrStale => {
                self.stale_expiry = Some(super::graceful_restart::StaleExpiry::Llgr(bound));
            }
            ExpiryTimer::RefreshWindow => self.expire_refresh_windows(bound),
            ExpiryTimer::SelectionDeferral => self.expire_selection_deferral(),
        }
    }
}
