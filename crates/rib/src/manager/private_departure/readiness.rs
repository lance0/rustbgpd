//! Return the readiness lane to the actor between pages of one detached table.

use std::sync::Arc;

use super::super::{
    ReadinessOwnerKind, ReplacementReadinessContext, RibManager,
    distribution::PendingCleanPolicyTransition, with_executor_handoff,
};

#[derive(Default)]
pub(in crate::manager) struct PageReadiness(Option<Arc<ReplacementReadinessContext>>);

impl PageReadiness {
    pub(super) fn run(
        &mut self,
        manager: &mut RibManager,
        page: impl FnOnce(&mut RibManager) -> bool,
    ) -> bool {
        if manager.replacement_readiness.is_some() {
            // A synchronous caller's existing scope owns all of its nested checkpoints.
            return page(manager);
        }
        with_executor_handoff(|| {
            let age = manager
                .pending_clean_policy_transition
                .as_ref()
                .map(PendingCleanPolicyTransition::elapsed);
            if let Some(context) = self.0.take() {
                let now = tokio::time::Instant::now();
                {
                    let mut state = context
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.rx = manager.readiness_rx.take();
                    state.count = manager.completed_loc_rib_count();
                    state.started = manager
                        .authoritative_reload
                        .as_ref()
                        .map_or_else(|| now - age.unwrap_or_default(), |reload| reload.started);
                    state.transition_age = manager.authoritative_reload.is_some() || age.is_some();
                    #[cfg(any(test, feature = "bench-internals"))]
                    {
                        state.last_opportunity = now;
                    }
                    #[cfg(feature = "bench-internals")]
                    state.retirement.resume(now);
                }
                manager.replacement_readiness = Some(context);
                // Re-arm the receiver's waker after its ordinary actor owner used it.
                manager.replacement_checkpoint(true);
            } else {
                manager.begin_readiness_owner_kind(
                    age.unwrap_or_default(),
                    ReadinessOwnerKind::Ingest,
                );
            }

            let done = page(manager);
            if done {
                manager.finish_readiness_owner(true);
            } else {
                let context = manager
                    .replacement_readiness
                    .take()
                    .expect("private page owns readiness");
                manager.readiness_rx = context
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .rx
                    .take();
                self.0 = Some(context);
            }
            done
        })
    }

    /// Keep one parked owner for merged tables and return the other one.
    pub(super) fn adopt(&mut self, mut other: Self) -> Self {
        if self.0.is_none() {
            std::mem::swap(self, &mut other);
        }
        other
    }

    /// Record a parked owner that no later page will resume.
    pub(in crate::manager) fn finish(mut self, manager: &mut RibManager) {
        if self.0.is_some() {
            debug_assert!(
                manager.replacement_readiness.is_none(),
                "an enclosing readiness owner would drop this parked owner"
            );
            self.run(manager, |_| true);
        }
    }
}

#[cfg(all(test, feature = "bench-internals"))]
mod tests {
    use std::net::Ipv4Addr;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use rustbgpd_telemetry::BgpMetrics;
    use rustbgpd_wire::{Ipv4Prefix, Prefix};
    use tokio::sync::{mpsc, oneshot};

    use super::super::{PrivateTables, RegroupBaseline, RibManager};
    use crate::adj_rib_out::AdjRibOut;
    use crate::loc_rib::REGISTRATION_PAGE_SIZE;
    use crate::test_support::make_route;
    use crate::{PeerId, RibReadinessError, RibReadinessQuery};

    fn enqueue(
        tx: &mpsc::Sender<RibReadinessQuery>,
    ) -> oneshot::Receiver<Result<usize, RibReadinessError>> {
        let (reply, answer) = oneshot::channel();
        tx.try_send(RibReadinessQuery::LocRibCount {
            reply,
            enqueued: tokio::time::Instant::now().into_std(),
        })
        .unwrap();
        answer
    }

    #[tokio::test(start_paused = true)]
    async fn capture_one_readiness_owner_for_empty_and_multipage_private_tables() {
        // The native receipt has one actor per process. A parallel test must never enter its capture.
        const CHILD: &str = "RUSTBGPD_TEST_PRIVATE_RETIREMENT_CAPTURE";
        if std::env::var_os(CHILD).is_none() {
            let name = std::thread::current();
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name.name().expect("libtest name")])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed;"),
                "{stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let rows = REGISTRATION_PAGE_SIZE + 1;
        let mut route = make_route(
            Ipv4Prefix::new(Ipv4Addr::LOCALHOST, 32),
            Ipv4Addr::LOCALHOST,
        );
        let attrs = Arc::downgrade(&route.attributes);
        let mut outbound = AdjRibOut::new(PeerId::LOCAL);
        for index in 0..rows {
            route.prefix = Prefix::V4(Ipv4Prefix::new(
                Ipv4Addr::from(u32::try_from(index).unwrap()),
                32,
            ));
            outbound.insert(route.clone());
        }
        drop(route);
        let mut tables = PrivateTables::default();
        tables.add_outbound(outbound);
        tables.add_baseline(RegroupBaseline::default());

        let (tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(
            mpsc::channel(1).1,
            mpsc::channel(1).1,
            None,
            None,
            BgpMetrics::new(),
        )
        .with_readiness_queries(rx);
        manager.flush_poll_budget = Duration::ZERO;
        let body_reply = Arc::new(Mutex::new(None));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let tx = tx.clone();
            let body_reply = Arc::clone(&body_reply);
            move |stage| {
                if stage == "peer_adj_out_retirement" && attrs.strong_count() == rows - 1 {
                    *body_reply.lock().unwrap() = Some(enqueue(&tx));
                }
            }
        }));
        RibManager::bench_start_retirement_capture(false);
        tables.retire_page(&mut manager);
        assert!(manager.replacement_readiness.is_none());
        assert_eq!(
            body_reply
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .try_recv()
                .unwrap(),
            Ok(0)
        );

        manager.release_readiness_count = Some(7);
        let mut between = enqueue(&tx);
        manager.drain_readiness_queries(None);
        assert_eq!(between.try_recv().unwrap(), Ok(7));
        let mut before_resume = enqueue(&tx);
        tokio::time::advance(Duration::from_secs(31)).await;
        while !tables.is_empty() {
            tables.retire_page(&mut manager);
        }
        assert_eq!(before_resume.try_recv().unwrap(), Ok(7));
        let phases = RibManager::bench_finish_retirement_capture();
        let owners = RibManager::bench_retirement_readiness();
        assert_eq!(&phases[8..11], &[1, u64::try_from(rows).unwrap(), 0]);
        assert_eq!(&phases[12..15], &[1, 0, 0]);
        let out = &owners[11..22];
        let baseline = &owners[22..];
        assert_eq!(&out[0..2], &[1, 0]);
        assert!(out[3] >= u64::try_from(rows).unwrap());
        assert_eq!(
            &out[4..8],
            &[1, 2, 1, 1],
            "only the body probe was admitted during a cleanup page"
        );
        assert_eq!(&baseline[0..2], &[1, 0]);
        assert_eq!(baseline[3], 0);
        assert!(u128::from(out[8]) < Duration::from_secs(31).as_nanos());
        assert!(u128::from(out[9]) < Duration::from_secs(31).as_nanos());
    }
}
