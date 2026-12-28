//! A synchronous policy command freezes the rows of its movers and their source
//! and destination groups. Other peers use canonical state at an interior
//! checkpoint. A mixed comparison reads both keys and memberships there.
//! Each restore declares its own scope before changing outbound state.

use super::update_groups::admitted_recovery::AdmittedRecovery;
use super::update_groups::{GroupKey, GroupMembership, GroupRibOut, compare_update_groups};
use super::{QUERY_BUDGET_PER_CHUNK, RibManager};
use crate::PeerId;
use crate::update::{NeighborRibSnapshot, RetainedRows, RibSummaryQuery};
use std::collections::{HashMap, HashSet};
use std::task::{Context, Poll};
use tokio::sync::mpsc;

#[derive(Default)]
pub(super) struct ReplacementSummaryScope {
    pub(super) peers: HashSet<PeerId>,
    pub(super) groups: HashSet<usize>,
}

pub(super) struct ReplacementSummaries {
    pub(super) rx: mpsc::Receiver<RibSummaryQuery>,
    post_commit_query_trace: Option<super::PostCommitQueryTrace>,
    view: SummaryProjection,
    pub(super) waiting_for_live: Option<RibSummaryQuery>,
    recovery_proofs: Option<HashSet<PeerId>>,
    ledger_detached: bool,
}

pub(super) struct SummaryProjection {
    neighbors: HashMap<PeerId, NeighborRibSnapshot>,
    memberships: HashMap<PeerId, GroupMembership>,
    group_keys: HashMap<usize, GroupKey>,
}

impl ReplacementSummaries {
    pub(super) fn drain(&mut self, cx: &mut Context<'_>, live: Option<&RibManager>) -> usize {
        let mut received = 0;
        for _ in 0..QUERY_BUDGET_PER_CHUNK {
            let mut query = if let Some(query) = self.waiting_for_live.take() {
                query
            } else if let Poll::Ready(Some(query)) = super::poll_readiness_query(&mut self.rx, cx) {
                query
            } else {
                break;
            };
            if live.is_none() && self.requires_live_reader(&query) {
                // Preserve FIFO while a helper temporarily holds a canonical field.
                // The next manager-readable checkpoint services this request first.
                let RibSummaryQuery::NeighborRibSnapshots { reply, .. } = &mut query;
                if reply.poll_closed(cx).is_pending() {
                    self.waiting_for_live = Some(query);
                    break;
                }
            }
            received += 1;
            if let Some(trace) = self.post_commit_query_trace.take() {
                trace.emit("summary");
            }
            let proofs = self.ledger_detached.then(|| {
                self.recovery_proofs
                    .as_ref()
                    .expect("detached proof membership")
            });
            self.view.answer(query, live, proofs);
        }
        received
    }

    fn requires_live_reader(&self, query: &RibSummaryQuery) -> bool {
        let RibSummaryQuery::NeighborRibSnapshots {
            peers,
            comparison,
            include_retained,
            reply,
        } = query;
        !reply.is_closed()
            && (*include_retained != RetainedRows::None
                || peers
                    .iter()
                    .any(|peer| !self.view.neighbors.contains_key(peer))
                || comparison.is_some_and(|(left, right)| !self.view.pair_is_frozen(left, right)))
    }
}

impl SummaryProjection {
    fn pair_is_frozen(&self, left: PeerId, right: PeerId) -> bool {
        self.neighbors.contains_key(&left) && self.neighbors.contains_key(&right)
    }

    fn answer(
        &self,
        query: RibSummaryQuery,
        live: Option<&RibManager>,
        proofs: Option<&HashSet<PeerId>>,
    ) {
        let RibSummaryQuery::NeighborRibSnapshots {
            peers,
            comparison,
            include_retained,
            reply,
        } = query;
        if reply.is_closed() {
            return;
        }
        let mut retained = std::collections::BTreeSet::new();
        if include_retained != RetainedRows::None {
            retained = live.expect("live retained roster").gr_retention_peers();
            retained.extend(
                self.neighbors
                    .iter()
                    .filter(|(_, row)| !row.gr_retention.is_empty())
                    .map(|(peer, _)| *peer),
            );
        }
        let mut counts = super::selection_deferral::WaiterCounts::new();
        super::queries::send_neighbor_rib_snapshot(
            reply,
            peers,
            comparison,
            include_retained,
            retained,
            |peer| {
                self.neighbors.get(&peer).cloned().unwrap_or_else(|| {
                    let proof = proofs.map(|proofs| proofs.contains(&peer));
                    live.expect("live neighbor row")
                        .neighbor_rib_snapshot_with_proof(peer, proof, &mut counts)
                })
            },
            |left, right| {
                if self.pair_is_frozen(left, right) {
                    compare_update_groups(&self.memberships, left, right, |id| {
                        self.group_keys.get(&id)
                    })
                } else {
                    live.expect("live group comparison")
                        .update_group_comparison(left, right)
                }
            },
        );
    }
}

impl RibManager {
    pub(in crate::manager) fn can_detach_summary_peer(&self, peer: PeerId) -> bool {
        self.replacement_summary_groups.is_some()
            && self.replacement_readiness.as_ref().is_some_and(|context| {
                context
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .summaries
                    .as_ref()
                    .is_some_and(|summaries| summaries.view.neighbors.contains_key(&peer))
            })
    }

    pub(in crate::manager) fn can_detach_summary_group(&self, gid: usize) -> bool {
        self.replacement_summary_groups
            .as_ref()
            .is_some_and(|groups| groups.contains(&gid))
    }

    pub(in crate::manager) fn with_replacement_summary_preflight<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> T,
    ) -> T {
        if self.summary_rx.is_some() && !self.unicast_release_partial() {
            super::with_executor_handoff(|| self.with_export_policy_readiness(work))
        } else {
            self.with_export_policy_readiness(work)
        }
    }

    pub(in crate::manager) fn with_summary_recovery_ledger<T>(
        &mut self,
        group: Option<usize>,
        work: impl FnOnce(
            &mut AdmittedRecovery,
            Option<&GroupRibOut>,
            &Option<std::sync::Arc<super::ReplacementReadinessContext>>,
            Option<&Self>,
        ) -> T,
    ) -> T {
        let group = group.and_then(|gid| self.group_ribs.get(&gid));
        let readiness = &self.replacement_readiness;
        let Some(context) = self
            .replacement_summary_groups
            .as_ref()
            .and(readiness.as_ref())
        else {
            return work(&mut self.pending_group_admitted, group, readiness, None);
        };
        let needs_proofs = context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .summaries
            .as_ref()
            .is_some_and(|s| s.recovery_proofs.is_none());
        let proofs = needs_proofs.then(|| {
            self.pending_group_admitted
                .complete_peers(|| self.replacement_checkpoint_at("summary_proof_record", false))
        });
        if let Some(summaries) = &mut context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .summaries
        {
            if proofs.is_some() {
                summaries.recovery_proofs = proofs;
            }
            summaries.ledger_detached = true;
        }
        let mut ledger =
            std::mem::replace(&mut self.pending_group_admitted, AdmittedRecovery::new());
        let result = work(&mut ledger, group, readiness, Some(self));
        self.pending_group_admitted = ledger;
        if let Some(summaries) = &mut context
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .summaries
        {
            summaries.ledger_detached = false;
        }
        result
    }

    /// Install the bounded, type-narrow operator-summary receiver.
    #[must_use]
    pub fn with_summary_queries(mut self, rx: mpsc::Receiver<RibSummaryQuery>) -> Self {
        self.summary_rx = Some(rx);
        self
    }

    pub(super) fn serve_summary_query(&mut self, query: RibSummaryQuery) {
        if let Some(trace) = self.post_commit_query_trace.take() {
            trace.emit("summary");
        }
        if let Some(view) = self
            .authoritative_reload
            .as_ref()
            .and_then(|reload| reload.summary.as_ref())
        {
            view.answer(query, Some(self), None);
        } else {
            self.handle_update(query.into());
        }
    }

    pub(super) fn capture_reload_summaries(
        &mut self,
        peers: impl Iterator<Item = PeerId>,
        gid: usize,
    ) {
        if self.summary_rx.is_none() {
            return;
        }
        let summary = self.with_replacement_summary_preflight(|manager| {
            let scope = manager.replacement_summary_scope(peers.map(|peer| (peer, Some(gid))));
            manager.capture_affected_summaries(&scope.peers)
        });
        self.authoritative_reload
            .as_mut()
            .expect("accepted reload")
            .summary = Some(summary);
    }

    pub(super) fn drain_summary_queries(&mut self) {
        if !self.service_due() {
            self.drain_summary_budget(QUERY_BUDGET_PER_CHUNK);
        }
    }

    pub(super) fn drain_summary_budget(&mut self, limit: usize) {
        // `release_fences_read` would park it behind the whole batch.
        if self.release_delivery_pending() {
            return;
        }
        for index in 0..limit {
            if index > 0 && self.service_due() {
                break;
            }
            let query = match self.summary_rx.as_mut() {
                Some(rx) => match rx.try_recv() {
                    Ok(query) => query,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.summary_rx = None;
                        break;
                    }
                },
                None => break,
            };
            self.serve_summary_query(query);
        }
    }

    pub(super) async fn receive_summary_query(
        rx: &mut Option<mpsc::Receiver<RibSummaryQuery>>,
    ) -> Option<RibSummaryQuery> {
        match rx {
            Some(rx) => rx.recv().await,
            None => std::future::pending().await,
        }
    }

    /// Capture before the first mutation and reuse that view in nested helpers.
    /// The general queue stays fenced, including queries preceding a summary.
    #[cfg(test)]
    pub(super) fn with_replacement_summary_reads<T>(
        &mut self,
        operation: &'static str,
        work: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.with_scoped_replacement_summary_reads(
            operation,
            ReplacementSummaryScope::default(),
            work,
        )
    }

    pub(super) fn with_scoped_replacement_summary_reads<T>(
        &mut self,
        operation: &'static str,
        mut scope: ReplacementSummaryScope,
        work: impl FnOnce(&mut Self) -> T,
    ) -> T {
        // A nested scope has already moved the receiver into the shared context.
        // Embedders without the new lane retain their original queue behavior.
        if self.summary_rx.is_none() || self.unicast_release_partial() {
            #[cfg(test)]
            if self.summary_rx.is_some() && self.unicast_release_partial() {
                super::grouped_move_work::count("partial release capture bypass", 1);
            }
            return self.with_export_policy_readiness(work);
        }
        self.with_export_policy_readiness(|manager| {
            #[cfg(feature = "bench-internals")]
            tracing::info!(target: "replacement_summary", operation, phase = "enter", "replacement summary scope");
            let started = std::time::Instant::now();
            let view = if let Some(mut entry) = manager.authoritative_reload.as_mut().and_then(|reload| reload.summary.take()) {
                // A registration may have joined a touched group since entry.
                // Include it for helpers that detach that group's canonical state.
                scope.peers.retain(|peer| !entry.neighbors.contains_key(peer));
                if !scope.peers.is_empty() {
                    let additional = manager.capture_affected_summaries(&scope.peers);
                    entry.neighbors.extend(additional.neighbors);
                    entry.memberships.extend(additional.memberships);
                    entry.group_keys.extend(additional.group_keys);
                }
                entry
            } else {
                manager.capture_affected_summaries(&scope.peers)
            };
            drop(scope.peers);
            manager.replacement_summary_groups = Some(scope.groups);
            let capture_us = started.elapsed().as_micros();
            let peer_count = view.neighbors.len();
            #[cfg(feature = "bench-internals")]
            tracing::info!(target: "replacement_summary", operation, phase = "captured", capture_us,
                peer_count, group_count = view.group_keys.len(), "replacement summary scope");
            let context = manager
                .replacement_readiness
                .as_ref()
                .expect("summary capture owns the replacement scope")
                .clone();
            context
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .summaries = Some(ReplacementSummaries {
                rx: manager
                    .summary_rx
                    .take()
                    .expect("outer summary scope owns the receiver"),
                post_commit_query_trace: manager.post_commit_query_trace.take(),
                view,
                waiting_for_live: None,
                recovery_proofs: None,
                ledger_detached: false,
            });
            manager.replacement_checkpoint_at("summary_capture", true);
            let result = work(manager);
            manager.replacement_checkpoint_at("summary_terminal", true);
            let summaries = context
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .summaries
                .take()
                .expect("outer summary scope retains its view");
            manager.replacement_summary_groups = None;
            manager.summary_rx = Some(summaries.rx);
            // A frozen dispatch consumes the pending trace. Otherwise return
            // it before retirement's current-state dispatch can consume it.
            manager.post_commit_query_trace = summaries.post_commit_query_trace;
            // Canonical state is complete now. Retire incrementally while fresh
            // summaries and readiness remain serviceable, without retaining a
            // second projection or exposing a partially destroyed old view.
            #[cfg(feature = "bench-internals")]
            tracing::info!(target: "replacement_summary", operation, phase = "retirement_begin", "replacement summary scope");
            let started = std::time::Instant::now();
            summaries.view.retire(&mut || {
                manager.replacement_checkpoint(false);
                // The actor cannot return to its service loop inside synchronous retirement.
                manager.drain_summary_budget(QUERY_BUDGET_PER_CHUNK);
            });
            let retirement_us = started.elapsed().as_micros();
            tracing::debug!(target: "replacement_summary", operation, capture_us, retirement_us, peer_count,
                "replacement summary view retired");
            #[cfg(feature = "bench-internals")]
            tracing::info!(target: "replacement_summary", operation, phase = "exit", retirement_us,
                "replacement summary scope");
            result
        })
    }

    fn capture_affected_summaries(&self, peers: &HashSet<PeerId>) -> SummaryProjection {
        #[cfg(test)]
        let _phase = super::grouped_move_work::enter("summary capture");
        let mut neighbors = HashMap::with_capacity(peers.len());
        let mut memberships = HashMap::with_capacity(peers.len());
        let mut group_keys = HashMap::new();
        let mut counts = super::selection_deferral::WaiterCounts::new();
        for &peer in peers {
            #[cfg(test)]
            super::grouped_move_work::count("summary neighbor rows", 1);
            neighbors.insert(
                peer,
                self.neighbor_rib_snapshot_with_proof(peer, None, &mut counts),
            );
            #[cfg(test)]
            self.replacement_checkpoint_at("summary_neighbor_row", false);
            #[cfg(not(test))]
            self.replacement_checkpoint(false);
            #[cfg(test)]
            super::grouped_move_work::count("summary membership reads", 1);
            let Some(membership) = self.update_groups.membership(peer) else {
                continue;
            };

            memberships.insert(peer, membership.clone());
            if let GroupMembership::Grouped(id) = membership
                && let Some(key) = self.update_groups.group_key(*id)
            {
                group_keys.entry(*id).or_insert_with(|| {
                    #[cfg(test)]
                    super::grouped_move_work::count("summary key clones", 1);
                    key.clone()
                });
            }
            self.replacement_checkpoint(false);
        }
        SummaryProjection {
            neighbors,
            memberships,
            group_keys,
        }
    }
}

impl SummaryProjection {
    fn retire(mut self, checkpoint: &mut impl FnMut()) {
        #[cfg(test)]
        let _phase = super::grouped_move_work::enter("summary retire");
        for (_, mut row) in self.neighbors.drain() {
            #[cfg(test)]
            super::grouped_move_work::count("summary rows freed", 1);
            #[cfg(test)]
            super::grouped_move_work::count(
                "summary family rows freed",
                row.outbound.selection_deferral.len(),
            );
            #[cfg(test)]
            super::grouped_move_work::count(
                "summary limit rows freed",
                row.outbound.outbound_prefix_limits.len(),
            );
            super::retire_vec(&mut row.outbound.selection_deferral, checkpoint);
            super::retire_vec(&mut row.outbound.outbound_prefix_limits, checkpoint);
            drop(row);
            checkpoint();
        }
        for (_, key) in self.group_keys.drain() {
            drop(key);
            checkpoint();
        }
        // Memberships contain only scalar IDs/reasons; no policy or route owner
        // is retained by this projection.
        drop(self);
        checkpoint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SelectionDeferralConfig, SelectionDeferralWaiterConfig};
    use rustbgpd_telemetry::BgpMetrics;
    use rustbgpd_wire::{Afi, Safi};
    use tokio::sync::oneshot;

    #[test]
    fn replacement_summaries_transfer_post_commit_trace_once() {
        use super::super::{PostCommitQueryTrace, PostCommitWork};

        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (tx, summary_rx) = mpsc::channel(2);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_summary_queries(summary_rx);
        let since = std::time::Instant::now();
        let fresh_trace = || PostCommitQueryTrace {
            since,
            member_count: 1,
            terminal_poll: std::time::Duration::ZERO,
            queued_general_queries: 0,
            queued_summary_queries: 0,
            ingest_backlog: 0,
            busy: std::time::Duration::ZERO,
            route_chunks: 0,
            primary_updates: 0,
            resync_ticks: 0,
        };
        let enqueue = || {
            let (reply, response) = oneshot::channel();
            tx.try_send(RibSummaryQuery::NeighborRibSnapshots {
                peers: Vec::new(),
                comparison: None,
                reply,
                include_retained: RetainedRows::None,
            })
            .unwrap();
            response
        };
        let pending_in_scope = |manager: &RibManager| {
            manager
                .replacement_readiness
                .as_ref()
                .unwrap()
                .state
                .lock()
                .unwrap()
                .summaries
                .as_ref()
                .unwrap()
                .post_commit_query_trace
                .is_some()
        };

        manager.post_commit_query_trace = Some(fresh_trace());
        manager.traced(PostCommitWork::PrimaryUpdate, |manager| {
            manager.with_replacement_summary_reads("restore", |manager| {
                assert!(manager.post_commit_query_trace.is_none());
                assert!(pending_in_scope(manager));
            });
        });
        let trace = manager.post_commit_query_trace.as_ref().unwrap();
        assert_eq!(trace.since, since, "a no-query scope preserves the trace");
        assert_eq!(trace.primary_updates, 1, "completed owner work is counted");
        let mut response = enqueue();
        manager.drain_summary_queries();
        assert_eq!(response.try_recv().unwrap().snapshots.len(), 0);
        assert!(manager.post_commit_query_trace.is_none());

        // Exercise the first checkpoint after capture and an interior one.
        for queued_before_capture in [true, false] {
            manager.post_commit_query_trace = Some(fresh_trace());
            let queued = queued_before_capture.then(enqueue);
            manager.traced(PostCommitWork::PrimaryUpdate, |manager| {
                manager.with_replacement_summary_reads("restore", |manager| {
                    assert!(manager.post_commit_query_trace.is_none());
                    assert_eq!(pending_in_scope(manager), !queued_before_capture);
                    let mut response = queued.unwrap_or_else(enqueue);
                    manager.replacement_checkpoint(true);
                    assert_eq!(response.try_recv().unwrap().snapshots.len(), 0);
                    assert!(!pending_in_scope(manager));
                    let mut second = enqueue();
                    manager.replacement_checkpoint(true);
                    assert_eq!(second.try_recv().unwrap().snapshots.len(), 0);
                    assert!(!pending_in_scope(manager), "the trace stays consumed");
                });
            });
            assert!(
                manager.post_commit_query_trace.is_none(),
                "the unfinished owner cannot rearm a consumed trace at completion"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_summaries_preserve_unknown_roster_and_cancellation() {
        let unknown = PeerId::from_addr("192.0.2.3".parse().unwrap());
        let waiter = PeerId::from_addr("192.0.2.4".parse().unwrap());
        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (tx, rx_summary) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_summary_queries(rx_summary)
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: std::time::Duration::from_secs(30),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: waiter.into(),
                    families: vec![(Afi::Ipv4, Safi::Unicast)],
                }],
            });
        let expected_neighbors =
            [unknown, waiter, unknown].map(|peer| manager.neighbor_rib_snapshot(peer));
        manager.with_scoped_replacement_summary_reads(
            "restore",
            ReplacementSummaryScope {
                peers: HashSet::from([unknown, waiter]),
                ..Default::default()
            },
            |manager| {
                // Mutating these canonical inputs cannot change the captured values.
                manager.selection_deferral = None;
                let (reply, mut response) = oneshot::channel();
                tx.try_send(RibSummaryQuery::NeighborRibSnapshots {
                    peers: vec![unknown, waiter, unknown],
                    comparison: Some((unknown, waiter)),
                    reply,
                    include_retained: RetainedRows::None,
                })
                .unwrap();
                let (canceled_reply, canceled_response) = oneshot::channel();
                drop(canceled_response);
                tx.try_send(RibSummaryQuery::NeighborRibSnapshots {
                    peers: vec![unknown],
                    comparison: None,
                    reply: canceled_reply,
                    include_retained: RetainedRows::None,
                })
                .unwrap();
                manager.with_replacement_summary_reads("apply", |manager| {
                    manager.replacement_checkpoint(true);
                });
                let response = response.try_recv().unwrap();
                assert_eq!(response.snapshots, expected_neighbors);
                assert_eq!(
                    response.comparison.unwrap().verdict,
                    crate::UpdateGroupComparisonVerdict::Unknown
                );
                assert_eq!(tx.capacity(), 16);
            },
        );
        let (reply, mut response) = oneshot::channel();
        tx.try_send(RibSummaryQuery::NeighborRibSnapshots {
            peers: Vec::new(),
            comparison: None,
            reply,
            include_retained: RetainedRows::None,
        })
        .unwrap();
        manager.drain_summary_queries();
        assert!(
            response.try_recv().unwrap().snapshots.is_empty(),
            "terminal queries use current values"
        );
        assert!(manager.replacement_readiness.is_none());
        assert!(manager.summary_rx.is_some());
    }

    #[test]
    fn replacement_summaries_cancel_parked_head_at_next_opaque_cut() {
        let (_updates, rx) = mpsc::channel(1);
        let (_general, general_rx) = mpsc::channel(1);
        let (tx, summary_rx) = mpsc::channel(2);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_summary_queries(summary_rx);
        manager.flush_poll_budget = std::time::Duration::ZERO;
        manager.with_replacement_summary_reads("apply", |manager| {
            let queue = |include_retained| {
                let (reply, response) = oneshot::channel();
                tx.try_send(RibSummaryQuery::NeighborRibSnapshots {
                    peers: vec![],
                    comparison: None,
                    include_retained,
                    reply,
                })
                .unwrap();
                response
            };
            let first = queue(RetainedRows::All);
            let mut next = queue(RetainedRows::None);
            let context = manager.replacement_readiness.as_ref().unwrap();
            super::super::service_replacement_readiness(context, false);
            assert!(matches!(
                next.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            drop(first);
            super::super::service_replacement_readiness(context, false);
            assert_eq!(next.try_recv().unwrap().snapshots.len(), 0);
        });
    }

    #[test]
    fn replacement_readiness_idle_dispatch_does_not_lock_owner() {
        use std::sync::Arc;
        use std::time::Duration;

        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (_readiness_tx, readiness_rx) = mpsc::channel(1);
        let (_summary_tx, summary_rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_readiness_queries(readiness_rx)
            .with_summary_queries(summary_rx);
        manager.with_replacement_summary_reads("apply", |manager| {
            let context = Arc::clone(manager.replacement_readiness.as_ref().unwrap());
            let guard = context.state.lock().unwrap();
            std::thread::scope(|scope| {
                let (done, completed) = std::sync::mpsc::channel();
                let context = &context;
                let worker = scope.spawn(move || {
                    // This is the production dispatch, without test-only gap
                    // instrumentation, while the owner mutex is held elsewhere.
                    super::super::service_replacement_readiness(context, false);
                    done.send(()).unwrap();
                });
                let result = completed.recv_timeout(Duration::from_secs(1));
                // Release and join even for the deliberately broken control.
                drop(guard);
                worker.join().unwrap();
                result.expect("idle dispatch must finish before the owner mutex is released");
            });
        });
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_readiness_retains_enqueue_after_lane_empty_poll() {
        use std::future::Future;
        use std::sync::{Arc, Mutex};
        use std::task::{Wake, Waker};

        use crate::{RibReadinessError, RibReadinessQuery};

        struct EnqueueReadiness {
            tx: mpsc::Sender<RibReadinessQuery>,
            reply: Mutex<Option<oneshot::Sender<Result<usize, RibReadinessError>>>>,
        }
        impl Wake for EnqueueReadiness {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }

            fn wake_by_ref(self: &Arc<Self>) {
                if let Some(reply) = self.reply.lock().unwrap().take() {
                    self.tx
                        .try_send(RibReadinessQuery::LocRibCount {
                            reply,
                            enqueued: std::time::Instant::now(),
                        })
                        .unwrap();
                }
            }
        }

        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (readiness_tx, readiness_rx) = mpsc::channel(1);
        let (summary_tx, summary_rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_readiness_queries(readiness_rx)
            .with_summary_queries(summary_rx);
        let budget = std::time::Duration::from_millis(25);
        manager.with_replacement_summary_reads("apply", |manager| {
            let context = manager.replacement_readiness.as_ref().unwrap().clone();
            let (reply, mut readiness_response) = oneshot::channel();
            let waker = Waker::from(Arc::new(EnqueueReadiness {
                tx: readiness_tx,
                reply: Mutex::new(Some(reply)),
            }));
            let mut cx = Context::from_waker(&waker);
            let (reply, mut summary_response) = oneshot::channel();
            assert!(
                std::pin::Pin::new(&mut summary_response)
                    .poll(&mut cx)
                    .is_pending()
            );
            summary_tx
                .try_send(RibSummaryQuery::NeighborRibSnapshots {
                    peers: Vec::new(),
                    comparison: None,
                    reply,
                    include_retained: RetainedRows::None,
                })
                .unwrap();
            context.state.lock().unwrap().last_service -= budget;
            // Readiness first polls empty. Sending the summary reply then
            // synchronously enqueues readiness through the registered waker.
            manager.replacement_checkpoint(false);
            assert!(summary_response.try_recv().is_ok());
            assert!(matches!(
                readiness_response.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            manager.replacement_checkpoint(false);
            assert!(
                matches!(
                    readiness_response.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ),
                "the wake does not bypass the existing service budget"
            );
            context.state.lock().unwrap().last_service -= budget;
            manager.replacement_checkpoint(false);
            assert_eq!(readiness_response.try_recv().unwrap(), Ok(0));
        });
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_readiness_wake_caps_drain_without_tokio_budget_throttling() {
        use std::future::Future;

        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (readiness_tx, readiness_rx) = mpsc::channel(QUERY_BUDGET_PER_CHUNK + 1);
        let (summary_tx, summary_rx) = mpsc::channel(QUERY_BUDGET_PER_CHUNK + 1);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_readiness_queries(readiness_rx)
            .with_summary_queries(summary_rx);
        let budget = std::time::Duration::from_millis(25);
        std::future::poll_fn(|cx| {
            // Establish an exhausted cooperative budget without yielding or
            // sleeping. Readiness still owes its existing eight-query pass.
            for _ in 0..1024 {
                if std::pin::pin!(tokio::task::consume_budget())
                    .poll(cx)
                    .is_pending()
                {
                    break;
                }
            }
            assert!(!tokio::task::coop::has_budget_remaining());
            manager.with_replacement_summary_reads("apply", |manager| {
                let context = manager.replacement_readiness.as_ref().unwrap().clone();
                let mut counts = Vec::new();
                let mut snapshots = Vec::new();
                for _ in 0..=QUERY_BUDGET_PER_CHUNK {
                    let (reply, response) = oneshot::channel();
                    readiness_tx
                        .try_send(crate::RibReadinessQuery::LocRibCount {
                            reply,
                            enqueued: std::time::Instant::now(),
                        })
                        .unwrap();
                    counts.push(response);
                    let (reply, response) = oneshot::channel();
                    summary_tx
                        .try_send(RibSummaryQuery::NeighborRibSnapshots {
                            peers: Vec::new(),
                            comparison: None,
                            reply,
                            include_retained: RetainedRows::None,
                        })
                        .unwrap();
                    snapshots.push(response);
                }
                // Canceled replies still occupy and release their queued slot.
                drop(counts.remove(0));
                drop(snapshots.remove(0));
                context.state.lock().unwrap().last_service -= budget;
                manager.replacement_checkpoint(false);
                for response in &mut counts[..QUERY_BUDGET_PER_CHUNK - 1] {
                    assert_eq!(response.try_recv().unwrap(), Ok(0));
                }
                for response in &mut snapshots[..QUERY_BUDGET_PER_CHUNK - 1] {
                    assert!(response.try_recv().is_ok());
                }
                assert!(matches!(
                    counts.last_mut().unwrap().try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
                assert!(matches!(
                    snapshots.last_mut().unwrap().try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                ));
                context.state.lock().unwrap().last_service -= budget;
                manager.replacement_checkpoint(false);
                assert_eq!(counts.last_mut().unwrap().try_recv().unwrap(), Ok(0));
                assert!(snapshots.last_mut().unwrap().try_recv().is_ok());
                assert_eq!(readiness_tx.capacity(), QUERY_BUDGET_PER_CHUNK + 1);
                assert_eq!(summary_tx.capacity(), QUERY_BUDGET_PER_CHUNK + 1);
                assert!(!tokio::task::coop::has_budget_remaining());
            });
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn replacement_readiness_wake_enqueues_inside_owner_and_restores_actor_wakers() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};

        struct ActorWake(AtomicUsize);
        impl Wake for ActorWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (readiness_tx, readiness_rx) = mpsc::channel(1);
        let (summary_tx, summary_rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_readiness_queries(readiness_rx)
            .with_summary_queries(summary_rx);
        let enqueue = || {
            let (reply, count) = oneshot::channel();
            readiness_tx
                .try_send(crate::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: std::time::Instant::now(),
                })
                .unwrap();
            let (reply, snapshot) = oneshot::channel();
            summary_tx
                .try_send(RibSummaryQuery::NeighborRibSnapshots {
                    peers: Vec::new(),
                    comparison: None,
                    reply,
                    include_retained: RetainedRows::None,
                })
                .unwrap();
            (count, snapshot)
        };
        let retired = manager.with_replacement_summary_reads("apply", |manager| {
            let context = manager.replacement_readiness.as_ref().unwrap().clone();
            std::thread::scope(|scope| {
                let (begin, ready) = std::sync::mpsc::channel();
                let worker = scope.spawn(move || {
                    ready.recv().unwrap();
                    enqueue()
                });
                // Both empty receivers are registered by the owner's forced
                // entry. Only after this idle checkpoint may the sender run.
                manager.replacement_checkpoint(false);
                begin.send(()).unwrap();
                let (mut count, mut snapshot) = worker.join().unwrap();
                context.state.lock().unwrap().last_service -= std::time::Duration::from_millis(25);
                manager.replacement_checkpoint(false);
                assert_eq!(count.try_recv().unwrap(), Ok(0));
                assert!(snapshot.try_recv().is_ok());
            });
            Arc::downgrade(&context)
        });
        assert!(
            retired.upgrade().is_none(),
            "receiver wakers must not retain their owner"
        );

        // Back in the ordinary actor, poll both returned receivers with the
        // actor's waker. New messages must wake that actor and remain FIFO.
        let actor = Arc::new(ActorWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&actor));
        let mut cx = Context::from_waker(&waker);
        assert!(
            manager
                .readiness_rx
                .as_mut()
                .unwrap()
                .poll_recv(&mut cx)
                .is_pending()
        );
        assert!(
            manager
                .summary_rx
                .as_mut()
                .unwrap()
                .poll_recv(&mut cx)
                .is_pending()
        );
        let (mut count, mut snapshot) = enqueue();
        assert_eq!(actor.0.load(Ordering::Relaxed), 2);
        manager.drain_readiness_queries(None);
        manager.drain_summary_queries();
        assert_eq!(count.try_recv().unwrap(), Ok(0));
        assert!(snapshot.try_recv().is_ok());
        drop(readiness_tx);
        drop(summary_tx);
        manager.drain_readiness_queries(None);
        manager.drain_summary_queries();
        assert!(manager.readiness_rx.is_none());
        assert!(manager.summary_rx.is_none());
    }

    /// Unforced checkpoints skip the clock while both lanes are empty. A query
    /// queued during that idle staging must still be served by the next
    /// unforced checkpoint once the budget has passed, on either lane.
    #[test]
    fn replacement_readiness_idle_checkpoints_still_serve_queued_queries() {
        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (summary_tx, summary_rx) = mpsc::channel(2);
        let (readiness_tx, readiness_rx) = mpsc::channel(2);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_summary_queries(summary_rx);
        manager.readiness_rx = Some(readiness_rx);
        let budget = std::time::Duration::from_millis(10);
        manager.flush_poll_budget = budget;
        let readiness = || {
            let (reply, response) = oneshot::channel();
            readiness_tx
                .try_send(crate::update::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: std::time::Instant::now(),
                })
                .unwrap();
            response
        };
        let summary = || {
            let (reply, response) = oneshot::channel();
            summary_tx
                .try_send(RibSummaryQuery::NeighborRibSnapshots {
                    peers: Vec::new(),
                    comparison: None,
                    reply,
                    include_retained: RetainedRows::None,
                })
                .unwrap();
            response
        };
        manager.with_replacement_summary_reads("apply", |manager| {
            for queue in [0, 1] {
                // Idle staging past the budget, then one queued query: the
                // first unforced checkpoint serves it.
                let idle = std::time::Instant::now();
                while idle.elapsed() < budget * 2 {
                    manager.replacement_checkpoint(false);
                }
                let (mut count, mut snapshot) = (None, None);
                if queue == 0 {
                    count = Some(readiness());
                } else {
                    snapshot = Some(summary());
                }
                manager.replacement_checkpoint(false);
                if let Some(count) = count.as_mut() {
                    assert_eq!(count.try_recv().unwrap(), Ok(0));
                }
                if let Some(snapshot) = snapshot.as_mut() {
                    assert_eq!(snapshot.try_recv().unwrap().snapshots.len(), 0);
                }

                // Queued right after a pass: any checkpoint starting a full
                // budget after that pass must serve it.
                let served = std::time::Instant::now();
                let mut count = readiness();
                let mut snapshot = summary();
                loop {
                    let started = std::time::Instant::now();
                    manager.replacement_checkpoint(false);
                    let answered = count.try_recv().is_ok();
                    assert_eq!(answered, snapshot.try_recv().is_ok());
                    if answered {
                        break;
                    }
                    assert!(
                        started.duration_since(served) < budget,
                        "an unforced checkpoint past the budget left a query queued"
                    );
                }
            }
        });
        let receipt = &manager.replacement_readiness_receipts[0];
        assert_eq!(receipt.serviced, 3, "readiness queries only");
        assert!(
            receipt.max_gap >= budget,
            "a wait after a pass spans the budget"
        );
    }

    /// The gap receipt counts a checkpoint only when service is eligible. With
    /// an idle opportunity at 20 ms and a service pass at 24 ms, a checkpoint
    /// at 40 ms is not an opportunity; the one at 48 ms records the 24 ms gap
    /// since the last pass. The clock is paused and time
    /// is simulated by moving the recorded instants back, so no step sleeps
    /// and host scheduling cannot carry a checkpoint across the budget.
    #[tokio::test(start_paused = true)]
    async fn replacement_readiness_gap_receipt_follows_service_eligibility() {
        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (readiness_tx, readiness_rx) = mpsc::channel(2);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new());
        manager.readiness_rx = Some(readiness_rx);
        let ms = std::time::Duration::from_millis;
        manager.flush_poll_budget = super::super::FLUSH_POLL_BUDGET;
        let queue = || {
            let (reply, response) = oneshot::channel();
            readiness_tx
                .try_send(crate::update::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: std::time::Instant::now(),
                })
                .unwrap();
            response
        };
        manager.with_replacement_readiness(|manager| {
            let context = manager.replacement_readiness.clone().unwrap();
            let advance = |by: std::time::Duration| {
                let mut readiness = context.state.lock().unwrap();
                readiness.last_service = readiness.last_service.checked_sub(by).unwrap();
                readiness.last_opportunity = readiness.last_opportunity.checked_sub(by).unwrap();
            };
            let max_gap = || context.state.lock().unwrap().max_gap;
            // t=0 is the scope's forced entry checkpoint.
            context.state.lock().unwrap().max_gap = std::time::Duration::ZERO;

            advance(ms(20));
            manager.replacement_checkpoint(false);
            assert!(
                max_gap() >= ms(20),
                "the idle checkpoint at 20 ms is an opportunity"
            );

            advance(ms(4));
            let mut first = queue();
            manager.replacement_checkpoint(false);
            assert_eq!(first.try_recv().unwrap(), Ok(0), "served at 24 ms");

            advance(ms(16));
            let mut second = queue();
            manager.replacement_checkpoint(false);
            assert!(
                matches!(second.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
                "40 ms is within the budget of the 24 ms pass"
            );

            advance(ms(8));
            manager.replacement_checkpoint(false);
            assert_eq!(second.try_recv().unwrap(), Ok(0), "served at 48 ms");
            assert!(
                max_gap() >= ms(24),
                "the receipt spans 24 ms to 48 ms, not 40 ms to 48 ms"
            );
        });
    }

    /// An instrumented build samples its checkpoint clock, so the service
    /// pass itself must record the gap it ends. Calling the service seam
    /// directly stands in for an unsampled checkpoint.
    #[tokio::test(start_paused = true)]
    async fn replacement_readiness_service_records_the_gap_it_ends() {
        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (readiness_tx, readiness_rx) = mpsc::channel(1);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new());
        manager.readiness_rx = Some(readiness_rx);
        let ms = std::time::Duration::from_millis;
        manager.flush_poll_budget = ms(25);
        manager.with_replacement_readiness(|manager| {
            let context = manager.replacement_readiness.clone().unwrap();
            {
                let mut readiness = context.state.lock().unwrap();
                readiness.max_gap = std::time::Duration::ZERO;
                readiness.last_service = readiness.last_service.checked_sub(ms(40)).unwrap();
                readiness.last_opportunity =
                    readiness.last_opportunity.checked_sub(ms(40)).unwrap();
            }
            let (reply, mut response) = oneshot::channel();
            readiness_tx
                .try_send(crate::update::RibReadinessQuery::LocRibCount {
                    reply,
                    enqueued: std::time::Instant::now(),
                })
                .unwrap();
            super::super::service_replacement_readiness(&context, false);
            assert_eq!(
                response.try_recv().unwrap(),
                Ok(0),
                "served past the budget"
            );
            assert!(
                context.state.lock().unwrap().max_gap >= ms(40),
                "the service pass records the 40 ms gap it ends"
            );
        });
    }

    #[test]
    fn replacement_summaries_drain_only_the_bounded_lane_budget() {
        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (tx, summary_rx) = mpsc::channel(QUERY_BUDGET_PER_CHUNK + 1);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_summary_queries(summary_rx);
        manager.with_replacement_summary_reads("apply", |manager| {
            let mut replies = Vec::new();
            for _ in 0..=QUERY_BUDGET_PER_CHUNK {
                let (reply, response) = oneshot::channel();
                tx.try_send(RibSummaryQuery::NeighborRibSnapshots {
                    peers: Vec::new(),
                    comparison: None,
                    reply,
                    include_retained: RetainedRows::None,
                })
                .unwrap();
                replies.push(response);
            }
            manager.replacement_checkpoint(true);
            for response in replies.iter_mut().take(QUERY_BUDGET_PER_CHUNK) {
                assert_eq!(response.try_recv().unwrap().snapshots.len(), 0);
            }
            assert!(matches!(
                replies.last_mut().unwrap().try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            manager.replacement_checkpoint(true);
            assert_eq!(
                replies
                    .last_mut()
                    .unwrap()
                    .try_recv()
                    .unwrap()
                    .snapshots
                    .len(),
                0
            );
        });
    }
    /// Summary queries give way when other work is due.
    #[test]
    fn summary_queries_stop_when_other_work_is_due() {
        let (_tx, rx) = mpsc::channel(1);
        let (_general_tx, general_rx) = mpsc::channel(1);
        let (tx, summary_rx) = mpsc::channel(4);
        let mut manager = RibManager::new(rx, general_rx, None, None, BgpMetrics::new())
            .with_summary_queries(summary_rx);
        let mut responses = Vec::new();
        for _ in 0..2 {
            let (reply, response) = oneshot::channel();
            tx.try_send(RibSummaryQuery::NeighborRibSnapshots {
                peers: Vec::new(),
                comparison: None,
                reply,
                include_retained: RetainedRows::None,
            })
            .unwrap();
            responses.push(response);
        }
        manager.service_deadline = Some(tokio::time::Instant::now());
        manager.drain_summary_budget(QUERY_BUDGET_PER_CHUNK);
        assert!(responses[0].try_recv().is_ok());
        assert!(responses[1].try_recv().is_err());
        manager.service_deadline = None;
        manager.drain_summary_budget(QUERY_BUDGET_PER_CHUNK);
        assert!(responses[1].try_recv().is_ok());
    }
}
