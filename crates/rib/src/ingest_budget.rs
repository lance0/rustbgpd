//! Per-session bound on route input the RIB has not finished.
//!
//! The RIB serves one shared input queue in arrival order, so a session that
//! reads its socket as fast as the peer writes can queue a whole burst ahead
//! of every other session's updates. A session therefore charges each
//! route-bearing message to its own `IngestBudget` and stops reading its
//! socket while the budget is spent. The charge is an `IngestPermit` that
//! travels with the message and returns the routes when it is dropped, so
//! every path that discards a message (a drained batch, a peer-down purge, a
//! superseded session, a closed channel) returns budget without a release
//! call.
//!
//! A per-session budget bounds one session, not the queue: every session
//! below its budget can still queue a whole message. When hundreds of
//! sessions answer at once (a Route Refresh sent to every member after an
//! import-policy reload, a mass re-announcement), their messages queue ahead
//! of an unrelated peer's small UPDATE for as long as the RIB takes to apply
//! them all. [`FleetIngest`](crate::ingest_budget::FleetIngest) bounds the
//! rows of bulk input queued across all sessions; its permit travels in the
//! same [`IngestPermit`](crate::ingest_budget::IngestPermit), so it returns
//! on exactly the same paths.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

use crate::update::RibUpdate;

/// Unfinished routes at which a session stops reading its socket: one and a
/// half distribution windows of affected prefixes. A full standard
/// 4,096-byte IPv4 UPDATE carries about 1,008 routes, so two of them close
/// the gate; at two whole windows they would not, and a third would be
/// queued.
// One fixed budget for every session and family. Make it a
// per-neighbor setting if a source needs a deeper pipeline than one message
// in progress and one decoded ahead.
pub const INGEST_BUDGET_ROUTES: usize = 1536;
/// Unfinished routes at which a stopped session reads again: one
/// distribution window. When the RIB returns one of two full messages the
/// gate reopens, so the RIB has the session's next message decoded and
/// queued while it works on the current one, and the 512 routes between the
/// marks keep a stream of small messages from stopping and resuming once per
/// message.
pub const INGEST_RESUME_ROUTES: usize = 1024;

// With about 1,008 routes in a full standard UPDATE: one leaves the gate
// open, two close it, and the return of one reopens it.
const _: () = assert!(
    INGEST_RESUME_ROUTES < INGEST_BUDGET_ROUTES
        && 1008 < INGEST_BUDGET_ROUTES
        && 2 * 1008 >= INGEST_BUDGET_ROUTES
        && 2 * 1008 - 1008 <= INGEST_RESUME_ROUTES
);

/// One session's count of routes sent to the RIB and not yet finished there.
#[derive(Debug, Default)]
pub struct IngestBudget {
    unfinished: AtomicUsize,
    resumed: tokio::sync::Notify,
}

impl IngestBudget {
    /// A budget with nothing charged.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Routes charged and not yet returned.
    #[must_use]
    pub fn unfinished(&self) -> usize {
        self.unfinished.load(Ordering::Acquire)
    }

    /// Whether the session's input gate is closed, given whether it was
    /// `closed` before: it closes at [`INGEST_BUDGET_ROUTES`] and stays
    /// closed until [`INGEST_RESUME_ROUTES`]. Input is never held for
    /// budget once read, so a message larger than the whole budget is
    /// admitted whenever the gate is open.
    #[must_use]
    pub fn gate_closed(&self, closed: bool) -> bool {
        let unfinished = self.unfinished();
        if closed {
            unfinished > INGEST_RESUME_ROUTES
        } else {
            unfinished >= INGEST_BUDGET_ROUTES
        }
    }

    /// Completes after returned permits take the budget down to
    /// [`INGEST_RESUME_ROUTES`]. A wake-up may be stale; re-check
    /// [`Self::gate_closed`].
    pub async fn resumed(&self) {
        self.resumed.notified().await;
    }

    /// Charge `routes` until the returned permit is dropped.
    #[must_use]
    pub fn charge(self: &Arc<Self>, routes: usize) -> IngestPermit {
        self.unfinished.fetch_add(routes, Ordering::AcqRel);
        IngestPermit {
            budget: Arc::clone(self),
            routes,
            fleet: None,
        }
    }
}

/// Routes charged to a session's [`IngestBudget`], and the message's
/// [`FleetIngest`] rows if it took any; dropping it returns both.
#[derive(Debug)]
pub struct IngestPermit {
    budget: Arc<IngestBudget>,
    routes: usize,
    fleet: Option<OwnedSemaphorePermit>,
}

impl IngestPermit {
    /// Routes charged to the session's budget.
    #[must_use]
    pub fn routes(&self) -> usize {
        self.routes
    }

    /// Whether the message holds fleet rows.
    #[must_use]
    pub fn holds_fleet_rows(&self) -> bool {
        self.fleet.is_some()
    }
}

impl Drop for IngestPermit {
    fn drop(&mut self) {
        let before = self
            .budget
            .unfinished
            .fetch_sub(self.routes, Ordering::AcqRel);
        // Wake the session once, when this return crosses the resume mark.
        if before > INGEST_RESUME_ROUTES && before - self.routes <= INGEST_RESUME_ROUTES {
            self.budget.resumed.notify_one();
        }
    }
}

/// Rows of bulk route input that may wait in the RIB's shared input queue,
/// across every session.
///
/// Sized from the RIB's measured ingest rate: about 1.0M rows/s applying a
/// 700-member IXP route server's Route Refresh answers. A small UPDATE that
/// enters the queue behind this many rows waits about 16 ms even where the
/// overtake lane is closed (outbound prefix limits, conditional
/// advertisement, `FlowSpec` validation, selection deferral). It is half of
/// the rows one intake seam may index, so the lane can read past everything
/// queued in one seam, and a quarter of the rows the lane parks. Sixteen full
/// standard UPDATEs keep the RIB busy while a waiting session is woken and
/// sends. Without the bound, 700 members answering a refresh queued about
/// 320k rows, and an unrelated UPDATE waited about 300 ms.
pub const FLEET_INGEST_ROUTES: usize = 16_384;

/// Rows a message may carry and enter the queue without fleet rows, while
/// its session has at most this many unfinished: the width the RIB's
/// overtake lane passes. A session can therefore queue at most this many
/// rows outside the fleet bound, and an unrelated peer's small UPDATE never
/// waits for another session's bulk input to be admitted.
pub const FLEET_BYPASS_ROWS: usize = 16;

/// Fleet rows one message charges at most: a session budget's worth.
///
/// A session admits a decoded message of any size once its own gate is open
/// (an RFC 8654 Extended Message can carry about 16k routes). Charging such a
/// message its full count, capped at the whole bound, would make it wait in
/// the fleet's FIFO until every other message had finished, block every bulk
/// sender queued behind it meanwhile, and then hold the whole bound while it
/// is applied. Charging at most this share keeps every wait bounded: no
/// message needs more than this many rows free, or holds more, so at least
/// ten other bulk messages keep moving beside it. The cost is accuracy for
/// oversized messages only: the rows queued can exceed
/// [`FLEET_INGEST_ROUTES`] by the excess of oversized messages in flight,
/// at most one per session, because that session's own budget then stops
/// it reading. A full standard UPDATE (about 1,008 routes) is charged
/// exactly.
pub const FLEET_BATCH_SHARE_ROUTES: usize = INGEST_BUDGET_ROUTES;

const _: () = assert!(10 * FLEET_BATCH_SHARE_ROUTES <= FLEET_INGEST_ROUTES);

/// A pending acquisition of fleet rows. It keeps its place in the fleet's
/// FIFO of waiting sessions while it is kept, across run-loop turns.
pub type FleetAcquire =
    Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

/// The daemon-wide bound on bulk route input queued for the RIB
/// ([`FLEET_INGEST_ROUTES`]). One is created beside the RIB's input channel
/// and handed to every session; [`FleetIngest::disabled`] admits everything,
/// for embedders and unit tests that do not pace input.
///
/// A route-bearing message larger than [`FLEET_BYPASS_ROWS`], or from a
/// session with more unfinished rows than that, holds its rows (at most
/// [`FLEET_BATCH_SHARE_ROUTES`]) from admission to the RIB until the RIB
/// finishes it. Waiting sessions are served in arrival order.
///
/// The bound is exact for bulk input only. Rows queued outside it are at
/// most [`FLEET_BYPASS_ROWS`] per session in bypassing small messages, about
/// 11,200 rows at 700 sessions, plus the excess of each oversized message in
/// flight over its share, at most one such message per session. The worst
/// case ahead of a small UPDATE at 700 sessions with standard UPDATEs is
/// therefore about 16,384 + 11,200 rows, still within the overtake lane's
/// 65,536-row reach, and in practice far less: a bypassing session sends one
/// small message at a time.
#[derive(Clone, Debug, Default)]
pub struct FleetIngest {
    rows: Option<Arc<Semaphore>>,
    /// The most rows one message charges.
    share: usize,
}

impl FleetIngest {
    /// A bound of [`FLEET_INGEST_ROUTES`] rows.
    #[must_use]
    pub fn new() -> Self {
        Self::with_rows(FLEET_INGEST_ROUTES)
    }

    /// A bound of `rows` rows (tests size it to their workload).
    #[must_use]
    pub fn with_rows(rows: usize) -> Self {
        let rows = rows.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            rows: Some(Arc::new(Semaphore::new(rows))),
            share: rows.min(FLEET_BATCH_SHARE_ROUTES),
        }
    }

    /// No bound: every message is admitted at once.
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Rows not held by any queued or unfinished message, or `None` when
    /// disabled.
    #[must_use]
    pub fn available(&self) -> Option<usize> {
        self.rows.as_ref().map(|rows| rows.available_permits())
    }

    /// Fleet rows `update` must hold before it may be sent to the RIB, given
    /// its session's unfinished rows (this message included): zero for a
    /// message that is not metered route input, already holds its rows, or
    /// fits the bypass.
    #[must_use]
    pub fn rows_needed(&self, update: &RibUpdate, session_unfinished: usize) -> u32 {
        let (Some(_), RibUpdate::SessionRoutes { permit, .. }) = (&self.rows, update) else {
            return 0;
        };
        if permit.fleet.is_some()
            || (permit.routes <= FLEET_BYPASS_ROWS && session_unfinished <= FLEET_BYPASS_ROWS)
        {
            return 0;
        }
        u32::try_from(permit.routes.min(self.share)).unwrap_or(u32::MAX)
    }

    /// Give `update` its `rows` now, or join the fleet's queue for them.
    /// `None` means admitted. Otherwise the returned acquisition already
    /// holds its place behind every session that asked earlier, and takes
    /// rows as they return; the caller keeps it and polls it with its own
    /// waker. A session asking later cannot take rows ahead of it.
    #[must_use]
    pub fn admit_or_queue(&self, update: &mut RibUpdate, rows: u32) -> Option<FleetAcquire> {
        let semaphore = self.rows.as_ref()?;
        let mut acquire: FleetAcquire = Box::pin(Arc::clone(semaphore).acquire_many_owned(rows));
        // Registering in the queue needs one poll; the caller's next poll
        // installs its own waker before it waits.
        match acquire
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(Ok(held)) => {
                Self::attach(update, held);
                None
            }
            // The fleet is never closed; admit rather than hold for ever.
            std::task::Poll::Ready(Err(_)) => None,
            std::task::Poll::Pending => Some(acquire),
        }
    }

    /// Wait in arrival order for `rows`.
    pub fn acquire(&self, rows: u32) -> FleetAcquire {
        match &self.rows {
            Some(semaphore) => Box::pin(Arc::clone(semaphore).acquire_many_owned(rows)),
            None => Box::pin(Arc::new(Semaphore::new(0)).acquire_many_owned(0)),
        }
    }

    /// Hand acquired rows to the message's permit, which returns them when
    /// the RIB finishes or discards the message. Rows for a message that is
    /// not metered route input are returned at once.
    pub fn attach(update: &mut RibUpdate, held: OwnedSemaphorePermit) {
        if let RibUpdate::SessionRoutes { permit, .. } = update {
            permit.fleet = Some(held);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_closes_at_the_budget_and_reopens_at_the_resume_mark() {
        let budget = IngestBudget::new();
        let small = budget.charge(INGEST_BUDGET_ROUTES - 1);
        assert!(!budget.gate_closed(false));
        let one = budget.charge(1);
        assert!(budget.gate_closed(false));
        drop(one);
        assert!(
            budget.gate_closed(true),
            "stays closed above the resume mark"
        );
        assert!(!budget.gate_closed(false));
        drop(small);
        assert!(!budget.gate_closed(true));
        assert_eq!(budget.unfinished(), 0);
    }

    /// A message larger than the whole budget is charged in full, and the
    /// session is woken when it returns: the gate cannot stay closed.
    #[tokio::test]
    async fn an_oversized_permit_wakes_the_session_when_it_returns() {
        let budget = IngestBudget::new();
        let oversized = budget.charge(10 * INGEST_BUDGET_ROUTES);
        assert!(budget.gate_closed(false));
        drop(oversized);
        // The wake-up is stored, so a session that starts waiting only now
        // still sees it.
        tokio::time::timeout(std::time::Duration::from_secs(5), budget.resumed())
            .await
            .expect("returning the budget wakes the session");
        assert!(!budget.gate_closed(true));
    }

    /// Boundary: a return that lands exactly on the resume mark wakes the
    /// session and reopens the gate.
    #[tokio::test]
    async fn a_return_to_exactly_the_resume_mark_wakes_and_reopens() {
        let budget = IngestBudget::new();
        let kept = budget.charge(INGEST_RESUME_ROUTES);
        drop(budget.charge(INGEST_BUDGET_ROUTES - INGEST_RESUME_ROUTES));
        assert_eq!(budget.unfinished(), INGEST_RESUME_ROUTES);
        tokio::time::timeout(std::time::Duration::ZERO, budget.resumed())
            .await
            .expect("a return to the resume mark wakes the session");
        assert!(!budget.gate_closed(true));
        drop(kept);
    }

    #[tokio::test]
    async fn a_return_above_the_resume_mark_does_not_wake() {
        let budget = IngestBudget::new();
        let kept = budget.charge(INGEST_RESUME_ROUTES + 1);
        drop(budget.charge(INGEST_BUDGET_ROUTES));
        let woke = tokio::time::timeout(std::time::Duration::ZERO, budget.resumed()).await;
        assert!(woke.is_err(), "the gate is still closed");
        drop(kept);
    }
}
