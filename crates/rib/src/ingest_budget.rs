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
//! route envelopes queued across all sessions in units: each paid envelope
//! takes at least
//! [`FLEET_BYPASS_ROWS`](crate::ingest_budget::FLEET_BYPASS_ROWS) units, so
//! at most 1,024 can be queued, plus
//! [`FLEET_FREE_ENVELOPES`](crate::ingest_budget::FLEET_FREE_ENVELOPES) free
//! small envelopes per session epoch (2,424 envelopes at 700 epochs). Its
//! permit travels in the same
//! [`IngestPermit`](crate::ingest_budget::IngestPermit), so it returns on
//! exactly the same paths.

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

/// One session epoch's count of routes sent to the RIB and not yet finished
/// there, and of its free small envelopes still outstanding.
#[derive(Debug)]
pub struct IngestBudget {
    unfinished: AtomicUsize,
    /// Only this epoch's held head waits for a returned free envelope.
    free: Arc<Semaphore>,
    resumed: tokio::sync::Notify,
}

impl Default for IngestBudget {
    fn default() -> Self {
        Self {
            unfinished: AtomicUsize::new(0),
            free: Arc::new(Semaphore::new(FLEET_FREE_ENVELOPES)),
            resumed: tokio::sync::Notify::new(),
        }
    }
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

    /// Free small envelopes charged to this epoch and not yet returned.
    #[must_use]
    pub fn free_outstanding(&self) -> usize {
        FLEET_FREE_ENVELOPES - self.free.available_permits()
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

    /// Charge actual rows until the permit drops. Take a free place now if
    /// possible; otherwise a small head can still get one while waiting for
    /// fleet rows. Once granted, credit stays with the message across retries.
    #[must_use]
    pub fn charge(self: &Arc<Self>, routes: usize) -> IngestPermit {
        self.unfinished.fetch_add(routes, Ordering::AcqRel);
        let credit = if routes > 0 && bypass_sized(routes) {
            Arc::clone(&self.free).try_acquire_owned().ok()
        } else {
            None
        };
        IngestPermit {
            budget: Arc::clone(self),
            routes,
            credit,
            split_chunk: false,
        }
    }
}

/// Routes charged to a session's [`IngestBudget`], and the message's
/// [`FleetIngest`] rows if it took any; dropping it returns both.
#[derive(Debug)]
pub struct IngestPermit {
    budget: Arc<IngestBudget>,
    routes: usize,
    /// One free place from `budget` or paid fleet rows, never both.
    credit: Option<OwnedSemaphorePermit>,
    split_chunk: bool,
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
        self.credit
            .as_ref()
            .is_some_and(|held| !Arc::ptr_eq(held.semaphore(), &self.budget.free))
    }

    /// Whether the message is a chunk of a split UPDATE
    /// ([`RibUpdate::into_row_chunks`]). The RIB's distribution window takes
    /// such a message past its usual bounds, so chunks share one pass.
    #[must_use]
    pub fn split_chunk(&self) -> bool {
        self.split_chunk
    }

    /// Mark the message as a chunk of a split UPDATE.
    pub fn set_split_chunk(&mut self) {
        self.split_chunk = true;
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

/// Fleet units of route input that may wait in the RIB's shared input
/// queue, across every session: a paid envelope takes its rows, at least
/// [`FLEET_BYPASS_ROWS`].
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

/// Width of a route message a session epoch may send without fleet units
/// ([`FLEET_FREE_ENVELOPES`] at a time), and the least a paid nonempty
/// metered route message charges: the width the RIB's overtake lane passes.
/// An epoch can therefore queue at most `FLEET_FREE_ENVELOPES` times this
/// many rows outside the fleet bound, and an unrelated peer's small UPDATE
/// never waits for another session's bulk input to be admitted.
pub const FLEET_BYPASS_ROWS: usize = 16;

/// Free small envelopes one session epoch may have outstanding. Two, not
/// one: a quiet source's next small UPDATE often arrives while its previous
/// one is still queued, and charging it would hold the session (and its
/// socket reads) behind bulk input for fleet units. Each epoch therefore
/// adds at most this many envelopes to the queue beyond the paid ones.
pub const FLEET_FREE_ENVELOPES: usize = 2;

/// Width test shared with the distribution window. For fleet admission, a
/// nonempty message of this size is free while its epoch has fewer than
/// [`FLEET_FREE_ENVELOPES`] free envelopes outstanding.
#[must_use]
pub const fn bypass_sized(rows: usize) -> bool {
    rows <= FLEET_BYPASS_ROWS
}

/// The rows of one chunk of a split batch: a session budget's worth.
///
/// A session admits a decoded message of any size once its own gate is open
/// (an RFC 8654 Extended Message can carry about 16k routes). Unicast input
/// of more rows than this is sent to the RIB as chunks of about this many
/// rows ([`RibUpdate::into_row_chunks`]), each charged its actual rows and
/// each taking them in the fleet's arrival order behind whatever other
/// sessions asked for meanwhile. Every row of one prefix stays in one chunk,
/// so the RIB applies each prefix exactly as in the whole message. A chunk
/// of distinct prefixes therefore needs at most this many rows free, so at
/// least ten others keep moving beside it, and the rows queued stay within
/// [`FLEET_INGEST_ROUTES`].
///
/// The size: at about 1.0M rows/s one chunk is about 1.5 ms of RIB work, and
/// the bound holds ten of them, enough to keep the RIB busy while a waiting
/// session is woken and sends. It is above a full standard UPDATE of /24s
/// (about 1,013 routes), so typical standard input is not split. Splitting
/// counts rows, not bytes: a standard UPDATE of very short prefixes (up to
/// about 4,000 /0 to /8 withdrawals) carries more and is split too. A smaller
/// chunk would split more standard UPDATEs and multiply per-message work; a
/// larger one would let fewer messages share the bound and make each wait
/// for more rows.
///
/// Some input carries more rows than this and is not cut further: route
/// input of the other families (BGP-LS, VPN, labeled unicast, RT-Constrain),
/// a message carrying `FlowSpec` or EVPN rows, and a chunk for one prefix
/// with more rows than this (an Add-Path source sending that many paths).
/// It is charged its actual rows like any other message (and never less
/// than [`FLEET_BYPASS_ROWS`]), capped at the bound
/// ([`FleetIngest::rows_needed`]), so the rows queued stay within the
/// bound for it too. Only a message larger than the whole bound is charged
/// less than it carries; it takes the whole bound, so at most one is in
/// flight across the fleet.
pub const FLEET_BATCH_SHARE_ROUTES: usize = INGEST_BUDGET_ROUTES;

const _: () = assert!(10 * FLEET_BATCH_SHARE_ROUTES <= FLEET_INGEST_ROUTES);

/// A held head's credit wait. It keeps its place in the fleet FIFO across
/// run-loop turns, even when also waiting for a free place in its epoch.
pub type FleetAcquire =
    Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

/// The daemon-wide bound on bulk route input queued for the RIB
/// ([`FLEET_INGEST_ROUTES`]). One is created beside the RIB's input channel
/// and handed to every session; [`FleetIngest::disabled`] admits everything,
/// for embedders and unit tests that do not pace input.
///
/// A paid route-bearing message holds its fleet units from admission to the
/// RIB until the RIB finishes it: its actual rows raised to at least
/// [`FLEET_BYPASS_ROWS`] and capped at the bound. A message with no routes
/// takes none. A message of at most [`FLEET_BYPASS_ROWS`] rows can take one
/// of its epoch's [`FLEET_FREE_ENVELOPES`] places instead, including one
/// returned while it waits for fleet units. Unicast route input larger than
/// [`FLEET_BATCH_SHARE_ROUTES`] is first split into chunks of about that
/// many rows, never splitting a prefix, and each chunk is a message of its
/// own. Waiting sessions are served in arrival order.
///
/// At the production bound, at most 1,024 paid envelopes can coexist, plus
/// [`FLEET_FREE_ENVELOPES`] free envelopes per epoch: 2,424 at 700 epochs.
/// This bounds
/// metered envelopes, not time to delivery. An unsplittable envelope
/// larger than the entire fleet budget consumes all its units but can
/// contain more actual rows.
#[derive(Clone, Debug, Default)]
pub struct FleetIngest {
    rows: Option<Arc<Semaphore>>,
    /// The bound's rows, the most one message charges.
    bound: usize,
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
            bound: rows,
        }
    }

    /// No bound: every message is admitted at once.
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// The most rows one message sent to the RIB may carry: larger route
    /// input is split into chunks of this size before it is charged. `None`
    /// when disabled, so unpaced input keeps its message boundaries.
    #[must_use]
    pub fn chunk_rows(&self) -> Option<usize> {
        self.rows
            .as_ref()
            .map(|_| self.bound.min(FLEET_BATCH_SHARE_ROUTES))
    }

    /// Units not held by any queued or unfinished message, or `None` when
    /// disabled.
    #[must_use]
    pub fn available(&self) -> Option<usize> {
        self.rows.as_ref().map(|rows| rows.available_permits())
    }

    /// Additional fleet units needed before admission. An already granted,
    /// free, empty, routeless or unmetered envelope needs none. Otherwise
    /// charge its actual rows, with a floor of [`FLEET_BYPASS_ROWS`] and a
    /// ceiling of this fleet's bound. Session and distribution counts remain
    /// rows.
    #[must_use]
    pub fn rows_needed(&self, update: &RibUpdate) -> u32 {
        let (Some(_), RibUpdate::SessionRoutes { permit, routes }) = (&self.rows, update) else {
            return 0;
        };
        // An ORF update carries no routes: it spends only its own session's
        // budget and never waits behind other sessions' bulk input.
        if permit.credit.is_some() || permit.routes == 0 || routes.route_rows().is_none() {
            return 0;
        }
        let charged = permit.routes.max(FLEET_BYPASS_ROWS).min(self.bound);
        u32::try_from(charged).unwrap_or(u32::MAX)
    }

    /// Give `update` its `rows` now, or join the fleet's queue for them.
    /// `None` means admitted. Otherwise the returned acquisition already
    /// holds its place behind every session that asked earlier, and takes
    /// rows as they return; the caller keeps it and polls it with its own
    /// waker. A session asking later cannot take rows ahead of it.
    #[must_use]
    pub fn admit_or_queue(&self, update: &mut RibUpdate, rows: u32) -> Option<FleetAcquire> {
        self.rows.as_ref()?;
        let mut acquire = self.acquire_for(update, rows);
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

    /// Wait for the nonzero charge from [`Self::rows_needed`]. Use the
    /// message's epoch, not the session's current one: a reconnect can leave
    /// the previous epoch's tail in delivery.
    pub fn acquire_for(&self, update: &RibUpdate, rows: u32) -> FleetAcquire {
        if let RibUpdate::SessionRoutes { permit, .. } = update
            && bypass_sized(permit.routes)
            && let Some(fleet) = &self.rows
        {
            let free = Arc::clone(&permit.budget.free);
            let paid = Arc::clone(fleet).acquire_many_owned(rows);
            return Box::pin(async move {
                // Unlike select!, poll the semaphores even with no cooperative
                // budget: they register before yielding. Prefer free on a tie;
                // dropping the loser also returns a partial FIFO grant.
                let mut place = std::pin::pin!(free.acquire_owned());
                let mut units = std::pin::pin!(paid);
                std::future::poll_fn(|cx| match place.as_mut().poll(cx) {
                    std::task::Poll::Pending => units.as_mut().poll(cx),
                    ready @ std::task::Poll::Ready(_) => ready,
                })
                .await
            });
        }
        self.acquire(rows)
    }

    /// Wait in arrival order for `rows`.
    pub fn acquire(&self, rows: u32) -> FleetAcquire {
        match &self.rows {
            Some(semaphore) => Box::pin(Arc::clone(semaphore).acquire_many_owned(rows)),
            None => Box::pin(Arc::new(Semaphore::new(0)).acquire_many_owned(0)),
        }
    }

    /// Keep the winning credit until the RIB finishes or discards the message.
    /// A predecessor fence on a non-route message is released immediately.
    pub fn attach(update: &mut RibUpdate, held: OwnedSemaphorePermit) {
        if let RibUpdate::SessionRoutes { permit, .. } = update {
            permit.credit = Some(held);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::WireRoutesReceived;
    use rustbgpd_wire::{Ipv4Prefix, Prefix};
    use std::net::Ipv4Addr;

    fn prefix(index: usize) -> Prefix {
        let index = u32::try_from(index).unwrap();
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(index << 8), 24))
    }

    /// `withdrawn` withdrawals of prefixes `0..`, then `announced`
    /// announcements of the prefixes after them.
    fn unicast(withdrawn: usize, announced: usize) -> RibUpdate {
        RibUpdate::RoutesReceived {
            peer: crate::PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 1).into()),
            session_id: 7,
            announced: (withdrawn..withdrawn + announced)
                .map(|index| crate::test_support::make_route_with_path_id(prefix(index), 0))
                .collect(),
            withdrawn: (0..withdrawn).map(|index| (prefix(index), 0)).collect(),
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        }
    }

    /// Each chunk's withdrawn then announced prefixes, as one list.
    fn rows(update: &RibUpdate) -> Vec<Prefix> {
        let (withdrawn, announced) = match update {
            RibUpdate::RoutesReceived {
                withdrawn,
                announced,
                ..
            } => (withdrawn, announced),
            RibUpdate::WireRoutesReceived(batch) => (&batch.withdrawn, &batch.announced),
            _ => panic!("not unicast route input"),
        };
        withdrawn
            .iter()
            .map(|(prefix, _)| *prefix)
            .chain(announced.iter().map(|route| route.prefix))
            .collect()
    }

    /// An oversized batch of distinct prefixes is cut into chunks of at most
    /// the chunk size, in the RIB's order (withdrawals first, then
    /// announcements, one chunk carrying the boundary), and the chunks
    /// together carry exactly the batch's rows.
    #[test]
    fn an_oversized_batch_splits_into_ordered_chunks() {
        let chunks = unicast(2_500, 4_000).into_row_chunks(FLEET_BATCH_SHARE_ROUTES);
        let sizes: Vec<_> = chunks.iter().map(|chunk| rows(chunk).len()).collect();
        assert_eq!(sizes, vec![1_536, 1_536, 1_536, 1_536, 356]);
        let all: Vec<_> = chunks.iter().flat_map(rows).collect();
        assert_eq!(all, (0..6_500).map(prefix).collect::<Vec<_>>(), "in order");
        let RibUpdate::RoutesReceived {
            withdrawn,
            announced,
            session_id,
            ..
        } = &chunks[1]
        else {
            panic!("a unicast chunk");
        };
        assert_eq!(
            (withdrawn.len(), announced.len(), *session_id),
            (2_500 - 1_536, 2 * 1_536 - 2_500, 7),
            "the boundary chunk ends the withdrawals and starts the announcements"
        );
        // Boundary: a batch of exactly the chunk size stays whole.
        assert_eq!(
            unicast(0, FLEET_BATCH_SHARE_ROUTES)
                .into_row_chunks(FLEET_BATCH_SHARE_ROUTES)
                .len(),
            1
        );
        assert_eq!(
            unicast(0, FLEET_BATCH_SHARE_ROUTES + 1)
                .into_row_chunks(FLEET_BATCH_SHARE_ROUTES)
                .len(),
            2
        );
    }

    /// An original-wire batch keeps its original withdrawals counted on the
    /// chunks that carry them, in total exactly the batch's count.
    #[test]
    fn original_wire_withdrawals_follow_their_rows() {
        let batch = RibUpdate::WireRoutesReceived(WireRoutesReceived::new(unicast(5, 4), 3));
        let originals: Vec<_> = batch
            .into_row_chunks(2)
            .iter()
            .map(|chunk| match chunk {
                RibUpdate::WireRoutesReceived(chunk) => {
                    (chunk.withdrawn.len(), chunk.original_unicast_withdrawals)
                }
                _ => panic!("chunks keep the original-wire variant"),
            })
            .collect();
        assert_eq!(originals, vec![(2, 2), (2, 1), (1, 0), (0, 0), (0, 0)]);
    }

    /// The prefixes of each chunk, once each.
    fn chunk_prefixes(chunks: &[RibUpdate]) -> Vec<std::collections::BTreeSet<Prefix>> {
        chunks
            .iter()
            .map(|chunk| rows(chunk).into_iter().collect())
            .collect()
    }

    /// Every row of a prefix stays in one chunk: a withdrawal and an
    /// announcement of the same path, of different path IDs (an Add-Path
    /// replacement), and several announced paths. A prefix with more rows
    /// than a chunk overflows its chunk rather than being split.
    #[test]
    fn every_row_of_a_prefix_stays_in_one_chunk() {
        for (case, withdrawn_path_id) in [("same path", 0), ("different path ID", 1)] {
            let mut update = unicast(10, 10);
            let RibUpdate::RoutesReceived {
                withdrawn,
                announced,
                ..
            } = &mut update
            else {
                unreachable!()
            };
            let contested = announced[9].prefix;
            withdrawn.push((contested, withdrawn_path_id));
            let chunks = update.into_row_chunks(4);
            let sets = chunk_prefixes(&chunks);
            let holding: Vec<_> = chunks
                .iter()
                .filter(|chunk| rows(chunk).contains(&contested))
                .collect();
            assert_eq!(holding.len(), 1, "{case}: one chunk holds the prefix");
            assert_eq!(
                rows(holding[0])
                    .iter()
                    .filter(|prefix| **prefix == contested)
                    .count(),
                2,
                "{case}: both its rows"
            );
            for (index, set) in sets.iter().enumerate() {
                for other in &sets[index + 1..] {
                    assert!(set.is_disjoint(other), "{case}: {sets:?}");
                }
            }
            assert!(
                chunks.iter().all(|chunk| rows(chunk).len() <= 4),
                "{case}: the pair fits a chunk"
            );
            assert_eq!(
                chunks.iter().map(|chunk| rows(chunk).len()).sum::<usize>(),
                21
            );
        }

        // Add-Path: three paths of one prefix, with chunks of two rows.
        let mut update = unicast(0, 4);
        if let RibUpdate::RoutesReceived { announced, .. } = &mut update {
            let shared = announced[1].prefix;
            for path_id in [1, 2] {
                announced.insert(
                    2,
                    crate::test_support::make_route_with_path_id(shared, path_id),
                );
            }
        }
        let sizes: Vec<_> = update
            .into_row_chunks(2)
            .iter()
            .map(|chunk| rows(chunk).len())
            .collect();
        assert_eq!(sizes, vec![1, 3, 2], "the three paths overflow one chunk");
    }

    /// Adds rows of another kind to a unicast message.
    type AddRows = fn(&mut RibUpdate, &crate::route::FlowSpecRoute, &rustbgpd_wire::EvpnRoute);

    /// Kept whole: route input of another family, and unicast input carrying
    /// `FlowSpec` or EVPN rows of either direction.
    #[test]
    fn input_that_is_not_split_stays_whole() {
        let flowspec = crate::test_support::make_flowspec_route(Ipv4Addr::new(10, 0, 0, 1));
        let evpn = rustbgpd_wire::EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
            rd: rustbgpd_wire::RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
            ethernet_tag: rustbgpd_wire::EthernetTagId(100),
            originator_ip: Ipv4Addr::new(10, 0, 0, 1).into(),
        });
        let cases: [(&str, AddRows); 3] = [
            ("FlowSpec announced", |update, flowspec, _| {
                if let RibUpdate::RoutesReceived {
                    flowspec_announced, ..
                } = update
                {
                    flowspec_announced.push(flowspec.clone());
                }
            }),
            ("FlowSpec withdrawn", |update, flowspec, _| {
                if let RibUpdate::RoutesReceived {
                    flowspec_withdrawn, ..
                } = update
                {
                    flowspec_withdrawn.push(flowspec.selection_key());
                }
            }),
            ("EVPN withdrawn", |update, _, evpn| {
                if let RibUpdate::RoutesReceived { evpn_withdrawn, .. } = update {
                    evpn_withdrawn.push(evpn.key());
                }
            }),
        ];
        for (case, add) in cases {
            let mut update = unicast(10, 10);
            add(&mut update, &flowspec, &evpn);
            assert_eq!(update.into_row_chunks(4).len(), 1, "{case}");
        }

        let vpn = RibUpdate::VpnRoutesReceived {
            peer: crate::PeerId::from_addr(Ipv4Addr::new(10, 0, 0, 1).into()),
            session_id: 7,
            announced: vec![],
            withdrawn: vec![],
        };
        assert_eq!(vpn.into_row_chunks(4).len(), 1, "another family");
    }

    /// The session's validation snapshot travels with every chunk, so the RIB
    /// keeps the verdicts stored on each chunk's announcements.
    #[test]
    fn every_chunk_carries_the_validation_snapshot() {
        let snapshot = rustbgpd_rpki::ValidationSnapshot {
            vrp_table: Some(Arc::new(rustbgpd_rpki::VrpTable::new(vec![]))),
            aspa_table: None,
        };
        let mut update = unicast(0, 10);
        if let RibUpdate::RoutesReceived { validated_with, .. } = &mut update {
            *validated_with = Some(crate::update::ValidationProvenance::from(&snapshot));
        }
        let chunks = update.into_row_chunks(4);
        assert_eq!(chunks.len(), 3);
        for chunk in &chunks {
            let RibUpdate::RoutesReceived { validated_with, .. } = chunk else {
                panic!("a unicast chunk");
            };
            let table = validated_with
                .as_ref()
                .and_then(|carried| carried.vrp_table.as_ref())
                .and_then(std::sync::Weak::upgrade)
                .expect("the snapshot is carried");
            assert!(Arc::ptr_eq(&table, snapshot.vrp_table.as_ref().unwrap()));
        }
    }

    #[test]
    fn a_disabled_fleet_splits_nothing() {
        assert_eq!(FleetIngest::disabled().chunk_rows(), None);
        assert_eq!(
            FleetIngest::new().chunk_rows(),
            Some(FLEET_BATCH_SHARE_ROUTES)
        );
        assert_eq!(FleetIngest::with_rows(100).chunk_rows(), Some(100));
    }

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

    /// The minimum charge in fleet units.
    fn minimum() -> u32 {
        u32::try_from(FLEET_BYPASS_ROWS).unwrap()
    }

    /// Small messages are free while fewer than two of the epoch's free
    /// envelopes are outstanding, whatever else it has unfinished; a free
    /// slot reopens only when a free envelope returns, not a paid one.
    #[test]
    fn a_small_message_is_free_while_fewer_than_two_free_are_outstanding() {
        let fleet = FleetIngest::new();
        let budget = IngestBudget::new();
        let first = unicast(0, 1).metered(&budget);
        assert_eq!(fleet.rows_needed(&first), 0, "nothing outstanding");
        let second = unicast(1, 1).metered(&budget);
        assert_eq!(fleet.rows_needed(&second), 0, "one free outstanding");
        let third = unicast(2, 1).metered(&budget);
        assert_eq!(fleet.rows_needed(&third), minimum(), "two free outstanding");
        assert_eq!(budget.free_outstanding(), FLEET_FREE_ENVELOPES);
        drop(third);
        let fourth = unicast(3, 1).metered(&budget);
        assert_eq!(
            fleet.rows_needed(&fourth),
            minimum(),
            "a paid return does not free a slot"
        );
        drop(first);
        let fifth = unicast(4, 1).metered(&budget);
        assert_eq!(fleet.rows_needed(&fifth), 0, "a free return does");
        drop((second, fourth, fifth));
        assert_eq!((budget.free_outstanding(), budget.unfinished()), (0, 0));
    }

    /// A large message is always charged, and does not take a free slot: a
    /// small message behind it is still free.
    #[test]
    fn a_large_message_is_paid_and_leaves_the_free_slots() {
        let fleet = FleetIngest::new();
        let budget = IngestBudget::new();
        let large_rows = FLEET_BYPASS_ROWS + 1;
        let large = unicast(0, large_rows).metered(&budget);
        assert_eq!(
            fleet.rows_needed(&large),
            u32::try_from(large_rows).unwrap()
        );
        assert_eq!(budget.free_outstanding(), 0);
        let small = unicast(0, 1).metered(&budget);
        assert_eq!(fleet.rows_needed(&small), 0, "no free envelope outstanding");
        drop((large, small));
        assert_eq!(budget.free_outstanding(), 0);
    }

    #[tokio::test]
    async fn exhausted_budget_preserves_paid_fifo_order_for_a_small_head() {
        let fleet = FleetIngest::with_rows(FLEET_BYPASS_ROWS);
        let paid = fleet.acquire(minimum()).await.unwrap();
        let budget = IngestBudget::new();
        let _occupied = [budget.charge(1), budget.charge(1)];
        let mut head = unicast(0, 1).metered(&budget);

        // Exhaust the current turn, without assuming Tokio's budget size.
        for _ in 0..1024 {
            if !tokio::task::coop::has_budget_remaining() {
                break;
            }
            tokio::task::consume_budget().await;
        }
        assert!(!tokio::task::coop::has_budget_remaining());
        let mut first = fleet.admit_or_queue(&mut head, minimum()).unwrap();

        // A bulk sender gets a fresh turn before the small head is repolled.
        tokio::task::yield_now().await;
        let mut bulk = unicast(0, FLEET_BYPASS_ROWS + 1).metered(&IngestBudget::new());
        let mut later = fleet.admit_or_queue(&mut bulk, minimum()).unwrap();
        drop(paid);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let std::task::Poll::Ready(Ok(grant)) = first.as_mut().poll(&mut cx) else {
            panic!("later bulk sender overtook the small head");
        };
        drop(grant);
        assert!(matches!(
            later.as_mut().poll(&mut cx),
            std::task::Poll::Ready(Ok(_))
        ));
    }

    #[tokio::test]
    async fn dropping_a_waiter_returns_both_unclaimed_grants() {
        let fleet = FleetIngest::with_rows(FLEET_BYPASS_ROWS);
        let budget = IngestBudget::new();
        let first = budget.charge(1);
        let second = budget.charge(1);
        let paid = fleet.acquire(minimum()).await.unwrap();
        let mut head = unicast(0, 1).metered(&budget);
        let wait = fleet.admit_or_queue(&mut head, minimum()).unwrap();
        drop((paid, first));
        drop((wait, head, second));
        assert_eq!(fleet.available(), Some(FLEET_BYPASS_ROWS));
        assert_eq!((budget.free_outstanding(), budget.unfinished()), (0, 0));
    }

    /// A replacement session's budget is a new epoch with its own free
    /// slots. The old epoch's permits return their slots to the old
    /// epoch only, even when they drop after the
    /// replacement: neither count leaks or goes below zero.
    #[test]
    fn old_free_envelopes_return_to_their_own_epoch_after_replacement() {
        let fleet = FleetIngest::new();
        let old = IngestBudget::new();
        let old_free = [unicast(0, 1).metered(&old), unicast(1, 1).metered(&old)];
        let old_charged = unicast(2, 1).metered(&old);
        assert_eq!(fleet.rows_needed(&old_charged), minimum());
        assert_eq!(old.free_outstanding(), FLEET_FREE_ENVELOPES);

        let replacement = IngestBudget::new();
        let new_free = [
            unicast(0, 1).metered(&replacement),
            unicast(1, 1).metered(&replacement),
        ];
        assert!(new_free.iter().all(|update| fleet.rows_needed(update) == 0));
        drop(old_free);
        assert_eq!(old.free_outstanding(), 0, "returned to the old epoch");
        assert_eq!(
            replacement.free_outstanding(),
            FLEET_FREE_ENVELOPES,
            "the old returns free no slot in the new epoch"
        );
        let new_charged = unicast(2, 1).metered(&replacement);
        assert_eq!(fleet.rows_needed(&new_charged), minimum());
        drop((old_charged, new_free, new_charged));
        assert_eq!((old.free_outstanding(), old.unfinished()), (0, 0));
        assert_eq!(
            (replacement.free_outstanding(), replacement.unfinished()),
            (0, 0)
        );
    }

    /// Empty and unmetered messages take no fleet units and no free slot.
    #[test]
    fn empty_and_unmetered_messages_take_no_rows() {
        let fleet = FleetIngest::new();
        let budget = IngestBudget::new();
        let empty = unicast(0, 0).metered(&budget);
        assert_eq!(fleet.rows_needed(&empty), 0, "no rows to charge");
        let unmetered = unicast(0, 1);
        assert_eq!(fleet.rows_needed(&unmetered), 0, "not metered");
        assert_eq!(budget.free_outstanding(), 0, "neither takes a free slot");
        let small = [
            unicast(0, 1).metered(&budget),
            unicast(1, 1).metered(&budget),
        ];
        assert!(small.iter().all(|update| fleet.rows_needed(update) == 0));
    }

    /// The minimum charge and the cap both follow the fleet's own bound, so
    /// a test-sized bound admits one charged message at a time.
    #[test]
    fn the_charge_is_raised_to_the_minimum_and_capped_at_the_bound() {
        let fleet = FleetIngest::with_rows(4);
        let budget = IngestBudget::new();
        let free = [
            unicast(0, 1).metered(&budget),
            unicast(1, 1).metered(&budget),
        ];
        assert!(free.iter().all(|update| fleet.rows_needed(update) == 0));
        let small = unicast(2, 1).metered(&budget);
        assert_eq!(fleet.rows_needed(&small), 4, "min(bound, max(1, 16))");
        let large = unicast(0, 10).metered(&budget);
        assert_eq!(fleet.rows_needed(&large), 4, "min(bound, max(10, 16))");
    }

    /// A message that already holds its rows needs none more, whatever its
    /// class.
    #[test]
    fn a_granted_message_needs_no_more_rows() {
        let fleet = FleetIngest::with_rows(64);
        let budget = IngestBudget::new();
        let free = [
            unicast(0, 1).metered(&budget),
            unicast(1, 1).metered(&budget),
        ];
        assert!(free.iter().all(|update| fleet.rows_needed(update) == 0));
        let mut charged = unicast(2, 1).metered(&budget);
        let rows = fleet.rows_needed(&charged);
        assert_eq!(rows, minimum());
        assert!(fleet.admit_or_queue(&mut charged, rows).is_none());
        assert_eq!(fleet.rows_needed(&charged), 0, "it holds its rows");
    }
}
