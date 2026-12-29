//! Per-peer outbound TCP writer task.
//!
//! Owns the [`OwnedWriteHalf`] of a peer's TCP stream plus two inbound
//! channels (bounded "bulk" + unbounded "priority") and runs a biased
//! `tokio::select!` so priority traffic preempts bulk. The session task
//! encodes BGP messages and enqueues their bytes; this task is a dumb
//! pipe that does `write_all + flush` — coalescing queued bulk frames
//! into one write per drain (see [`coalesce_bulk`]) — with one
//! exception: it owns the periodic KEEPALIVE cadence (ADR-0078).
//!
//! Splitting the writer out of the session task is the architectural
//! fix tracked by ADR-0051. With the write half in its own task, TCP
//! receive-buffer back-pressure can no longer park the session's
//! `tokio::select!` and starve its `commands.recv()` / `read_tcp` /
//! timer arms — which is the root cause of the `GetHealth` wedge that
//! the 0735dd9 timeouts could only contain.
//!
//! KEEPALIVE cadence lives here, not in the session task, for the same
//! reason in the opposite direction (ADR-0078): with inbound RIB
//! delivery now blocking, a session task parked on a full RIB channel
//! must keep feeding the peer's hold timer. The session drives the
//! cadence over a watch channel (`Some(interval)` on negotiation,
//! `None`/sender-drop to stop); the writer emits the constant 19-byte
//! KEEPALIVE frame on each deadline. This is FRR's dedicated
//! keepalive-thread invariant in our two-task shape.
//!
//! Local Out-of-Resources policy lives in the session task, not here.
//! Queue saturation and exact-export invariant failures emit a `Cease/8`
//! (Out of Resources, RFC 4486 §4 subcode 8) through `priority_tx`, signal
//! `teardown_tx`, and drop the senders. The teardown signal makes this task **discard
//! the queued bulk backlog instead of draining it** — the Cease must be
//! the final frame the peer sees, and flushing a queued backlog would
//! delay the close indefinitely — flush the already-enqueued priority
//! frames best-effort within [`TEARDOWN_LINGER`], and exit with
//! [`WriterExit::TornDown`] so the session's writer-exit arm drives
//! `TcpConnectionFails` + FSM/RIB cleanup exactly like a real TCP
//! failure. Wiring lives in
//! `PeerSession::trigger_outbound_out_of_resources_teardown`; this module
//! owns the discard/flush/close mechanics.
//!
//! Every other NOTIFICATION ends an ordinary close, and it is the last
//! frame too (RFC 4271 §4.5): the writer flushes the bulk frames queued
//! before it within a bounded budget, discards the rest, writes the
//! NOTIFICATION, and writes nothing after it (see
//! `WriterTask::close_with_notification`). The bulk drain and final write
//! have separate deadlines measured from the same close. A write still
//! pending at the later deadline may be partial; nothing follows it.
//! Priority preemption applies to KEEPALIVE, OPEN and ROUTE-REFRESH only.
//!
//! # Bulk write coalescing (LAN-332)
//!
//! Per-message `write_all + flush` made writer+syscalls the largest
//! CPU bucket at 1000-peer scale (31.8% of RR CPU under churn,
//! `docs/perf/scale-receipt-2026-07.md`). Each drain of the bulk
//! channel therefore coalesces up to [`MAX_BATCH_FRAMES`] /
//! [`MAX_BATCH_BYTES`] of already-queued WHOLE frames into one
//! contiguous buffer and issues a single `write_all + flush` — the
//! same shape as FRR's packed subgroup streams. Only bulk frames
//! coalesce: priority frames (OPEN, KEEPALIVE, NOTIFICATION, Cease)
//! always write alone, so the hard-teardown guarantee that the
//! `Cease/8` is the final frame on the wire cannot be violated by a
//! batch that pulled the Cease and then appended bulk behind it, and
//! biased priority preemption keeps single-frame granularity on the
//! priority side (bulk backlog can delay a priority frame by at most
//! one in-flight batch instead of one in-flight frame).
//!
//! # Send hold timer (RFC 9687)
//!
//! The writer also owns `SendHoldTime` enforcement: each
//! `write_all + flush` (one frame or one coalesced batch) is wrapped
//! in a timeout of the configured
//! `SendHoldTime`, and hitting it ends the task with
//! [`WriterExit::SendHoldExpired`] — the session tears down through the
//! TCP-failure path *without* sending a NOTIFICATION (§4.3 makes the
//! NOTIFICATION optional and only "if … doing so will not delay" the
//! teardown; our socket is by definition not draining, and a
//! `write_all` cancelled mid-frame may have left a partial PDU on the
//! wire, so injecting one could corrupt framing).
//!
//! Deviation from the letter of §4.3: the RFC models a free-running
//! timer restarted on every sent message; we run a per-write deadline
//! that only ticks while a write is pending. The trigger condition is
//! equivalent — a peer that stops draining wedges the pending write,
//! which then times out — but our variant cannot fire on an idle
//! session, so we do not need the RFC's "stop the timer when the
//! negotiated `HoldTime` is zero" rule and keep protection active even
//! with keepalives disabled. Like every implementation of this
//! mechanism (FRR measures `SendQ` progress the same way), detection
//! starts only once the kernel send buffer stops accepting bytes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_telemetry::metrics::OutboundWriterBytesGauges;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{Instrument, debug, warn};

pub(super) use crate::handle::RefreshReceipt;

/// Why the writer task ended, beyond a clean both-senders-dropped exit.
#[derive(Debug)]
pub(super) enum WriterExit {
    /// TCP write or flush failed.
    Io(std::io::Error),
    /// RFC 9687 send hold timer expired: a single `write_all + flush`
    /// (one frame or one coalesced batch, ≤ [`MAX_BATCH_BYTES`] plus
    /// one frame) could not complete within the configured
    /// `SendHoldTime` because the peer stopped draining its socket.
    SendHoldExpired {
        /// The configured `SendHoldTime` that elapsed.
        limit: Duration,
    },
    /// Ordinary close abandoned a pending write rather than appending data
    /// after a possibly partial frame.
    CloseWriteExpired,
    /// Session-requested hard close after a local `Cease/8`:
    /// the queued bulk backlog was discarded — never drained — the
    /// Cease was flushed best-effort within [`TEARDOWN_LINGER`], and
    /// the socket closed. The session's writer-exit arm maps this to
    /// `TcpConnectionFails` so FSM/RIB cleanup runs from the run loop.
    TornDown,
}

/// Best-effort bound on teardown writes: how long the writer will wait
/// for an in-flight frame to reach a frame boundary and for the Cease
/// NOTIFICATION to reach the wire before hard-closing anyway. A
/// blocked TCP window may never accept the Cease; the close must not
/// wait on it.
const TEARDOWN_LINGER: Duration = Duration::from_secs(2);

/// Maximum frames coalesced into one bulk write. 64 standard
/// maximum-size PDUs (4096 B, RFC 4271) is exactly
/// [`MAX_BATCH_BYTES`], so the two caps agree at the worst-case
/// standard frame size; typical UPDATEs are far smaller and hit the
/// frame cap first, still cutting write syscalls by up to 64×.
const MAX_BATCH_FRAMES: usize = 64;

/// Byte threshold that stops batch growth. WHOLE FRAMES ONLY: the cap
/// is checked before pulling the next frame, so a batch may overshoot
/// by at most one frame (≤ 64 KiB under RFC 8654 extended messages).
/// 256 KiB keeps a single coalesced write small enough that the
/// send-hold deadline and the teardown linger bound roughly the same
/// wire time as before, while amortizing the syscall + flush cost.
const MAX_BATCH_BYTES: usize = 256 * 1024;

/// Encoded bulk bytes one session may have handed its writer and not yet
/// seen written: admitted minus completed, the watermarks the session and
/// the writer already keep. At or above it the session takes no further
/// outbound work (no slice, shared chunk, marker or RIB envelope); its
/// pending envelope keeps its cursor and resumes when completed writes leave
/// room for its next complete frame. Waiting is not a failure: a
/// peer that keeps completing writes is never torn down for it. One that
/// stops reading altogether is ended by the RFC 9687 send hold timer in the
/// writer or, with send hold disabled, by the admission deadline, which
/// every completed write re-arms.
///
/// Derivation. The kernel socket buffer, not this queue, covers the path's
/// bandwidth-delay product: `write_all` returns once bytes are in the socket
/// buffer. All this queue must do for a healthy peer is have the next full
/// coalesced write ready when the current one completes, so the writer
/// never issues a short write while the session is still being scheduled
/// to refill it. That is one batch in flight plus one batch ready, each at
/// most [`MAX_BATCH_BYTES`] plus the one frame a batch may overshoot by (an
/// RFC 8654 extended message): 2 × (256 KiB + 65,535 B) = 655,358 B. A
/// larger budget adds memory per paused peer and no throughput.
///
/// Every ordinary frame requires room for the negotiated maximum message
/// length before it is built and admitted. A paused group retains source
/// indices and resumes its first unsent row. Shared chunks require room for
/// their actual length. Neither admission path crosses this byte budget.
///
/// Separate allowance, not counted against the budget:
/// - coalescing: the writer copies a batch into one buffer whose growth can
///   leave up to one more batch of unused capacity while it is in flight;
/// - allocation: the writer channel's fixed slot storage
///   (`OUTBOUND_BUFFER` slots) and the allocator's rounding of each frame.
///
/// Before this budget only the writer's frame count bounded the backlog:
/// 4,096 frames, about 7 MiB a peer at 1.8 KB a frame.
pub(super) const WRITER_BYTE_BUDGET: u64 =
    2 * (MAX_BATCH_BYTES as u64 + rustbgpd_wire::constants::EXTENDED_MAX_MESSAGE_LEN as u64);

/// The bytes admitted to one writer, shared by the session that admits them
/// and the writer that completes them, so either can publish the backlog:
/// the session as it grows, the writer as it drains.
///
/// Each publication moves both gauges by the same delta, taken from the
/// compare-and-swap that recorded it, so the per-peer and all-session
/// gauges agree however the session's and the writer's publications
/// interleave. Retirement is final: once the writer is gone, a late
/// publication (the session sampling before it sees the exit) records
/// nothing, so an aborted session cannot leave the total inflated.
#[derive(Debug)]
pub(super) struct WriterBytes {
    admitted: AtomicU64,
    completed: AtomicU64,
    published: AtomicU64,
    gauges: OutboundWriterBytesGauges,
    depth: std::sync::Mutex<Option<prometheus::IntGauge>>,
}

/// `WriterBytes::published` once retired; no backlog reaches it.
const RETIRED: u64 = u64::MAX;

#[cfg(test)]
thread_local! {
    /// Runs once inside the next publication, after it reads the published
    /// value and before it records its own, so a test can interleave a
    /// second publication there.
    static BEFORE_RECORD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// Runs once inside the next publication, after it records its value
    /// and before it moves the gauges.
    static BEFORE_GAUGES: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// When a writer on this thread last began a write, on the tokio clock:
    /// the instant its RFC 9687 send hold runs from.
    pub(super) static LAST_WRITE_START: std::cell::Cell<Option<tokio::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

/// Single-shot handshake for a receipt-bearing write on a test's runtime thread.
#[cfg(test)]
pub(super) mod refresh_write_gate {
    use std::cell::RefCell;
    use tokio::sync::oneshot;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(in crate::session) enum Point {
        Before,
        After,
    }
    struct Gate {
        at: Point,
        reached: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    }
    thread_local! { static NEXT: RefCell<Option<Gate>> = const { RefCell::new(None) }; }

    pub(in crate::session) fn arm(at: Point) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (reached, paused) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        let gate = Gate {
            at,
            reached,
            release,
        };
        assert!(NEXT.with(|slot| slot.replace(Some(gate))).is_none());
        (paused, resume)
    }

    pub(super) async fn wait(at: Point) {
        if let Some(gate) = NEXT.with(|slot| slot.borrow_mut().take_if(|gate| gate.at == at)) {
            let _ = gate.reached.send(());
            let _ = gate.release.await;
        }
    }
}

/// A point inside a publication where a test can run one interleaved step.
#[cfg(test)]
type InterleavePoint = std::thread::LocalKey<std::cell::RefCell<Option<Box<dyn FnOnce()>>>>;

#[cfg(test)]
fn interleave(point: &'static InterleavePoint) {
    if let Some(hook) = point.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

impl WriterBytes {
    /// Accounting for one writer, publishing to `gauges`.
    pub(super) fn new(gauges: OutboundWriterBytesGauges) -> Self {
        Self {
            admitted: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            published: AtomicU64::new(0),
            gauges,
            depth: std::sync::Mutex::default(),
        }
    }

    /// Record the session's admission watermark.
    pub(super) fn admitted(&self, admitted: u64) {
        self.admitted.store(admitted, Ordering::Release);
    }

    /// Record the writer's completion watermark.
    pub(super) fn completed(&self, completed: u64) {
        self.completed.store(completed, Ordering::Release);
    }

    /// Publish the backlog. Both watermarks are read again on every retry,
    /// so a publication that loses a race records the newest admission and
    /// completion, not its own stale reading of either.
    pub(super) fn publish(&self) {
        let mut previous = self.published.load(Ordering::Acquire);
        let held = loop {
            let completed = self.completed.load(Ordering::Acquire);
            let held = self
                .admitted
                .load(Ordering::Acquire)
                .saturating_sub(completed);
            if previous == RETIRED || previous == held {
                return;
            }
            #[cfg(test)]
            interleave(&BEFORE_RECORD);
            match self.published.compare_exchange_weak(
                previous,
                held,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break held,
                Err(current) => previous = current,
            }
        };
        #[cfg(test)]
        interleave(&BEFORE_GAUGES);
        self.move_gauges(held, previous);
    }

    // Bind on the first enqueue sample. A losing handshake never has a
    // gauge. Serialize sampling and detachment so retirement is final even
    // if both ends are running on different executor threads.
    pub(super) fn sample_depth(&self, tx: &mpsc::Sender<Bytes>, gauge: &prometheus::IntGauge) {
        let mut depth = self
            .depth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.published.load(Ordering::Acquire) != RETIRED {
            depth
                .get_or_insert_with(|| gauge.clone())
                .set(i64::try_from(tx.max_capacity() - tx.capacity()).unwrap_or(i64::MAX));
        }
    }

    fn drained(&self, rx: &mpsc::Receiver<Bytes>) {
        let depth = self
            .depth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(gauge) = &*depth {
            gauge.set(i64::try_from(rx.len()).unwrap_or(i64::MAX));
        }
    }

    /// The writer is gone, and its queue with it.
    pub(super) fn retire(&self) {
        // Both ends must cross the depth guard before returning: a reconnect
        // can reuse this actor's gauge as soon as its retirement returns.
        let previous = {
            let mut depth = self
                .depth
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(gauge) = depth.take() {
                gauge.set(0);
            }
            self.published.swap(RETIRED, Ordering::AcqRel)
        };
        if previous != RETIRED {
            self.move_gauges(0, previous);
        }
    }

    fn move_gauges(&self, held: u64, previous: u64) {
        if held != previous {
            let gauge = |bytes: u64| i64::try_from(bytes).unwrap_or(i64::MAX);
            self.gauges.add(gauge(held) - gauge(previous));
        }
    }
}

/// Stop taking bulk frames 250 ms after close begins. The session's
/// pre-close drain and the writer's drain share this cutoff.
pub(super) const CLOSE_FLUSH_BUDGET: Duration = Duration::from_millis(250);

/// Give the in-flight write and final NOTIFICATION until 450 ms from the
/// same close, below the manager's 500 ms shutdown abort. A writable
/// NOTIFICATION still follows the last whole frame after the bulk cutoff.
pub(super) const CLOSE_WRITE_LIMIT: Duration = Duration::from_millis(450);

/// Whether a queued frame is a BGP NOTIFICATION (type 3).
fn is_notification(frame: &[u8]) -> bool {
    frame.get(18) == Some(&3)
}

/// The raw (AFI, SAFI) of a normal ROUTE-REFRESH request (type 5, RFC 7313
/// subtype 0) after the 19-octet header, or `None` for any other frame.
fn route_refresh_request_family(frame: &[u8]) -> Option<(u16, u8)> {
    match frame {
        [_header @ .., 5, afi_hi, afi_lo, 0, safi] if frame.len() == 23 => {
            Some((u16::from_be_bytes([*afi_hi, *afi_lo]), *safi))
        }
        _ => None,
    }
}

// The session creates one [`RefreshReceipt`] per family per changed install
// and attaches it to the queued request; the writer publishes its window
// start only in the poll that completes that exact request's write. An
// unstamped receipt means the request never reached the wire, so the
// install's replay debt is not proven by elapsed time.
type QueuedRefreshes = std::collections::HashMap<(u16, u8), Option<RefreshReceipt>>;

/// The writer removes a family on dequeue. Until then a new install can
/// attach its receipt to the queued request instead of sending a duplicate.
#[derive(Clone, Default)]
pub(super) struct RefreshPending(Arc<std::sync::Mutex<QueuedRefreshes>>);

impl RefreshPending {
    fn queued(&self) -> std::sync::MutexGuard<'_, QueuedRefreshes> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Reserve the family's queue slot for a request that carries `receipt`
    /// when it is sent; false when a request is already queued. A coalesced
    /// request updates the slot to the newest receipt but never clears one:
    /// an ordinary request cannot erase a changed install's proof.
    pub(super) fn claim(&self, family: (u16, u8), receipt: Option<RefreshReceipt>) -> bool {
        let mut queued = self.queued();
        if let Some(slot) = queued.get_mut(&family) {
            if receipt.is_some() {
                *slot = receipt;
            }
            return false;
        }
        queued.insert(family, receipt);
        true
    }

    /// Give a reserved slot back after its frame could not be queued.
    pub(super) fn release(&self, family: (u16, u8)) {
        self.queued().remove(&family);
    }

    /// The writer took `frame` off the priority channel. Release the family's
    /// slot and hand back the receipt of the request now in flight; the caller
    /// stamps it only after the write and flush complete. A newer install
    /// claims a fresh slot, so this request's completion cannot prove it.
    fn taken(&self, frame: &[u8]) -> Option<RefreshReceipt> {
        let family = route_refresh_request_family(frame)?;
        self.queued().remove(&family).flatten()
    }
}

/// Coalesce already-queued bulk frames behind `first` into one
/// contiguous buffer, up to [`MAX_BATCH_FRAMES`] / [`MAX_BATCH_BYTES`].
/// Non-blocking: only frames already sitting in the channel join the
/// batch. Returns `first` untouched (zero copy) when the queue is
/// empty — the idle/trickle path is unchanged. Frames keep their
/// queue order; frames are never split.
fn coalesce_bulk(first: Bytes, bulk_rx: &mut mpsc::Receiver<Bytes>) -> Bytes {
    let Ok(second) = bulk_rx.try_recv() else {
        return first;
    };
    let mut batch = BytesMut::with_capacity(first.len() + second.len());
    batch.extend_from_slice(&first);
    batch.extend_from_slice(&second);
    let mut frames = 2;
    while frames < MAX_BATCH_FRAMES && batch.len() < MAX_BATCH_BYTES {
        // `Empty` and `Disconnected` both just end the batch; the run
        // loop's `bulk_rx.recv()` arm observes closure and flips
        // `bulk_open` on its own.
        let Ok(next) = bulk_rx.try_recv() else { break };
        batch.extend_from_slice(&next);
        frames += 1;
    }
    batch.freeze()
}

/// Channel handles + a [`JoinHandle`] held by the session task.
///
/// Drop `bulk_tx` and `priority_tx` to signal the writer to exit
/// cleanly — its message `recv` calls return `None`, the task returns
/// `Ok(())`, and `join` resolves. Dropping `keepalive_tx` only stops the
/// cadence; it is not part of the exit condition. A TCP write/flush
/// failure or a send-hold expiry (RFC 9687) ends the task with
/// `Err(WriterExit)` instead.
pub(super) struct WriterHandle {
    /// Bounded channel — `UPDATE`s, `RouteRefresh` `BoRR`/`EoRR`, `EoR` markers.
    /// `try_send` returning `Full` is the saturation signal that
    /// triggers session teardown.
    pub(super) bulk_tx: mpsc::Sender<Bytes>,
    /// Successful FIFO bulk-write byte watermark, excluding priority traffic.
    pub(super) completed: watch::Receiver<u64>,
    /// The backlog the session and this writer publish together.
    pub(super) bytes: Arc<WriterBytes>,
    /// Unbounded channel — `OPEN`, `KEEPALIVE`, `NOTIFICATION`, normal
    /// `ROUTE-REFRESH` requests, collision `Cease`. Unbounded is safe
    /// because the connection queues one OPEN, one KEEPALIVE reply, one
    /// final NOTIFICATION and at most one request per family
    /// (`refresh_pending`), not anything that scales with route volume.
    pub(super) priority_tx: mpsc::UnboundedSender<Bytes>,
    /// Normal ROUTE-REFRESH requests queued on `priority_tx`, by family.
    pub(super) refresh_pending: RefreshPending,
    /// KEEPALIVE cadence control (ADR-0078): `Some(interval)` starts or
    /// retimes the writer-owned periodic KEEPALIVE, `None` stops it.
    /// Dropping the sender also stops it.
    pub(super) keepalive_tx: watch::Sender<Option<Duration>>,
    /// Hard-teardown signal (local `Cease/8`): sending `true`
    /// makes the writer discard the bulk backlog, flush pending
    /// priority frames within [`TEARDOWN_LINGER`], and exit with
    /// [`WriterExit::TornDown`]. Racing an in-flight write is part of
    /// the contract — a writer wedged in `write_all` observes the
    /// signal without waiting for the write to complete. Dropping the
    /// sender without signalling is the ordinary close path and keeps
    /// today's drain semantics.
    pub(super) teardown_tx: watch::Sender<bool>,
    /// Set once by the session when an ordinary close begins, before any
    /// pre-close drain. [`CLOSE_FLUSH_BUDGET`] runs from this instant, so a
    /// drain or a batch already in flight counts against it. It is separate
    /// from `teardown_tx`, which stays live until the close so a hard
    /// teardown can still be signalled.
    pub(super) close_started: CloseStarted,
    /// While set, the writer logs at debug: see `quiet_connection` in
    /// [`TransportConfig`](crate::TransportConfig).
    pub(super) quiet: Arc<AtomicBool>,
    /// Resolves when the writer exits: `Ok(())` on clean shutdown,
    /// `Err(WriterExit)` on TCP write/flush failure or send-hold expiry.
    pub(super) join: WriterJoin,
}

/// The writer task's handle, which aborts the writer when dropped. The
/// session owns it for the connection's lifetime, so whatever drops the
/// session also stops its writer: an owner abandoning a close at its
/// deadline (even while the session still awaits RIB or BMP delivery before
/// queueing the NOTIFICATION), a replaced connection, or a session task that
/// ends. A detached writer could otherwise keep writing past that deadline,
/// or stay blocked forever when the send hold timer is disabled.
pub(super) struct WriterJoin(JoinHandle<Result<(), WriterExit>>);

impl WriterJoin {
    pub(super) fn abort(&self) {
        self.0.abort();
    }
}

impl Drop for WriterJoin {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Future for WriterJoin {
    type Output = Result<Result<(), WriterExit>, tokio::task::JoinError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

/// The constant KEEPALIVE PDU: 16-byte all-ones marker, length 19,
/// type 4 (RFC 4271 §4.4 — no body).
const KEEPALIVE_FRAME: [u8; 19] = {
    let mut frame = [0xFFu8; 19];
    frame[16] = 0;
    frame[17] = 19;
    frame[18] = 4;
    frame
};

/// What the writer writes to. Production always uses the TCP half; a test
/// can substitute a sink whose writes never complete, modelling a peer that
/// has stopped draining without involving a socket, so the close-budget
/// behaviour is deterministic under the paused clock.
#[cfg(not(test))]
type WriterSink = OwnedWriteHalf;

#[cfg(test)]
type WriterSink = Box<dyn tokio::io::AsyncWrite + Unpin + Send>;

/// A test sink whose writes never complete: the peer's window never opens.
/// Its first `poll_write` signals the test, so a test synchronizes on the
/// actual in-flight write rather than on a queue-depth sample.
#[cfg(test)]
struct StalledSink(Option<tokio::sync::oneshot::Sender<()>>);

#[cfg(test)]
impl tokio::io::AsyncWrite for StalledSink {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if let Some(first_poll) = self.get_mut().0.take() {
            let _ = first_poll.send(());
        }
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// A writer whose sink never completes a write, plus the signal its first
/// polled write fires. Test-only: the session close paths can then be driven
/// against a peer that stopped draining without a socket or a real wedge.
#[cfg(test)]
pub(super) fn spawn_stalled(
    bulk_buffer: usize,
    metrics: BgpMetrics,
    peer_label: String,
    send_hold_time: Option<Duration>,
) -> (WriterHandle, tokio::sync::oneshot::Receiver<()>) {
    let (first_poll, polled) = tokio::sync::oneshot::channel();
    let handle = spawn_with(
        Box::new(StalledSink(Some(first_poll))),
        bulk_buffer,
        metrics,
        peer_label,
        send_hold_time,
    );
    (handle, polled)
}

/// Spawn a writer task for the given TCP write half. `bulk_buffer` sets
/// the bounded channel depth — production callers pass `OUTBOUND_BUFFER`
/// (defined in `session/mod.rs`); tests can pass a smaller value to
/// exercise saturation paths quickly. `send_hold_time` is the RFC 9687
/// `SendHoldTime` (`None` = disabled): a single write/flush that cannot
/// complete within it ends the task with [`WriterExit::SendHoldExpired`].
///
/// Enables `TCP_NODELAY` on the shared session socket so small UPDATE and
/// End-of-RIB frames are not held behind Nagle's algorithm waiting for a
/// peer's delayed ACK while bulk writes still coalesce in [`coalesce_bulk`].
/// Setting `TCP_NODELAY` is best-effort: a kernel error is logged at `warn`
/// and does not tear down the session.
pub(super) fn spawn(
    write_half: OwnedWriteHalf,
    bulk_buffer: usize,
    metrics: BgpMetrics,
    peer_label: String,
    send_hold_time: Option<Duration>,
) -> WriterHandle {
    if let Err(error) = write_half.as_ref().set_nodelay(true) {
        warn!(
            peer = %peer_label,
            error = %error,
            "failed to enable TCP_NODELAY on BGP session; continuing with kernel default"
        );
    }
    #[cfg(test)]
    let write_half: WriterSink = Box::new(write_half);
    spawn_with(write_half, bulk_buffer, metrics, peer_label, send_hold_time)
}

fn spawn_with(
    write_half: WriterSink,
    bulk_buffer: usize,
    metrics: BgpMetrics,
    peer_label: String,
    send_hold_time: Option<Duration>,
) -> WriterHandle {
    let (bulk_tx, bulk_rx) = mpsc::channel::<Bytes>(bulk_buffer);
    let (completed_tx, completed) = watch::channel(0);
    let bytes = Arc::new(WriterBytes::new(
        metrics.outbound_writer_bytes_gauges(&peer_label),
    ));
    // Unbounded so the session never waits on its own writer, and bounded by
    // state: one writer per connection queues its OPEN, the KEEPALIVE
    // answering the peer's OPEN, at most one normal ROUTE-REFRESH request
    // per family (`refresh_pending`) and one final NOTIFICATION. Periodic
    // KEEPALIVEs come from `keepalive_tx` and are never queued.
    let (priority_tx, priority_rx) = mpsc::unbounded_channel::<Bytes>();
    let refresh_pending = RefreshPending::default();
    let (keepalive_tx, keepalive_rx) = watch::channel(None);
    let (teardown_tx, teardown_rx) = watch::channel(false);
    let close_started = CloseStarted(watch::Sender::new(None));
    let quiet = Arc::new(AtomicBool::new(false));
    let task = WriterTask {
        write_half,
        bulk_rx,
        completed_tx,
        bytes: Arc::clone(&bytes),
        priority_rx,
        refresh_pending: refresh_pending.clone(),
        keepalive_rx,
        teardown_rx,
        close_rx: close_started.0.subscribe(),
        close_started: close_started.clone(),
        metrics,
        peer_label,
        send_hold_time,
        quiet: Arc::clone(&quiet),
        #[cfg(all(target_os = "linux", feature = "bench-internals"))]
        bench_writer_polls: std::env::var("RUSTBGPD_BENCH_WRITER_POLLS").as_deref() == Ok("1"),
    };
    let join = WriterJoin(tokio::spawn(task.run().in_current_span()));
    WriterHandle {
        bulk_tx,
        completed,
        bytes,
        priority_tx,
        refresh_pending,
        keepalive_tx,
        teardown_tx,
        close_started,
        quiet,
        join,
    }
}

/// Both cutoffs run from the first close stamp, whether the writer or the
/// session observes the close first.
#[derive(Clone)]
pub(super) struct CloseStarted(watch::Sender<Option<tokio::time::Instant>>);

impl CloseStarted {
    fn set(&self, mut instant: tokio::time::Instant) -> Result<(), tokio::time::Instant> {
        if self.0.send_if_modified(|started| {
            if let Some(first) = *started {
                instant = first;
                false
            } else {
                *started = Some(instant);
                true
            }
        }) {
            Ok(())
        } else {
            Err(instant)
        }
    }

    pub(super) fn start(&self, instant: tokio::time::Instant) -> tokio::time::Instant {
        self.set(instant).err().unwrap_or(instant)
    }

    pub(super) fn started(&self) -> bool {
        self.0.borrow().is_some()
    }
}

struct WriterTask {
    write_half: WriterSink,
    bulk_rx: mpsc::Receiver<Bytes>,
    completed_tx: watch::Sender<u64>,
    bytes: Arc<WriterBytes>,
    priority_rx: mpsc::UnboundedReceiver<Bytes>,
    refresh_pending: RefreshPending,
    keepalive_rx: watch::Receiver<Option<Duration>>,
    teardown_rx: watch::Receiver<bool>,
    close_rx: watch::Receiver<Option<tokio::time::Instant>>,
    close_started: CloseStarted,
    metrics: BgpMetrics,
    peer_label: String,
    send_hold_time: Option<Duration>,
    quiet: Arc<AtomicBool>,
    #[cfg(all(target_os = "linux", feature = "bench-internals"))]
    bench_writer_polls: bool,
}

/// Once the writer is gone its queue is gone, however it ended: a close
/// flush, a budget discard, a Cease/8 teardown, a write failure, a send-hold
/// expiry or an abort. Publish that, so `bgp_peer_outbound_queue_depth` does
/// not keep the last in-flight sample for a session that stays alive (for
/// example after an administrative stop).
impl Drop for WriterTask {
    fn drop(&mut self) {
        self.bytes.retire();
    }
}

/// Resolve once the session has signalled hard teardown. Pends forever
/// otherwise — including when the sender is dropped *without*
/// signalling, which is the ordinary (non-hard-teardown) close path and
/// must keep the writer's drain-then-exit semantics.
async fn teardown_requested(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// A write already pending when the session starts closing must wake even
/// with send hold disabled. The writer holds the sender until it exits.
async fn close_write_deadline(close_started: &mut watch::Receiver<Option<tokio::time::Instant>>) {
    let started = close_started
        .wait_for(Option::is_some)
        .await
        .expect("writer owns the close sender")
        .expect("waited for the close timestamp");
    tokio::time::sleep_until(started + CLOSE_WRITE_LIMIT).await;
}

/// Apply the RFC 9687 send-hold bound to a write when configured.
/// `Err(limit)` means the timer expired.
async fn with_send_hold(
    write: impl Future<Output = std::io::Result<()>>,
    send_hold_time: Option<Duration>,
) -> Result<std::io::Result<()>, Duration> {
    match send_hold_time {
        Some(limit) => tokio::time::timeout(limit, write).await.map_err(|_| limit),
        None => Ok(write.await),
    }
}

impl WriterTask {
    async fn run(mut self) -> Result<(), WriterExit> {
        #[cfg(all(target_os = "linux", feature = "bench-internals", not(test)))]
        configure_bench_unsent_threshold(self.write_half.as_ref(), &self.peer_label)
            .map_err(WriterExit::Io)?;
        let mut bulk_open = true;
        let mut priority_open = true;
        let mut cadence_open = true;
        let mut teardown_open = true;
        let mut cadence: Option<Duration> = *self.keepalive_rx.borrow();
        let mut next_keepalive = cadence.map(|interval| tokio::time::Instant::now() + interval);
        loop {
            // Hard teardown (local Cease/8): discard the bulk
            // backlog, flush the pending priority frames best-effort,
            // close. Checked at the top of every iteration so no bulk
            // frame can slip out between the signal and the close.
            if *self.teardown_rx.borrow() {
                return self.teardown_close().await;
            }
            // Exit only when both message channels have closed — the
            // cadence alone must not keep a writer alive for a session
            // that already tore down its senders.
            if !bulk_open && !priority_open {
                debug!("writer: both senders dropped, exiting cleanly");
                return Ok(());
            }
            // `biased` keeps NOTIFICATIONs and KEEPALIVEs from starving
            // behind a backlog of UPDATEs, and ensures the teardown
            // `Cease/8` reaches the wire before any further bulk work.
            // The bool marks bulk-arm frames as coalescible; priority
            // and cadence frames always write alone (module docs,
            // "Bulk write coalescing").
            let (bytes, from_bulk, refresh_receipt) = tokio::select! {
                biased;
                changed = self.teardown_rx.changed(), if teardown_open => {
                    if changed.is_err() {
                        // Sender dropped without signalling: ordinary
                        // close path, keep drain semantics and never
                        // poll this arm again.
                        teardown_open = false;
                    }
                    continue;
                }
                changed = self.keepalive_rx.changed(), if cadence_open => {
                    if changed.is_ok() {
                        cadence = *self.keepalive_rx.borrow();
                    } else {
                        cadence_open = false;
                        cadence = None;
                    }
                    next_keepalive =
                        cadence.map(|interval| tokio::time::Instant::now() + interval);
                    continue;
                }
                msg = self.priority_rx.recv(), if priority_open => {
                    if let Some(b) = msg {
                        let receipt = self.refresh_pending.taken(&b);
                        if is_notification(&b) {
                            return self.close_with_notification(b).await;
                        }
                        (b, false, receipt)
                    } else {
                        priority_open = false;
                        continue;
                    }
                }
                () = async {
                    if let Some(deadline) = next_keepalive {
                        tokio::time::sleep_until(deadline).await;
                    }
                }, if next_keepalive.is_some() => {
                    if let Some(interval) = cadence {
                        next_keepalive = Some(tokio::time::Instant::now() + interval);
                    }
                    self.metrics
                        .record_message_sent(&self.peer_label, "keepalive");
                    (Bytes::from_static(&KEEPALIVE_FRAME), false, None)
                }
                msg = self.bulk_rx.recv(), if bulk_open => {
                    if let Some(b) = msg {
                        (b, true, None)
                    } else {
                        bulk_open = false;
                        continue;
                    }
                }
            };

            let bytes = if from_bulk {
                let coalesced = coalesce_bulk(bytes, &mut self.bulk_rx);
                // Drain-side queue-depth sample (shrink): the frames still
                // buffered after this coalesce pass pulled a batch. Sampled
                // once per drain wake — not per message; `coalesce_bulk`
                // already pulls many frames per wake — and it walks the
                // gauge back down as the peer catches up, so a peer that
                // has drained never reads as pinned-high.
                self.bytes.drained(&self.bulk_rx);
                coalesced
            } else {
                bytes
            };
            #[cfg(test)]
            if refresh_receipt.is_some() {
                refresh_write_gate::wait(refresh_write_gate::Point::Before).await;
            }
            self.write_message(&bytes, refresh_receipt.as_ref()).await?;
            #[cfg(test)]
            if refresh_receipt.is_some() {
                refresh_write_gate::wait(refresh_write_gate::Point::After).await;
            }
            if from_bulk {
                self.record_bulk_completed(bytes.len())?;
            }
        }
    }

    fn record_bulk_completed(&self, len: usize) -> Result<(), WriterExit> {
        let next = (*self.completed_tx.borrow())
            .checked_add(len as u64)
            .ok_or_else(|| {
                WriterExit::Io(std::io::Error::other("bulk completion counter exhausted"))
            })?;
        self.completed_tx.send_replace(next);
        self.bytes.completed(next);
        self.bytes.publish();
        Ok(())
    }

    /// RFC 4271 §4.5 closes the connection right after a NOTIFICATION, so it
    /// must be the final frame. An ordinary close first writes the bulk
    /// frames the session admitted before it (UPDATEs, End-of-RIB markers,
    /// and the EVPN withdraws that shutdown drains ahead of the Cease) for at
    /// most [`CLOSE_FLUSH_BUDGET`], discards whatever is still queued, then
    /// writes the NOTIFICATION, and nothing after. A hard teardown signalled
    /// meanwhile stops the flush, so its backlog is discarded as before. A
    /// write that fails or exceeds the send hold time ends the task without
    /// the NOTIFICATION. The session always drops its senders right after the
    /// NOTIFICATION; the writer waits for that, discarding anything queued
    /// later, so the session observes its exit only after the close.
    ///
    /// Both cutoffs start with the first close stamp. Crossing the bulk
    /// cutoff between whole frames does not suppress the NOTIFICATION.
    async fn close_with_notification(&mut self, notification: Bytes) -> Result<(), WriterExit> {
        // The budget runs from the close, so a batch already in flight counts
        // against it. The session stamps the instant in `close_tcp`, just
        // after enqueueing this NOTIFICATION; if the writer dequeues it first,
        // stamping here starts the same budget (first stamp wins).
        let deadline = self.close_started.start(tokio::time::Instant::now()) + CLOSE_FLUSH_BUDGET;
        while !*self.teardown_rx.borrow() && tokio::time::Instant::now() < deadline {
            let Ok(frame) = self.bulk_rx.try_recv() else {
                break;
            };
            self.write_message(&frame, None).await?;
            self.record_bulk_completed(frame.len())?;
        }
        self.write_message(&notification, None).await?;
        let (mut bulk_open, mut priority_open, mut teardown_open) = (true, true, true);
        while (bulk_open || priority_open) && !*self.teardown_rx.borrow() {
            tokio::select! {
                biased;
                changed = self.teardown_rx.changed(), if teardown_open => {
                    teardown_open = changed.is_ok();
                }
                msg = self.priority_rx.recv(), if priority_open => priority_open = msg.is_some(),
                msg = self.bulk_rx.recv(), if bulk_open => bulk_open = msg.is_some(),
            }
        }
        if *self.teardown_rx.borrow() {
            return Err(WriterExit::TornDown);
        }
        debug!("writer: NOTIFICATION written, senders dropped, exiting cleanly");
        Ok(())
    }

    /// `write_all + flush` one message (or one coalesced batch of
    /// whole bulk frames), bounded by the RFC 9687 send hold timer
    /// when configured, and raced against the session's hard-teardown
    /// signal — a writer wedged mid-write on a saturated TCP window
    /// must not delay the teardown indefinitely. Only a pending write can be
    /// abandoned at the ordinary close limit; a ready write wins the race.
    async fn write_message(
        &mut self,
        bytes: &Bytes,
        receipt: Option<&RefreshReceipt>,
    ) -> Result<(), WriterExit> {
        #[cfg(test)]
        LAST_WRITE_START.with(|start| start.set(Some(tokio::time::Instant::now())));
        let Self {
            write_half,
            teardown_rx,
            close_rx,
            send_hold_time,
            peer_label,
            quiet,
            #[cfg(all(target_os = "linux", feature = "bench-internals"))]
                bench_writer_polls: instrument,
            ..
        } = self;
        let write = async {
            write_half.write_all(bytes).await?;
            write_half.flush().await
        };
        tokio::pin!(write);
        // An already-published receipt needs no second window start: the
        // family's window began at the earlier write, so this request writes
        // without taking the cell lock.
        let receipt = receipt.filter(|pending| !pending.is_stamped());
        // The completing poll and the receipt's publication are one critical
        // section shared with UPDATE observation, so an UPDATE the peer sends
        // after the request's write cannot land in a gap between them. A
        // pending poll holds the lock for that poll alone, never across an
        // await, so activity while the write is blocked is not credited.
        let completed = std::future::poll_fn(|cx| match receipt {
            Some(pending) => pending.poll_write(write.as_mut(), cx),
            None => write.as_mut().poll(cx),
        });
        tokio::pin!(completed);
        #[cfg(all(target_os = "linux", feature = "bench-internals"))]
        let started = instrument.then(std::time::SystemTime::now);
        #[cfg(all(target_os = "linux", feature = "bench-internals"))]
        let (mut polls, mut pending_polls) = (0u64, 0u64);
        let outcome = {
            #[cfg(all(target_os = "linux", feature = "bench-internals"))]
            let mut measured_write = std::future::poll_fn(|context| {
                let result = completed.as_mut().poll(context);
                if *instrument {
                    polls += 1;
                    pending_polls += u64::from(result.is_pending());
                }
                result
            });
            #[cfg(all(target_os = "linux", feature = "bench-internals"))]
            let bounded_write = with_send_hold(&mut measured_write, *send_hold_time);
            #[cfg(not(all(target_os = "linux", feature = "bench-internals")))]
            let bounded_write = with_send_hold(completed.as_mut(), *send_hold_time);
            tokio::select! {
                biased;
                result = bounded_write => Some(result),
                () = teardown_requested(teardown_rx) => None,
                () = close_write_deadline(close_rx) => {
                    debug!(peer = %peer_label, "closing write stalled; closing without further frames");
                    return Err(WriterExit::CloseWriteExpired);
                }
            }
        };
        #[cfg(all(target_os = "linux", feature = "bench-internals"))]
        if *instrument {
            tracing::info!(peer = %peer_label, bytes = bytes.len(), polls, pending_polls,
                started_epoch_us = started.expect("instrumented write has a timestamp").duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default().as_micros(),
                "benchmark writer write-future polls (not kernel wakeups)");
        }
        let result = match outcome {
            Some(Ok(result)) => result,
            Some(Err(limit)) => {
                quiet_log!(
                    quiet.load(Ordering::Relaxed),
                    warn,
                    peer = %peer_label,
                    send_hold_time = ?limit,
                    "send hold timer expired: peer stopped draining our TCP output \
                     (RFC 9687); terminating session without NOTIFICATION"
                );
                return Err(WriterExit::SendHoldExpired { limit });
            }
            None => {
                // Hard teardown while this frame/batch is in flight:
                // give the write a short linger to reach a frame
                // boundary — batches hold only whole frames, so a
                // completed write always ends on one (and the Cease
                // can still follow it intact) — then abandon: a
                // `write_all` cancelled mid-frame may have left a
                // partial PDU on the wire, so nothing (not even the
                // Cease) may be written after an abandoned write. On
                // completion the run loop's top-of-iteration check
                // routes into `teardown_close`.
                match tokio::time::timeout(TEARDOWN_LINGER, completed.as_mut()).await {
                    Ok(result) => result,
                    Err(_elapsed) => {
                        debug!(
                            peer = %peer_label,
                            "teardown: abandoned in-flight write after linger; hard close"
                        );
                        return Err(WriterExit::TornDown);
                    }
                }
            }
        };
        result.map_err(|e| {
            quiet_log!(
                quiet.load(Ordering::Relaxed),
                warn,
                peer = %peer_label,
                error = %e,
                error_kind = ?e.kind(),
                "writer: write/flush failed"
            );
            WriterExit::Io(e)
        })
    }

    /// Session-requested hard close: drop the queued bulk backlog on
    /// the floor — the `Cease/8` already enqueued on the priority
    /// channel must be the FINAL frame the peer sees, and draining a
    /// queued backlog could take unbounded time — then flush the
    /// pending priority frames best-effort within [`TEARDOWN_LINGER`]
    /// and exit. Returning drops the write half, which closes the
    /// socket without draining.
    async fn teardown_close(&mut self) -> Result<(), WriterExit> {
        let deadline = tokio::time::Instant::now() + TEARDOWN_LINGER;
        // The session enqueues the Cease before signalling teardown and
        // then drops its senders, so `try_recv` yields exactly the
        // still-buffered priority frames (normally just the Cease/8).
        while let Ok(bytes) = self.priority_rx.try_recv() {
            let write = async {
                self.write_half.write_all(&bytes).await?;
                self.write_half.flush().await
            };
            match tokio::time::timeout_at(deadline, write).await {
                Ok(Ok(())) => {}
                // Best-effort: a blocked TCP window may never accept
                // the Cease. Do not delay the close for it.
                Ok(Err(_)) | Err(_) => break,
            }
        }
        debug!(peer = %self.peer_label, "writer: session-requested hard close complete");
        Err(WriterExit::TornDown)
    }
}

// An unshipped, Linux-only experiment. Connection creation captures the process
// override; reconnects read it again. No listener or host-wide sysctl is changed.
#[cfg(all(target_os = "linux", feature = "bench-internals", not(test)))]
fn configure_bench_unsent_threshold(
    stream: &tokio::net::TcpStream,
    peer_label: &str,
) -> std::io::Result<()> {
    let requested = std::env::var("RUSTBGPD_BENCH_UNSENT_THRESHOLD_BYTES")
        .map(Some)
        .or_else(|error| match error {
            std::env::VarError::NotPresent => Ok(None),
            std::env::VarError::NotUnicode(_) => {
                Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
            }
        })
        .and_then(|value| parse_bench_unsent_threshold(value.as_deref()))?;
    let actual = apply_bench_unsent_threshold(stream, requested)?;
    tracing::info!(peer = %peer_label, ?requested, actual,
        "benchmark unsent-data threshold read back from live socket");
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "bench-internals"))]
fn parse_bench_unsent_threshold(value: Option<&str>) -> std::io::Result<Option<u32>> {
    value
        .map(|value| {
            value
                .parse::<std::num::NonZeroU32>()
                .map(std::num::NonZeroU32::get)
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "RUSTBGPD_BENCH_UNSENT_THRESHOLD_BYTES must be a positive u32",
                    )
                })
        })
        .transpose()
}

#[cfg(all(target_os = "linux", feature = "bench-internals"))]
fn apply_bench_unsent_threshold(
    stream: &tokio::net::TcpStream,
    requested: Option<u32>,
) -> std::io::Result<u32> {
    let socket = socket2::SockRef::from(stream);
    if let Some(requested) = requested {
        socket.set_tcp_notsent_lowat(requested)?;
    }
    let actual = socket.tcp_notsent_lowat()?;
    verify_bench_unsent_readback(requested, actual)
}

#[cfg(all(target_os = "linux", feature = "bench-internals"))]
fn verify_bench_unsent_readback(requested: Option<u32>, actual: u32) -> std::io::Result<u32> {
    if requested.is_some_and(|requested| requested != actual) {
        return Err(std::io::Error::other(format!(
            "benchmark unsent-data threshold readback differs: requested={requested:?} actual={actual}"
        )));
    }
    Ok(actual)
}

#[cfg(test)]
mod tests {
    use super::*;

    use rustbgpd_wire::{Afi, Safi};
    use tokio::io::AsyncReadExt;
    use tokio::net::tcp::OwnedReadHalf;
    use tokio::net::{TcpListener, TcpStream};

    #[cfg(all(target_os = "linux", feature = "bench-internals"))]
    #[tokio::test]
    async fn bench_unsent_threshold_is_unset_or_read_back_on_both_live_socket_ends() {
        assert_eq!(parse_bench_unsent_threshold(None).unwrap(), None);
        assert_eq!(
            parse_bench_unsent_threshold(Some("65536")).unwrap(),
            Some(65536)
        );
        assert_eq!(
            parse_bench_unsent_threshold(Some("4294967295")).unwrap(),
            Some(u32::MAX)
        );
        let mismatch = verify_bench_unsent_readback(Some(65536), 131_072).unwrap_err();
        assert!(mismatch.to_string().contains("requested=Some(65536)"));
        assert!(mismatch.to_string().contains("actual=131072"));
        for bad in ["0", "-1", "4294967296", "garbage", ""] {
            assert!(parse_bench_unsent_threshold(Some(bad)).is_err(), "{bad}");
        }
        let (client, server) = tcp_pair().await;
        for stream in [&client, &server] {
            let before = socket2::SockRef::from(stream).tcp_notsent_lowat().unwrap();
            assert_eq!(apply_bench_unsent_threshold(stream, None).unwrap(), before);
            assert_eq!(
                apply_bench_unsent_threshold(stream, Some(65536)).unwrap(),
                65536
            );
            assert_eq!(
                socket2::SockRef::from(stream).tcp_notsent_lowat().unwrap(),
                65536
            );
        }
    }

    /// Establish a real connected TCP pair on loopback. Returns
    /// `(server_side, client_side)` — the test owns both ends so it can
    /// hand one half to the writer and read from the other.
    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server, _) = listener.accept().await.unwrap();
        let client = connect.await.unwrap();
        (server, client)
    }

    const SLOW_PEER_FRAMES: usize = 512;

    /// One 4 KiB UPDATE frame, as the wedged fixture queues it.
    fn backlog_frame() -> Vec<u8> {
        let mut frame = vec![0u8; 4096];
        frame[..16].fill(0xff);
        frame[16..18].copy_from_slice(&4096u16.to_be_bytes());
        frame[18] = 2;
        frame
    }

    /// A writer wedged behind a peer that has stopped reading, with
    /// [`SLOW_PEER_FRAMES`] 4 KiB UPDATEs and then a Cease queued.
    async fn wedged_writer_with_cease() -> (WriterHandle, TcpStream, OwnedReadHalf) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
            socket.connect(addr).await.unwrap()
        });
        let (server, _) = listener.accept().await.unwrap();
        socket2::SockRef::from(&server)
            .set_send_buffer_size(4096)
            .unwrap();
        let peer = connect.await.unwrap();
        let (read, write) = server.into_split();
        let handle = spawn(
            write,
            SLOW_PEER_FRAMES,
            BgpMetrics::new(),
            "slow-peer".into(),
            None,
        );
        let mut update = vec![0u8; 4096];
        update[..16].fill(0xff);
        update[16..18].copy_from_slice(&4096u16.to_be_bytes());
        update[18] = 2;
        let update = Bytes::from(update);
        for _ in 0..SLOW_PEER_FRAMES {
            handle.bulk_tx.send(update.clone()).await.unwrap();
        }
        let mut cease = vec![0xffu8; 16];
        cease.extend_from_slice(&[0, 21, 3, 6, 2]);
        handle.priority_tx.send(Bytes::from(cease)).unwrap();
        (handle, peer, read)
    }

    /// Read to EOF, advancing the paused clock by `step` after each read, and
    /// return the frame types seen, checking every frame is whole.
    async fn read_frame_types(peer: &mut TcpStream, step: Duration) -> Vec<u8> {
        let mut wire = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = peer.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            wire.extend_from_slice(&chunk[..n]);
            tokio::time::advance(step).await;
        }
        let mut types = Vec::new();
        let mut rest = wire.as_slice();
        while !rest.is_empty() {
            let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
            types.push(rest[18]);
            rest = &rest[len..];
        }
        types
    }

    fn assert_cease_last_and_backlog_cut(types: &[u8]) {
        assert_eq!(
            types.last(),
            Some(&3),
            "the NOTIFICATION must be the final frame"
        );
        let count = |kind: u8| types.iter().fold(0, |n, &t| n + usize::from(t == kind));
        assert_eq!(count(3), 1);
        let flushed = count(2);
        assert!(
            flushed < SLOW_PEER_FRAMES,
            "the backlog must be cut at the budget, but all {flushed} frames were flushed"
        );
    }

    /// A slow peer that keeps reading cannot hold the Cease hostage behind a
    /// large backlog: once [`CLOSE_FLUSH_BUDGET`] is spent, the writer
    /// discards the queued frames and still ends with the NOTIFICATION. The
    /// paused clock moves only when this reader advances it between reads,
    /// so the budget expires after a fixed amount of reading.
    #[tokio::test(start_paused = true)]
    async fn close_flush_budget_discards_the_backlog_and_still_ends_with_the_notification() {
        let (handle, mut peer, _read) = wedged_writer_with_cease().await;
        let WriterHandle {
            bulk_tx,
            priority_tx,
            join,
            ..
        } = handle;
        drop((bulk_tx, priority_tx));
        let types = read_frame_types(&mut peer, Duration::from_millis(25)).await;
        assert!(join.await.unwrap().is_ok());
        assert_cease_last_and_backlog_cut(&types);
    }

    /// The budget runs from the session's close, not from when the writer
    /// reaches the NOTIFICATION, so time spent finishing a batch that was
    /// already in flight counts against it. Here the whole budget passes
    /// while the peer is not reading; once it reads, the writer must not
    /// start a fresh budget's worth of flushing.
    #[tokio::test(start_paused = true)]
    async fn close_flush_budget_counts_the_write_in_flight_at_the_close() {
        let (handle, mut peer, _read) = wedged_writer_with_cease().await;
        let WriterHandle {
            bulk_tx,
            priority_tx,
            keepalive_tx,
            teardown_tx,
            close_started,
            join,
            ..
        } = handle;
        // The session's close starts the budget while the writer is still
        // parked in a bulk write.
        close_started.set(tokio::time::Instant::now()).unwrap();
        drop((bulk_tx, priority_tx, keepalive_tx, teardown_tx));
        tokio::time::advance(CLOSE_FLUSH_BUDGET + Duration::from_millis(1)).await;
        let types = read_frame_types(&mut peer, Duration::ZERO).await;
        assert!(join.await.unwrap().is_ok());
        assert_cease_last_and_backlog_cut(&types);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_partial_update_is_not_followed_by_a_notification() {
        // Only a prefix fits. Reading one byte proves the write began;
        // even after the read the rest of the frame cannot fit.
        let (sink, mut reader) = tokio::io::duplex(32);
        let handle = spawn_with(Box::new(sink), 2, BgpMetrics::new(), "partial".into(), None);
        let update = Bytes::from(backlog_frame());
        handle.bulk_tx.send(update.clone()).await.unwrap();
        let first = reader.read_u8().await.unwrap();
        let mut cease = vec![0xff; 16];
        cease.extend_from_slice(&[0, 21, 3, 6, 2]);
        handle.priority_tx.send(Bytes::from(cease)).unwrap();
        handle.close_started.start(tokio::time::Instant::now());
        drop((handle.bulk_tx, handle.priority_tx));
        let exit = tokio::time::timeout(Duration::from_millis(500), handle.join)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(exit, Err(WriterExit::CloseWriteExpired)));
        let mut received = vec![first];
        reader.read_to_end(&mut received).await.unwrap();
        assert!(received.len() < update.len());
        assert_eq!(received.as_slice(), &update[..received.len()]);
    }

    /// With the send hold timer disabled (`send_hold_time = 0`), the close
    /// must still be bounded. The peer that stopped draining is modelled by
    /// a sink whose writes never complete, and the session's close (a Hold
    /// Timer Expired NOTIFICATION, stamped and followed by the sender drop,
    /// as the established shutdown path does) must end the writer within the
    /// close budget. No socket is involved, so the paused clock is the only
    /// time source and the test does not wait on a real wedge.
    #[tokio::test(start_paused = true)]
    async fn close_budget_joins_a_stalled_write_with_the_send_hold_disabled() {
        let metrics = BgpMetrics::new();
        let (handle, polled) = spawn_stalled(128, metrics.clone(), "stalled-peer".into(), None);
        handle.bytes.sample_depth(
            &handle.bulk_tx,
            &metrics.claim_outbound_gauges("stalled-peer").1,
        );
        // 66 frames: one full 64-frame coalesce batch goes in flight and two
        // frames stay queued, so the queue-depth gauge has a backlog to
        // release when the writer exits.
        for _ in 0..66 {
            handle
                .bulk_tx
                .send(Bytes::from(vec![0u8; 4096]))
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(1), polled)
            .await
            .expect("the writer must take its first stalled write")
            .unwrap();
        assert_eq!(metrics.peer_outbound_queue_depth("stalled-peer"), 2);
        // Hold Timer Expired (RFC 4271 §6.5): type 3, code 4, queued by the
        // session's FSM on the path into `close_tcp`.
        let mut notification = vec![0xffu8; 16];
        notification.extend_from_slice(&[0, 21, 3, 4, 0]);
        handle.priority_tx.send(Bytes::from(notification)).unwrap();
        let WriterHandle {
            bulk_tx,
            priority_tx,
            close_started,
            join,
            ..
        } = handle;
        close_started.start(tokio::time::Instant::now());
        drop((bulk_tx, priority_tx));
        // One bounded wait from the close: the writer's own budget timer fires
        // first when the bound works; otherwise this expires instead.
        let exit = tokio::time::timeout(Duration::from_millis(500), join)
            .await
            .expect("the close budget must end a stalled write with the send hold disabled")
            .unwrap();
        assert!(matches!(exit, Err(WriterExit::CloseWriteExpired)));
        assert_eq!(metrics.peer_outbound_queue_depth("stalled-peer"), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn rfc_rule_zero_send_hold_allows_drain_after_default_limit() {
        let peer = rustbgpd_fsm::PeerConfig::new(65001, 65002, "10.0.0.1".parse().unwrap());
        let mut config = crate::TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
        config.peer.send_hold_time = 0;
        let (sink, mut reader) = tokio::io::duplex(1);
        let mut writer = spawn_with(
            Box::new(sink),
            8,
            BgpMetrics::new(),
            "paused-peer".into(),
            super::super::send_hold_duration(&config),
        );
        writer
            .bulk_tx
            .send(Bytes::from_static(b"abc"))
            .await
            .unwrap();
        // With room for one byte, reading the first proves the writer is
        // in flight and the third cannot yet have completed.
        let mut bytes = [0; 3];
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut bytes[..1])
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(481), &mut writer.join)
                .await
                .is_err()
        );
        tokio::io::AsyncReadExt::read_exact(&mut reader, &mut bytes[1..])
            .await
            .unwrap();
        assert_eq!(&bytes, b"abc");
        writer.completed.wait_for(|done| *done == 3).await.unwrap();
    }

    #[tokio::test]
    async fn replay_watermark_excludes_priority_and_counts_flushed_bulk_bytes() {
        let (server, mut client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(write, 8, BgpMetrics::new(), "replay-peer".into(), None);
        handle
            .priority_tx
            .send(Bytes::from_static(b"priority"))
            .unwrap();
        let mut priority = [0; 8];
        client.read_exact(&mut priority).await.unwrap();
        assert_eq!(&priority, b"priority");
        assert_eq!(*handle.completed.borrow(), 0);
        handle
            .bulk_tx
            .send(Bytes::from_static(b"row"))
            .await
            .unwrap();
        handle
            .bulk_tx
            .send(Bytes::from_static(b"end"))
            .await
            .unwrap();
        let mut bulk = [0; 6];
        client.read_exact(&mut bulk).await.unwrap();
        assert_eq!(&bulk, b"rowend");
        let mut completed = handle.completed.clone();
        tokio::time::timeout(Duration::from_secs(1), async {
            while *completed.borrow_and_update() != 6 {
                completed.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
        drop(handle.bulk_tx);
        drop(handle.priority_tx);
        handle.join.await.unwrap().unwrap();
    }

    fn writer_bytes(metrics: &BgpMetrics) -> Arc<WriterBytes> {
        Arc::new(WriterBytes::new(metrics.outbound_writer_bytes_gauges("p")))
    }

    /// Run `step` inside the next publication, at `point`.
    fn inside(point: &'static InterleavePoint, step: impl FnOnce() + 'static) {
        point.with(|hook| *hook.borrow_mut() = Some(Box::new(step)));
    }

    /// Whatever order the session's and the writer's publications land in,
    /// both gauges end at the value last recorded. One publication lands
    /// inside the other: after it read the published value, and after it
    /// recorded its own.
    #[test]
    fn interleaved_publications_leave_both_gauges_at_the_recorded_value() {
        for before_record in [true, false] {
            let metrics = BgpMetrics::new();
            let bytes = writer_bytes(&metrics);
            bytes.admitted(10);
            let point = if before_record {
                &BEFORE_RECORD
            } else {
                &BEFORE_GAUGES
            };
            let inner = Arc::clone(&bytes);
            inside(point, move || {
                inner.completed(7);
                inner.publish();
            });
            bytes.completed(5);
            bytes.publish();
            let recorded = i64::try_from(bytes.published.load(Ordering::Acquire)).unwrap();
            assert_eq!(recorded, 3, "the newest completion wins");
            assert_eq!(metrics.peer_outbound_writer_bytes("p"), recorded);
            assert_eq!(metrics.outbound_writer_bytes(), recorded);
        }
    }

    /// A writer publication that loses its race to a newer admission reads
    /// the backlog again: the writer had drained to zero, the session then
    /// admitted more and published it, and the writer's retry must not
    /// record its stale zero over that, or a stalled next write would leave
    /// the gauges at zero under a full budget.
    #[test]
    fn a_publication_retried_after_an_admission_records_the_new_backlog() {
        let metrics = BgpMetrics::new();
        let bytes = writer_bytes(&metrics);
        bytes.admitted(15);
        bytes.completed(10);
        bytes.publish();
        bytes.completed(15);
        let session = Arc::clone(&bytes);
        inside(&BEFORE_RECORD, move || {
            session.admitted(25);
            session.publish();
        });
        bytes.publish();
        assert_eq!(bytes.published.load(Ordering::Acquire), 10);
        assert_eq!(metrics.peer_outbound_writer_bytes("p"), 10);
        assert_eq!(metrics.outbound_writer_bytes(), 10);
    }

    /// Retirement is final: a publication after it (the session sampling
    /// before it sees its writer's exit) records nothing, so the total does
    /// not stay inflated after the session is aborted.
    #[test]
    fn a_publication_after_retirement_records_nothing() {
        let metrics = BgpMetrics::new();
        let bytes = writer_bytes(&metrics);
        bytes.admitted(10);
        bytes.completed(4);
        bytes.publish();
        assert_eq!(metrics.outbound_writer_bytes(), 6);
        bytes.retire();
        bytes.admitted(20);
        bytes.publish();
        assert_eq!(metrics.peer_outbound_writer_bytes("p"), 0);
        assert_eq!(metrics.outbound_writer_bytes(), 0);
    }

    /// An aborted session's writer can outlive the reap of its peer's
    /// series. Its late retirement must not recreate the series below zero,
    /// where a re-added neighbor at the same label would inherit the offset;
    /// the total still sheds the bytes it counted.
    #[test]
    fn a_retirement_after_the_peer_is_reaped_leaves_no_offset() {
        let metrics = BgpMetrics::new();
        let bytes = writer_bytes(&metrics);
        bytes.admitted(10);
        bytes.completed(4);
        bytes.publish();
        metrics.reap_peer_series("p");
        bytes.retire();
        assert_eq!(metrics.outbound_writer_bytes(), 0);
        let readded = writer_bytes(&metrics);
        readded.admitted(3);
        readded.publish();
        assert_eq!(metrics.peer_outbound_writer_bytes("p"), 3);
    }

    /// The budget is the derivation its docs give: two coalesced writes,
    /// each with one extended message of overshoot.
    #[test]
    fn writer_byte_budget_is_two_batches_and_two_extended_messages() {
        assert_eq!(WRITER_BYTE_BUDGET, 655_358);
    }

    /// The writer publishes the backlog as its writes complete, against the
    /// session's admission watermark, and withdraws it from the total when
    /// it exits.
    #[tokio::test]
    async fn writer_publishes_its_backlog_as_it_drains_and_retires_it_on_exit() {
        let (server, mut client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let metrics = BgpMetrics::new();
        let handle = spawn(write, 8, metrics.clone(), "bytes-peer".into(), None);
        // The session admitted two frames and published them.
        handle.bytes.admitted(6);
        handle.bytes.publish();
        assert_eq!(metrics.outbound_writer_bytes(), 6);
        handle
            .bulk_tx
            .send(Bytes::from_static(b"row"))
            .await
            .unwrap();
        let mut bulk = [0; 3];
        client.read_exact(&mut bulk).await.unwrap();
        let mut completed = handle.completed.clone();
        completed.wait_for(|done| *done == 3).await.unwrap();
        assert_eq!(metrics.peer_outbound_writer_bytes("bytes-peer"), 3);
        assert_eq!(metrics.outbound_writer_bytes(), 3);
        handle.join.abort();
        let _ = handle.join.await;
        assert_eq!(metrics.peer_outbound_writer_bytes("bytes-peer"), 0);
        assert_eq!(metrics.outbound_writer_bytes(), 0);
    }

    #[tokio::test]
    async fn replay_partial_bulk_write_failure_never_advances_watermark() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
            socket.connect(addr).await.unwrap()
        });
        let (server, _) = listener.accept().await.unwrap();
        socket2::SockRef::from(&server)
            .set_send_buffer_size(4096)
            .unwrap();
        let peer = connect.await.unwrap();
        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            2,
            BgpMetrics::new(),
            "replay-peer".into(),
            Some(Duration::from_millis(100)),
        );
        handle
            .bulk_tx
            .send(Bytes::from(vec![0; 4 * 1024 * 1024]))
            .await
            .unwrap();
        let completed = handle.completed.clone();
        let result = tokio::time::timeout(Duration::from_secs(3), handle.join)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, Err(WriterExit::SendHoldExpired { .. })));
        assert_eq!(*completed.borrow(), 0);
        drop(peer);
    }

    /// Bulk messages preserve FIFO order over the wire.
    #[tokio::test]
    async fn bulk_messages_preserve_order() {
        let (server, mut client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            8,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            None,
        );

        for i in 0u8..5 {
            handle.bulk_tx.send(Bytes::from(vec![i])).await.unwrap();
        }
        // Drop senders so writer drains and exits.
        let join = handle.join;
        drop(handle.bulk_tx);
        drop(handle.priority_tx);

        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [0, 1, 2, 3, 4]);

        let result = join.await.unwrap();
        assert!(result.is_ok(), "writer exited with error: {result:?}");
    }

    /// Priority preempts bulk: with biased select, a priority byte
    /// pushed while `bulk_rx` has a backlog must reach the wire within
    /// the next two write iterations (one in-flight bulk write may
    /// already be parked in `write_all`; the next select! pick must
    /// be the priority byte).
    #[tokio::test]
    async fn priority_preempts_bulk() {
        let (server, mut client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            8,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            None,
        );

        // Pre-load several bulk messages.
        for i in 0u8..4 {
            handle
                .bulk_tx
                .send(Bytes::from(vec![0xB0 + i]))
                .await
                .unwrap();
        }
        // Push priority while bulk_rx still has items queued.
        handle.priority_tx.send(Bytes::from(vec![0xFF])).unwrap();

        let join = handle.join;
        drop(handle.bulk_tx);
        drop(handle.priority_tx);

        let mut buf = vec![0u8; 5];
        client.read_exact(&mut buf).await.unwrap();

        // Worst case: writer was already inside `write_all` for one
        // bulk byte when priority arrived, so 0xFF lands at index 1
        // rather than 0. That's still preemption (4 queued bulks did
        // not all drain first).
        let ff_pos = buf
            .iter()
            .position(|&b| b == 0xFF)
            .expect("priority byte missing from output");
        assert!(
            ff_pos < 2,
            "priority byte at index {ff_pos}, expected < 2 for biased select preemption; buf = {buf:?}"
        );

        let result = join.await.unwrap();
        assert!(result.is_ok(), "writer exited with error: {result:?}");
    }

    /// RFC 9687 wedge test: a peer that accepts the TCP connection but
    /// never reads must trip the send hold timer at ~the configured
    /// value once our kernel send buffer stops accepting bytes, ending
    /// the writer with `WriterExit::SendHoldExpired` — and without
    /// putting a NOTIFICATION on the wire (nothing is written after the
    /// expiry; the session layer never enqueues one on this path).
    #[tokio::test]
    async fn send_hold_expiry_on_wedged_peer() {
        const SEND_HOLD: Duration = Duration::from_secs(1);
        // Shrink both socket buffers so the wedge happens with little
        // data: SO_RCVBUF must be set before connect to size the
        // window; SO_SNDBUF on the writer side caps what the kernel
        // absorbs after the peer stops draining.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
            socket.connect(addr).await.unwrap()
        });
        let (server, _) = listener.accept().await.unwrap();
        socket2::SockRef::from(&server)
            .set_send_buffer_size(4096)
            .unwrap();
        // Keep the peer socket alive but never read from it.
        let wedged_peer = connect.await.unwrap();

        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            8,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            Some(SEND_HOLD),
        );

        // Flood enough bytes to fill both kernel buffers (priority is
        // unbounded, so enqueueing never blocks the test).
        let start = tokio::time::Instant::now();
        for _ in 0..64 {
            handle
                .priority_tx
                .send(Bytes::from(vec![0u8; 64 * 1024]))
                .unwrap();
        }

        let result = tokio::time::timeout(Duration::from_secs(10), handle.join)
            .await
            .expect("writer must exit once the send hold timer fires")
            .expect("writer task must not panic");
        let elapsed = start.elapsed();

        match result {
            Err(WriterExit::SendHoldExpired { limit }) => assert_eq!(limit, SEND_HOLD),
            other => panic!("expected SendHoldExpired, got {other:?}"),
        }
        eprintln!("send-hold wedge: teardown after {elapsed:?} (timer {SEND_HOLD:?})");
        // Teardown at ~the configured timer: at least the full
        // SendHoldTime after the flood began, and well before the
        // second timer interval would have elapsed (generous slack for
        // CI schedulers).
        assert!(
            elapsed >= SEND_HOLD,
            "expired early: {elapsed:?} < {SEND_HOLD:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "expired far too late: {elapsed:?}"
        );
        drop(wedged_peer);
    }

    /// A draining peer must NOT trip the send hold timer even when the
    /// transfer takes longer than the timer: the deadline is per
    /// write, not per connection.
    #[tokio::test]
    async fn send_hold_timer_spares_draining_peer() {
        let (server, mut client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            8,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            Some(Duration::from_millis(200)),
        );

        // Reader that trickles: consumes everything, slowly.
        let reader = tokio::spawn(async move {
            let mut total = 0usize;
            let mut buf = [0u8; 4096];
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                match client.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            total
        });

        let payload = 32 * 1024;
        for _ in 0..8 {
            handle
                .bulk_tx
                .send(Bytes::from(vec![0u8; payload]))
                .await
                .unwrap();
        }
        let join = handle.join;
        drop(handle.bulk_tx);
        drop(handle.priority_tx);

        let result = tokio::time::timeout(Duration::from_secs(10), join)
            .await
            .expect("writer must finish")
            .unwrap();
        assert!(
            result.is_ok(),
            "draining peer tripped the timer: {result:?}"
        );
        assert_eq!(reader.await.unwrap(), 8 * payload);
    }

    /// Batch cap: exactly [`MAX_BATCH_FRAMES`] whole frames coalesce;
    /// the rest stay queued, in order.
    #[test]
    fn coalesce_respects_frame_cap() {
        let (tx, mut rx) = mpsc::channel(256);
        for i in 0..100u8 {
            tx.try_send(Bytes::from(vec![i; 10])).unwrap();
        }
        let batch = coalesce_bulk(Bytes::from(vec![0xAA; 10]), &mut rx);
        // `first` + 63 drained frames = MAX_BATCH_FRAMES.
        assert_eq!(batch.len(), MAX_BATCH_FRAMES * 10);
        assert_eq!(&batch[..10], &[0xAA; 10]);
        assert_eq!(&batch[10..20], &[0u8; 10]);
        // Frame 63 is the first one left behind — whole and in order.
        assert_eq!(rx.try_recv().unwrap(), Bytes::from(vec![63u8; 10]));
    }

    /// Byte cap: growth stops once the batch crosses
    /// [`MAX_BATCH_BYTES`] — checked before each pull, so the batch
    /// overshoots by at most one whole frame and never splits one.
    #[test]
    fn coalesce_respects_byte_cap_whole_frames_only() {
        const FRAME: usize = 100 * 1024;
        let (tx, mut rx) = mpsc::channel(8);
        for _ in 0..5 {
            tx.try_send(Bytes::from(vec![0u8; FRAME])).unwrap();
        }
        let batch = coalesce_bulk(Bytes::from(vec![0u8; FRAME]), &mut rx);
        // 100K + 100K = 200K < 256K -> pull one more whole frame ->
        // 300K >= 256K -> stop.
        assert_eq!(batch.len(), 3 * FRAME);
        // Three frames remain queued, whole.
        for _ in 0..3 {
            assert_eq!(rx.try_recv().unwrap().len(), FRAME);
        }
        assert!(rx.try_recv().is_err());
    }

    /// An empty queue returns `first` without copying it — the
    /// idle/trickle single-frame path is unchanged.
    #[test]
    fn coalesce_empty_queue_is_zero_copy() {
        let (_tx, mut rx) = mpsc::channel::<Bytes>(8);
        let first = Bytes::from(vec![7u8; 32]);
        let ptr = first.as_ptr();
        let out = coalesce_bulk(first, &mut rx);
        assert_eq!(out.as_ptr(), ptr, "single frame must not be copied");
    }

    /// Whole-frame integrity + FIFO order across many coalesced
    /// batches: a flood far larger than one batch arrives on the wire
    /// as the exact concatenation of the frames as enqueued.
    #[tokio::test]
    async fn bulk_flood_frames_intact_and_ordered_across_batches() {
        let (server, mut client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            512,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            None,
        );

        // 300 frames of varying size (1..=600 bytes) and distinct
        // content: > 4 full frame-cap batches.
        let mut expected = Vec::new();
        for i in 0..300usize {
            let frame = vec![u8::try_from(i % 251).unwrap(); (i * 2) % 600 + 1];
            expected.extend_from_slice(&frame);
            handle.bulk_tx.send(Bytes::from(frame)).await.unwrap();
        }
        let join = handle.join;
        drop(handle.bulk_tx);
        drop(handle.priority_tx);

        let mut got = vec![0u8; expected.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(
            got, expected,
            "coalesced stream must equal frame concatenation"
        );
        join.await.unwrap().unwrap();
    }

    /// Forced short writes: tiny kernel buffers make every coalesced
    /// batch complete through multiple partial `write_all` iterations;
    /// the stream must still be the exact frame concatenation.
    #[tokio::test]
    async fn short_writes_keep_frames_intact() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
            socket.connect(addr).await.unwrap()
        });
        let (server, _) = listener.accept().await.unwrap();
        socket2::SockRef::from(&server)
            .set_send_buffer_size(4096)
            .unwrap();
        let mut client = connect.await.unwrap();

        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            256,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            None,
        );

        // One full byte-cap batch worth of max-size standard PDUs:
        // 64 x 4096 B, far beyond the 4 KiB kernel buffers.
        let mut expected = Vec::new();
        for i in 0..64usize {
            let frame = vec![u8::try_from(i).unwrap(); 4096];
            expected.extend_from_slice(&frame);
            handle.bulk_tx.send(Bytes::from(frame)).await.unwrap();
        }
        let join = handle.join;
        drop(handle.bulk_tx);
        drop(handle.priority_tx);

        let mut got = vec![0u8; expected.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected, "short writes must not tear frames");
        join.await.unwrap().unwrap();
    }

    /// Teardown while coalesced batches are in flight on a healthy
    /// socket: the linger lets the in-flight write finish, so the
    /// bytes on the wire are a frame-aligned prefix of the enqueued
    /// stream — no partial frame emitted.
    #[tokio::test]
    async fn teardown_mid_batch_ends_on_frame_boundary() {
        const FRAME: usize = 1000;
        let (server, mut client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            512,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            None,
        );

        let mut sent = Vec::new();
        for i in 0..256usize {
            let frame = vec![u8::try_from(i % 251).unwrap(); FRAME];
            sent.extend_from_slice(&frame);
            handle.bulk_tx.send(Bytes::from(frame)).await.unwrap();
        }
        // Observe some bytes on the wire, then signal hard teardown
        // while later batches are still queued/in flight.
        let mut head = [0u8; 2 * FRAME];
        client.read_exact(&mut head).await.unwrap();
        handle.teardown_tx.send(true).unwrap();

        let join = handle.join;
        drop(handle.bulk_tx);
        drop(handle.priority_tx);
        let result = tokio::time::timeout(Duration::from_secs(5), join)
            .await
            .expect("writer must exit after teardown")
            .unwrap();
        assert!(
            matches!(result, Err(WriterExit::TornDown)),
            "expected TornDown, got {result:?}"
        );

        // Drain to EOF (writer dropped the socket on exit).
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        let mut got = head.to_vec();
        got.extend_from_slice(&rest);
        assert_eq!(
            got.len() % FRAME,
            0,
            "teardown emitted a partial frame ({} bytes)",
            got.len()
        );
        assert_eq!(
            got,
            sent[..got.len()],
            "wire bytes must be a prefix of the enqueued frame stream"
        );
    }

    /// Dropping both senders is the clean shutdown signal.
    #[tokio::test]
    async fn drop_both_senders_exits_cleanly() {
        let (server, _client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            8,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            None,
        );

        let join = handle.join;
        drop(handle.bulk_tx);
        drop(handle.priority_tx);

        let result = join.await.unwrap();
        assert!(
            result.is_ok(),
            "writer should exit Ok on dropped senders, got: {result:?}"
        );
    }

    /// A normal ROUTE-REFRESH request frame (RFC 2918 subtype 0) for the raw
    /// AFI/SAFI pair, shaped like the writer's `route_refresh_request_family`.
    fn refresh_frame(afi: u16, safi: u8) -> Bytes {
        let mut frame = vec![0xFFu8; 16];
        frame.extend_from_slice(&[0, 23, 5]);
        frame.extend_from_slice(&afi.to_be_bytes());
        frame.push(0);
        frame.push(safi);
        Bytes::from(frame)
    }

    fn receipt_cell() -> crate::handle::RetainedConnectionState {
        let cell = crate::handle::RetainedConnectionState::default();
        cell.arm_import_replay_debt([(Afi::Ipv4, Safi::Unicast)]);
        cell
    }

    fn receipt(cell: &crate::handle::RetainedConnectionState) -> RefreshReceipt {
        cell.basic_refresh_receipt(Afi::Ipv4, Safi::Unicast)
            .expect("the armed claim owes the family")
    }

    /// Admission and dequeue prove nothing: the receipt is stamped only in
    /// the poll that completes the request's write. Coalesced requests keep
    /// the newest install's receipt, and a request already in flight cannot
    /// stamp a newer install's receipt.
    #[tokio::test]
    async fn refresh_receipt_is_stamped_only_for_the_written_request_and_keeps_the_newest_install()
    {
        let pending = RefreshPending::default();
        let family = (1u16, 1u8);
        let cell = receipt_cell();
        let first = receipt(&cell);
        // A second install while the request is still queued coalesces onto
        // the same frame and must prove the newer chain.
        cell.arm_import_replay_debt([(Afi::Ipv4, Safi::Unicast)]);
        let second = receipt(&cell);
        assert!(pending.claim(family, Some(first.clone())));
        assert!(!pending.claim(family, Some(second.clone())));
        assert!(!first.is_stamped(), "admission must not stamp a receipt");
        assert!(!second.is_stamped(), "coalescing must not stamp a receipt");

        let in_flight = pending
            .taken(&refresh_frame(1, 1))
            .expect("the taken request carries the newest install's receipt");
        assert!(in_flight.same_request(&second));
        assert!(!second.is_stamped(), "dequeue must not stamp a receipt");
        assert!(!first.is_stamped());

        // A third install lands while the older request is still writing: it
        // claims a fresh slot, so the older completion must not prove it.
        cell.arm_import_replay_debt([(Afi::Ipv4, Safi::Unicast)]);
        let third = receipt(&cell);
        assert!(pending.claim(family, Some(third.clone())));
        in_flight.stamp_for_test();
        assert!(
            !third.is_stamped(),
            "an in-flight request must not stamp a newer install's receipt"
        );
        let next = pending
            .taken(&refresh_frame(1, 1))
            .expect("the newer request carries the third install's receipt");
        assert!(next.same_request(&third));
    }

    /// A queued request without a receipt releases its family slot when taken
    /// and hands back no receipt; a non-refresh frame leaves the slot alone.
    #[test]
    fn refresh_slot_releases_on_take_without_a_receipt() {
        let pending = RefreshPending::default();
        let family = (2u16, 1u8);
        assert!(pending.claim(family, None));
        assert!(pending.taken(b"not-a-refresh").is_none());
        assert!(!pending.claim(family, None), "the slot must still be held");
        assert!(pending.taken(&refresh_frame(2, 1)).is_none());
        assert!(
            pending.claim(family, None),
            "taking the frame must release the slot"
        );
    }

    /// The receipt is stamped by the writer only after the queued request is
    /// flushed to the peer, not when the session claims the slot or enqueues.
    #[tokio::test]
    async fn refresh_receipt_is_stamped_after_the_request_reaches_the_peer() {
        let (server, mut peer) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(write, 8, BgpMetrics::new(), "refresh-peer".into(), None);
        let cell = receipt_cell();
        let receipt = receipt(&cell);
        let family = (1u16, 1u8);
        assert!(handle.refresh_pending.claim(family, Some(receipt.clone())));
        assert!(
            !receipt.is_stamped(),
            "claiming and enqueueing must not stamp a receipt"
        );

        handle
            .priority_tx
            .send(refresh_frame(1, 1))
            .expect("priority channel is open");
        let mut wire = [0u8; 23];
        peer.read_exact(&mut wire).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !receipt.is_stamped() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the completed write must stamp the receipt");

        drop(handle.bulk_tx);
        drop(handle.priority_tx);
        handle.join.await.unwrap().unwrap();
    }

    /// A peer that stops reading must not keep the writer of a closed session,
    /// and with it the connection, whether a route or the last NOTIFICATION
    /// is stuck.
    #[tokio::test(start_paused = true)]
    async fn teardown_gives_up_on_a_stalled_write_after_the_linger() {
        for cease in [false, true] {
            let (handle, polled) = spawn_stalled(8, BgpMetrics::new(), "stalled".into(), None);
            let frame = Bytes::from_static(b"frame");
            if cease {
                handle.priority_tx.send(frame).unwrap();
            } else {
                handle.bulk_tx.try_send(frame).unwrap();
                polled.await.unwrap();
            }
            handle.teardown_tx.send(true).unwrap();
            let started = tokio::time::Instant::now();
            let exit = tokio::time::timeout(TEARDOWN_LINGER * 2, handle.join)
                .await
                .expect("the writer gives up")
                .expect("writer task");
            assert!(matches!(exit, Err(WriterExit::TornDown)), "{exit:?}");
            assert!(started.elapsed() >= TEARDOWN_LINGER, "cease={cease}");
        }
    }
}

#[cfg(test)]
mod keepalive_cadence_tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server, _) = listener.accept().await.unwrap();
        let client = connect.await.unwrap();
        (server, client)
    }

    /// ADR-0078 rule 2: the writer emits KEEPALIVE frames on its own
    /// cadence with zero involvement from the session task — the
    /// invariant that keeps the peer's hold timer fed while the session
    /// is parked on a blocking RIB delivery.
    #[tokio::test]
    async fn writer_emits_keepalives_on_cadence_without_session_involvement() {
        let (server, mut client) = tcp_pair().await;
        let (_read, write) = server.into_split();
        let handle = spawn(
            write,
            8,
            BgpMetrics::with_registry(prometheus::Registry::new()),
            "test-peer".to_string(),
            None,
        );
        handle
            .keepalive_tx
            .send(Some(Duration::from_millis(50)))
            .unwrap();

        let mut frame = [0u8; 19];
        for _ in 0..2 {
            tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut frame))
                .await
                .expect("keepalive must arrive on cadence")
                .unwrap();
            assert_eq!(frame, KEEPALIVE_FRAME);
        }

        // Stopping the cadence stops the frames (tolerate one frame
        // already in flight when the stop lands).
        handle.keepalive_tx.send(None).unwrap();
        let in_flight =
            tokio::time::timeout(Duration::from_millis(150), client.read_exact(&mut frame)).await;
        if in_flight.is_ok() {
            let after_stop =
                tokio::time::timeout(Duration::from_millis(200), client.read_exact(&mut frame))
                    .await;
            assert!(after_stop.is_err(), "cadence must stop after None");
        }

        let join = handle.join;
        drop(handle.bulk_tx);
        drop(handle.priority_tx);
        drop(handle.keepalive_tx);
        join.await.unwrap().unwrap();
    }

    /// The emitted frame is a well-formed KEEPALIVE PDU.
    #[test]
    fn keepalive_frame_is_valid_pdu() {
        let mut buf = bytes::Bytes::copy_from_slice(&KEEPALIVE_FRAME);
        let msg = rustbgpd_wire::decode_message(&mut buf, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap();
        assert!(matches!(msg, rustbgpd_wire::Message::Keepalive));
    }

    /// The drain-side queue-depth gauge moves in both directions. With the
    /// peer's socket buffers shrunk so the writer wedges after a little
    /// data, a burst of bulk frames piles up in the channel and the writer
    /// samples a positive backlog (growth). Once the peer drains the
    /// socket, the writer flushes the backlog and the gauge walks back to
    /// 0 (shrink) — proving the metric-refresh discipline: the gauge is
    /// never pinned high after the last enqueue.
    #[tokio::test]
    async fn bulk_queue_depth_gauge_rises_then_drains() {
        queue_depth_gauge_rises_then_returns_to_zero(false).await;
    }

    /// The same backlog ended by a closing NOTIFICATION: the close flush and
    /// discard bypass the run loop's sampling, and an administratively
    /// stopped session stays alive, so the writer's exit must publish the
    /// empty queue itself.
    #[tokio::test]
    async fn bulk_queue_depth_gauge_returns_to_zero_after_a_closing_notification() {
        queue_depth_gauge_rises_then_returns_to_zero(true).await;
    }

    async fn queue_depth_gauge_rises_then_returns_to_zero(close_with_cease: bool) {
        const FRAMES: usize = 200;
        // Shrink both socket buffers so the writer wedges with little data,
        // leaving a large observable backlog in the bulk channel.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.set_recv_buffer_size(4096).unwrap();
            socket.connect(addr).await.unwrap()
        });
        let (server, _) = listener.accept().await.unwrap();
        socket2::SockRef::from(&server)
            .set_send_buffer_size(4096)
            .unwrap();
        let mut peer = connect.await.unwrap();

        let (_read, write) = server.into_split();
        let metrics = BgpMetrics::with_registry(prometheus::Registry::new());
        let handle = spawn(write, 256, metrics.clone(), "depth-peer".to_string(), None);
        handle.bytes.sample_depth(
            &handle.bulk_tx,
            &metrics.claim_outbound_gauges("depth-peer").1,
        );

        // Enqueue a burst far larger than the wedged socket can absorb, so
        // frames pile up faster than the writer can drain them.
        let frame = vec![0u8; 1024];
        for _ in 0..FRAMES {
            handle
                .bulk_tx
                .send(Bytes::from(frame.clone()))
                .await
                .unwrap();
        }

        // Growth: the writer coalesces a batch, parks on the full socket,
        // and records the residual backlog. Poll rather than sleep a fixed
        // interval to stay robust under scheduler jitter.
        let mut depth = 0;
        for _ in 0..200 {
            depth = metrics.peer_outbound_queue_depth("depth-peer");
            if depth > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            depth > 0,
            "expected outbound queue depth > 0 while backlogged, got {depth}"
        );

        let join = handle.join;
        if close_with_cease {
            let mut cease = vec![0xffu8; 16];
            cease.extend_from_slice(&[0, 21, 3, 6, 2]);
            handle.priority_tx.send(Bytes::from(cease)).unwrap();
            drop(handle.bulk_tx);
            drop(handle.priority_tx);
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            assert_eq!(&wire[wire.len() - 21..][18..], &[3, 6, 2]);
        } else {
            // Drain the socket so the writer can flush the whole backlog.
            let mut sink = vec![0u8; FRAMES * 1024];
            peer.read_exact(&mut sink).await.unwrap();
            drop(handle.bulk_tx);
            drop(handle.priority_tx);
        }
        join.await.unwrap().unwrap();

        // Shrink: fully drained, the gauge is walked back to 0.
        assert_eq!(
            metrics.peer_outbound_queue_depth("depth-peer"),
            0,
            "expected outbound queue depth 0 after full drain"
        );
    }
}
