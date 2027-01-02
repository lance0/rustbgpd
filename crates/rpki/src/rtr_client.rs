//! Async RTR client — one tokio task per configured RPKI cache server.
//!
//! Connects via TCP, prefers RTR protocol version 2 for ASPA support, falls
//! back to version 1 on explicit server rejection, and sends VRP updates to
//! the [`VrpManager`](super::vrp_manager::VrpManager).
//!
//! Cache state is modeled as one per-cache epoch — the
//! `(protocol version, session ID, serial)` triple — advanced only as a
//! unit at a validated End of Data. Any identity mismatch mid-stream
//! triggers a full resynchronization (Reset Query), never a splice.
//! Validated data is retained through reconnects and Cache Reset until a
//! full replacement completes or the expire interval passes — except on
//! fatal evidence the cache epoch is invalid (a conflicting unsolicited
//! or duplicate response, or a fatal Error Report), which flushes
//! this cache's data from the merged tables immediately (see
//! `SessionEndDisposition`). Where 8210bis calls for it, an Error
//! Report is sent best-effort before the session is dropped — never in
//! response to a received Error Report. Each transaction is bounded by a
//! deadline and record/byte budgets. See the crate-level docs for the
//! supported RFC 8210 / 8210bis subset.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant as TokioInstant;
use tracing::{debug, error, info, warn};

use crate::aspa::AspaRecord;
use crate::rtr_codec::{RtrDecodeError, RtrEncodeError, RtrPdu};
use crate::vrp::VrpEntry;
use crate::vrp_manager::{CacheUpdateHandle, EnhancedVrpUpdate};

/// Maximum read buffer size (256 KiB).
const MAX_READ_BUF: usize = 256 * 1024;

/// Protocol ceiling for one PDU — 8210bis §5.1: the Length field "MUST
/// NOT exceed 65,535 octets". The read buffer above is a transport
/// buffer and stays larger; this is the per-frame acceptance limit. An
/// over-limit length field is corrupt framing (Error Code 0).
const MAX_PDU_LEN: usize = 65_535;

/// Maximum bytes of peer-supplied RTR error text emitted in one log field.
const MAX_LOGGED_ERROR_TEXT_BYTES: usize = 512;
/// Visible mark appended when escaped error text is shortened.
const ERROR_TEXT_TRUNCATION_MARK: &str = "...";

/// Escape peer-supplied RTR Error Report text to printable ASCII and bound it
/// for logging. `RtrError::ServerError.text` stays verbatim for library
/// callers; every log site passes it through this helper.
fn sanitized_error_text(text: &str) -> String {
    let escaped_len = text.chars().fold(0usize, |total, character| {
        total.saturating_add(character.escape_default().count())
    });
    if escaped_len <= MAX_LOGGED_ERROR_TEXT_BYTES {
        return text.chars().flat_map(char::escape_default).collect();
    }
    let limit = MAX_LOGGED_ERROR_TEXT_BYTES - ERROR_TEXT_TRUNCATION_MARK.len();
    let mut out = String::with_capacity(MAX_LOGGED_ERROR_TEXT_BYTES);
    for character in text.chars() {
        let escaped_len = character.escape_default().count();
        if out.len() + escaped_len > limit {
            break;
        }
        out.extend(character.escape_default());
    }
    out.push_str(ERROR_TEXT_TRUNCATION_MARK);
    out
}

/// Display peer-supplied server-error text through the log sanitizer without
/// changing the public `RtrError` value or its `Display` implementation.
struct LoggableRtrError<'a>(&'a RtrError);

impl std::fmt::Display for LoggableRtrError<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            RtrError::ServerError { code, text } => write!(
                formatter,
                "server error (code {code}): {}",
                sanitized_error_text(text)
            ),
            other => write!(formatter, "{other}"),
        }
    }
}

// 8210bis §6 legal bounds for the End of Data timing parameters. The
// refresh/retry minimums are 1 s, which every non-zero value already
// satisfies; an End of Data zero is handled as "not provided" (see
// `apply_eod_timers`), and a configured zero is raised to the minimum
// and a configured retry or expire is capped at its maximum (see
// `configured_interval` and `configured_expire`).
const REFRESH_RETRY_MIN_SECS: u64 = 1;
const REFRESH_MAX_SECS: u64 = 86_400;
const RETRY_MAX_SECS: u64 = 7_200;
const EXPIRE_MIN_SECS: u64 = 600;
/// RFC 8210 §6 maximum Expire Interval (two days): the longest a router may
/// retain a cache's data without a fresh End of Data. Also the upper
/// bound for an operator `max_expire_interval`.
pub const EXPIRE_MAX_SECS: u64 = 172_800;

/// Wall-clock budget for one RTR transaction (query → End of Data).
/// A full production table transfers in seconds; a cache that cannot
/// complete within this window is broken or hostile.
const TRANSACTION_DEADLINE: Duration = Duration::from_mins(5);

/// Default record budget for one RTR transaction (VRPs + ASPAs, announce +
/// withdraw). The global VRP set is well under 1M; 4M leaves years of
/// headroom. A configured `max_records_per_cache` above this raises the
/// transaction cap with it; the wire-byte budget bounds collection memory.
const MAX_TRANSACTION_RECORDS: usize = 4_000_000;

/// Wire-byte budget for one RTR transaction.
const MAX_TRANSACTION_BYTES: usize = 256 * 1024 * 1024;

/// Default cap on the RPKI records one cache may hold: VRPs plus ASPA
/// provider ASNs. The global RPKI publishes about 1.03M VRPs in 2026, so
/// this is roughly four times one complete set.
pub const DEFAULT_MAX_CACHE_RECORDS: usize = 4_000_000;

/// Default cap on the RPKI records held across every cache of a daemon,
/// counted as for [`DEFAULT_MAX_CACHE_RECORDS`]. Three complete caches use
/// about a third of it.
pub const DEFAULT_MAX_TOTAL_RECORDS: usize = 10_000_000;

/// Shared cap on the RPKI records held by every [`RtrClient`] attached to
/// it, counted as VRPs plus ASPA provider ASNs.
///
/// Each client charges records while it decodes a transaction, so a cache
/// is refused before its data is allocated past the cap. Accepted data
/// stays charged for as long as it exists: queued for the
/// [`VrpManager`](crate::VrpManager) or held there, until it is replaced,
/// flushed or expires. A full
/// resynchronization charges the new set while the old one is still held.
#[derive(Debug)]
pub struct RecordBudget {
    limit: usize,
    used: AtomicUsize,
}

impl RecordBudget {
    /// A budget of `limit` records shared by the clients given it.
    #[must_use]
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
        })
    }

    /// The configured record limit.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Records currently charged against this budget.
    #[must_use]
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    fn reserve(&self, records: usize) -> bool {
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(records)
                    .filter(|total| *total <= self.limit)
            })
            .is_ok()
    }

    fn release(&self, records: usize) {
        self.used.fetch_sub(records, Ordering::AcqRel);
    }
}

/// Records charged to a [`RecordBudget`]. A transaction charges one while
/// it decodes. At End of Data the charge moves with the update to the
/// manager, which keeps it with that cache's data until the data is
/// replaced or removed. Dropping it releases the charge.
#[derive(Debug)]
pub(crate) struct Reservation {
    budget: Arc<RecordBudget>,
    /// Shared with the client from End of Data through commit or discard.
    /// Only announcements count towards this limit.
    cache: Option<Arc<AtomicUsize>>,
    /// All charged records, withdrawals included.
    records: usize,
    /// The withdrawals among `records`. They are charged only while their
    /// update is staged or queued, and released once it is applied.
    withdrawn: usize,
}

impl Reservation {
    pub(crate) fn new(budget: Arc<RecordBudget>) -> Self {
        Self {
            budget,
            cache: None,
            records: 0,
            withdrawn: 0,
        }
    }

    fn clear(&mut self) {
        if self.records == 0 {
            return;
        }
        if let Some(cache) = self.cache.take() {
            cache.fetch_sub(self.announced(), Ordering::AcqRel);
        }
        self.withdrawn = 0;
        self.budget.release(std::mem::take(&mut self.records));
    }

    /// Charged announcements, the part that becomes held data.
    fn announced(&self) -> usize {
        self.records - self.withdrawn
    }

    /// Release the withdrawals' share once nothing holds them any more.
    pub(crate) fn release_withdrawn(&mut self) {
        let withdrawn = std::mem::take(&mut self.withdrawn);
        self.records -= withdrawn;
        self.budget.release(withdrawn);
    }

    /// The manager owns the applied table. Refund only its surplus: a
    /// store of the new size would erase later updates already in the queue.
    pub(crate) fn retain(&mut self, live: usize) {
        if self.records == live {
            return;
        }
        let surplus = self.announced() - live;
        if let Some(cache) = &self.cache {
            cache.fetch_sub(surplus, Ordering::AcqRel);
        }
        self.budget.release(self.records - live);
        self.records = live;
        self.withdrawn = 0;
    }

    /// A charge of `records` already reserved on `budget`.
    #[cfg(test)]
    pub(crate) fn charged(budget: &Arc<RecordBudget>, records: usize, withdrawn: usize) -> Self {
        assert!(budget.reserve(records + withdrawn));
        Self {
            budget: Arc::clone(budget),
            cache: None,
            records: records + withdrawn,
            withdrawn,
        }
    }

    /// Take over `other`'s charge, which must come from the same budget.
    pub(crate) fn absorb(&mut self, mut other: Self) {
        debug_assert!(Arc::ptr_eq(&self.budget, &other.budget));
        let generation = |r: &Self| r.cache.as_ref().map(Arc::as_ptr);
        debug_assert_eq!(generation(self), generation(&other));
        self.records += std::mem::take(&mut other.records);
        self.withdrawn += std::mem::take(&mut other.withdrawn);
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.clear();
    }
}

/// After falling back to RTR v1, how long a healthy v1 session runs before
/// the client reconnects to probe v2 again. 8210bis §7: a router "MUST
/// attempt to open" each session at the highest version it implements,
/// and a version can only change on a new transport connection, so a
/// fallback that a transient failure caused is retried on a later
/// connection instead of pinning v1 for the life of the process.
const V2_REPROBE_INTERVAL: Duration = Duration::from_hours(1);

/// Maximum in-transaction restarts (identity mismatch, Cache Reset)
/// before the connection is dropped and retries are paced by
/// `retry_interval`.
const MAX_TRANSACTION_RESTARTS: u8 = 2;

/// Cap on the erroneous-PDU copy embedded in an outgoing Error Report
/// (8210bis §5.8 permits truncation; at least the first four octets
/// must be kept).
const ERROR_PDU_TRUNCATE: usize = 512;

/// Write budget for a teardown Error Report. Emission is best-effort:
/// a cache that has stopped reading must not delay the session drop.
const ERROR_REPORT_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// RFC 1982 serial-number order: `new` is the same as or after `old`.
fn serial_not_before(old: u32, new: u32) -> bool {
    new.wrapping_sub(old) < (1 << 31)
}

/// One cache epoch: the `(protocol version, session ID, serial)` triple
/// identifying a coherent cache state.
///
/// The three values advance together and are only ever set as a unit, at a
/// validated End of Data. Incremental (Serial Query) data may only be
/// spliced onto a table whose epoch matches the response identity; any
/// mismatch forces a full resynchronization via Reset Query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheEpoch {
    version: u8,
    session_id: u16,
    serial: u32,
    /// The next query must be a Reset Query: the cache or the manager asked
    /// for it, the cache's serials no longer match, or the client refused the
    /// update from `serial`, which the same Serial Query would bring again.
    /// The epoch itself stays: it still names the held data and its protocol
    /// version, so a connection that closes early is not taken for a refusal
    /// of version 2.
    full_table_due: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueryKind {
    Reset,
    Serial,
}

#[derive(Clone, Copy)]
enum ResponsePhase {
    Idle(Option<u16>),
    /// The session of the open response, if any, and the query it answers.
    Fetch(Option<u16>, QueryKind),
}

// Unlike a stale answer to a query, this contradicts an established
// identity outside the response sequence. Keep the frame for §5.1.
const CONFLICTING_RESPONSE: &str = "conflicting session ID in unexpected RTR response";

// 8210bis-32 §5.5: every payload PDU that answers a Reset Query announces.
const WITHDRAWAL_IN_FULL_TABLE: &str = "withdrawal in the answer to a Reset Query";

/// Disposition of the cache's held data when a session ends
/// (8210bis §13).
///
/// Every session-ending event classifies as exactly one of these. The
/// epoch and the data are decided separately, because a cache can
/// invalidate its serial epoch without invalidating the data that epoch
/// produced:
///
/// * `RetainAndRetry` — the held data and its epoch both survive:
///   ordinary transport loss, Transport Failure (Error Report code 10),
///   Cache Restart (code 12, §9.1), and the unsupported-version fallback
///   (code 4, §13: "data previously learned need not be flushed"). The next
///   query may still be incremental, unless the client refused an
///   incremental update ([`CacheEpoch::full_table_due`]). Data is kept
///   until the expire interval passes without a fresh End of Data.
/// * `ResyncAndRetain` — the data stays but its serial is void. The
///   cache's serial numbers are no longer commensurate with the held
///   ones, so the next query must be a full Reset Query (§8.1); the
///   validated set it replaces stays live meanwhile (§11: "it SHOULD
///   retain the data from the previous cache until it has a full set of
///   data"). Cache Reset (§5.6) is the protocol's own name for this
///   event; a session-ID mismatch (§5.1) is the same event reported as
///   an error rather than as a Cache Reset.
/// * `FlushAndDrop` — the held data itself is gone: the expire interval
///   elapsed (§6) or the cache sent a fatal Error Report, Cache
///   Shutdown (code 13, §9.2 — the operator wants clients to flush) in
///   particular. This cache's VRPs/ASPAs are removed from the merged
///   tables immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEndDisposition {
    /// Keep validated data and its epoch; reconnect and resume.
    RetainAndRetry,
    /// Keep validated data, void its serial; reconnect and resynchronize
    /// with a Reset Query.
    ResyncAndRetain,
    /// Flush this cache's data now and drop the session.
    FlushAndDrop,
}

/// One cache's change to the merged tables, as the VRP manager applies it:
/// a full table, a serial delta, or the removal of the cache's data.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum VrpUpdate {
    /// Full table replacement from a Reset Query response.
    FullTable {
        /// The cache server that sent this table.
        server: SocketAddr,
        /// All VRP entries from the full reset.
        entries: Vec<VrpEntry>,
        /// All ASPA records from the full reset (RTR v2 only).
        aspa_records: Vec<AspaRecord>,
    },
    /// Incremental delta from a Serial Query response.
    IncrementalUpdate {
        /// The cache server that sent this delta.
        server: SocketAddr,
        /// Newly announced VRP entries.
        announced: Vec<VrpEntry>,
        /// Withdrawn VRP entries.
        withdrawn: Vec<VrpEntry>,
        /// Newly announced ASPA records (RTR v2 only).
        aspa_announced: Vec<AspaRecord>,
        /// Withdrawn ASPA records (RTR v2 only).
        aspa_withdrawn: Vec<AspaRecord>,
    },
    /// Remove this cache's entries from the merged tables on flush or expiry.
    ServerDown {
        /// The cache server whose data should be removed.
        server: SocketAddr,
    },
}

/// Configuration for a single RTR cache server connection.
///
/// `#[non_exhaustive]`: build with [`RtrClientConfig::new`] and override any
/// timer fields in place.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RtrClientConfig {
    /// TCP address of the RTR cache server.
    pub server_addr: SocketAddr,
    /// Operator-configured cache label for logs; None uses `server_addr`.
    cache_label: Option<String>,
    /// Seconds between Serial Query polls. Values below the RFC 8210 §6
    /// minimum of 1 second are raised to 1 second with a warning; no upper
    /// bound is applied to the configured value.
    pub refresh_interval: u64,
    /// Seconds before retrying after a failed connection. Bounded to the
    /// RFC 8210 §6 range of 1 to 7200 seconds with a warning: zero is
    /// raised to 1 second and a value above 7200 seconds is clamped down
    /// to it.
    pub retry_interval: u64,
    /// Seconds after which cached VRPs are considered stale, until the
    /// cache's End of Data supplies its own expire. Zero is raised to the
    /// RFC 8210 §6 minimum of 600 seconds and a value above the §6
    /// two-day maximum (172800 seconds) is clamped down to it, each with
    /// a warning; a non-zero value below the minimum is kept, since
    /// expiring early is safe. A value not above `refresh_interval` or
    /// `retry_interval` is kept as configured: no data is held before the
    /// first End of Data, and from then on the refresh and retry are
    /// lowered below the effective expire (§6).
    pub expire_interval: u64,
    /// Operator ceiling on the effective expire interval in seconds.
    /// The cache-advertised End of Data expire (and `expire_interval`)
    /// is clamped down to it, so data older than this is discarded
    /// regardless of what the cache says. `None`: only the §6 two-day
    /// maximum applies. `Some` is bounded like `expire_interval`: zero
    /// is raised to 600 seconds and a value above 172800 seconds is
    /// clamped down to it, with a warning; a ceiling or cache expire not
    /// above `refresh_interval` or `retry_interval` lowers them below the
    /// effective expire at End of Data.
    pub max_expire_interval: Option<u64>,
}

impl RtrClientConfig {
    /// Construct a configuration for `server_addr` with the RFC 8210 §6
    /// default timers (`refresh_interval = 3600`, `retry_interval = 600`,
    /// `expire_interval = 7200`, `max_expire_interval = None`).
    #[must_use]
    pub const fn new(server_addr: SocketAddr) -> Self {
        Self {
            server_addr,
            cache_label: None,
            refresh_interval: 3600,
            retry_interval: 600,
            expire_interval: 7200,
            max_expire_interval: None,
        }
    }

    /// Set the operator-configured name shown in RTR client logs.
    #[must_use]
    pub fn with_cache_label(mut self, label: impl Into<String>) -> Self {
        self.cache_label = Some(label.into());
        self
    }
}

/// Which configured RPKI record limit refused an RTR transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordLimitKind {
    /// The per-cache record cap set by [`RtrClient::with_record_limits`].
    PerCache,
    /// The shared [`RecordBudget`] total.
    Total,
}

/// Per-cache-server RTR client.
///
/// Runs as a single tokio task: connects, exchanges RTR PDUs, sends VRP and
/// ASPA updates to the manager through its [`CacheUpdateHandle`], and
/// reconnects on failure.
pub struct RtrClient {
    config: RtrClientConfig,
    /// Operator-configured cache label shown in logs.
    cache_label: String,
    /// The cache epoch backing the currently held data, if any.
    epoch: Option<CacheEpoch>,
    enhanced_tx: CacheUpdateHandle,
    refresh_interval: Duration,
    retry_interval: Duration,
    expire_interval: Duration,
    last_end_of_data_at: Option<TokioInstant>,
    data_expires_at: Option<TokioInstant>,
    /// Protocol version used for the current connection attempt
    /// (2 = ASPA capable, 1 = VRP only).
    negotiated_version: u8,
    /// Whether §7 version negotiation has completed for the current
    /// transport session: flips when the cache's first response PDU at
    /// the attempted version is accepted (normally the Cache Response
    /// that "opens" the session), and resets on every new connection.
    /// Until then, Serial Notify PDUs are ignored regardless of their
    /// version field (§5.2/§7).
    negotiation_complete: bool,
    /// The v1 fallback's next upgrade attempt. Stays armed during the
    /// probe until v2 End of Data, even if a reset invalidates the serial.
    v2_reprobe_at: Option<TokioInstant>,
    /// Per-transaction budgets (consts in production; shrunk in tests).
    transaction_deadline: Duration,
    max_transaction_records: usize,
    max_transaction_bytes: usize,
    /// Records this cache may hold; see [`Self::with_record_limits`].
    max_records: usize,
    /// Cap shared with the daemon's other clients.
    record_budget: Arc<RecordBudget>,
    /// Applied records plus queued announcements since the last Reset
    /// Query. Each full table starts a new counter so a delayed commit
    /// from an older generation cannot refund the new one.
    held_records: Arc<AtomicUsize>,
    /// Told the effective expire interval (seconds) at start and after
    /// every End of Data; see [`Self::with_expire_observer`].
    expire_observer: Option<Box<dyn Fn(u64) + Send + Sync>>,
    /// Told each time the client restarts after a panic; see
    /// [`Self::with_restart_observer`].
    restart_observer: Option<Box<dyn Fn() + Send + Sync>>,
    /// Told when a record limit refuses a transfer; see
    /// [`Self::with_record_limit_observer`].
    record_limit_observer: Option<Box<dyn Fn(RecordLimitKind) + Send + Sync>>,
    /// The manager's resync request count this client has answered; see
    /// [`Self::take_resync_request`].
    resync_seen: u64,
    /// Opens every transport connection to the cache; see
    /// [`Self::with_dialer`]. `None` is a plain `TcpStream::connect`.
    dialer: Option<RtrDialer>,
    /// Peer of the latest connection. A dialer can reach another cache, whose
    /// serials do not continue the held ones even if the session IDs match.
    last_peer: Option<SocketAddr>,
}

/// Drive `future` to completion, or to `None` if it panics. The panic hook
/// has already reported the panic; the future is dropped without another
/// poll.
pub(crate) async fn catch_panic<F: Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        // Unwind safety: the panicked future is never polled again, and its
        // locals (the stream, the staged transaction and its record charge)
        // were dropped by the unwind. What outlives it is the `RtrClient`
        // the future borrowed, used only by `restart_after_panic`.
        // `commit_end_of_data` changes its End of Data state immediately
        // before the update is sent, so:
        // - `held_records`, `last_end_of_data_at`, `data_expires_at` and
        //   `epoch` describe data the manager was sent. The next query after
        //   the restart is a Reset Query regardless.
        // - `refresh_interval`, `retry_interval`, `expire_interval` (and the
        //   expire observer's gauge) can be from an undelivered End of Data
        //   only if the expire observer itself panicked. They are the
        //   cache's own advertised timers, each already bounded, and the
        //   retry sleep is capped at the expiry instant whatever their
        //   relation.
        // - `negotiated_version`, `negotiation_complete`, `v2_reprobe_at`:
        //   connection state that every new connection attempt re-derives.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| future.as_mut().poll(cx)))
            .map_or(Poll::Ready(None), |poll| poll.map(Some))
    })
    .await
}

/// Bound a configured refresh/retry interval to the §6 minimum and the
/// given maximum, warning with both values. Zero would poll or reconnect
/// with no delay. A retry above its maximum would, before any End of Data
/// has lowered it, park the reconnect sleep at tokio's far-future deadline
/// so the client never retried.
fn configured_interval(cache: &str, timer: &'static str, value: u64, max: u64) -> Duration {
    let bounded = value.clamp(REFRESH_RETRY_MIN_SECS, max);
    if bounded != value {
        warn!(
            cache = %cache, server = %cache,
            timer,
            value,
            bounded,
            "RTR configured timer outside the §6 range, bounded"
        );
    }
    Duration::from_secs(bounded)
}

/// Bound a configured expire interval or ceiling to the §6 range,
/// warning with both values. Zero is raised to the 600 s minimum: it
/// would otherwise arm expiry at the End of Data instant whenever the
/// cache omits its expire, flushing the table just fetched. A value above
/// the two-day maximum is clamped down to it — the longest retention a
/// cache can legally indicate, and a deadline the timer can represent. A
/// non-zero value below the minimum is kept, as at End of Data: expiring
/// early is safe.
fn configured_expire(cache: &str, timer: &'static str, value: u64) -> u64 {
    let bounded = if value == 0 {
        EXPIRE_MIN_SECS
    } else {
        value.min(EXPIRE_MAX_SECS)
    };
    if bounded != value {
        warn!(
            cache = %cache, server = %cache,
            timer,
            value,
            bounded,
            "RTR configured expire outside the §6 range, bounded"
        );
    }
    bounded
}

/// Boxed connection opener installed by [`RtrClient::with_dialer`].
type RtrDialer = Box<
    dyn Fn(SocketAddr) -> Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send>>
        + Send
        + Sync,
>;

impl RtrClient {
    /// Create a new RTR client that reports to the [`VrpManager`](crate::VrpManager)
    /// owning `updates`: pass the update handle from
    /// [`CacheInventoryAttachment::new`](crate::CacheInventoryAttachment::new).
    #[must_use]
    pub fn new(mut config: RtrClientConfig, updates: CacheUpdateHandle) -> Self {
        let server = config.server_addr;
        let cache_label = config
            .cache_label
            .clone()
            .unwrap_or_else(|| server.to_string());
        config.max_expire_interval = config
            .max_expire_interval
            .map(|max| configured_expire(&cache_label, "max_expire", max));
        let expire = configured_expire(&cache_label, "expire", config.expire_interval);
        Self {
            // No refresh ceiling: refresh is first used after an End of
            // Data, which keeps it below the bounded expire.
            refresh_interval: configured_interval(
                &cache_label,
                "refresh",
                config.refresh_interval,
                u64::MAX,
            ),
            retry_interval: configured_interval(
                &cache_label,
                "retry",
                config.retry_interval,
                RETRY_MAX_SECS,
            ),
            expire_interval: Duration::from_secs(
                config
                    .max_expire_interval
                    .map_or(expire, |max| expire.min(max)),
            ),
            last_end_of_data_at: None,
            data_expires_at: None,
            enhanced_tx: updates,
            config,
            cache_label,
            epoch: None,
            negotiated_version: crate::rtr_codec::RTR_VERSION_2,
            negotiation_complete: false,
            v2_reprobe_at: None,
            transaction_deadline: TRANSACTION_DEADLINE,
            max_transaction_records: MAX_TRANSACTION_RECORDS,
            max_transaction_bytes: MAX_TRANSACTION_BYTES,
            max_records: DEFAULT_MAX_CACHE_RECORDS,
            record_budget: RecordBudget::new(DEFAULT_MAX_TOTAL_RECORDS),
            held_records: Arc::default(),
            expire_observer: None,
            restart_observer: None,
            record_limit_observer: None,
            resync_seen: 0,
            dialer: None,
            last_peer: None,
        }
    }

    /// Address of the latest connection, or the configured label before the
    /// first one.
    fn server_label(&self) -> String {
        self.last_peer
            .map_or_else(|| self.cache_label.clone(), |peer| peer.to_string())
    }

    /// Cap the RPKI records this cache may hold at `max_records` and charge
    /// them to `budget`, which the daemon shares across all of its clients.
    /// Records are VRPs plus ASPA provider ASNs.
    ///
    /// A transaction that would exceed either cap is refused while it is
    /// decoded, before its records are published or applied. Each accepted
    /// update carries its charge to the [`VrpManager`](crate::VrpManager),
    /// which counts distinct VRPs and current ASPA providers after applying
    /// it. Queued announcements still count against both caps, and queued
    /// withdrawals against the shared cap. On refusal the session ends
    /// with [`RtrError::RecordLimit`], the cache's previously accepted
    /// data is kept, and the next connection asks for a full table with a
    /// Reset Query. If no full table fits, the kept data is dropped when it
    /// expires. Without this call a client uses
    /// [`DEFAULT_MAX_CACHE_RECORDS`] and its own [`DEFAULT_MAX_TOTAL_RECORDS`]
    /// budget.
    #[must_use]
    pub fn with_record_limits(mut self, max_records: usize, budget: Arc<RecordBudget>) -> Self {
        self.max_records = max_records;
        // A configured per-cache cap above the default transaction cap
        // raises the transaction cap with it: the fixed 4M default would
        // refuse a config the operator raised on purpose. The wire-byte
        // budget backstops the raise, and how early it binds depends on
        // the PDU mix: 268435456 bytes allows at most 22M records (the
        // 12-byte ASPA withdrawal PDU, the smallest) and larger PDUs hit
        // it sooner (8.4M of the 32-byte IPv6 Prefix PDU), so a
        // transaction between those points fails on bytes even with a
        // 10M record cap. Staging adds allocation beyond the wire bytes
        // (about 2.7x: 32 B per 12 B withdrawal, 24 B per 20 B IPv4
        // PDU).
        self.max_transaction_records = MAX_TRANSACTION_RECORDS.max(max_records);
        self.record_budget = budget;
        self
    }

    /// Charge `records` announced by the transaction in progress against
    /// this cache's cap and the shared budget.
    fn charge(
        &self,
        reservation: &mut Reservation,
        is_reset: bool,
        records: usize,
    ) -> Result<(), RtrError> {
        // A full table replaces the held data; a delta adds to it.
        let base = if is_reset {
            0
        } else {
            self.held_records.load(Ordering::Acquire)
        };
        if base
            .saturating_add(reservation.announced())
            .saturating_add(records)
            > self.max_records
        {
            self.observe_record_limit(RecordLimitKind::PerCache);
            return Err(RtrError::RecordLimit(if is_reset {
                "full table exceeds the per-cache record limit"
            } else {
                "serial update would exceed the per-cache record limit"
            }));
        }
        if !self.record_budget.reserve(records) {
            self.observe_record_limit(RecordLimitKind::Total);
            return Err(RtrError::RecordLimit("total RPKI record limit reached"));
        }
        reservation.records += records;
        Ok(())
    }

    /// Charge one staged withdrawal against the shared budget only: it adds
    /// nothing to the cache's held data, but its update takes memory until
    /// it is applied.
    fn charge_withdrawal(&self, reservation: &mut Reservation) -> Result<(), RtrError> {
        if !self.record_budget.reserve(1) {
            self.observe_record_limit(RecordLimitKind::Total);
            return Err(RtrError::RecordLimit("total RPKI record limit reached"));
        }
        reservation.records += 1;
        reservation.withdrawn += 1;
        Ok(())
    }

    async fn send_enhanced(&self, update: EnhancedVrpUpdate) {
        let _ = self.enhanced_tx.0.send(update).await;
    }

    /// Report the effective expire interval (seconds) to `observer` at
    /// start and after every End of Data — the hook behind the
    /// `bgp_rpki_cache_effective_expire_seconds` gauge.
    #[must_use]
    pub fn with_expire_observer(mut self, observer: impl Fn(u64) + Send + Sync + 'static) -> Self {
        self.expire_observer = Some(Box::new(observer));
        self
    }

    /// Call `observer` each time [`Self::run`] recovers from a panic by
    /// restarting the cache's session — the hook behind the
    /// `bgp_rpki_rtr_client_restarts_total` counter.
    #[must_use]
    pub fn with_restart_observer(mut self, observer: impl Fn() + Send + Sync + 'static) -> Self {
        self.restart_observer = Some(Box::new(observer));
        self
    }

    /// Call `observer` each time a transfer exceeds `max_records_per_cache`
    /// ([`RecordLimitKind::PerCache`]) or the shared total record budget
    /// ([`RecordLimitKind::Total`]). The cache's last accepted data is retained
    /// and the next connection asks for a full table with a Reset Query. This
    /// is the hook behind `bgp_rpki_rtr_record_limit_refusals_total`.
    #[must_use]
    pub fn with_record_limit_observer(
        mut self,
        observer: impl Fn(RecordLimitKind) + Send + Sync + 'static,
    ) -> Self {
        self.record_limit_observer = Some(Box::new(observer));
        self
    }

    fn observe_expire(&self) {
        if let Some(observer) = &self.expire_observer {
            observer(self.expire_interval.as_secs());
        }
    }

    fn observe_record_limit(&self, kind: RecordLimitKind) {
        if let Some(observer) = &self.record_limit_observer {
            observer(kind);
        }
    }

    /// Open every transport connection through `dial` instead of a plain
    /// `TcpStream::connect`. The embedding daemon uses this to install
    /// socket options such as TCP MD5 or TCP-AO before connect; a dial
    /// error is a failed connection attempt that is retried after the
    /// retry interval, never a plaintext fallback.
    #[must_use]
    pub fn with_dialer<F, Fut>(mut self, dial: F) -> Self
    where
        F: Fn(SocketAddr) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = std::io::Result<TcpStream>> + Send + 'static,
    {
        self.dialer = Some(Box::new(move |addr| Box::pin(dial(addr))));
        self
    }

    async fn dial(&mut self) -> std::io::Result<TcpStream> {
        let connect = async {
            let stream = match &self.dialer {
                Some(dial) => dial(self.config.server_addr).await,
                None => TcpStream::connect(self.config.server_addr).await,
            }?;
            socket2::SockRef::from(&stream).set_keepalive(true)?;
            Ok(stream)
        };
        // §6: held data MUST NOT be kept past its expire interval. A
        // connection attempt that hangs past that instant ends there, and
        // the failed-attempt path flushes the expired data.
        let stream = match self.data_expires_at {
            None => connect.await,
            Some(expires_at) => tokio::time::timeout_at(expires_at, connect)
                .await
                .unwrap_or_else(|_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "held RTR data expired while connecting",
                    ))
                }),
        }?;
        if let Ok(peer) = stream.peer_addr()
            && self.last_peer.replace(peer).is_some_and(|old| old != peer)
        {
            // As after a fallback to v1: the data stays until its expiry, but
            // the next query is a Reset Query and this cache may refuse v2.
            self.epoch = None;
        }
        Ok(stream)
    }

    /// Main event loop — connects, keeps the RTR session open, and reconnects
    /// on failure.
    ///
    /// A panic while connecting or running a session is handled as a lost
    /// session: the cache's validated data is retained until its expire
    /// interval, and the client reconnects after the retry interval and
    /// resynchronizes with a Reset Query.
    pub async fn run(mut self) {
        self.observe_expire();
        loop {
            self.prepare_fresh_connection_attempt();
            match catch_panic(self.connect_and_run()).await {
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    warn!(
                        cache = %self.cache_label, server = %self.server_label(),
                        error = %e,
                        "RTR connection failed"
                    );
                    self.handle_disconnected_session(false).await;
                }
                None => self.restart_after_panic().await,
            }
        }
    }

    /// Recover from a panic in a connection attempt or session, whose
    /// stream the unwind already closed. The held data and its expiry
    /// instant are kept, exactly as for a dropped connection. The next query
    /// is a Reset Query: a full table is the one response known to match what
    /// the manager holds, whatever the panic interrupted.
    ///
    /// The expiry instant always belongs to data the manager was sent.
    /// [`Self::commit_end_of_data`] sets it immediately before the update is
    /// sent, with nothing that can panic in between, so a panic cannot leave
    /// an undelivered End of Data's deadline on the previous data, and
    /// delivered data never lacks a deadline.
    async fn restart_after_panic(&mut self) {
        error!(
            cache = %self.cache_label, server = %self.server_label(),
            "RTR client panicked; restarting its session with the held data retained"
        );
        if let Some(observer) = &self.restart_observer {
            observer();
        }
        self.send_enhanced(EnhancedVrpUpdate::Disconnected {
            server: self.config.server_addr,
            flush: false,
        })
        .await;
        self.require_full_table();
        self.handle_disconnected_session(false).await;
    }

    /// Whether the manager has asked for a full table since the last call.
    /// It asks after losing one of this cache's updates: the held epoch then
    /// describes data the manager does not have, so the next query is a Reset
    /// Query. The data's expiry instant is kept; the manager enforces the
    /// earlier one of the data it still holds.
    fn take_resync_request(&mut self) -> bool {
        let requested = self
            .enhanced_tx
            .1
            .borrow()
            .get(&self.config.server_addr)
            .copied()
            .unwrap_or(0);
        if requested == self.resync_seen {
            return false;
        }
        self.resync_seen = requested;
        self.require_full_table();
        true
    }

    /// Make the next query a Reset Query. The held data and its expiry stay.
    fn require_full_table(&mut self) {
        if let Some(epoch) = &mut self.epoch {
            epoch.full_table_due = true;
        }
    }

    fn prepare_fresh_connection_attempt(&mut self) {
        if self.take_resync_request() {
            info!(
                cache = %self.cache_label, server = %self.server_label(),
                "RTR resynchronization requested by the VRP manager; next query is a Reset Query"
            );
        }
        // Resume at the held version except for the hourly v2 probe.
        // Without a serial, keep the fallback version across retries.
        if let Some(epoch) = self.epoch {
            self.negotiated_version = epoch.version;
        }
        if self.v2_reprobe_due() {
            // The held v1 data stays live: the probe is a v2 Reset Query,
            // and a refusal falls straight back to v1 with that epoch.
            self.negotiated_version = crate::rtr_codec::RTR_VERSION_2;
        }
    }

    /// A fallback to v1 is old enough to try v2 again.
    fn v2_reprobe_due(&self) -> bool {
        self.negotiated_version != crate::rtr_codec::RTR_VERSION_2
            && self
                .v2_reprobe_at
                .is_some_and(|at| TokioInstant::now() >= at)
    }

    async fn connect_and_run(&mut self) -> Result<(), std::io::Error> {
        let last_peer = self.last_peer;
        let mut stream = self.dial().await?;
        if last_peer.is_some() && self.last_peer != last_peer {
            // A refusal of v2 says nothing about another server. Only the first
            // dial of an attempt starts over: if the fallback dial did too,
            // v1-only servers that take turns would never send a table.
            self.negotiated_version = crate::rtr_codec::RTR_VERSION_2;
            self.v2_reprobe_at = None;
        }
        let mut disconnect_sent = false;
        self.send_enhanced(EnhancedVrpUpdate::Connected {
            server: self.config.server_addr,
        })
        .await;
        info!(
            cache = %self.cache_label, server = %self.server_label(),
            rtr_version = self.negotiated_version,
            "RTR connected"
        );

        if let Err(error) = self.run_session(&mut stream).await {
            // Close before flushing/retrying so the cache sees the drop
            // (the teardown Error Report, if any, was already sent).
            drop(stream);
            if self.should_fallback_to_v1(&error) {
                self.send_enhanced(EnhancedVrpUpdate::Disconnected {
                    server: self.config.server_addr,
                    flush: false,
                })
                .await;
                info!(
                    cache = %self.cache_label, server = %self.server_label(),
                    error = %LoggableRtrError(&error),
                    "RTR v2 negotiation failed, falling back to v1 (no ASPA)"
                );
                let refusing_peer = self.last_peer;
                self.run_v1_fallback_session().await;
                // A different fallback server has not refused v2. Wait until
                // its v1 session ends so it can deliver a table first.
                if self.last_peer != refusing_peer
                    && let Some(deadline) = &mut self.v2_reprobe_at
                {
                    *deadline = TokioInstant::now();
                }
                return Ok(());
            }

            warn!(
                cache = %self.cache_label, server = %self.server_label(),
                error = %LoggableRtrError(&error),
                "RTR session ended"
            );
            disconnect_sent = true;
            if error.disposition() != SessionEndDisposition::FlushAndDrop {
                self.send_enhanced(EnhancedVrpUpdate::Disconnected {
                    server: self.config.server_addr,
                    flush: false,
                })
                .await;
            }
            self.end_session(&error).await;
        }

        if !disconnect_sent {
            self.send_enhanced(EnhancedVrpUpdate::Disconnected {
                server: self.config.server_addr,
                flush: false,
            })
            .await;
        }

        Ok(())
    }

    /// Apply the error's [`SessionEndDisposition`] and pace the retry.
    async fn end_session(&mut self, error: &RtrError) {
        let disposition = error.disposition();
        if disposition == SessionEndDisposition::ResyncAndRetain {
            // Serial numbers are no longer commensurate with the held
            // ones, so the epoch cannot carry an incremental query. The
            // data that the full table will replace stays live — the same
            // retain-and-resynchronize shape the in-transaction
            // serial-regression path already takes.
            self.require_full_table();
        }
        self.handle_disconnected_session(disposition == SessionEndDisposition::FlushAndDrop)
            .await;
    }

    fn should_fallback_to_v1(&self, error: &RtrError) -> bool {
        if self.negotiated_version != crate::rtr_codec::RTR_VERSION_2 {
            return false;
        }
        // Explicit "Unsupported Protocol Version" error (code 4).
        if matches!(error, RtrError::ServerError { code: 4, .. }) {
            return true;
        }
        // Server closed the connection, answered with a lower version byte
        // or never answered, before this attempt's version was accepted: no epoch is
        // held, or the held epoch is from v1 and this attempt probes v2.
        // Real-world caches like GoRTR and StayRTR disconnect on
        // unsupported versions instead of sending error code 4. A PDU that
        // carries the probed version but fails to decode is not a refusal:
        // the cache speaks that version, and the error takes its own
        // handling (a corrupt Prefix PDU flushes, §13), whether or not a
        // Cache Response came first. Once the cache has answered at v2,
        // negotiation is over and no failure is a refusal.
        !self.negotiation_complete
            && self
                .epoch
                .is_none_or(|epoch| epoch.version < self.negotiated_version)
            && matches!(
                error,
                RtrError::Io(_)
                    | RtrError::ConnectionClosed
                    | RtrError::VersionMismatch { .. }
                    | RtrError::TransactionTimeout
            )
    }

    fn select_v1_until_reprobe(&mut self) {
        self.negotiated_version = crate::rtr_codec::RTR_VERSION;
        self.v2_reprobe_at = Some(TokioInstant::now() + V2_REPROBE_INTERVAL);
    }

    async fn run_v1_fallback_session(&mut self) {
        self.select_v1_until_reprobe();
        // A v2 epoch is not valid at v1, so the next query is a full Reset
        // Query; held data and its expiry are retained until the v1 full
        // table replaces them or the expire interval passes. A v1 epoch
        // (a failed v2 re-probe) stays, and the v1 session resumes with a
        // Serial Query.
        if self
            .epoch
            .is_some_and(|epoch| epoch.version != crate::rtr_codec::RTR_VERSION)
        {
            self.epoch = None;
        }

        match self.dial().await {
            Ok(mut stream) => {
                let mut disconnect_sent = false;
                self.send_enhanced(EnhancedVrpUpdate::Connected {
                    server: self.config.server_addr,
                })
                .await;
                info!(
                    cache = %self.cache_label, server = %self.server_label(),
                    rtr_version = self.negotiated_version,
                    "RTR reconnected with fallback version"
                );
                if let Err(error) = self.run_session(&mut stream).await {
                    drop(stream);
                    warn!(
                        cache = %self.cache_label, server = %self.server_label(),
                        error = %LoggableRtrError(&error),
                        "RTR session ended after v1 fallback"
                    );
                    disconnect_sent = true;
                    if error.disposition() != SessionEndDisposition::FlushAndDrop {
                        self.send_enhanced(EnhancedVrpUpdate::Disconnected {
                            server: self.config.server_addr,
                            flush: false,
                        })
                        .await;
                    }
                    self.end_session(&error).await;
                }
                if !disconnect_sent {
                    self.send_enhanced(EnhancedVrpUpdate::Disconnected {
                        server: self.config.server_addr,
                        flush: false,
                    })
                    .await;
                }
            }
            Err(error) => {
                warn!(
                    cache = %self.cache_label, server = %self.server_label(),
                    error = %error,
                    "RTR reconnection for v1 fallback failed"
                );
                self.handle_disconnected_session(false).await;
            }
        }
    }

    async fn flush_data(&mut self, disconnect: bool) {
        let server = self.config.server_addr;
        self.send_enhanced(if disconnect {
            EnhancedVrpUpdate::Disconnected {
                server,
                flush: true,
            }
        } else {
            EnhancedVrpUpdate::Expired { server }
        })
        .await;
        self.epoch = None;
        self.last_end_of_data_at = None;
        self.data_expires_at = None;
    }

    /// Handle a lost or failed session.
    ///
    /// Validated data is RETAINED through reconnect: an expiry or flush
    /// message (which drops the cache's entries from the merged tables) is
    /// only sent once
    /// the expire interval passes without a fresh End of Data — detected
    /// here while retrying — or when the session ended with a
    /// [`SessionEndDisposition::FlushAndDrop`] event (`flush_now`): data
    /// expiry (§6) or a received fatal Error Report (8210bis §13). A mere
    /// disconnect must not flap route validation, and neither must a
    /// cache rotating its session ID.
    ///
    /// The eager flush is this same expiry path invoked immediately: the
    /// flush makes the VRP manager remove exactly this cache's
    /// VRPs and ASPAs from the merged tables and redistribute, so route
    /// validation re-runs just as it does at expiry.
    async fn handle_disconnected_session(&mut self, flush_now: bool) {
        // §6: expiry removes the data, but only a failed attempt restarts
        // the retry timer. Clear an elapsed deadline before the next dial.
        let retry_at = TokioInstant::now() + self.retry_interval;
        if !flush_now {
            let wake_at = self.data_expires_at.map_or(retry_at, |at| at.min(retry_at));
            tokio::time::sleep_until(wake_at).await;
        }
        if flush_now
            || self
                .data_expires_at
                .is_some_and(|at| TokioInstant::now() >= at)
        {
            self.flush_data(flush_now).await;
            // Data expiry is the deliberate v2 re-probe point: with
            // nothing held there is no retention to protect, so try the
            // preferred version again in case the cache gained v2
            // support. A still-v1-only cache answers the probe with a
            // rejection, and the epoch-less fallback path re-lands v1.
            self.negotiated_version = crate::rtr_codec::RTR_VERSION_2;
            self.v2_reprobe_at = None;
            if TokioInstant::now() < retry_at {
                tokio::time::sleep_until(retry_at).await;
            }
            return;
        }
        // An upgrade can fail before connect or after Cache Response.
        // Rearm after the retry delay: the delay itself can be an hour.
        if self.negotiated_version == crate::rtr_codec::RTR_VERSION_2
            && self.v2_reprobe_at.is_some()
            && self.data_expires_at.is_some()
        {
            self.select_v1_until_reprobe();
        }
    }

    fn current_query_kind(&self) -> QueryKind {
        // An epoch is only usable for incremental queries at the version
        // it was established under, and only while its serial still counts.
        match self.epoch {
            Some(epoch) if epoch.version == self.negotiated_version && !epoch.full_table_due => {
                QueryKind::Serial
            }
            _ => QueryKind::Reset,
        }
    }

    fn build_query_pdu(&self, query: QueryKind) -> RtrPdu {
        match (query, self.epoch) {
            (QueryKind::Serial, Some(epoch)) => RtrPdu::SerialQuery {
                session_id: epoch.session_id,
                serial: epoch.serial,
            },
            _ => RtrPdu::ResetQuery,
        }
    }

    /// Pop the next complete PDU off `parse_buf`, enforcing that its
    /// version byte matches the negotiated connection version so records
    /// from different protocol versions can never mix in one session.
    ///
    /// The version guard only applies once §7 negotiation has completed:
    /// until then, Serial Notify frames are discarded before it runs.
    fn next_pdu(
        &mut self,
        parse_buf: &mut Vec<u8>,
        phase: ResponsePhase,
    ) -> Result<Option<RtrPdu>, RtrError> {
        loop {
            if parse_buf.len() < 8 {
                return Ok(None);
            }
            let Some(pdu_len) = RtrPdu::peek_length(parse_buf) else {
                return Ok(None);
            };
            let pdu_len = pdu_len as usize;
            // IPv4 and IPv6 Prefix PDUs have fixed sizes (20 and 32
            // octets). A wrong Length field is corrupt Prefix data even
            // before its body arrives, so reuse the fatal Prefix
            // disposition instead of retaining the held table as for a
            // corrupt non-Prefix PDU. Only a frame at the negotiated
            // version gets this check; a frame carrying another version
            // must take the version guard below first (code 4/8 or the
            // negotiation fallback), not be misclassified as corrupt
            // Prefix data.
            if parse_buf[0] == self.negotiated_version {
                let expected_prefix_len = match parse_buf[1] {
                    crate::rtr_codec::PDU_IPV4_PREFIX => Some(20),
                    crate::rtr_codec::PDU_IPV6_PREFIX => Some(32),
                    _ => None,
                };
                if expected_prefix_len.is_some_and(|expected| pdu_len != expected) {
                    return Err(RtrError::Decode(RtrDecodeError::InvalidPrefix));
                }
            }
            // Enforce the §5.1 ceiling before buffering, after classifying
            // wrong-length Prefix PDUs so they also flush above the limit.
            if pdu_len > MAX_PDU_LEN {
                return Err(RtrError::Decode(RtrDecodeError::InvalidLength));
            }
            if parse_buf.len() < pdu_len {
                return Ok(None);
            }
            // 8210bis §5.2/§7: a cache MAY send a Serial Notify at any
            // time, including between the router's first query and the
            // response that completes version negotiation, and during
            // that window the router "MUST ignore any Serial Notify
            // PDUs ... regardless of the Protocol Version field" (§7).
            // It must neither fail the session nor influence
            // negotiation: acting on it would only re-issue the query
            // already outstanding, so even a correct-version notify is
            // a no-op here. In particular, on a v1-pinned reconnect
            // (held-epoch version pinning), a v0/v2 Serial Notify in
            // this window is NOT an upgrade/downgrade hint — the pinned
            // version stands until the cache's actual response.
            // The `pdu_len >= 8` guard keeps a frame with a corrupt
            // length field on the normal error path below.
            if !self.negotiation_complete
                && pdu_len >= 8
                && parse_buf[1] == crate::rtr_codec::PDU_SERIAL_NOTIFY
            {
                debug!(
                    cache = %self.cache_label, server = %self.server_label(),
                    version = parse_buf[0],
                    "RTR Serial Notify before negotiation completed (ignored)"
                );
                parse_buf.drain(..pdu_len);
                continue;
            }
            let got = parse_buf[0];
            if got != self.negotiated_version {
                // A v1-only cache may answer the v2 query with a valid
                // version-1 Error Report code 4 ("Unsupported Protocol
                // Version"). During the first negotiation that is the
                // cache's refusal, so let the existing v1 fallback handle
                // it; after negotiation (or for any other PDU) the strict
                // version check stands. 8210bis §5.8 requires a nonempty
                // enclosed PDU to retain at least its four-octet header;
                // other reports keep the shared decoder's dispositions.
                if !self.negotiation_complete
                    && got < self.negotiated_version
                    && parse_buf[1] == crate::rtr_codec::PDU_ERROR_REPORT
                    && let Ok((decoded, consumed)) = RtrPdu::decode(parse_buf)
                    && let RtrPdu::ErrorReport { code: 4, pdu, text } = decoded
                    && (pdu.is_empty() || pdu.len() >= 4)
                {
                    parse_buf.drain(..consumed);
                    return Err(RtrError::ServerError { code: 4, text });
                }
                return Err(RtrError::VersionMismatch {
                    expected: self.negotiated_version,
                    got,
                });
            }
            let (pdu, consumed) = RtrPdu::decode(parse_buf).map_err(RtrError::Decode)?;
            // Check before dispatch ignores an unsolicited PDU or rejects
            // a duplicate. The first response to Reset may bind a new ID.
            match (phase, &pdu) {
                (
                    ResponsePhase::Idle(Some(expected)) | ResponsePhase::Fetch(Some(expected), _),
                    RtrPdu::CacheResponse { session_id },
                )
                | (ResponsePhase::Idle(Some(expected)), RtrPdu::EndOfData { session_id, .. })
                    if *session_id != expected =>
                {
                    return Err(RtrError::ProtocolViolation(CONFLICTING_RESPONSE));
                }
                // RFC 8210 §5.5 asks the same of the cache but names no
                // error, so version 1 still skips such a PDU.
                (
                    ResponsePhase::Fetch(Some(_), QueryKind::Reset),
                    RtrPdu::Ipv4Prefix { flags, .. }
                    | RtrPdu::Ipv6Prefix { flags, .. }
                    | RtrPdu::RouterKey { flags, .. }
                    | RtrPdu::Aspa { flags, .. },
                ) if flags & 1 == 0
                    && self.negotiated_version == crate::rtr_codec::RTR_VERSION_2 =>
                {
                    return Err(RtrError::ProtocolViolation(WITHDRAWAL_IN_FULL_TABLE));
                }
                _ => {}
            }
            parse_buf.drain(..consumed);
            // §7: the cache's first (non-Notify) PDU at the attempted
            // version — normally the Cache Response that opens the
            // session — completes negotiation.
            self.negotiation_complete = true;
            return Ok(Some(pdu));
        }
    }

    /// Adopt the End of Data timing parameters, bounded by §6.
    ///
    /// * Zero means "not provided" and leaves the current value alone
    ///   (every §6 minimum is at least 1 s, so zero is never a legal
    ///   value a cache could mean literally).
    /// * A value above its §6 maximum (refresh 86400 s, retry 7200 s,
    ///   expire 172800 s) is clamped down to that maximum — for expire
    ///   in particular, the router "MUST NOT retain the data past the
    ///   time indicated", and two days is the largest interval a cache
    ///   can legally indicate.
    /// * An expire below the §6 minimum of 600 s is used as-is with a
    ///   warning: expiring early is always safe, while raising it would
    ///   retain data longer than the cache said.
    /// * An operator `max_expire_interval` is a stricter ceiling applied
    ///   the same way: the expire is clamped down to it, never raised,
    ///   and the data takes the ordinary expiry path at that point.
    /// * §6: "Caches MUST set Expire Interval to a value larger than
    ///   both the Refresh Interval and the Retry Interval." On
    ///   violation the effective refresh/retry are lowered below the
    ///   expire so a successful re-query can land before the data dies
    ///   — never the other way around, which would extend retention.
    fn apply_eod_timers(&mut self, refresh: u32, retry: u32, expire: u32) {
        if refresh > 0 {
            self.refresh_interval = Duration::from_secs(self.bounded_timer(
                "refresh",
                u64::from(refresh),
                REFRESH_MAX_SECS,
            ));
        }
        if retry > 0 {
            self.retry_interval =
                Duration::from_secs(self.bounded_timer("retry", u64::from(retry), RETRY_MAX_SECS));
        }
        if expire > 0 {
            let mut expire = self.bounded_timer("expire", u64::from(expire), EXPIRE_MAX_SECS);
            if expire < EXPIRE_MIN_SECS {
                warn!(
                    cache = %self.cache_label, server = %self.server_label(),
                    expire,
                    minimum = EXPIRE_MIN_SECS,
                    "RTR End of Data expire interval below the §6 minimum (using as-is: expiring early is safe)"
                );
            }
            if let Some(max) = self.config.max_expire_interval
                && expire > max
            {
                warn!(
                    cache = %self.cache_label, server = %self.server_label(),
                    expire,
                    max_expire_interval = max,
                    "RTR End of Data expire interval above the configured max_expire_interval, clamped"
                );
                expire = max;
            }
            self.expire_interval = Duration::from_secs(expire);
        }
        let expire_interval = self.expire_interval;
        let floor = expire_interval
            .saturating_sub(Duration::from_secs(1))
            .max(Duration::from_secs(1));
        if self.refresh_interval >= expire_interval {
            warn!(
                cache = %self.cache_label, server = %self.server_label(),
                refresh_secs = self.refresh_interval.as_secs(),
                expire_secs = expire_interval.as_secs(),
                "RTR refresh interval not below expire interval (§6), lowering refresh"
            );
            self.refresh_interval = floor;
        }
        if self.retry_interval >= expire_interval {
            warn!(
                cache = %self.cache_label, server = %self.server_label(),
                retry_secs = self.retry_interval.as_secs(),
                expire_secs = expire_interval.as_secs(),
                "RTR retry interval not below expire interval (§6), lowering retry"
            );
            self.retry_interval = floor;
        }
        self.observe_expire();
    }

    /// Record a complete, validated End of Data: its timers, the held record
    /// count, the data's expiry instant and the epoch, advanced as one unit.
    ///
    /// The caller sends the update as its very next step. Nothing between
    /// the expiry assignment here and that send can panic, so a panic never
    /// leaves undelivered data's deadline on the previously delivered data;
    /// and the assignment still comes first, so delivered data always has a
    /// deadline. The expire observer, the only foreign code, runs before any
    /// of the state below changes. Return both instants from the same clock
    /// sample so the reported lifetime excludes logging and observer work.
    fn commit_end_of_data(
        &mut self,
        (refresh, retry, expire): (u32, u32, u32),
        session_id: u16,
        serial: u32,
    ) -> (Instant, TokioInstant) {
        self.apply_eod_timers(refresh, retry, expire);
        let now = TokioInstant::now();
        let expires_at = now + self.expire_interval;
        self.last_end_of_data_at = Some(now);
        self.data_expires_at = Some(expires_at);
        if self.negotiated_version == crate::rtr_codec::RTR_VERSION_2 {
            self.v2_reprobe_at = None;
        }
        self.epoch = Some(CacheEpoch {
            version: self.negotiated_version,
            session_id,
            serial,
            full_table_due: false,
        });
        (now.into_std(), expires_at)
    }

    /// Clamp one End of Data timer to its §6 maximum, warning with both
    /// the received and effective values.
    fn bounded_timer(&self, timer: &'static str, value: u64, max: u64) -> u64 {
        if value > max {
            warn!(
                cache = %self.cache_label, server = %self.server_label(),
                timer,
                value,
                clamped = max,
                "RTR End of Data timer above the §6 maximum, clamped"
            );
        }
        value.min(max)
    }

    async fn send_query(&self, stream: &mut TcpStream, query: QueryKind) -> Result<bool, RtrError> {
        let query_pdu = self.build_query_pdu(query);
        let is_reset = matches!(query_pdu, RtrPdu::ResetQuery);
        let mut send_buf = Vec::new();
        query_pdu.encode_with_version(&mut send_buf, self.negotiated_version)?;
        stream.write_all(&send_buf).await.map_err(RtrError::Io)?;
        Ok(is_reset)
    }

    async fn run_session(&mut self, stream: &mut TcpStream) -> Result<(), RtrError> {
        // Every transport connection restarts §7 version negotiation.
        self.negotiation_complete = false;
        // Admission of Connected can block past expiry on either dial
        // path. Remove the stale table before writing even a ready query.
        if self
            .data_expires_at
            .is_some_and(|at| TokioInstant::now() >= at)
        {
            self.flush_data(false).await;
        }
        let mut read_buf = vec![0u8; 8192];
        let mut parse_buf = Vec::new();
        let mut next_query = self.current_query_kind();

        let result = loop {
            if let Err(error) = self
                .fetch_until_end_of_data(stream, &mut read_buf, &mut parse_buf, next_query)
                .await
            {
                let cache_label = self.cache_label.clone();
                let server_label = self.server_label();
                if next_query == QueryKind::Serial
                    && error.refuses_response()
                    && error.disposition() != SessionEndDisposition::FlushAndDrop
                    // Set if the refused answer was already a full table,
                    // after a Cache Reset or an older serial.
                    && let Some(epoch) = self.epoch.as_mut().filter(|e| !e.full_table_due)
                {
                    epoch.full_table_due = true;
                    warn!(
                        cache = %cache_label, server = %server_label,
                        serial = epoch.serial,
                        "RTR incremental update refused; asking for a full table next and keeping the held data until then or its expiry"
                    );
                }
                break error;
            }
            match self
                .wait_for_next_query(stream, &mut read_buf, &mut parse_buf)
                .await
            {
                // Instead of the next query on this v1 session, reconnect
                // to probe v2 (§7: the version changes only on a new
                // connection).
                Ok(_) if self.v2_reprobe_due() => {
                    info!(
                        cache = %self.cache_label, server = %self.server_label(),
                        "RTR reconnecting to probe protocol v2 after a v1 fallback"
                    );
                    return Ok(());
                }
                Ok(query) => next_query = query,
                Err(error) => break error,
            }
        };

        // An Error Report, where the draft calls for one, is sent
        // BEFORE the session is dropped (8210bis §5.8, §13) — and
        // never in response to a received Error Report.
        if let Some((code, pdu, text)) = teardown_report(
            &result,
            &parse_buf,
            self.negotiation_complete,
            self.negotiated_version,
        ) {
            self.send_error_report(stream, code, &pdu, text).await;
        }
        Err(result)
    }

    /// Best-effort transmission of an Error Report just before the
    /// session is dropped. A cache that has stopped reading must not
    /// block the drop: the write is bounded by a short timeout and any
    /// failure is ignored.
    async fn send_error_report(
        &self,
        stream: &mut TcpStream,
        code: u16,
        erroneous_pdu: &[u8],
        text: &str,
    ) {
        // §5.8: a too-large erroneous PDU MUST be truncated (keeping
        // at least the first four octets).
        let pdu = erroneous_pdu[..erroneous_pdu.len().min(ERROR_PDU_TRUNCATE)].to_vec();
        let report = RtrPdu::ErrorReport {
            code,
            pdu,
            text: text.to_string(),
        };
        let mut buf = Vec::new();
        if report
            .encode_with_version(&mut buf, self.negotiated_version)
            .is_err()
        {
            return;
        }
        debug!(
            cache = %self.cache_label, server = %self.server_label(),
            code,
            text,
            "sending RTR error report before dropping session"
        );
        let _ = tokio::time::timeout(ERROR_REPORT_WRITE_TIMEOUT, stream.write_all(&buf)).await;
    }

    fn handle_idle_pdus(&mut self, parse_buf: &mut Vec<u8>) -> Result<Option<QueryKind>, RtrError> {
        let mut next_query = None;

        // A Cache Reset voids the session for the PDUs behind it in the buffer.
        let mut identity = self.epoch.map(|epoch| epoch.session_id);
        while let Some(pdu) = self.next_pdu(parse_buf, ResponsePhase::Idle(identity))? {
            match pdu {
                RtrPdu::SerialNotify { session_id, serial } => {
                    debug!(
                        cache = %self.cache_label, server = %self.server_label(),
                        session_id,
                        serial,
                        "RTR Serial Notify received"
                    );
                    if self.epoch.is_some_and(|e| e.session_id != session_id) {
                        // A disconnect before the reply must not revive the old serial.
                        self.require_full_table();
                    }
                    let query = self.current_query_kind();
                    if !matches!(next_query, Some(QueryKind::Reset)) {
                        next_query = Some(query);
                    }
                }
                RtrPdu::CacheReset => {
                    // The serial is void but the data is still the most
                    // recent validated state — retain it (and its expiry)
                    // until the Reset Query's full table replaces it.
                    info!(
                        cache = %self.cache_label, server = %self.server_label(),
                        "RTR cache reset received while idle, resynchronizing with Reset Query"
                    );
                    self.require_full_table();
                    identity = None;
                    next_query = Some(QueryKind::Reset);
                }
                RtrPdu::ErrorReport { code, text, .. } => {
                    warn!(
                        cache = %self.cache_label, server = %self.server_label(),
                        code,
                        text = %sanitized_error_text(&text),
                        "RTR error report received"
                    );
                    return Err(RtrError::ServerError { code, text });
                }
                _ => {
                    debug!(
                        cache = %self.cache_label, server = %self.server_label(),
                        ?pdu,
                        "unexpected RTR PDU while idle (ignored)"
                    );
                }
            }
        }

        Ok(next_query)
    }

    async fn wait_for_next_query(
        &mut self,
        stream: &mut TcpStream,
        read_buf: &mut [u8],
        parse_buf: &mut Vec<u8>,
    ) -> Result<QueryKind, RtrError> {
        let refresh_deadline = TokioInstant::now() + self.refresh_interval;
        let mut refresh_sleep = Box::pin(tokio::time::sleep_until(refresh_deadline));
        let has_expiry = self.data_expires_at.is_some();
        let fallback_expiry = refresh_deadline + Duration::from_hours(24 * 365);
        let mut expire_sleep = std::pin::pin!(tokio::time::sleep_until(
            self.data_expires_at.unwrap_or(fallback_expiry),
        ));
        let mut resync_requests = Some(self.enhanced_tx.1.clone());

        loop {
            if self.take_resync_request() {
                // Paced by the retry interval, so a manager that loses
                // every table from this cache costs one transfer per
                // interval. A Serial Notify may bring the query forward.
                let at = TokioInstant::now() + self.retry_interval;
                info!(
                    cache = %self.cache_label, server = %self.server_label(),
                    retry_interval = ?self.retry_interval,
                    "RTR resynchronization requested by the VRP manager; sending a Reset Query after the retry interval"
                );
                if at < refresh_sleep.deadline() {
                    refresh_sleep.as_mut().reset(at);
                }
            }
            if let Some(query) = self.handle_idle_pdus(parse_buf)? {
                return Ok(query);
            }

            tokio::select! {
                read = stream.read(read_buf) => {
                    let n = read.map_err(RtrError::Io)?;
                    if n == 0 {
                        return Err(RtrError::ConnectionClosed);
                    }
                    parse_buf.extend_from_slice(&read_buf[..n]);
                    if parse_buf.len() > MAX_READ_BUF {
                        return Err(RtrError::BufferOverflow);
                    }
                }
                () = refresh_sleep.as_mut() => {
                    debug!(
                        cache = %self.cache_label, server = %self.server_label(),
                        interval = ?self.refresh_interval,
                        "RTR refresh timer fired, requesting update"
                    );
                    return Ok(self.current_query_kind());
                }
                () = expire_sleep.as_mut(), if has_expiry => {
                    return Err(RtrError::Expired);
                }
                open = async {
                    match resync_requests.as_mut() {
                        Some(requests) => requests.changed().await.is_ok(),
                        None => std::future::pending().await,
                    }
                } => {
                    // Read at the top of the loop. A closed channel means
                    // the manager is gone and never asks again.
                    if !open {
                        resync_requests = None;
                    }
                }
            }
        }
    }

    /// Fetch VRPs until `EndOfData`, then publish the resulting update.
    ///
    /// One call is one bounded RTR transaction: it is limited by a
    /// wall-clock deadline and record/byte budgets, and every response's
    /// identity (session ID, serial progression) is validated against the
    /// held [`CacheEpoch`] before its records may replace or extend the
    /// table. On any identity mismatch the response is discarded and the
    /// client resynchronizes with a full Reset Query — it never splices.
    #[expect(
        clippy::too_many_lines,
        reason = "RTR transaction keeps identity checks, collection, budgets, and publish ordering together"
    )]
    async fn fetch_until_end_of_data(
        &mut self,
        stream: &mut TcpStream,
        read_buf: &mut [u8],
        parse_buf: &mut Vec<u8>,
        mut query: QueryKind,
    ) -> Result<(), RtrError> {
        let deadline = TokioInstant::now() + self.transaction_deadline;
        // §6: the held data expires on time even while a query is in
        // flight; a transaction still running then ends and the data is
        // flushed. The bound covers every read and every query write: a
        // cache that stops reading can fill the socket buffers and stall a
        // write as long as one that stops sending stalls a read.
        let expires_at = self.data_expires_at;
        let io_deadline = expires_at.map_or(deadline, |at| at.min(deadline));
        let expired = || expires_at.is_some_and(|at| TokioInstant::now() >= at);
        let timed_out = || {
            if expired() {
                RtrError::Expired
            } else {
                RtrError::TransactionTimeout
            }
        };
        let check_deadlines = || {
            if expired() {
                Err(RtrError::Expired)
            } else if TokioInstant::now() >= deadline {
                Err(RtrError::TransactionTimeout)
            } else {
                Ok(())
            }
        };
        let mut bytes: usize = 0;
        let mut restarts: u8 = 0;

        // Bump the restart counter, failing the transaction once a broken
        // cache keeps forcing resynchronization.
        macro_rules! restart {
            () => {{
                restarts += 1;
                if restarts > MAX_TRANSACTION_RESTARTS {
                    return Err(RtrError::ProtocolViolation(
                        "too many restarts in one transaction",
                    ));
                }
            }};
        }

        'transaction: loop {
            // Session identity expected for an incremental response, and
            // the serial it must not regress behind.
            let expected_session = match query {
                QueryKind::Serial => self.epoch.map(|e| e.session_id),
                QueryKind::Reset => None,
            };
            let prior_serial = self.epoch.map(|e| e.serial);
            // Session ID from this transaction's Cache Response; records
            // are only collected once it is set.
            let mut pending_session: Option<u16> = None;
            let mut records: usize = 0;
            // PDUs are split by flag bit; wire order within the transaction
            // is discarded. Safe against a correct cache, which sends net
            // deltas per serial (RFC 8210) — the VRP manager applies all
            // withdrawals before all announcements, so an "announce X then
            // withdraw X" pair in one serial would resolve to X present.
            let mut announced = Vec::new();
            let mut withdrawn = Vec::new();
            let mut aspa_announced: Vec<AspaRecord> = Vec::new();
            let mut aspa_withdrawn: Vec<AspaRecord> = Vec::new();
            // Announcements charged to the record caps as they decode.
            let mut reservation = Reservation::new(Arc::clone(&self.record_budget));
            let is_reset = tokio::time::timeout_at(io_deadline, self.send_query(stream, query))
                .await
                .map_err(|_| timed_out())??;
            // A ready write can complete past the transaction deadline.
            check_deadlines()?;

            loop {
                while let Some(pdu) =
                    self.next_pdu(parse_buf, ResponsePhase::Fetch(pending_session, query))?
                {
                    // A ready read can carry PDUs past the captured expiry
                    // or transaction deadline.
                    check_deadlines()?;
                    match pdu {
                        RtrPdu::CacheResponse { session_id } => {
                            // One Cache Response opens one response. A second
                            // one is a protocol violation, not a restart:
                            // the transaction ends and nothing it staged is
                            // kept.
                            if pending_session.is_some() {
                                return Err(RtrError::ProtocolViolation(
                                    "duplicate Cache Response in one response",
                                ));
                            }
                            if expected_session.is_some_and(|expected| expected != session_id) {
                                // The cache is answering from a different
                                // session than the one our data belongs
                                // to — §5.1: terminate with Error Code 0
                                // ("Corrupt Data"). Its serials are no
                                // longer commensurate with ours, so the
                                // epoch is void and the next query is a
                                // Reset Query; the data that epoch
                                // produced is still the most recent
                                // validated set and is retained.
                                warn!(
                                    cache = %self.cache_label, server = %self.server_label(),
                                    expected = expected_session,
                                    got = session_id,
                                    "RTR Cache Response session mismatch — resynchronizing"
                                );
                                let mut offending = Vec::new();
                                let _ = RtrPdu::CacheResponse { session_id }
                                    .encode_with_version(&mut offending, self.negotiated_version);
                                return Err(RtrError::SessionIdMismatch {
                                    expected: expected_session,
                                    got: session_id,
                                    pdu: offending,
                                });
                            }
                            pending_session = Some(session_id);
                        }
                        RtrPdu::Ipv4Prefix {
                            flags,
                            prefix_len,
                            max_len,
                            prefix,
                            asn,
                        } if pending_session.is_some() => {
                            let entry = VrpEntry {
                                prefix: std::net::IpAddr::V4(prefix),
                                prefix_len,
                                max_len,
                                origin_asn: asn,
                            };
                            if flags & 1 == 1 {
                                self.charge(&mut reservation, is_reset, 1)?;
                                announced.push(entry);
                            } else {
                                self.charge_withdrawal(&mut reservation)?;
                                withdrawn.push(entry);
                            }
                            records += 1;
                            if records > self.max_transaction_records {
                                return Err(RtrError::TransactionLimit("record budget exceeded"));
                            }
                        }
                        RtrPdu::Ipv6Prefix {
                            flags,
                            prefix_len,
                            max_len,
                            prefix,
                            asn,
                        } if pending_session.is_some() => {
                            let entry = VrpEntry {
                                prefix: std::net::IpAddr::V6(prefix),
                                prefix_len,
                                max_len,
                                origin_asn: asn,
                            };
                            if flags & 1 == 1 {
                                self.charge(&mut reservation, is_reset, 1)?;
                                announced.push(entry);
                            } else {
                                self.charge_withdrawal(&mut reservation)?;
                                withdrawn.push(entry);
                            }
                            records += 1;
                            if records > self.max_transaction_records {
                                return Err(RtrError::TransactionLimit("record budget exceeded"));
                            }
                        }
                        RtrPdu::Aspa {
                            flags,
                            customer_asn,
                            provider_asns,
                        } if pending_session.is_some() => {
                            // 8210bis §5.12 shape rules. An announcement
                            // "MUST contain at least one Provider
                            // Autonomous System Number"; one carrying
                            // multiple providers "MUST NOT contain AS 0"
                            // (an empty announcement would fabricate an
                            // all-invalidating attestation); and the
                            // providers come "in increasing numeric order"
                            // with each one unique — i.e. strictly
                            // increasing. Revision 32 also excludes the
                            // customer. A withdrawal (flag=0) carries the
                            // customer AS only: "there MUST be no Provider
                            // list, and the PDU Length MUST be 12" (the
                            // codec derives the provider count from the
                            // length, so a non-empty list here is exactly a
                            // length other than 12). Any violation is an
                            // "ASPA Provider List Error" (Error Code 9).
                            let malformed = if flags & 1 == 1 {
                                provider_asns.is_empty()
                                    || (provider_asns.len() > 1 && provider_asns[0] == 0)
                                    || !provider_asns.is_sorted_by(|a, b| a < b)
                                    || provider_asns.binary_search(&customer_asn).is_ok()
                            } else {
                                !provider_asns.is_empty()
                            };
                            if malformed {
                                warn!(
                                    cache = %self.cache_label, server = %self.server_label(),
                                    customer_asn,
                                    announce = flags & 1 == 1,
                                    providers = provider_asns.len(),
                                    "RTR ASPA PDU with invalid provider list"
                                );
                                // §5.12: "an Error PDU with Error Code 9
                                // ... is returned by the router".
                                let mut offending = Vec::new();
                                let _ = RtrPdu::Aspa {
                                    flags,
                                    customer_asn,
                                    provider_asns,
                                }
                                .encode_with_version(&mut offending, self.negotiated_version);
                                return Err(RtrError::AspaProviderList { pdu: offending });
                            }
                            let record = AspaRecord {
                                customer_asn,
                                provider_asns,
                            };
                            if flags & 1 == 1 {
                                self.charge(
                                    &mut reservation,
                                    is_reset,
                                    record.provider_asns.len().max(1),
                                )?;
                                aspa_announced.push(record);
                            } else {
                                self.charge_withdrawal(&mut reservation)?;
                                aspa_withdrawn.push(record);
                            }
                            records += 1;
                            if records > self.max_transaction_records {
                                return Err(RtrError::TransactionLimit("record budget exceeded"));
                            }
                        }
                        RtrPdu::EndOfData {
                            session_id,
                            serial,
                            refresh,
                            retry,
                            expire,
                        } => {
                            if pending_session != Some(session_id) {
                                // End of Data carries a session ID that
                                // does not match the Cache Response (or
                                // was never preceded by one): the cache
                                // used two session IDs in one response —
                                // §5.1: terminate with Error Code 0
                                // ("Corrupt Data"). The transaction's
                                // records are discarded unapplied and
                                // the epoch is void, but the last
                                // validated set is untouched by the
                                // cache's confusion and is retained.
                                warn!(
                                    cache = %self.cache_label, server = %self.server_label(),
                                    expected = pending_session,
                                    got = session_id,
                                    serial,
                                    "RTR End of Data session mismatch — resynchronizing"
                                );
                                let mut offending = Vec::new();
                                let _ = RtrPdu::EndOfData {
                                    session_id,
                                    serial,
                                    refresh,
                                    retry,
                                    expire,
                                }
                                .encode_with_version(&mut offending, self.negotiated_version);
                                return Err(RtrError::SessionIdMismatch {
                                    expected: pending_session,
                                    got: session_id,
                                    pdu: offending,
                                });
                            }
                            let serial_sane = is_reset
                                || prior_serial.is_none_or(|old| serial_not_before(old, serial));
                            if !serial_sane {
                                // The serial went backwards (RFC 1982):
                                // the response cannot extend the held
                                // table. Resynchronize from scratch.
                                warn!(
                                    cache = %self.cache_label, server = %self.server_label(),
                                    session_id,
                                    serial,
                                    "RTR End of Data serial regression — resynchronizing"
                                );
                                restart!();
                                self.require_full_table();
                                query = QueryKind::Reset;
                                continue 'transaction;
                            }
                            let mut charge = std::mem::replace(
                                &mut reservation,
                                Reservation::new(Arc::clone(&self.record_budget)),
                            );
                            // A full table carries no withdrawals onward.
                            // Free them before their charge, so the budget
                            // never undercounts what is allocated while the
                            // update waits for the manager below.
                            if is_reset {
                                drop(std::mem::take(&mut withdrawn));
                                drop(std::mem::take(&mut aspa_withdrawn));
                                charge.release_withdrawn();
                            }
                            let aspa_count = aspa_announced.len() + aspa_withdrawn.len();
                            let version = self.negotiated_version;
                            if is_reset {
                                info!(
                                    cache = %self.cache_label, server = %self.server_label(),
                                    serial,
                                    vrps = announced.len(),
                                    aspa_records = aspa_announced.len(),
                                    "RTR full table received"
                                );
                            } else {
                                info!(
                                    cache = %self.cache_label, server = %self.server_label(),
                                    serial,
                                    vrps_announced = announced.len(),
                                    vrps_withdrawn = withdrawn.len(),
                                    aspa_announced = aspa_announced.len(),
                                    aspa_withdrawn = aspa_withdrawn.len(),
                                    "RTR incremental update received"
                                );
                            }
                            if aspa_count > 0 {
                                debug!(
                                    cache = %self.cache_label, server = %self.server_label(),
                                    "RTR v2 ASPA records received"
                                );
                            }

                            check_deadlines()?;
                            let (accepted_at, expires_at) = self.commit_end_of_data(
                                (refresh, retry, expire),
                                session_id,
                                serial,
                            );
                            if is_reset {
                                self.held_records = Arc::new(AtomicUsize::new(charge.announced()));
                            } else {
                                self.held_records
                                    .fetch_add(charge.announced(), Ordering::AcqRel);
                            }
                            charge.cache = Some(Arc::clone(&self.held_records));
                            let update = if is_reset {
                                EnhancedVrpUpdate::Full {
                                    server: self.config.server_addr,
                                    entries: announced,
                                    aspa_records: aspa_announced,
                                    charge,
                                    version,
                                    session_id,
                                    serial,
                                    accepted_at,
                                    expires_at,
                                }
                            } else {
                                EnhancedVrpUpdate::Incremental {
                                    server: self.config.server_addr,
                                    announced,
                                    withdrawn,
                                    aspa_announced,
                                    aspa_withdrawn,
                                    charge,
                                    version,
                                    session_id,
                                    serial,
                                    accepted_at,
                                    expires_at,
                                }
                            };
                            self.send_enhanced(update).await;
                            return Ok(());
                        }
                        RtrPdu::CacheReset => {
                            // Retain held data (and its expiry) until the
                            // Reset Query's full table replaces it.
                            info!(
                                cache = %self.cache_label, server = %self.server_label(),
                                "RTR cache reset received, resynchronizing with Reset Query"
                            );
                            restart!();
                            self.require_full_table();
                            query = QueryKind::Reset;
                            continue 'transaction;
                        }
                        RtrPdu::SerialNotify { .. } => {
                            debug!(
                                cache = %self.cache_label, server = %self.server_label(),
                                "RTR Serial Notify received during fetch (ignored)"
                            );
                        }
                        RtrPdu::ErrorReport { code, text, .. } => {
                            warn!(
                                cache = %self.cache_label, server = %self.server_label(),
                                code,
                                text = %sanitized_error_text(&text),
                                "RTR error report received"
                            );
                            // An Error Report is fatal to the session, and
                            // one answering our Serial Query means the
                            // incremental path is dead too: a restarted
                            // cache that no longer knows our session may
                            // reject the query outright (StayRTR sends
                            // "Session ID mismatch" error code 0 instead of
                            // a Cache Reset). Void the serial — retaining
                            // the data and its expiry — so the reconnect
                            // resynchronizes with a full Reset Query
                            // instead of retrying the same rejected query
                            // until the data expires.
                            // §8.4: No Data also requires Reset retries
                            // when a changed-ID Notify prompted a full load.
                            if matches!(query, QueryKind::Serial) || code == 2 {
                                self.require_full_table();
                            }
                            return Err(RtrError::ServerError { code, text });
                        }
                        // A BGPsec router key (RFC 8210 §5.10). The codec has
                        // checked its framing; this router does not validate
                        // BGPsec paths, so it carries nothing to apply.
                        RtrPdu::RouterKey { asn, .. } => {
                            debug!(
                                cache = %self.cache_label, server = %self.server_label(),
                                asn,
                                "RTR Router Key PDU received (ignored: no BGPsec validation)"
                            );
                        }
                        // Payload PDUs require an open Cache Response (RFC 8210
                        // §8.1/§8.2, 8210bis §8.1/§8.2). After an in-transaction
                        // Cache Reset or serial-regression restart (`restarts > 0`),
                        // `parse_buf` is intentionally not cleared (clearing it
                        // mid-response would misalign the TCP stream), so stale
                        // payload PDUs from the aborted response are dropped on
                        // PDU boundaries until the replacement Cache Response
                        // arrives. On a fresh transaction (`restarts == 0`), a
                        // payload PDU before Cache Response is a protocol
                        // violation: tear down the session and keep held data
                        // rather than letting End of Data commit a partial table.
                        RtrPdu::Ipv4Prefix { .. }
                        | RtrPdu::Ipv6Prefix { .. }
                        | RtrPdu::Aspa { .. } => {
                            if restarts > 0 {
                                debug!(
                                    cache = %self.cache_label, server = %self.server_label(),
                                    ?pdu,
                                    "stale RTR payload PDU after in-transaction restart (ignored)"
                                );
                            } else {
                                return Err(RtrError::ProtocolViolation(
                                    "payload PDU before Cache Response",
                                ));
                            }
                        }
                        _ => {
                            debug!(
                                cache = %self.cache_label, server = %self.server_label(),
                                ?pdu,
                                "unexpected RTR PDU during fetch (ignored)"
                            );
                        }
                    }
                }

                check_deadlines()?;
                let n = tokio::time::timeout_at(io_deadline, stream.read(read_buf))
                    .await
                    .map_err(|_| timed_out())?
                    .map_err(RtrError::Io)?;
                // A ready read can complete past the transaction deadline.
                check_deadlines()?;
                if n == 0 {
                    return Err(RtrError::ConnectionClosed);
                }
                bytes += n;
                if bytes > self.max_transaction_bytes {
                    return Err(RtrError::TransactionLimit("byte budget exceeded"));
                }
                parse_buf.extend_from_slice(&read_buf[..n]);
                if parse_buf.len() > MAX_READ_BUF {
                    return Err(RtrError::BufferOverflow);
                }
            }
        }
    }
}

/// Map a session-ending error to the Error Report the draft requires
/// or permits the router to send before dropping, if any:
/// `(error code, erroneous PDU copy, diagnostic text)`.
///
/// `parse_buf` still holds the offending wire frame at its front for
/// decode-level errors ([`RtrClient::next_pdu`] only drains on success);
/// semantic errors carry a re-encoded copy of the offending PDU in the
/// error itself.
///
/// Returns `None` for received Error Reports — 8210bis §5.8: "An Error Report
/// PDU MUST NOT be sent as a response to an Error Report PDU" — and for
/// events with no code defined for `version` (transport loss, local budgets,
/// or code 10 below RTR version 2 per 8210bis §13).
fn teardown_report(
    error: &RtrError,
    parse_buf: &[u8],
    negotiated: bool,
    version: u8,
) -> Option<(u16, Vec<u8>, &'static str)> {
    // 8210bis §5.8/§7: never answer an Error Report — even one that is itself
    // erroneous (bad version byte, undecodable) — with an Error Report.
    let offending_is_error_report =
        parse_buf.len() >= 2 && parse_buf[1] == crate::rtr_codec::PDU_ERROR_REPORT;
    match error {
        // §5.1: session-ID mismatch → Error Code 0 ("Corrupt Data").
        RtrError::SessionIdMismatch { pdu, .. } => Some((0, pdu.clone(), "session ID mismatch")),
        RtrError::ProtocolViolation(CONFLICTING_RESPONSE) => {
            Some((0, offending_pdu_bytes(parse_buf), "session ID mismatch"))
        }
        RtrError::ProtocolViolation(WITHDRAWAL_IN_FULL_TABLE) => {
            Some((0, offending_pdu_bytes(parse_buf), WITHDRAWAL_IN_FULL_TABLE))
        }
        // §5.12: invalid ASPA provider list → Error Code 9.
        RtrError::AspaProviderList { pdu } => Some((9, pdu.clone(), "ASPA provider list error")),
        // 8210bis §10 / §13 code 10 ("Transport Failure") is only defined from
        // RTR version 2 onward; §13 forbids sending error codes undefined
        // for the session's protocol version.
        RtrError::TransactionTimeout => (version >= crate::rtr_codec::RTR_VERSION_2).then_some((
            10,
            Vec::new(),
            "transaction stalled",
        )),
        // §7: after negotiation, any other Protocol Version → code 8
        // ("Unexpected Protocol Version"). Before it, a version this
        // implementation does not know → code 4 ("Unsupported Protocol
        // Version").
        RtrError::VersionMismatch { expected, got } => {
            if offending_is_error_report {
                return None;
            }
            // §7: a response at a lower version than the router's query is
            // the cache downgrading, and the router "MUST either downgrade
            // ... or terminate the connection". Terminating needs no
            // report: code 8 is for a version that "differs from the
            // protocol version negotiated", and none has been negotiated
            // yet. The fallback then reconnects at the lower version.
            if !negotiated && got < expected {
                return None;
            }
            let (code, text) = if negotiated || matches!(got, 0..=2) {
                (8, "unexpected protocol version")
            } else {
                (4, "unsupported protocol version")
            };
            Some((code, offending_pdu_bytes(parse_buf), text))
        }
        RtrError::Decode(decode_error) => {
            if offending_is_error_report {
                return None;
            }
            match decode_error {
                // §13 code 5: PDU Type not known by the receiver.
                RtrDecodeError::InvalidType(_) => {
                    Some((5, offending_pdu_bytes(parse_buf), "unsupported PDU type"))
                }
                // §13 code 4: Protocol Version not known by the receiver.
                RtrDecodeError::InvalidVersion(_) => Some((
                    4,
                    offending_pdu_bytes(parse_buf),
                    "unsupported protocol version",
                )),
                RtrDecodeError::Incomplete => None,
                // §13 code 0: corrupt in a manner not specified by
                // another error code.
                _ => Some((0, offending_pdu_bytes(parse_buf), "corrupt PDU")),
            }
        }
        _ => None,
    }
}

/// The offending wire frame at the front of `parse_buf`, capped for
/// embedding in an Error Report (8210bis §5.8 truncation rule: at
/// least the first four octets; embed at least `min(8, buffered)` so a
/// corrupt length field `< 8` still preserves the 8-octet header).
fn offending_pdu_bytes(parse_buf: &[u8]) -> Vec<u8> {
    let frame_len = RtrPdu::peek_length(parse_buf).map_or(8, |len| (len as usize).max(8));
    let take = frame_len.min(parse_buf.len()).min(ERROR_PDU_TRUNCATE);
    parse_buf[..take].to_vec()
}

/// Diagnostics for individual RTR connection attempts.
///
/// [`RtrClient::run`] handles these failures internally and reconnects;
/// it does not return an `RtrError`. To observe record limit refusals,
/// use [`RtrClient::with_record_limit_observer`].
///
/// # Exhaustiveness
///
/// Additional client failure diagnostics may be added.
/// Since 0.3.0, downstream matches must include a wildcard arm. Existing
/// variants remain directly constructible; their fields are unchanged.
///
/// Matching every currently known variant without a fallback is rejected:
///
/// ```compile_fail,E0004
/// use rustbgpd_rpki::rtr_client::RtrError;
///
/// fn handle(value: RtrError) {
///     match value {
///         RtrError::Io(_)
///         | RtrError::Decode(_)
///         | RtrError::Encode(_)
///         | RtrError::ConnectionClosed
///         | RtrError::BufferOverflow
///         | RtrError::VersionMismatch { .. }
///         | RtrError::TransactionTimeout
///         | RtrError::TransactionLimit(_)
///         | RtrError::RecordLimit(_)
///         | RtrError::ProtocolViolation(_)
///         | RtrError::Expired
///         | RtrError::SessionIdMismatch { .. }
///         | RtrError::AspaProviderList { .. }
///         | RtrError::ServerError { .. } => {}
///     }
/// }
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RtrError {
    /// TCP or socket I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// RTR PDU decoding failure.
    #[error("RTR decode error: {0}")]
    Decode(#[from] RtrDecodeError),
    /// RTR PDU encoding failure.
    #[error("RTR encode error: {0}")]
    Encode(#[from] RtrEncodeError),
    /// The remote end closed the connection.
    #[error("connection closed")]
    ConnectionClosed,
    /// Inbound data exceeded the 256 KiB read buffer limit.
    #[error("read buffer overflow")]
    BufferOverflow,
    /// A PDU arrived with a version byte different from the session's
    /// protocol version (the attempted version before negotiation completes).
    #[error("RTR version mismatch: negotiated {expected}, received {got}")]
    VersionMismatch {
        /// Protocol version expected for this session.
        expected: u8,
        /// Version byte carried by the offending PDU.
        got: u8,
    },
    /// An RTR transaction exceeded its five-minute wall-clock deadline.
    #[error("RTR transaction deadline exceeded")]
    TransactionTimeout,
    /// An RTR transaction exceeded a record or byte budget.
    #[error("RTR transaction limit: {0}")]
    TransactionLimit(&'static str),
    /// Accepting the transaction would exceed the per-cache or total RPKI
    /// record cap (see [`RtrClient::with_record_limits`]). The next query
    /// is a Reset Query; the previously accepted data is kept until a full
    /// table that fits replaces it or the data expires.
    #[error("RPKI record limit: {0}")]
    RecordLimit(&'static str),
    /// The cache violated RTR framing or transaction sequence rules.
    #[error("RTR protocol violation: {0}")]
    ProtocolViolation(&'static str),
    /// Cache data expired without a fresh `EndOfData`.
    #[error("cache data expired")]
    Expired,
    /// The cache used a session ID different from the one this session
    /// is bound to (8210bis §5.1) — reported with Error Code 0
    /// ("Corrupt Data"); the next query is a Reset Query, and the held data
    /// stays in use meanwhile.
    #[error("RTR session ID mismatch: expected {expected:?}, got {got}")]
    SessionIdMismatch {
        /// Session ID the response was required to carry, if any.
        expected: Option<u16>,
        /// Session ID the cache actually used.
        got: u16,
        /// Encoded copy of the offending PDU, for the Error Report.
        pdu: Vec<u8>,
    },
    /// An ASPA announcement carried an invalid provider list
    /// (8210bis §5.12) — reported with Error Code 9.
    #[error("RTR ASPA provider list error")]
    AspaProviderList {
        /// Encoded copy of the offending ASPA PDU, for the Error Report.
        pdu: Vec<u8>,
    },
    /// Cache server sent an Error Report PDU.
    #[error("server error (code {code}): {text}")]
    ServerError {
        /// Error code from the cache server.
        code: u16,
        /// Human-readable error text.
        text: String,
    },
}

impl RtrError {
    /// Whether the client refused what the cache sent in answer to a query,
    /// as opposed to losing the connection or getting no answer. The cache
    /// can be expected to repeat such an answer to the same query.
    fn refuses_response(&self) -> bool {
        match self {
            RtrError::VersionMismatch { .. }
            | RtrError::Decode(_)
            | RtrError::BufferOverflow
            | RtrError::TransactionLimit(_)
            | RtrError::RecordLimit(_)
            | RtrError::ProtocolViolation(_)
            | RtrError::SessionIdMismatch { .. }
            | RtrError::AspaProviderList { .. } => true,
            RtrError::Io(_)
            | RtrError::Encode(_)
            | RtrError::ConnectionClosed
            | RtrError::TransactionTimeout
            | RtrError::Expired
            | RtrError::ServerError { .. } => false,
        }
    }

    /// Classify what happens to the cache's held data when this error
    /// ends the session. See [`SessionEndDisposition`].
    fn disposition(&self) -> SessionEndDisposition {
        match self {
            // §6 expiry, conflicting unsolicited or duplicate PDUs (§5.1)
            // and corrupt Prefix PDUs (§13) invalidate the cache's data.
            RtrError::Expired
            | RtrError::ProtocolViolation(CONFLICTING_RESPONSE)
            | RtrError::Decode(RtrDecodeError::InvalidPrefix) => {
                SessionEndDisposition::FlushAndDrop
            }
            // A mismatch in a solicited reply voids the epoch, not the data.
            // §5.3 names the cache's signal for a Serial Query bearing
            // "a session ID [that] designates a session that is no
            // longer available to the cache": a Cache Reset PDU, which
            // §8.1 answers with a Reset Query and no flush. A restarted
            // cache that instead spells that event as Error Code 0 —
            // §5.1's code for a mismatch against a session ID
            // "previously established in the session" — is still
            // reporting a stale epoch, not corrupt held data, so it is
            // handled as the Cache Reset it should have been. The held
            // set stays live until the Reset Query's full table
            // replaces it, or §6 expiry drops it.
            RtrError::SessionIdMismatch { .. } | RtrError::ServerError { code: 0, .. } => {
                SessionEndDisposition::ResyncAndRetain
            }
            // A record cap is a local resource limit, not evidence that the
            // held data is wrong (§11: retain the previous data until a
            // full set arrives). Only a full table has an exact size, so
            // the next query is a Reset Query; one that still does not fit
            // fails the same way until the held data expires (§6).
            RtrError::RecordLimit(_) => SessionEndDisposition::ResyncAndRetain,
            // Remaining Error Reports follow the §13 code table: codes
            // 2 (No Data Available), 4 (Unsupported Protocol Version —
            // "data previously learned need not be flushed"), 10
            // (Transport Failure, non-fatal since 8210bis-32; RFC 8210
            // does not define it) and 12 (Cache Restart, §9.1 — retain,
            // retry, and flush only if the Expire Interval passes) are
            // non-fatal; every other code — including 13 (Cache Shutdown,
            // §9.2: the operator wants clients to flush) and codes unknown
            // to this implementation (§13: an invalid Error Report drops
            // the session and flushes) — is fatal.
            RtrError::ServerError { code, .. } => match code {
                2 | 4 | 10 | 12 => SessionEndDisposition::RetainAndRetry,
                _ => SessionEndDisposition::FlushAndDrop,
            },
            // Other local decode/transport guards retain the most recent
            // validated cache state under their existing dispositions.
            RtrError::Io(_)
            | RtrError::Decode(_)
            | RtrError::Encode(_)
            | RtrError::ConnectionClosed
            | RtrError::BufferOverflow
            | RtrError::VersionMismatch { .. }
            | RtrError::TransactionTimeout
            | RtrError::TransactionLimit(_)
            | RtrError::ProtocolViolation(_)
            | RtrError::AspaProviderList { .. } => SessionEndDisposition::RetainAndRetry,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio::time::{advance, timeout};

    use super::*;
    use crate::vrp_manager::CacheInventoryAttachment;

    mod budget_tests;
    mod rfc_fixes;
    mod rfc_rules;

    fn test_config(
        server_addr: SocketAddr,
        refresh: u64,
        retry: u64,
        expire: u64,
    ) -> RtrClientConfig {
        RtrClientConfig {
            server_addr,
            cache_label: None,
            refresh_interval: refresh,
            retry_interval: retry,
            expire_interval: expire,
            max_expire_interval: None,
        }
    }

    /// A client that reconnects with no delay, for tests that drive
    /// reconnects in real time. `RtrClient::new` raises a configured zero
    /// retry to the §6 minimum, so this sets the private field directly.
    fn zero_retry_client(addr: SocketAddr, vrp_tx: CacheUpdateHandle) -> RtrClient {
        let mut client = RtrClient::new(test_config(addr, 60, 1, 3600), vrp_tx);
        client.retry_interval = Duration::ZERO;
        client
    }

    /// The manager's end of a client's [`CacheUpdateHandle`], reduced to the
    /// data updates and removals the tests assert on. Connectivity messages
    /// are skipped. Unlike the manager it has no tables to reconcile:
    /// a full table replaces the held charge, a delta adds its
    /// announcements, and a removal releases it.
    struct Updates {
        rx: mpsc::Receiver<EnhancedVrpUpdate>,
        resync: tokio::sync::watch::Sender<crate::vrp_manager::ResyncRequests>,
        held: Option<Reservation>,
    }

    fn updates(capacity: usize) -> (CacheUpdateHandle, Updates) {
        let (tx, rx) = mpsc::channel(capacity);
        let (resync, resync_rx) =
            tokio::sync::watch::channel(crate::vrp_manager::ResyncRequests::new());
        (
            CacheUpdateHandle(tx, resync_rx),
            Updates {
                rx,
                resync,
                held: None,
            },
        )
    }

    impl Updates {
        async fn recv(&mut self) -> Option<VrpUpdate> {
            loop {
                let update = self.rx.recv().await?;
                if let Some(update) = self.keep(update) {
                    return Some(update);
                }
            }
        }

        fn try_recv(&mut self) -> Result<VrpUpdate, mpsc::error::TryRecvError> {
            loop {
                let update = self.rx.try_recv()?;
                if let Some(update) = self.keep(update) {
                    return Ok(update);
                }
            }
        }

        fn keep(&mut self, update: EnhancedVrpUpdate) -> Option<VrpUpdate> {
            match update {
                EnhancedVrpUpdate::Connected { .. }
                | EnhancedVrpUpdate::Disconnected { flush: false, .. } => None,
                EnhancedVrpUpdate::Disconnected { server, .. }
                | EnhancedVrpUpdate::Expired { server } => {
                    self.held = None;
                    Some(VrpUpdate::ServerDown { server })
                }
                EnhancedVrpUpdate::Full {
                    server,
                    entries,
                    aspa_records,
                    charge,
                    ..
                } => {
                    self.held = Some(charge);
                    Some(VrpUpdate::FullTable {
                        server,
                        entries,
                        aspa_records,
                    })
                }
                EnhancedVrpUpdate::Incremental {
                    server,
                    announced,
                    withdrawn,
                    aspa_announced,
                    aspa_withdrawn,
                    mut charge,
                    ..
                } => {
                    charge.release_withdrawn();
                    match &mut self.held {
                        Some(held) => held.absorb(charge),
                        held => *held = Some(charge),
                    }
                    Some(VrpUpdate::IncrementalUpdate {
                        server,
                        announced,
                        withdrawn,
                        aspa_announced,
                        aspa_withdrawn,
                    })
                }
            }
        }
    }

    fn entry(addr: Ipv4Addr, prefix_len: u8, max_len: u8, asn: u32) -> VrpEntry {
        VrpEntry {
            prefix: std::net::IpAddr::V4(addr),
            prefix_len,
            max_len,
            origin_asn: asn,
        }
    }

    async fn read_pdu(stream: &mut TcpStream) -> RtrPdu {
        read_pdu_with_version(stream).await.1
    }

    async fn read_pdu_with_version(stream: &mut TcpStream) -> (u8, RtrPdu) {
        let mut header = [0u8; 8];
        stream.read_exact(&mut header).await.unwrap();
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let mut buf = header.to_vec();
        if len > header.len() {
            let mut body = vec![0u8; len - header.len()];
            stream.read_exact(&mut body).await.unwrap();
            buf.extend_from_slice(&body);
        }
        let (pdu, consumed) = RtrPdu::decode(&buf).unwrap();
        assert_eq!(consumed, len);
        (header[0], pdu)
    }

    async fn write_pdu_version(stream: &mut TcpStream, pdu: RtrPdu, version: u8) {
        let mut buf = Vec::new();
        pdu.encode_with_version(&mut buf, version).unwrap();
        stream.write_all(&buf).await.unwrap();
    }

    /// Write a PDU at v2 — the version the client negotiates by default
    /// and now enforces on every received PDU.
    async fn write_pdu(stream: &mut TcpStream, pdu: RtrPdu) {
        write_pdu_version(stream, pdu, crate::rtr_codec::RTR_VERSION_2).await;
    }

    /// Write a whole response as ONE write. Required in `start_paused`
    /// tests: if the client parks between two writes while its
    /// transaction-deadline timer is pending, tokio's paused clock
    /// auto-advances to that timer and the transaction times out.
    async fn write_pdus(stream: &mut TcpStream, pdus: &[RtrPdu]) {
        write_pdus_version(stream, pdus, crate::rtr_codec::RTR_VERSION_2).await;
    }

    async fn write_pdus_version(stream: &mut TcpStream, pdus: &[RtrPdu], version: u8) {
        let mut buf = Vec::new();
        for pdu in pdus {
            pdu.encode_with_version(&mut buf, version).unwrap();
        }
        stream.write_all(&buf).await.unwrap();
    }

    #[tokio::test]
    async fn with_dialer_opens_every_connection_through_the_dialer() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // The configured address is deliberately not the listener: only the
        // dialer knows where the cache is, so an accepted connection proves
        // the client never fell back to a plain connect.
        let configured: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        let (vrp_tx, _vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(configured, 60, 5, 120), vrp_tx).with_dialer(
            move |requested| {
                assert_eq!(requested, configured);
                counter.fetch_add(1, Ordering::SeqCst);
                TcpStream::connect(addr)
            },
        );
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        client_handle.abort();
    }

    /// Two caches can share a session ID. The serials of one say nothing
    /// about the other, so another cache behind the dialer gets a Reset Query,
    /// can refuse v2, and the same cache keeps its Serial Query.
    #[tokio::test]
    async fn another_peer_behind_the_dialer_gets_a_reset_query() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peers = [&first, &first, &second, &second].map(|l| l.local_addr().unwrap());
        let (vrp_tx, mut vrp_rx) = updates(64);
        let dials = std::sync::atomic::AtomicUsize::new(0);
        let client = zero_retry_client("[::1]:0".parse().unwrap(), vrp_tx).with_dialer(move |_| {
            TcpStream::connect(peers[dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst)])
        });
        let client = tokio::spawn(client.run());
        let serial_query = RtrPdu::SerialQuery {
            session_id: 7,
            serial: 1,
        };
        for (listener, expected, answer) in [
            (&first, (2, RtrPdu::ResetQuery), true),
            (&first, (2, serial_query), false),
            (&second, (2, RtrPdu::ResetQuery), false),
            (&second, (1, RtrPdu::ResetQuery), true),
        ] {
            let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read_pdu_with_version(&mut stream).await, expected);
            if answer {
                let end = RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 3600,
                    retry: 1,
                    expire: 7200,
                };
                let answer = [RtrPdu::CacheResponse { session_id: 7 }, end];
                write_pdus_version(&mut stream, &answer, expected.0).await;
                // Close only after the client has applied the End of Data.
                timeout(Duration::from_secs(5), vrp_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            }
        }
        client.abort();
    }

    #[tokio::test]
    async fn serial_notify_triggers_incremental_refresh_without_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);

        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;
        write_pdu(
            &mut stream,
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 113, 0),
                asn: 65001,
            },
        )
        .await;
        write_pdu(
            &mut stream,
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 100,
                refresh: 60,
                retry: 5,
                expire: 120,
            },
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 65001)],
                aspa_records: vec![],
            }
        );

        write_pdu(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 101,
            },
        )
        .await;
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );

        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;
        write_pdu(
            &mut stream,
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 114, 0),
                asn: 65002,
            },
        )
        .await;
        write_pdu(
            &mut stream,
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 101,
                refresh: 60,
                retry: 5,
                expire: 120,
            },
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::IncrementalUpdate {
                server: addr,
                announced: vec![entry(Ipv4Addr::new(203, 0, 114, 0), 24, 24, 65002)],
                withdrawn: vec![],
                aspa_announced: vec![],
                aspa_withdrawn: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn periodic_refresh_uses_serial_query_on_existing_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 10, 5, 30), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);

        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 10,
                    retry: 5,
                    expire: 30,
                },
            ],
        )
        .await;

        let _ = vrp_rx.recv().await.unwrap();

        advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;

        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );

        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 101,
                    refresh: 10,
                    retry: 5,
                    expire: 30,
                },
            ],
        )
        .await;

        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(
            update,
            VrpUpdate::IncrementalUpdate {
                server: addr,
                announced: vec![],
                withdrawn: vec![],
                aspa_announced: vec![],
                aspa_withdrawn: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn expire_interval_clears_server_entries_and_reconnects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 2, 10), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream1, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream1).await, RtrPdu::ResetQuery);

        write_pdus(
            &mut stream1,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry: 2,
                    expire: 10,
                },
            ],
        )
        .await;

        let _ = vrp_rx.recv().await.unwrap();

        advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;

        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });

        advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;

        drop(stream1);
        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Retention across a session rejection is bounded by the expire
    /// interval (§6: "The router MUST NOT retain the data past the time
    /// indicated by this parameter"). A cache that answers every resumed
    /// session with Error Report code 0 absorbs several retries with the
    /// held VRPs intact, and then loses them to expiry — the error code
    /// never keeps data alive past its deadline.
    #[tokio::test(start_paused = true)]
    async fn repeated_code_0_rejection_still_flushes_at_the_expire_interval() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        // Expiry sits far past the rejection loop below, so the two
        // phases cannot overlap: paused-clock auto-advance pads the gaps
        // between explicit advances, and a short expire interval would
        // let it reach the deadline mid-loop.
        let client = RtrClient::new(test_config(addr, 60, 2, 3600), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream1, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream1).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream1,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry: 2,
                    expire: 3600,
                },
            ],
        )
        .await;
        let _ = vrp_rx.recv().await.unwrap();
        drop(stream1);

        // Absorb three rejections, one retry interval apart, the way a
        // restarted StayRTR answers a resumed session. Each reconnect
        // proves the previous rejection was already applied, so the
        // check that no `ServerDown` was published is a real one.
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(
                vrp_rx.try_recv().is_err(),
                "held data was flushed by a code-0 rejection"
            );
            let _ = read_pdu_with_version(&mut stream).await;
            write_pdus_version(
                &mut stream,
                &[RtrPdu::ErrorReport {
                    code: 0,
                    pdu: vec![],
                    text: "Session ID mismatch: client is desynchronized".to_string(),
                }],
                crate::rtr_codec::RTR_VERSION_2,
            )
            .await;
            drop(stream);
            advance(Duration::from_secs(2)).await;
            tokio::task::yield_now().await;
        }

        // Past the expire interval the held set goes — bounded by §6,
        // never kept alive by the disposition of the error code.
        advance(Duration::from_hours(1)).await;
        tokio::task::yield_now().await;
        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test]
    async fn cache_reset_retains_entries_until_replacement_full_table() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);

        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;
        write_pdu(
            &mut stream,
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 113, 0),
                asn: 65001,
            },
        )
        .await;
        write_pdu(
            &mut stream,
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 100,
                refresh: 60,
                retry: 5,
                expire: 120,
            },
        )
        .await;

        let _ = vrp_rx.recv().await.unwrap();

        write_pdu(&mut stream, RtrPdu::CacheReset).await;

        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        // No update between Cache Reset and the replacement full table:
        // the previous data stays valid until it is replaced.
        assert!(vrp_rx.try_recv().is_err());

        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 8 }).await;
        write_pdu(
            &mut stream,
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 114, 0),
                asn: 65002,
            },
        )
        .await;
        write_pdu(
            &mut stream,
            RtrPdu::EndOfData {
                session_id: 8,
                serial: 200,
                refresh: 60,
                retry: 5,
                expire: 120,
            },
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(203, 0, 114, 0), 24, 24, 65002)],
                aspa_records: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test]
    async fn unsupported_v2_falls_back_to_v1_immediately() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream_v2, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream_v2).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION_2);
        assert_eq!(pdu, RtrPdu::ResetQuery);

        write_pdu(
            &mut stream_v2,
            RtrPdu::ErrorReport {
                code: 4,
                pdu: vec![],
                text: "Unsupported Protocol Version".to_string(),
            },
        )
        .await;
        drop(stream_v2);

        let (mut stream_v1, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream_v1).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION);
        assert_eq!(pdu, RtrPdu::ResetQuery);

        write_pdu_version(
            &mut stream_v1,
            RtrPdu::CacheResponse { session_id: 7 },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        write_pdu_version(
            &mut stream_v1,
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 113, 0),
                asn: 65001,
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        write_pdu_version(
            &mut stream_v1,
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 100,
                refresh: 60,
                retry: 5,
                expire: 120,
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 65001)],
                aspa_records: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test]
    async fn unexpected_serial_notify_during_fetch_is_ignored() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);

        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;
        write_pdu(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 101,
            },
        )
        .await;
        write_pdu(
            &mut stream,
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 113, 0),
                asn: 65001,
            },
        )
        .await;
        write_pdu(
            &mut stream,
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 100,
                refresh: 60,
                retry: 5,
                expire: 120,
            },
        )
        .await;

        let _ = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            timeout(Duration::from_millis(100), read_pdu(&mut stream))
                .await
                .is_err()
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// 8210bis §5.2/§7: a Serial Notify arriving between the router's
    /// first query and the negotiation-completing Cache Response MUST
    /// be ignored "regardless of the Protocol Version field" — it must
    /// not fail the session or influence negotiation. Here v0 and v1
    /// notifies precede the v2 response and negotiation completes
    /// normally with data loaded.
    #[tokio::test]
    async fn wrong_version_serial_notify_during_negotiation_is_ignored() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION_2);
        assert_eq!(pdu, RtrPdu::ResetQuery);

        // One buffer, mixed versions: v0 and v1 Serial Notifies ahead
        // of the v2 response that completes negotiation.
        let mut buf = Vec::new();
        RtrPdu::SerialNotify {
            session_id: 3,
            serial: 9,
        }
        .encode_with_version(&mut buf, 0)
        .unwrap();
        RtrPdu::SerialNotify {
            session_id: 3,
            serial: 9,
        }
        .encode_with_version(&mut buf, crate::rtr_codec::RTR_VERSION)
        .unwrap();
        for pdu in [
            RtrPdu::CacheResponse { session_id: 7 },
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 113, 0),
                asn: 65001,
            },
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 100,
                refresh: 60,
                retry: 5,
                expire: 120,
            },
        ] {
            pdu.encode_with_version(&mut buf, crate::rtr_codec::RTR_VERSION_2)
                .unwrap();
        }
        stream.write_all(&buf).await.unwrap();

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 65001)],
                aspa_records: vec![],
            }
        );
        // No Error Report, no reconnect: the session stays up idle.
        assert!(
            timeout(Duration::from_millis(100), read_pdu(&mut stream))
                .await
                .is_err()
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// §7: even a CORRECT-version Serial Notify received before
    /// negotiation completes is ignored — "the only effect that
    /// processing the notification would have would be to trigger
    /// exactly the same Reset Query or Serial Query that the router has
    /// already sent", so it is a no-op, never a second query.
    #[tokio::test]
    async fn correct_version_serial_notify_during_negotiation_is_not_acted_on() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);

        write_pdus(
            &mut stream,
            &[
                RtrPdu::SerialNotify {
                    session_id: 7,
                    serial: 101,
                },
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(update, VrpUpdate::FullTable { .. }));
        // The pre-negotiation notify triggers no follow-up query: the
        // client sits idle until its refresh interval.
        assert!(
            timeout(Duration::from_millis(100), read_pdu(&mut stream))
                .await
                .is_err()
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Establish an epoch (session 7, serial 100) on `stream` with one
    /// IPv4 prefix and consume the resulting `FullTable` update.
    async fn establish_epoch(stream: &mut TcpStream, vrp_rx: &mut Updates) {
        establish_epoch_with_timers(stream, vrp_rx, 5, 120).await;
    }

    /// [`establish_epoch`] with explicit End of Data retry/expire timers.
    /// The client adopts cache-provided timers over its configured ones,
    /// so real-time tests that need an instant reconnect pass `retry: 0`
    /// (zero means "not provided" and leaves the configured value alone).
    async fn establish_epoch_with_timers(
        stream: &mut TcpStream,
        vrp_rx: &mut Updates,
        retry: u32,
        expire: u32,
    ) {
        assert_eq!(read_pdu(stream).await, RtrPdu::ResetQuery);
        write_pdus(
            stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry,
                    expire,
                },
            ],
        )
        .await;
        let _ = vrp_rx.recv().await.unwrap();
    }

    /// 8210bis v2 requires Prefix PDUs to carry the canonical network
    /// address. A host bit is fatal corrupt data: code 0 embeds the exact
    /// frame, the session closes, held data is flushed, and the incomplete
    /// transaction is never published.
    #[tokio::test]
    async fn v2_noncanonical_prefix_sends_error_report_flushes_and_is_not_published() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
        write_pdu(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 101,
            },
        )
        .await;
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );
        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;

        let malformed = RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: Ipv4Addr::new(203, 0, 113, 1),
            asn: 65001,
        };
        let mut offending = Vec::new();
        malformed
            .encode_with_version(&mut offending, crate::rtr_codec::RTR_VERSION_2)
            .unwrap();
        stream.write_all(&offending).await.unwrap();

        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::ErrorReport {
                code: 0,
                pdu: offending,
                text: "corrupt PDU".to_string(),
            }
        );
        let mut buf = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            timeout(Duration::from_secs(2), vrp_rx.recv())
                .await
                .unwrap()
                .unwrap(),
            VrpUpdate::ServerDown { server: addr },
            "fatal corrupt data must flush the cache's previously learned data"
        );
        assert!(
            vrp_rx.try_recv().is_err(),
            "incomplete malformed transaction was published"
        );
        assert_eq!(
            RtrError::Decode(RtrDecodeError::InvalidPrefix).disposition(),
            SessionEndDisposition::FlushAndDrop
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// 8210bis §5.1: a Serial Query answered from a DIFFERENT session is
    /// a session-ID mismatch. Pinned order: the client sends Error
    /// Report code 0 ("Corrupt Data") with a binary copy of the
    /// offending PDU, THEN drops the session, THEN resynchronizes with a
    /// full Reset Query — it never splices the mismatched response.
    ///
    /// The held data is RETAINED across that resynchronization (§10),
    /// because the mismatch invalidates the epoch, not the validated set
    /// the epoch produced. Only §6 expiry drops that set.
    #[tokio::test]
    async fn cache_response_session_mismatch_sends_error_report_0_then_drops_then_retains() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        // Long expire interval: the flush below must be eager, not the
        // expiry path. Zero retry: reconnect immediately.
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;

        write_pdu(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 101,
            },
        )
        .await;
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );

        // The cache answers the Serial Query from a DIFFERENT session:
        // the epoch our data belongs to is invalid.
        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 9 }).await;

        // 1. Error Report code 0 with the offending PDU embedded.
        let mut offending = Vec::new();
        RtrPdu::CacheResponse { session_id: 9 }
            .encode_with_version(&mut offending, crate::rtr_codec::RTR_VERSION_2)
            .unwrap();
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::ErrorReport {
                code: 0,
                pdu: offending,
                text: "session ID mismatch".to_string(),
            }
        );

        // 2. The session is dropped.
        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "expected the client to close after the report");

        // 3. The held data is NOT dropped: no `ServerDown` reaches the
        //    VRP manager, so route validation never flaps to not_found
        //    while the client resynchronizes.
        assert!(
            vrp_rx.try_recv().is_err(),
            "held data was flushed on a session-ID mismatch"
        );

        // Resynchronization starts from scratch with a full Reset Query.
        let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);

        write_pdus(
            &mut stream2,
            &[
                RtrPdu::CacheResponse { session_id: 9 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 114, 0),
                    asn: 65002,
                },
                RtrPdu::EndOfData {
                    session_id: 9,
                    serial: 200,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        // Full replacement, never an incremental splice.
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(203, 0, 114, 0), 24, 24, 65002)],
                aspa_records: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// 8210bis §5.1: an End of Data carrying a session ID different from
    /// the Cache Response means the cache used two session IDs in one
    /// response. The client sends Error Report code 0, drops the
    /// session, discards the incoherent transaction unapplied, and
    /// resynchronizes from scratch on reconnect (previously it silently
    /// requeried in-session).
    #[tokio::test]
    async fn end_of_data_session_mismatch_reports_corrupt_data_and_resyncs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);

        // End of Data carries a session ID that does not match the Cache
        // Response: the response is not one coherent cache state.
        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;
        write_pdu(
            &mut stream,
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 113, 0),
                asn: 65001,
            },
        )
        .await;
        let bad_end_of_data = RtrPdu::EndOfData {
            session_id: 8,
            serial: 100,
            refresh: 60,
            retry: 5,
            expire: 120,
        };
        write_pdu(&mut stream, bad_end_of_data.clone()).await;

        // Error Report code 0 with the offending End of Data embedded,
        // then the drop.
        let mut offending = Vec::new();
        bad_end_of_data
            .encode_with_version(&mut offending, crate::rtr_codec::RTR_VERSION_2)
            .unwrap();
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::ErrorReport {
                code: 0,
                pdu: offending,
                text: "session ID mismatch".to_string(),
            }
        );
        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "expected the client to close after the report");

        // Nothing is published: the incoherent transaction's records are
        // discarded unapplied, and no flush is sent either — there was
        // no validated set here to keep, and a cache contradicting
        // itself is not grounds to drop one.
        assert!(vrp_rx.try_recv().is_err());

        // Fresh full resynchronization on the next connection.
        let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);

        write_pdus(
            &mut stream2,
            &[
                RtrPdu::CacheResponse { session_id: 8 },
                RtrPdu::EndOfData {
                    session_id: 8,
                    serial: 100,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![],
                aspa_records: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test]
    async fn serial_regression_triggers_full_requery() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch(&mut stream, &mut vrp_rx).await;

        write_pdu(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 101,
            },
        )
        .await;
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );

        // Incremental response whose serial went backwards (RFC 1982).
        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;
        write_pdu(
            &mut stream,
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 50,
                refresh: 60,
                retry: 5,
                expire: 120,
            },
        )
        .await;

        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_retains_data_and_resumes_with_serial_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch(&mut stream, &mut vrp_rx).await;

        // Connection drops. The retained data must NOT be flushed: no
        // ServerDown, and the client resumes the same epoch with a Serial
        // Query on reconnect.
        drop(stream);
        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu(&mut stream2).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn version_mismatch_mid_session_reconnects_and_retains_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch(&mut stream, &mut vrp_rx).await;

        // A PDU with a different version byte mid-session: records from
        // different protocol versions must never mix in one epoch.
        write_pdu_version(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 101,
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;

        // The client drops the session but retains data and epoch.
        let (mut stream2, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream2).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION_2);
        assert_eq!(
            pdu,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Drive the client through the code-4 v2 rejection into a v1
    /// session and establish a v1 epoch (session 7, serial 100) with one
    /// prefix, serving the given expire interval. Consumes the resulting
    /// `FullTable` update and returns the live v1 stream.
    async fn establish_v1_epoch(
        listener: &TcpListener,
        vrp_rx: &mut Updates,
        expire: u32,
    ) -> TcpStream {
        let (mut stream_v2, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream_v2).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION_2);
        assert_eq!(pdu, RtrPdu::ResetQuery);
        write_pdu(
            &mut stream_v2,
            RtrPdu::ErrorReport {
                code: 4,
                pdu: vec![],
                text: "Unsupported Protocol Version".to_string(),
            },
        )
        .await;
        drop(stream_v2);

        let (mut stream_v1, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream_v1).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION);
        assert_eq!(pdu, RtrPdu::ResetQuery);
        write_pdus_version(
            &mut stream_v1,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry: 5,
                    expire,
                },
            ],
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        let update = vrp_rx.recv().await.unwrap();
        assert!(matches!(update, VrpUpdate::FullTable { .. }));
        stream_v1
    }

    /// A v1-only cache (`StayRTR`) restarting while data is held must not
    /// wedge the client. The client must reconnect at v1 — never
    /// re-probing v2 with held v1 data, since the cache can only answer
    /// that with a version-0 Error Report the version check rejects
    /// before any fallback signal fires — and re-land the v1 session
    /// within one retry interval with full retention, including across
    /// the cache's code-0 rejection of the resumed session.
    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::too_many_lines,
        reason = "one scripted cache lifecycle: restart, session rejection, v1 re-land"
    )]
    async fn v1_cache_restart_relands_v1_within_one_retry_with_retention() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        // Large expire interval: the paused clock auto-advances past idle
        // timers, and expiry must stay out of reach so the only way this
        // test passes is an immediate v1 re-land — never the
        // expiry-then-recover blackout this fix removes.
        let client = RtrClient::new(test_config(addr, 60, 5, 3600), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let stream_v1 = establish_v1_epoch(&listener, &mut vrp_rx, 3600).await;

        // The cache restarts: connection drops.
        drop(stream_v1);

        // StayRTR-like restarted cache: any v2 query is answered with a
        // version-0 Error Report and a close. The fixed client never
        // sends one — it reconnects straight at v1.
        let mut relanded = None;
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (version, pdu) = read_pdu_with_version(&mut stream).await;
            if version == crate::rtr_codec::RTR_VERSION_2 {
                write_pdu_version(
                    &mut stream,
                    RtrPdu::ErrorReport {
                        code: 8,
                        pdu: vec![],
                        text: "Bad protocol version".to_string(),
                    },
                    0,
                )
                .await;
                drop(stream);
                continue;
            }
            relanded = Some((stream, pdu));
            break;
        }
        let (mut stream, pdu) = relanded.expect(
            "client wedged: kept re-probing v2 while holding v1 data instead of re-landing v1",
        );
        // Same epoch resumed at its own version — an incremental query.
        assert_eq!(
            pdu,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );
        // Retention held throughout: no ServerDown, no validation flap.
        assert!(vrp_rx.try_recv().is_err());

        // The restarted cache no longer knows the session: StayRTR
        // answers the old-session Serial Query with a "Session ID
        // mismatch" Error Report (code 0) and closes — NOT the Cache
        // Reset that 8210bis §5.3 specifies for a Serial Query naming
        // "a session that is no longer available to the cache". The
        // client treats it as the Cache Reset it should have been: it
        // drops the epoch and never re-sends the rejected Serial Query,
        // but KEEPS the held data (§10) so validation does not blackhole
        // for a retry interval. It also must NOT answer the Error
        // Report with one of its own (§5.11).
        write_pdus_version(
            &mut stream,
            &[RtrPdu::ErrorReport {
                code: 0,
                pdu: vec![],
                text: "Session ID mismatch: client is desynchronized".to_string(),
            }],
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "client answered an Error Report with a PDU");
        drop(stream);

        // No flush: the code-0 rejection reported a stale session, not
        // corrupt held data, so nothing reaches the VRP manager and the
        // validated set stays live.
        assert!(
            vrp_rx.try_recv().is_err(),
            "held data was flushed on the cache's code-0 session rejection"
        );

        // Data is still held, so the version stays pinned at v1: the
        // client must NOT re-probe v2 here. (The flush this replaces
        // reset the probe to v2, re-opening the very wedge this test
        // exists to pin.) It reconnects at v1 with a Reset Query,
        // because the epoch — not the data — was dropped.
        let (mut stream, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream).await;
        assert_eq!(
            version,
            crate::rtr_codec::RTR_VERSION,
            "client re-probed v2 while still holding v1 data"
        );
        assert_eq!(
            pdu,
            RtrPdu::ResetQuery,
            "client kept retrying the rejected Serial Query instead of resynchronizing"
        );
        assert!(vrp_rx.try_recv().is_err());
        write_pdus_version(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 9 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 114, 0),
                    asn: 65002,
                },
                RtrPdu::EndOfData {
                    session_id: 9,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
            crate::rtr_codec::RTR_VERSION,
        )
        .await;

        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(203, 0, 114, 0), 24, 24, 65002)],
                aspa_records: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// A v1-pinned reconnect (held-epoch version pinning) whose cache
    /// emits a v2 Serial Notify before answering the query: the notify
    /// is ignored per §5.2/§7 — NOT treated as an upgrade hint — and
    /// the v1 session re-lands on the same epoch with an incremental
    /// update.
    #[tokio::test(start_paused = true)]
    async fn v1_pinned_reconnect_ignores_v2_serial_notify_during_negotiation() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 3600), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let stream_v1 = establish_v1_epoch(&listener, &mut vrp_rx, 3600).await;
        drop(stream_v1);

        // The client reconnects pinned at the held epoch's version.
        let (mut stream, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION);
        assert_eq!(
            pdu,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );

        // One buffer: a v2 Serial Notify ahead of the v1 response.
        let mut buf = Vec::new();
        RtrPdu::SerialNotify {
            session_id: 7,
            serial: 101,
        }
        .encode_with_version(&mut buf, crate::rtr_codec::RTR_VERSION_2)
        .unwrap();
        for pdu in [
            RtrPdu::CacheResponse { session_id: 7 },
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 114, 0),
                asn: 65002,
            },
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 101,
                refresh: 60,
                retry: 5,
                expire: 3600,
            },
        ] {
            pdu.encode_with_version(&mut buf, crate::rtr_codec::RTR_VERSION)
                .unwrap();
        }
        stream.write_all(&buf).await.unwrap();

        // The v1 session re-lands on the same epoch: an incremental
        // update, no flush, no version flap.
        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(
            update,
            VrpUpdate::IncrementalUpdate {
                server: addr,
                announced: vec![entry(Ipv4Addr::new(203, 0, 114, 0), 24, 24, 65002)],
                withdrawn: vec![],
                aspa_announced: vec![],
                aspa_withdrawn: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// The deliberate v2 re-probe point: once held v1 data expires
    /// (nothing left to protect), the client probes the preferred
    /// version again and can upgrade to a cache that gained v2 support.
    #[tokio::test(start_paused = true)]
    async fn data_expiry_reprobes_v2_for_upgrade() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        // v1 epoch whose data expires before the next refresh.
        let _stream_v1 = establish_v1_epoch(&listener, &mut vrp_rx, 30).await;

        // The cache never speaks again; the expire interval passes and
        // the held entries are dropped.
        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });

        // Epoch-less again: the client re-probes v2 and upgrades.
        let (mut stream, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION_2);
        assert_eq!(pdu, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 11 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 115, 0),
                    asn: 65003,
                },
                RtrPdu::EndOfData {
                    session_id: 11,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;

        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(203, 0, 115, 0), 24, 24, 65003)],
                aspa_records: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// A cache that serves `BGPsec` router keys interleaves Router Key PDUs
    /// with prefixes and ASPAs. The client applies everything else, ignores
    /// the keys, and keeps the session: the next Serial Notify draws a
    /// Serial Query on the same connection.
    #[tokio::test]
    async fn router_key_pdus_are_ignored_and_the_session_stays_up() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let v2 = crate::rtr_codec::RTR_VERSION_2;
        // A Router Key frame: header, 20-octet SKI, AS number, DER SPKI.
        let router_key = {
            let spki = [0x30, 0x03, 0x02, 0x01, 0x00];
            let mut frame = vec![v2, 9, 1, 0];
            frame.extend_from_slice(&u32::try_from(32 + spki.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(&[0xab; 20]);
            frame.extend_from_slice(&65_003u32.to_be_bytes());
            frame.extend_from_slice(&spki);
            frame
        };
        let prefix = RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: Ipv4Addr::new(198, 51, 100, 0),
            asn: 65003,
        };
        let aspa = AspaRecord {
            customer_asn: 65_003,
            provider_asns: vec![65_001],
        };
        let mut buf = Vec::new();
        for (pdu, key_after) in [
            (RtrPdu::CacheResponse { session_id: 7 }, false),
            (prefix, true),
            (
                RtrPdu::Aspa {
                    flags: 1,
                    customer_asn: aspa.customer_asn,
                    provider_asns: aspa.provider_asns.clone(),
                },
                true,
            ),
            (
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
                false,
            ),
        ] {
            pdu.encode_with_version(&mut buf, v2).unwrap();
            if key_after {
                buf.extend_from_slice(&router_key);
            }
        }
        stream.write_all(&buf).await.unwrap();

        assert_eq!(
            timeout(Duration::from_secs(5), vrp_rx.recv())
                .await
                .expect("the response carrying Router Keys was not applied")
                .unwrap(),
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(198, 51, 100, 0), 24, 24, 65003)],
                aspa_records: vec![aspa],
            }
        );
        write_pdu(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 2,
            },
        )
        .await;
        assert_eq!(
            timeout(Duration::from_secs(5), read_pdu(&mut stream))
                .await
                .expect("the session did not stay up"),
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 1,
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// A transient failure before the first End of Data falls back to v1,
    /// and the v1 session takes the fallback's held data. The client does
    /// not stay at v1 for good: after the re-probe interval it reconnects at
    /// v2, and a v2-capable cache brings back v2 and ASPA without a restart.
    #[tokio::test(start_paused = true)]
    async fn v1_fallback_reprobes_v2_after_the_interval_and_regains_aspa() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        // A connection reset before End of Data.
        let (stream, _) = listener.accept().await.unwrap();
        drop(stream);

        let (mut v1, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v1).await,
            (crate::rtr_codec::RTR_VERSION, RtrPdu::ResetQuery)
        );
        write_pdus_version(
            &mut v1,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 3600,
                    retry: 0,
                    expire: 7200,
                },
            ],
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        assert!(matches!(
            vrp_rx.recv().await.unwrap(),
            VrpUpdate::FullTable { .. }
        ));

        // The healthy v1 session stays open; at the first refresh past
        // the re-probe interval the client reconnects at v2.
        let (mut v2, _) = timeout(Duration::from_secs(4000), listener.accept())
            .await
            .expect("no reconnect after the re-probe interval")
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v2).await,
            (crate::rtr_codec::RTR_VERSION_2, RtrPdu::ResetQuery),
            "the reconnect did not probe v2"
        );
        let aspa = AspaRecord {
            customer_asn: 64_500,
            provider_asns: vec![64_501],
        };
        write_pdus(
            &mut v2,
            &[
                RtrPdu::CacheResponse { session_id: 9 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::Aspa {
                    flags: 1,
                    customer_asn: aspa.customer_asn,
                    provider_asns: aspa.provider_asns.clone(),
                },
                RtrPdu::EndOfData {
                    session_id: 9,
                    serial: 1,
                    refresh: 3600,
                    retry: 0,
                    expire: 7200,
                },
            ],
        )
        .await;
        assert_eq!(
            vrp_rx.recv().await.unwrap(),
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 65001)],
                aspa_records: vec![aspa],
            }
        );
        drop(v1);

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// A v2 re-probe that a v1-only cache refuses falls straight back to
    /// v1, keeping the held v1 epoch: the next query is a v1 Serial Query,
    /// nothing is flushed, and there is no retry-paced probe loop.
    #[tokio::test(start_paused = true)]
    async fn refused_v2_reprobe_resumes_v1_with_the_held_epoch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (stream, _) = listener.accept().await.unwrap();
        drop(stream);
        let (mut v1, _) = listener.accept().await.unwrap();
        let _ = read_pdu_with_version(&mut v1).await;
        write_pdus_version(
            &mut v1,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 3600,
                    retry: 0,
                    expire: 7200,
                },
            ],
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        let _ = vrp_rx.recv().await.unwrap();

        let (mut probe, _) = timeout(Duration::from_secs(4000), listener.accept())
            .await
            .expect("no reconnect after the re-probe interval")
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut probe).await.0,
            crate::rtr_codec::RTR_VERSION_2
        );
        // A v1-only cache: Unsupported Protocol Version at v1.
        write_pdu_version(
            &mut probe,
            RtrPdu::ErrorReport {
                code: 4,
                pdu: Vec::new(),
                text: "unsupported protocol version".to_string(),
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;

        let (mut resumed, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("the refused probe did not fall back to v1 at once")
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut resumed).await,
            (
                crate::rtr_codec::RTR_VERSION,
                RtrPdu::SerialQuery {
                    session_id: 7,
                    serial: 1,
                }
            ),
            "the v1 epoch was not kept through the refused probe"
        );
        assert!(vrp_rx.try_recv().is_err(), "held data was flushed");
        drop(v1);

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn silent_v2_reprobe_does_not_starve_a_working_v1_cache() {
        use crate::rtr_codec::{RTR_VERSION, RTR_VERSION_2};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(32);
        let client = tokio::spawn(RtrClient::new(test_config(addr, 3600, 1, 4500), tx).run());
        let (mut first, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut first).await,
            (RTR_VERSION_2, RtrPdu::ResetQuery)
        );
        drop(first);
        let (mut v1, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v1).await,
            (RTR_VERSION, RtrPdu::ResetQuery)
        );
        write_pdus_version(&mut v1, &timed_table(1, &[1], 1, 4500), RTR_VERSION).await;
        assert!(matches!(
            updates.recv().await,
            Some(VrpUpdate::FullTable { .. })
        ));

        // At the hourly probe, answer v1 normally but let each v2 negotiation
        // time out. There is room for multiple retries before the held data expires.
        let mut probes = 0;
        let refresh = timeout(Duration::from_secs(4600), async {
            loop {
                tokio::select! {
                    update = updates.recv() => break update.unwrap(),
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.unwrap();
                        let (version, query) = read_pdu_with_version(&mut stream).await;
                        if version == RTR_VERSION_2 {
                            assert_eq!(query, RtrPdu::ResetQuery);
                            probes += 1;
                            // Keep the socket open until the client times out and closes it.
                            stream.read_to_end(&mut Vec::new()).await.unwrap();
                        } else {
                            assert_eq!(version, RTR_VERSION);
                            assert_eq!(query, RtrPdu::SerialQuery { session_id: 7, serial: 1 });
                            write_pdus_version(&mut stream, &timed_table(2, &[2], 1, 4500), RTR_VERSION).await;
                            break updates.recv().await.unwrap();
                        }
                    }
                }
            }
        }).await.expect("neither a refresh nor an expiry");
        client.abort();
        let _ = client.await;
        assert!(probes > 0);
        assert!(
            matches!(refresh, VrpUpdate::IncrementalUpdate { .. }),
            "{probes} silent v2 probes, then {refresh:?}"
        );
    }

    /// Serve a cache that speaks version 1 and never answers version 2, until
    /// `stop` has passed. Returns the queries it saw.
    async fn serve_v1_silent_at_v2(
        listener: &TcpListener,
        end_of_data: (u32, u32, u32),
        stop: Duration,
    ) -> Vec<u8> {
        use crate::rtr_codec::{RTR_VERSION, RTR_VERSION_2};
        let mut versions = Vec::new();
        let (refresh, retry, expire) = end_of_data;
        let _ = timeout(stop, async {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0u8; 8];
                while stream.read_exact(&mut header).await.is_ok() {
                    let mut rest = vec![0u8; usize::from(header[7]) - 8];
                    stream.read_exact(&mut rest).await.unwrap();
                    versions.push(header[0]);
                    if header[0] == RTR_VERSION_2 {
                        continue;
                    }
                    let mut pdus = timed_table(1, &[1], retry, expire);
                    if let Some(RtrPdu::EndOfData { refresh: r, .. }) = pdus.last_mut() {
                        *r = refresh;
                    }
                    write_pdus_version(&mut stream, &pdus, RTR_VERSION).await;
                }
            }
        })
        .await;
        versions
    }

    #[tokio::test(start_paused = true)]
    async fn a_cache_silent_at_v2_is_tried_at_v1_on_a_first_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, _updates) = updates(64);
        let client = tokio::spawn(RtrClient::new(test_config(addr, 3600, 600, 7200), tx).run());
        let day = Duration::from_hours(24);
        let versions = serve_v1_silent_at_v2(&listener, (3600, 600, 7200), day).await;
        client.abort();
        assert!(versions.contains(&1), "queries in one day: {versions:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_v2_probe_does_not_outlast_short_lived_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(64);
        let client = tokio::spawn(RtrClient::new(test_config(addr, 3600, 600, 7200), tx).run());
        // The first connection is lost, so the client falls back to version 1.
        drop(listener.accept().await.unwrap());
        // The cache's timers satisfy the draft: expire is above both others.
        let day = Duration::from_hours(24);
        let versions = serve_v1_silent_at_v2(&listener, (3600, 600, 4400), day).await;
        client.abort();
        let mut seen = Vec::new();
        while let Ok(update) = updates.try_recv() {
            seen.push(matches!(update, VrpUpdate::ServerDown { .. }));
        }
        assert!(
            !seen.contains(&true),
            "removals {seen:?}, queries in one day: {versions:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_upgrade_rearms_v1_only_until_a_v2_table_arrives() {
        use crate::rtr_codec::{RTR_VERSION, RTR_VERSION_2};
        async fn next(listener: &TcpListener, version: u8, expected: RtrPdu) -> TcpStream {
            let (mut stream, _) = timeout(Duration::from_secs(8_000), listener.accept())
                .await
                .expect("no reconnect")
                .unwrap();
            assert_eq!(
                read_pdu_with_version(&mut stream).await,
                (version, expected)
            );
            stream
        }
        let restart = RtrPdu::ErrorReport {
            code: 0,
            pdu: vec![],
            text: "restart".into(),
        };
        let serial = |serial| RtrPdu::SerialQuery {
            session_id: 7,
            serial,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut updates) = updates(16);
        let dials = AtomicUsize::new(0);
        let client =
            RtrClient::new(test_config(addr, 60, 5, 14_400), tx).with_dialer(move |addr| {
                // Fail the first upgrade before any stream reaches the RTR client.
                let probe = dials.fetch_add(1, Ordering::SeqCst) == 2;
                async move {
                    if probe {
                        Err(std::io::ErrorKind::ConnectionRefused.into())
                    } else {
                        TcpStream::connect(addr).await
                    }
                }
            });
        let task = tokio::spawn(client.run());
        let _initial = establish_v1_epoch(&listener, &mut updates, 14_400).await;
        advance(V2_REPROBE_INTERVAL).await;
        let mut resumed = next(&listener, RTR_VERSION, serial(100)).await;
        write_pdus_version(
            &mut resumed,
            &timed_table(101, &[2], 3600, 14_400),
            RTR_VERSION,
        )
        .await;
        assert!(matches!(
            updates.recv().await,
            Some(VrpUpdate::IncrementalUpdate { .. })
        ));

        // The next probe gets past negotiation, then loses the serial. Even
        // an hour-long retry must not consume the next v1 opportunity.
        let mut probe = next(&listener, RTR_VERSION_2, RtrPdu::ResetQuery).await;
        write_pdus(
            &mut probe,
            &[RtrPdu::CacheResponse { session_id: 9 }, restart.clone()],
        )
        .await;
        let mut reset = next(&listener, RTR_VERSION, RtrPdu::ResetQuery).await;
        write_pdus_version(&mut reset, &timed_table(102, &[3], 5, 14_400), RTR_VERSION).await;
        assert!(matches!(
            updates.recv().await,
            Some(VrpUpdate::FullTable { .. })
        ));

        // After v2 End of Data, the upgrade is complete. A subsequent silent refresh
        // must retry with the v2 epoch rather than return to v1.
        let mut upgraded = next(&listener, RTR_VERSION_2, RtrPdu::ResetQuery).await;
        write_pdus(&mut upgraded, &timed_table(103, &[4], 5, 14_400)).await;
        assert!(matches!(
            updates.recv().await,
            Some(VrpUpdate::FullTable { .. })
        ));
        let mut retry = next(&listener, RTR_VERSION_2, serial(103)).await;
        // Even if the v2 serial becomes unusable, resync at v2.
        write_pdu(&mut retry, restart).await;
        let _reset = next(&listener, RTR_VERSION_2, RtrPdu::ResetQuery).await;
        assert!(updates.try_recv().is_err());
        task.abort();
        let _ = task.await;
    }

    /// A client whose dials reach `peers` in order, and the last one from then
    /// on.
    fn roaming_client(peers: Vec<SocketAddr>, updates: CacheUpdateHandle) -> RtrClient {
        let dials = AtomicUsize::new(0);
        zero_retry_client("[::1]:0".parse().unwrap(), updates).with_dialer(move |_| {
            let dial = dials.fetch_add(1, Ordering::SeqCst);
            TcpStream::connect(peers[dial.min(peers.len() - 1)])
        })
    }

    async fn accept_query(listener: &TcpListener, version: u8, query: RtrPdu) -> TcpStream {
        let (mut stream, _) = timeout(Duration::from_secs(10), listener.accept())
            .await
            .expect("no connection")
            .unwrap();
        assert_eq!(read_pdu_with_version(&mut stream).await, (version, query));
        stream
    }

    async fn refuse_v2(listener: &TcpListener) {
        let mut stream = accept_query(listener, 2, RtrPdu::ResetQuery).await;
        let refusal = RtrPdu::ErrorReport {
            code: 4,
            pdu: vec![],
            text: "Unsupported Protocol Version".into(),
        };
        write_pdu_version(&mut stream, refusal, 1).await;
    }

    /// The v1 fallback is what one server answered. Another server behind the
    /// same name is asked at v2, with no wait for the re-probe timer, and a
    /// reconnect to it continues at v2.
    #[tokio::test]
    async fn another_server_is_asked_at_v2_after_a_v1_fallback() {
        upgrade_after_fallback(false).await;
    }

    #[tokio::test]
    async fn fallback_server_is_asked_at_v2_on_the_next_attempt() {
        upgrade_after_fallback(true).await;
    }

    async fn upgrade_after_fallback(switch_on_fallback: bool) {
        let old = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = (old.local_addr().unwrap(), new.local_addr().unwrap());
        let (tx, mut updates) = updates(16);
        let (fallback, listener) = if switch_on_fallback {
            (b, &new)
        } else {
            (a, &old)
        };
        let task = tokio::spawn(roaming_client(vec![a, fallback, b], tx).run());
        refuse_v2(&old).await;
        let mut v1 = accept_query(listener, 1, RtrPdu::ResetQuery).await;
        write_pdus_version(&mut v1, &timed_table(100, &[1], 0, 7200), 1).await;
        updates.recv().await.unwrap();
        drop(v1);

        let mut v2 = accept_query(&new, 2, RtrPdu::ResetQuery).await;
        write_pdus(&mut v2, &timed_table(5, &[2], 0, 7200)).await;
        updates.recv().await.unwrap();
        drop(v2);
        let resumed = RtrPdu::SerialQuery {
            session_id: 7,
            serial: 5,
        };
        accept_query(&new, 2, resumed).await;
        task.abort();
    }

    /// Two v1-only servers that take turns: the second connection of an attempt
    /// stays at v1 though it reaches another server, so each attempt ends with
    /// a table instead of one more refusal.
    #[tokio::test]
    async fn the_fallback_connection_stays_at_v1_on_another_server() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = (first.local_addr().unwrap(), second.local_addr().unwrap());
        let (tx, mut updates) = updates(16);
        let task = tokio::spawn(roaming_client(vec![a, b, a, b], tx).run());
        for serial in [100, 200] {
            refuse_v2(&first).await;
            let mut v1 = accept_query(&second, 1, RtrPdu::ResetQuery).await;
            write_pdus_version(&mut v1, &timed_table(serial, &[1], 0, 7200), 1).await;
            updates.recv().await.unwrap();
        }
        task.abort();
    }

    /// A v2 re-probe that the cache accepts has completed negotiation, so a
    /// corrupt Prefix PDU in its first transaction is the §12 fatal error it
    /// is anywhere else: the held v1 data is flushed. Before End of Data the
    /// held epoch is still v1, which must not turn the error into a v1
    /// fallback that keeps the data.
    #[tokio::test(start_paused = true)]
    async fn corrupt_prefix_after_accepted_v2_reprobe_flushes_held_data() {
        corrupt_prefix_during_v2_reprobe_flushes_held_data(true).await;
    }

    /// A corrupt Prefix PDU at the probed version, even ahead of any Cache
    /// Response, shows the cache speaks v2: it is the same §12 fatal error,
    /// not a version refusal, so the held v1 data is flushed.
    #[tokio::test(start_paused = true)]
    async fn corrupt_prefix_before_the_v2_reprobe_response_flushes_held_data() {
        corrupt_prefix_during_v2_reprobe_flushes_held_data(false).await;
    }

    async fn corrupt_prefix_during_v2_reprobe_flushes_held_data(cache_response_first: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (stream, _) = listener.accept().await.unwrap();
        drop(stream);
        let (mut v1, _) = listener.accept().await.unwrap();
        let _ = read_pdu_with_version(&mut v1).await;
        write_pdus_version(
            &mut v1,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 3600,
                    retry: 0,
                    expire: 7200,
                },
            ],
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        let _ = vrp_rx.recv().await.unwrap();

        let (mut probe, _) = timeout(Duration::from_secs(4000), listener.accept())
            .await
            .expect("no reconnect after the re-probe interval")
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut probe).await,
            (crate::rtr_codec::RTR_VERSION_2, RtrPdu::ResetQuery)
        );
        if cache_response_first {
            write_pdus(&mut probe, &[RtrPdu::CacheResponse { session_id: 9 }]).await;
        }
        // Host bits set: a corrupt Prefix PDU (§12, code 0).
        write_pdus(
            &mut probe,
            &[RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 113, 1),
                asn: 65001,
            }],
        )
        .await;

        assert_eq!(
            timeout(Duration::from_secs(5), vrp_rx.recv())
                .await
                .expect("the corrupt Prefix PDU did not flush the held data")
                .unwrap(),
            VrpUpdate::ServerDown { server: addr }
        );
        drop(v1);

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn buffered_end_of_data_cannot_renew_expired_data() {
        for query in [QueryKind::Serial, QueryKind::Reset] {
            for elapsed in [Duration::from_secs(1), Duration::from_secs(2)] {
                buffered_end_of_data_at_expiry(query, elapsed).await;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn buffered_end_of_data_before_expiry_renews_data() {
        for query in [QueryKind::Serial, QueryKind::Reset] {
            buffered_end_of_data_at_expiry(query, Duration::ZERO).await;
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "drive buffered responses through the client and verify both published tables and renewal state at expiry"
    )]
    async fn buffered_end_of_data_at_expiry(query: QueryKind, elapsed: Duration) {
        use crate::vrp_manager::VrpManager;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (connected, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut stream = connected.unwrap();
        let (mut cache, _) = accepted.unwrap();
        let (attachment, vrp_tx, _queries) = CacheInventoryAttachment::new([addr]);
        let (rib_tx, mut rib_rx) = mpsc::channel(8);
        let manager = tokio::spawn(VrpManager::new(attachment, rib_tx).run());
        let mut client = zero_retry_client(addr, vrp_tx);
        let mut read_buf = [0u8; 8192];
        let mut parse_buf = Vec::new();
        let response = [
            RtrPdu::CacheResponse { session_id: 7 },
            RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                prefix: Ipv4Addr::new(203, 0, 113, 0),
                asn: 65001,
            },
            RtrPdu::Aspa {
                flags: 1,
                customer_asn: 65001,
                provider_asns: vec![65010],
            },
            RtrPdu::EndOfData {
                session_id: 7,
                serial: 100,
                refresh: 60,
                retry: 1,
                expire: 120,
            },
        ];
        write_pdus(&mut cache, &response).await;
        client
            .fetch_until_end_of_data(&mut stream, &mut read_buf, &mut parse_buf, QueryKind::Reset)
            .await
            .unwrap();
        assert_eq!(read_pdu(&mut cache).await, RtrPdu::ResetQuery);
        let update = rib_rx.recv().await.unwrap();
        assert_eq!(update.vrps.unwrap().table.len(), 1);
        assert_eq!(update.aspas.unwrap().table.len(), 1);
        assert_eq!(client.record_budget.used(), 2);
        let accepted_at = client.last_end_of_data_at;
        let epoch = client.epoch;
        let timers = (
            client.refresh_interval,
            client.retry_interval,
            client.expire_interval,
        );
        let expiry = client.data_expires_at.unwrap();

        // Buffer before expiry; advance explicitly before processing. No
        // sleeper races a socket read or another task.
        tokio::time::advance(
            (expiry - TokioInstant::now())
                .checked_sub(Duration::from_secs(1))
                .unwrap(),
        )
        .await;
        let eod = RtrPdu::EndOfData {
            session_id: 7,
            serial: 101,
            refresh: 90,
            retry: 2,
            expire: 240,
        };
        let pdus = if matches!(query, QueryKind::Reset) {
            vec![
                response[0].clone(),
                response[1].clone(),
                response[2].clone(),
                eod,
            ]
        } else {
            vec![response[0].clone(), eod]
        };
        let mut encoded = Vec::new();
        for pdu in pdus {
            pdu.encode_with_version(&mut encoded, crate::rtr_codec::RTR_VERSION_2)
                .unwrap();
        }
        cache.write_all(&encoded).await.unwrap();
        parse_buf.resize(encoded.len(), 0);
        stream.read_exact(&mut parse_buf).await.unwrap();
        assert!(TokioInstant::now() < expiry);
        tokio::time::advance(elapsed).await;
        let expired = TokioInstant::now() >= expiry;
        let result = client
            .fetch_until_end_of_data(&mut stream, &mut read_buf, &mut parse_buf, query)
            .await;
        if expired {
            assert!(
                matches!(result, Err(RtrError::Expired)),
                "buffered response renewed expired data: {result:?}"
            );
            assert_eq!(client.data_expires_at, Some(expiry));
            assert_eq!(client.last_end_of_data_at, accepted_at);
            assert_eq!(client.epoch, epoch);
            assert_eq!(
                (
                    client.refresh_interval,
                    client.retry_interval,
                    client.expire_interval
                ),
                timers
            );
            client.end_session(&result.unwrap_err()).await;
            assert!(client.data_expires_at.is_none());
            assert!(client.last_end_of_data_at.is_none());
            assert!(client.epoch.is_none());
            let update = rib_rx.recv().await.unwrap();
            assert!(update.vrps.unwrap().table.is_empty());
            assert!(update.aspas.unwrap().table.is_empty());
            assert_eq!(client.record_budget.used(), 0);
        } else {
            result.unwrap();
            assert!(client.data_expires_at.unwrap() > expiry);
            assert!(client.epoch.is_some());
        }
        manager.abort();
        let _ = manager.await;
    }

    /// §6: held data expires on time while a refresh query is in flight. A
    /// cache that accepts the query and never answers must not keep the
    /// data published until the transaction deadline.
    #[tokio::test(start_paused = true)]
    async fn held_data_expires_during_a_stalled_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        // Refresh 60 s, expire 120 s: the refresh query is still
        // unanswered when the data expires.
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 120).await;
        let accepted = TokioInstant::now();
        assert!(matches!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery { .. }
        ));

        let update = timeout(Duration::from_secs(1000), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });
        assert!(
            accepted.elapsed() <= Duration::from_secs(120),
            "flushed {:?} after End of Data, past the 120 s expire",
            accepted.elapsed()
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// §6: held data expires on time while a query write is blocked. A cache
    /// that never reads lets the socket buffers fill, and the next query
    /// write must not wait past the expire interval.
    #[tokio::test(start_paused = true)]
    async fn held_data_expires_during_a_blocked_query_write() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        // The first connection is ordinary. Every later one arrives with its
        // send path already full, as after a cache stopped reading.
        let client = zero_retry_client(addr, vrp_tx).with_dialer(move |_| {
            let first = counter.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                let stream = TcpStream::connect(addr).await?;
                if !first {
                    let filler = vec![0u8; 65_536];
                    loop {
                        match stream.try_write(&filler) {
                            Ok(_) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(error) => return Err(error),
                        }
                    }
                }
                Ok(stream)
            }
        });
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 120).await;
        let accepted = TokioInstant::now();
        drop(stream);
        // Held open and never read.
        let (_silent, _) = listener.accept().await.unwrap();

        let update = timeout(Duration::from_secs(1000), vrp_rx.recv())
            .await
            .expect("held data outlived its expire interval behind a blocked query write")
            .unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });
        assert!(accepted.elapsed() <= Duration::from_secs(120));
        assert!(dials.load(Ordering::SeqCst) >= 2);

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// §6: held data expires on time while a reconnect hangs in connect.
    #[tokio::test(start_paused = true)]
    async fn held_data_expires_during_a_hung_connect() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        // The first connection succeeds; every later one never completes.
        let client = zero_retry_client(addr, vrp_tx).with_dialer(move |_| {
            let first = counter.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                if first {
                    TcpStream::connect(addr).await
                } else {
                    std::future::pending().await
                }
            }
        });
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 120).await;
        let accepted = TokioInstant::now();
        drop(stream);

        let update = timeout(Duration::from_secs(1000), vrp_rx.recv())
            .await
            .expect("held data outlived its expire interval during a hung connect")
            .unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });
        assert!(accepted.elapsed() <= Duration::from_secs(120));
        assert!(dials.load(Ordering::SeqCst) >= 2);

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// A v1-only cache answering the v2 Serial Query for a held v2 epoch
    /// with a valid version-1 Error Report code 4 is refusing v2. The
    /// client falls back to v1 and sends a v1 Reset Query without flushing
    /// the held data.
    #[tokio::test]
    async fn v1_error_report_code_4_during_negotiation_falls_back_with_held_v2_epoch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
        drop(stream);

        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut stream2).await,
            (
                crate::rtr_codec::RTR_VERSION_2,
                RtrPdu::SerialQuery {
                    session_id: 7,
                    serial: 100,
                }
            )
        );
        write_pdu_version(
            &mut stream2,
            RtrPdu::ErrorReport {
                code: 4,
                pdu: Vec::new(),
                text: "unsupported protocol version".to_string(),
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;

        let (mut v1, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("the client did not reconnect after the v1 code-4 rejection")
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v1).await,
            (crate::rtr_codec::RTR_VERSION, RtrPdu::ResetQuery)
        );
        assert!(
            vrp_rx.try_recv().is_err(),
            "the v1 refusal flushed held v2 data"
        );
        write_pdus_version(
            &mut v1,
            &host_prefixes_and_end_of_data(1, &[1]),
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        assert_eq!(
            vrp_rx.recv().await.unwrap(),
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![host_entry_32(1)],
                aspa_records: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// 8210bis §5.8: a nonempty enclosed PDU must retain at least four
    /// octets. A truncated v1 code-4 report is not a valid refusal of v2, so
    /// the client stays at v2 and keeps its data. As the answer to a Serial
    /// Query it leads to a Reset Query.
    #[tokio::test]
    async fn truncated_v1_error_report_code_4_keeps_v2_and_its_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
        drop(stream);

        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut stream2).await,
            (
                crate::rtr_codec::RTR_VERSION_2,
                RtrPdu::SerialQuery {
                    session_id: 7,
                    serial: 100,
                }
            )
        );
        write_pdu_version(
            &mut stream2,
            RtrPdu::ErrorReport {
                code: 4,
                pdu: vec![0x02],
                text: "unsupported protocol version".to_string(),
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;

        let (mut v2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("the client did not reconnect after the truncated report")
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v2).await,
            (crate::rtr_codec::RTR_VERSION_2, RtrPdu::ResetQuery)
        );
        assert!(
            vrp_rx.try_recv().is_err(),
            "the truncated report flushed held v2 data"
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// A v2 Cache Response completes negotiation. A version-1 code-4
    /// report after it is a version mismatch, not a refusal to negotiate,
    /// so the client stays at v2 and keeps the data. That response was the
    /// answer to a Serial Query, so a full table is asked for next.
    #[tokio::test]
    async fn v1_error_report_code_4_after_v2_cache_response_does_not_fall_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
        drop(stream);

        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut stream2).await,
            (
                crate::rtr_codec::RTR_VERSION_2,
                RtrPdu::SerialQuery {
                    session_id: 7,
                    serial: 100,
                }
            )
        );
        write_pdu_version(
            &mut stream2,
            RtrPdu::CacheResponse { session_id: 7 },
            crate::rtr_codec::RTR_VERSION_2,
        )
        .await;
        write_pdu_version(
            &mut stream2,
            RtrPdu::ErrorReport {
                code: 4,
                pdu: Vec::new(),
                text: "unsupported protocol version".to_string(),
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;

        let (mut v2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("the client did not reconnect after the version mismatch")
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v2).await,
            (crate::rtr_codec::RTR_VERSION_2, RtrPdu::ResetQuery)
        );
        assert!(vrp_rx.try_recv().is_err(), "held v2 data was flushed");

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// §7: a cache that answers the v2 query with a v1 Cache Response is
    /// downgrading. The router terminates without an Error Report (code 8
    /// applies only once a version is negotiated) and reconnects at v1.
    #[tokio::test]
    async fn downgrade_reply_during_negotiation_falls_back_without_error_report() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, _vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut stream).await,
            (crate::rtr_codec::RTR_VERSION_2, RtrPdu::ResetQuery)
        );
        write_pdu_version(
            &mut stream,
            RtrPdu::CacheResponse { session_id: 7 },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        let mut rest = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
            .await
            .expect("the client did not close the downgraded connection")
            .unwrap();
        assert!(
            rest.is_empty(),
            "the client answered the downgrade with {:?}",
            RtrPdu::decode(&rest).map(|(pdu, _)| pdu)
        );

        let (mut v1, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v1).await,
            (crate::rtr_codec::RTR_VERSION, RtrPdu::ResetQuery)
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn record_budget_exceeded_drops_connection_without_publishing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        client.max_transaction_records = 2;
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);

        let mut pdus = vec![RtrPdu::CacheResponse { session_id: 7 }];
        for i in 0..3u8 {
            pdus.push(RtrPdu::Ipv4Prefix {
                flags: 1,
                prefix_len: 24,
                max_len: 24,
                // Distinct /24s with no host bits: the budget, not a
                // corrupt Prefix PDU, must end the transaction.
                prefix: Ipv4Addr::new(203, 0, 113 + i, 0),
                asn: 65001,
            });
        }
        // A complete transaction, so an unenforced budget would publish it.
        pdus.push(RtrPdu::EndOfData {
            session_id: 7,
            serial: 1,
            refresh: 60,
            retry: 5,
            expire: 120,
        });
        write_pdus(&mut stream, &pdus).await;

        // Budget exceeded: the client drops the connection (bounded
        // error, no wedge/OOM) and publishes nothing.
        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut stream2).await,
            (crate::rtr_codec::RTR_VERSION_2, RtrPdu::ResetQuery),
            "a record-budget failure is not a version refusal"
        );
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    fn host_prefix(flags: u8, last: u8) -> RtrPdu {
        RtrPdu::Ipv4Prefix {
            flags,
            prefix_len: 24,
            max_len: 24,
            prefix: Ipv4Addr::new(198, 51, last, 0),
            asn: 65001,
        }
    }

    fn host_entry(last: u8) -> VrpEntry {
        entry(Ipv4Addr::new(198, 51, last, 0), 24, 24, 65001)
    }

    /// Send a Serial Notify for session 7 and expect the client's Serial
    /// Query from `prior`.
    async fn notify_and_expect_serial_query(stream: &mut TcpStream, serial: u32, prior: u32) {
        write_pdu(
            stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial,
            },
        )
        .await;
        assert_eq!(
            read_pdu(stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: prior,
            }
        );
    }

    #[test]
    fn record_limit_observer_reports_per_cache_and_total() {
        use std::sync::Mutex;

        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let client = zero_retry_client("127.0.0.1:1".parse().unwrap(), updates(1).0)
            .with_record_limit_observer(move |kind| sink.lock().unwrap().push(kind));
        client.observe_record_limit(RecordLimitKind::PerCache);
        client.observe_record_limit(RecordLimitKind::Total);
        assert_eq!(
            *seen.lock().unwrap(),
            [RecordLimitKind::PerCache, RecordLimitKind::Total]
        );
    }

    /// A configured per-cache record cap above the default transaction
    /// cap raises the transaction cap with it
    /// (`max(MAX_TRANSACTION_RECORDS, max_records)`): without this, a
    /// `max_records_per_cache` of 5,000,000 still refused a 4M+1-record
    /// transaction with `TransactionLimit` the operator's config was
    /// meant to allow. The wire-byte budget continues to bound collection
    /// memory. Red on the parent: the parent leaves the cap at 4,000,000.
    #[test]
    fn a_configured_record_cap_above_default_raises_the_transaction_cap() {
        let budget = std::sync::Arc::new(RecordBudget::new(10_000_000));
        let client = zero_retry_client("127.0.0.1:1".parse().unwrap(), updates(1).0);
        assert_eq!(client.max_transaction_records, 4_000_000);

        let raised = zero_retry_client("127.0.0.1:1".parse().unwrap(), updates(1).0)
            .with_record_limits(5_000_000, std::sync::Arc::clone(&budget));
        assert_eq!(raised.max_transaction_records, 5_000_000);

        let lowered = zero_retry_client("127.0.0.1:1".parse().unwrap(), updates(1).0)
            .with_record_limits(1_000, std::sync::Arc::clone(&budget));
        assert_eq!(
            lowered.max_transaction_records, 4_000_000,
            "a cap below the default never lowers the transaction cap"
        );
    }

    /// A serial delta that would take a cache past its record cap is
    /// refused while it is still being decoded: nothing is published, the
    /// held data and its charge stay, and the client resynchronizes with a
    /// Reset Query. An in-cap delta is applied unchanged, and withdrawing a
    /// record the cache never sent does not lower the charge.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one session covers the refusal, retained data, Reset Query and accepted replacement"
    )]
    async fn serial_update_over_the_cache_record_cap_is_refused_while_decoding() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let budget = RecordBudget::new(100);
        let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_limits = std::sync::Arc::clone(&observed);
        let client = zero_retry_client(addr, vrp_tx)
            .with_record_limits(3, Arc::clone(&budget))
            .with_record_limit_observer(move |kind| seen_limits.lock().unwrap().push(kind));
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
        assert_eq!(budget.used(), 1);

        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 1),
                host_prefix(0, 9),
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 101,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ],
        )
        .await;
        assert_eq!(
            vrp_rx.recv().await.unwrap(),
            VrpUpdate::IncrementalUpdate {
                server: addr,
                announced: vec![host_entry(1)],
                withdrawn: vec![host_entry(9)],
                aspa_announced: vec![],
                aspa_withdrawn: vec![],
            }
        );
        assert_eq!(budget.used(), 2);

        // Two held plus two announced is over the cap of three. The cache
        // never sends End of Data: the refusal happens mid-transfer.
        notify_and_expect_serial_query(&mut stream, 102, 101).await;
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 2),
                host_prefix(1, 3),
            ],
        )
        .await;
        let (mut stream2, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("the over-cap delta was not refused while decoding")
            .unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        let published = vrp_rx.try_recv();
        assert!(
            published.is_err(),
            "an over-cap delta must not be published, and held data is not flushed: {published:?}"
        );
        assert_eq!(budget.used(), 2);
        assert_eq!(*observed.lock().unwrap(), [RecordLimitKind::PerCache]);

        // A full table at exactly the cap is accepted and replaces the charge.
        write_pdus(
            &mut stream2,
            &[
                RtrPdu::CacheResponse { session_id: 8 },
                host_prefix(1, 1),
                host_prefix(1, 2),
                host_prefix(1, 3),
                RtrPdu::EndOfData {
                    session_id: 8,
                    serial: 1,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ],
        )
        .await;
        assert_eq!(
            vrp_rx.recv().await.unwrap(),
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![host_entry(1), host_entry(2), host_entry(3)],
                aspa_records: vec![],
            }
        );
        assert_eq!(budget.used(), 3);

        client_handle.abort();
        let _ = client_handle.await;
        assert_eq!(
            budget.used(),
            3,
            "the receiver holds the accepted data's charge"
        );
        drop(vrp_rx);
        assert_eq!(
            budget.used(),
            0,
            "dropping the accepted data releases its charge"
        );
    }

    /// The total budget is shared: once one cache holds most of it, another
    /// cache's full table is refused while decoding and publishes nothing.
    #[tokio::test]
    async fn total_record_budget_is_shared_across_caches() {
        let budget = RecordBudget::new(3);
        let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut clients = Vec::new();
        let mut receivers = Vec::new();
        let mut listeners = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (vrp_tx, vrp_rx) = updates(8);
            let seen_limits = std::sync::Arc::clone(&observed);
            let client = zero_retry_client(listener.local_addr().unwrap(), vrp_tx)
                .with_record_limits(10, Arc::clone(&budget))
                .with_record_limit_observer(move |kind| seen_limits.lock().unwrap().push(kind));
            clients.push(Some(client));
            receivers.push(vrp_rx);
            listeners.push(listener);
        }

        let first = tokio::spawn(clients[0].take().unwrap().run());
        let (mut stream, _) = listeners[0].accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 1 },
                host_prefix(1, 1),
                host_prefix(1, 2),
                RtrPdu::EndOfData {
                    session_id: 1,
                    serial: 1,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ],
        )
        .await;
        assert!(matches!(
            receivers[0].recv().await.unwrap(),
            VrpUpdate::FullTable { .. }
        ));
        assert_eq!(budget.used(), 2);

        let second = tokio::spawn(clients[1].take().unwrap().run());
        let (mut stream, _) = listeners[1].accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 2 },
                host_prefix(1, 3),
                host_prefix(1, 4),
            ],
        )
        .await;
        let (mut stream, _) = timeout(Duration::from_secs(5), listeners[1].accept())
            .await
            .expect("the full table over the total budget was not refused while decoding")
            .unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        assert!(receivers[1].try_recv().is_err());
        assert_eq!(budget.used(), 2);
        assert_eq!(*observed.lock().unwrap(), [RecordLimitKind::Total]);

        for handle in [first, second] {
            handle.abort();
            let _ = handle.await;
        }
        drop(receivers);
        assert_eq!(budget.used(), 0);
    }

    /// A record charge travels with the
    /// update into the manager's queue and is released only when that data
    /// is dropped. Full tables queued behind a blocked manager stay
    /// charged, so repeated resets cannot pile up uncharged snapshots.
    #[tokio::test]
    async fn queued_full_tables_stay_charged_until_the_manager_drops_them() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // The manager never runs: its update queue only fills.
        let (attachment, handle, _queries) = CacheInventoryAttachment::new([addr]);
        let budget = RecordBudget::new(2);
        let client = zero_retry_client(addr, handle).with_record_limits(10, Arc::clone(&budget));
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let full_table = |serial: u32, last: u8| {
            [
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, last),
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ]
        };
        write_pdus(&mut stream, &full_table(1, 1)).await;
        // The client only queries again once it has queued the table.
        notify_and_expect_serial_query(&mut stream, 2, 1).await;
        assert_eq!(budget.used(), 1);

        // The cache answers with Cache Reset and a second full table.
        write_pdu(&mut stream, RtrPdu::CacheReset).await;
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(&mut stream, &full_table(2, 2)).await;
        notify_and_expect_serial_query(&mut stream, 3, 2).await;
        assert_eq!(budget.used(), 2, "both queued tables stay charged");

        // A third queued table would exceed the total: refused.
        write_pdu(&mut stream, RtrPdu::CacheReset).await;
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(&mut stream, &full_table(3, 3)).await;
        let (mut stream2, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("a third queued full table was not refused")
            .unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        assert_eq!(budget.used(), 2);

        client_handle.abort();
        let _ = client_handle.await;
        drop(attachment);
        assert_eq!(
            budget.used(),
            0,
            "dropping the queued data releases its charge"
        );
    }

    /// A second Cache Response inside one response ends the transaction:
    /// the client drops the connection and publishes nothing it staged.
    #[tokio::test]
    async fn duplicate_cache_response_ends_the_transaction() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 1),
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 2),
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ],
        )
        .await;
        let (mut again, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("a duplicate Cache Response did not end the transaction")
            .unwrap();
        assert_eq!(read_pdu(&mut again).await, RtrPdu::ResetQuery);
        let published = vrp_rx.try_recv();
        assert!(published.is_err(), "published {published:?}");

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Withdrawals in a queued delta take memory until the manager applies
    /// them, so they are charged against the total budget until then. With
    /// the manager blocked, queued withdrawals cannot grow past the cap.
    #[tokio::test]
    async fn queued_withdrawals_stay_charged_until_the_manager_applies_them() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (attachment, handle, _queries) = CacheInventoryAttachment::new([addr]);
        let budget = RecordBudget::new(3);
        let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_limits = std::sync::Arc::clone(&observed);
        let client = zero_retry_client(addr, handle)
            .with_record_limits(10, Arc::clone(&budget))
            .with_record_limit_observer(move |kind| seen_limits.lock().unwrap().push(kind));
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let end = |serial| RtrPdu::EndOfData {
            session_id: 7,
            serial,
            refresh: 60,
            retry: 0,
            expire: 3600,
        };
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 1),
                end(1),
            ],
        )
        .await;
        notify_and_expect_serial_query(&mut stream, 2, 1).await;
        // Two withdrawals of records the cache never sent.
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(0, 8),
                host_prefix(0, 9),
                end(2),
            ],
        )
        .await;
        notify_and_expect_serial_query(&mut stream, 3, 2).await;
        assert_eq!(budget.used(), 3, "queued withdrawals are not charged");

        // One more queued withdrawal would exceed the total: refused.
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(0, 7),
                end(3),
            ],
        )
        .await;
        let (mut again, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("a queued withdrawal past the total was not refused")
            .unwrap();
        assert_eq!(read_pdu(&mut again).await, RtrPdu::ResetQuery);
        assert_eq!(budget.used(), 3);
        assert_eq!(*observed.lock().unwrap(), [RecordLimitKind::Total]);

        client_handle.abort();
        let _ = client_handle.await;
        drop(attachment);
        assert_eq!(budget.used(), 0);
    }

    /// Every update queued for the manager carries the charge for its own
    /// records: a full table its VRPs and ASPA providers, a serial delta its
    /// announcements and withdrawals. The budget counts all of them while
    /// they wait, and dropping the queue releases them.
    #[tokio::test]
    async fn every_queued_update_carries_its_record_charge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Nothing reads the queue until every update is in it.
        let (handle, mut queue) = updates(8);
        let budget = RecordBudget::new(100);
        let client = zero_retry_client(addr, handle).with_record_limits(10, Arc::clone(&budget));
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let end = |serial| RtrPdu::EndOfData {
            session_id: 7,
            serial,
            refresh: 60,
            retry: 0,
            expire: 3600,
        };
        let aspa = |flags, provider_asns| RtrPdu::Aspa {
            flags,
            customer_asn: 64_500,
            provider_asns,
        };
        // Full table: two VRPs and one ASPA with two providers.
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 1),
                host_prefix(1, 2),
                aspa(1, vec![64_501, 64_502]),
                end(1),
            ],
        )
        .await;
        notify_and_expect_serial_query(&mut stream, 2, 1).await;
        // Delta: one announcement, one VRP and one ASPA withdrawal.
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 3),
                host_prefix(0, 1),
                aspa(0, vec![]),
                end(2),
            ],
        )
        .await;
        notify_and_expect_serial_query(&mut stream, 3, 2).await;
        // Delta: one withdrawal only.
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(0, 2),
                end(3),
            ],
        )
        .await;
        notify_and_expect_serial_query(&mut stream, 4, 3).await;
        assert_eq!(budget.used(), 4 + 3 + 1, "queued updates are not charged");

        client_handle.abort();
        let _ = client_handle.await;
        let mut charges = Vec::new();
        while let Ok(update) = queue.rx.try_recv() {
            match update {
                EnhancedVrpUpdate::Full { charge, .. }
                | EnhancedVrpUpdate::Incremental { charge, .. } => {
                    charges.push((charge.records, charge.withdrawn));
                }
                EnhancedVrpUpdate::Connected { .. }
                | EnhancedVrpUpdate::Disconnected { .. }
                | EnhancedVrpUpdate::Expired { .. } => {}
            }
        }
        assert_eq!(
            charges,
            [(4, 0), (3, 2), (1, 1)],
            "each queued update carries its own records and withdrawals"
        );
        assert_eq!(budget.used(), 0, "dropping the queue releases every charge");
    }

    #[tokio::test(start_paused = true)]
    async fn byte_budget_exceeded_drops_connection_without_publishing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        client.max_transaction_bytes = 4;
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;

        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn transaction_deadline_applies_when_the_read_is_already_ready() {
        for late in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (connected, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
            let (mut cache, _) = accepted.unwrap();
            let socket = connected.unwrap().into_std().unwrap();
            let observer = TcpStream::from_std(socket.try_clone().unwrap()).unwrap();
            let mut stream = TcpStream::from_std(socket).unwrap();
            let (tx, mut updates) = updates(4);
            let mut client = RtrClient::new(test_config(addr, 60, 1, 3600), tx);
            let mut read_buf = [0; 8192];
            let mut parse_buf = Vec::new();
            let fetch = client.fetch_until_end_of_data(
                &mut stream,
                &mut read_buf,
                &mut parse_buf,
                QueryKind::Reset,
            );
            tokio::pin!(fetch);
            tokio::select! {
                result = &mut fetch => panic!("finished before response: {result:?}"),
                query = read_pdu(&mut cache) => assert_eq!(query, RtrPdu::ResetQuery),
            }
            // The client is parked on read. Delay its next poll and make both
            // the timer and the read ready, without consuming the response.
            if late {
                advance(TRANSACTION_DEADLINE + Duration::from_secs(1)).await;
            }
            write_pdus(&mut cache, &timed_table(1, &[1], 1, 7200)).await;
            assert_eq!(observer.peek(&mut [0]).await.unwrap(), 1);
            let result = fetch.await;
            let published = updates.try_recv().ok();
            if late {
                assert!(
                    matches!(result, Err(RtrError::TransactionTimeout)) && published.is_none(),
                    "late response: {result:?}, published: {published:?}"
                );
            } else {
                result.unwrap();
                assert!(matches!(published, Some(VrpUpdate::FullTable { .. })));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn transaction_deadline_drops_stalled_transfer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        client.transaction_deadline = Duration::from_secs(30);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        // Cache Response and then… nothing. The transaction must not
        // wedge: the deadline fires (paused clock auto-advances) and the
        // client reconnects.
        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 7 }).await;

        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Drive one transaction whose payload contains `aspa`, and assert the
    /// client rejects the response (8210bis §5.12 "ASPA Provider List
    /// Error"): an Error Report with code 9 carrying the offending PDU is
    /// returned, the connection is dropped without publishing, and the
    /// reconnect starts over with a Reset Query.
    async fn assert_aspa_pdu_rejected(aspa: RtrPdu) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                aspa.clone(),
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;

        // §5.12: "an Error PDU with Error Code 9 ... is returned by the
        // router", with the offending ASPA PDU embedded.
        let mut offending = Vec::new();
        aspa.encode_with_version(&mut offending, crate::rtr_codec::RTR_VERSION_2)
            .unwrap();
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::ErrorReport {
                code: 9,
                pdu: offending,
                text: "ASPA provider list error".to_string(),
            }
        );

        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn aspa_announcement_without_providers_is_rejected() {
        // 8210bis §5.12: an announcement MUST contain at least one
        // Provider ASN (an empty set is only valid on a withdrawal).
        assert_aspa_pdu_rejected(RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![],
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn aspa_announcement_with_as0_among_multiple_providers_is_rejected() {
        // 8210bis §5.12: a multi-provider announcement MUST NOT contain
        // AS 0. (A single-provider AS 0 announcement is the legal
        // "no providers" attestation and stays accepted.)
        assert_aspa_pdu_rejected(RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![0, 65002],
        })
        .await;
    }

    #[tokio::test]
    async fn aspa_as0_only_announcement_is_accepted() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Aspa {
                    flags: 1,
                    customer_asn: 65001,
                    provider_asns: vec![0],
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![],
                aspa_records: vec![AspaRecord {
                    customer_asn: 65001,
                    provider_asns: vec![0],
                }],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[tokio::test(start_paused = true)]
    async fn aspa_customer_cannot_be_its_own_provider() {
        for provider_asns in [vec![65001], vec![65000, 65001, 65002]] {
            assert_aspa_pdu_rejected(RtrPdu::Aspa {
                flags: 1,
                customer_asn: 65001,
                provider_asns,
            })
            .await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn aspa_unsorted_providers_rejected() {
        // 8210bis §5.12: providers come "in increasing numeric order".
        assert_aspa_pdu_rejected(RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![65003, 65002],
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn aspa_duplicate_providers_rejected() {
        // 8210bis §5.12: "Each Provider Autonomous System Number in a
        // given ASPA PDU MUST be unique."
        assert_aspa_pdu_rejected(RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65001,
            provider_asns: vec![65002, 65002],
        })
        .await;
    }

    #[tokio::test]
    async fn aspa_sorted_announcement_accepted() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Aspa {
                    flags: 1,
                    customer_asn: 65001,
                    provider_asns: vec![65002, 65003, 65010],
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;

        let update = timeout(Duration::from_secs(1), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![],
                aspa_records: vec![AspaRecord {
                    customer_asn: 65001,
                    provider_asns: vec![65002, 65003, 65010],
                }],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// §5: a PDU whose Length field exceeds 65,535 octets violates a
    /// MUST NOT — corrupt framing. The client sends Error Report code 0
    /// ("Corrupt Data") with the offending frame head embedded, drops
    /// the session, and resynchronizes on reconnect. Only a corrupt
    /// Prefix signals a flush, even before the first table arrives.
    #[tokio::test(start_paused = true)]
    async fn pdu_length_over_65535_is_corrupt_framing() {
        use crate::rtr_codec::{PDU_IPV4_PREFIX, PDU_SERIAL_NOTIFY};

        for pdu_type in [PDU_IPV4_PREFIX, PDU_SERIAL_NOTIFY] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (vrp_tx, mut vrp_rx) = updates(8);
            let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
            let client_handle = tokio::spawn(client.run());

            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
            // The header alone claims a 65,536-octet PDU.
            let frame: [u8; 8] = [
                crate::rtr_codec::RTR_VERSION_2,
                pdu_type,
                0,
                0,
                0x00,
                0x01,
                0x00,
                0x00,
            ];
            stream.write_all(&frame).await.unwrap();

            assert_eq!(
                read_pdu(&mut stream).await,
                RtrPdu::ErrorReport {
                    code: 0,
                    pdu: frame.to_vec(),
                    text: "corrupt PDU".to_string(),
                }
            );

            let (mut stream2, _) = listener.accept().await.unwrap();
            assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
            if pdu_type == PDU_IPV4_PREFIX {
                assert_eq!(
                    vrp_rx.try_recv(),
                    Ok(VrpUpdate::ServerDown { server: addr })
                );
            }
            assert!(vrp_rx.try_recv().is_err());

            client_handle.abort();
            let _ = client_handle.await;
        }
    }

    /// §5 boundary: a PDU of exactly 65,535 octets is legal and must be
    /// parsed, not treated as corrupt framing. A maximum-size Error
    /// Report code 2 ("No Data Available", non-fatal) proves it: the
    /// client processes it as a server error — closing without sending
    /// any Error Report of its own (§5.11) and retaining data — instead
    /// of reporting Corrupt Data.
    #[tokio::test(start_paused = true)]
    async fn pdu_length_exactly_65535_is_accepted() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let report = RtrPdu::ErrorReport {
            code: 2,
            pdu: vec![],
            text: "x".repeat(65_519), // 16-octet fixed part + text = 65,535
        };
        let mut buf = Vec::new();
        report
            .encode_with_version(&mut buf, crate::rtr_codec::RTR_VERSION_2)
            .unwrap();
        assert_eq!(buf.len(), 65_535);
        stream.write_all(&buf).await.unwrap();

        // The client drops the session without answering the Error
        // Report (§5.11: never reply to one).
        let mut probe = [0u8; 16];
        let n = timeout(Duration::from_secs(2), stream.read(&mut probe))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "expected a silent close, got bytes back");

        // Non-fatal code 2: nothing flushed, resync on reconnect.
        let (mut stream2, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// §6: the router MUST NOT retain data past the Expire Interval,
    /// whose maximum legal value is 172,800 s (2 days). A cache
    /// supplying a larger expire is clamped: the data dies at the
    /// two-day mark, not at the cache-supplied time.
    #[tokio::test(start_paused = true)]
    async fn eod_expire_above_two_day_maximum_expires_at_the_maximum() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        // EoD supplies retry 7200 (the legal maximum) and expire
        // 200,000 (over the two-day maximum).
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 7_200, 200_000).await;
        let eod_at = TokioInstant::now();

        // The cache goes away for good: every reconnect is accepted and
        // immediately closed.
        drop(stream);
        tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                drop(conn);
            }
        });

        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });
        let elapsed = TokioInstant::now().duration_since(eod_at).as_secs();
        // The paused clock auto-advances past pending timers while the
        // client is in real socket I/O, so the flush lands shortly
        // after — not exactly at — the two-day mark. The claim under
        // test is the clamp: expiry at ~172,800 s, far below the
        // cache-supplied 200,000 s.
        assert!(
            (172_800..175_000).contains(&elapsed),
            "expected expiry at the 172,800 s §6 maximum, got {elapsed} s"
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// An operator `max_expire_interval` is a stricter expire and takes
    /// the same expiry path as the §6 maximum: with the cache advertising
    /// 7,200 s and a 1,800 s ceiling, the data dies at the 1,800 s mark —
    /// `ServerDown`, exactly as at any other expiry. The observer sees
    /// the effective value at start (configured expire, under the
    /// ceiling) and after End of Data (the ceiling).
    #[tokio::test(start_paused = true)]
    async fn operator_max_expire_interval_expires_before_the_cache_advertised_expire() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut config = test_config(addr, 60, 5, 120);
        config.max_expire_interval = Some(1_800);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&seen);
        let client = RtrClient::new(config, vrp_tx)
            .with_expire_observer(move |secs| sink.lock().unwrap().push(secs));
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 5, 7_200).await;
        let eod_at = TokioInstant::now();
        assert_eq!(*seen.lock().unwrap(), vec![120, 1_800]);

        drop(stream);
        tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                drop(conn);
            }
        });

        let update = vrp_rx.recv().await.unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });
        let elapsed = TokioInstant::now().duration_since(eod_at).as_secs();
        // As in the two-day test above: the paused clock auto-advances
        // past pending timers (here up to one transaction deadline)
        // while the client is in real socket I/O, so the flush lands
        // shortly after — not exactly at — the ceiling. The claim under
        // test is the cap: expiry at ~1,800 s, far below the
        // cache-supplied 7,200 s.
        assert!(
            (1_800..2_400).contains(&elapsed),
            "expected expiry at the 1,800 s operator ceiling, got {elapsed} s"
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// The crate README keeps the operator freshness contract in its
    /// one bounded RTR-client feature bullet, with the numeric ceiling
    /// derived from the production protocol constant.
    #[test]
    fn rpki_readme_pins_operator_expire_ceiling() {
        const README: &str = include_str!("../README.md");
        const START: &str = "- **RTR client**";
        const END: &str = "- **ASPA path verification**";

        assert_eq!(README.matches(START).count(), 1, "unique section start");
        assert_eq!(README.matches(END).count(), 1, "unique section end");
        let start = README.find(START).expect("RTR client bullet");
        let relative_end = README[start..]
            .find(END)
            .expect("ASPA path-verification bullet follows RTR client");
        let section = README[start..start + relative_end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");

        for clause in [
            "`RtrClientConfig::max_expire_interval` adds an optional operator freshness ceiling",
            "it clamps both the configured `expire_interval` and a cache-advertised End of Data expire down",
            "never raises a lower value",
            "when unset adds no ceiling of its own: the configured interval is limited only by the §6 bounds below, and cache-advertised values only by the protocol ceiling",
        ] {
            assert!(section.contains(clause), "missing README clause: {clause}");
        }
        let ceiling = format!(
            "The crate exports the RFC 8210 two-day ceiling as `RTR_EXPIRE_MAX_SECS` (`{EXPIRE_MAX_SECS}` seconds)."
        );
        assert!(
            section.contains(&ceiling),
            "missing README clause: {ceiling}"
        );
    }

    /// `max_expire_interval` caps the configured expire at construction
    /// and the cache-advertised expire at End of Data, never raises a
    /// lower one, and — being an expire like any other — drags
    /// refresh/retry below it through the existing §6 relationship
    /// rule. Unset leaves the §6 bounds as the only limit.
    #[test]
    fn operator_max_expire_interval_caps_the_effective_expire() {
        let addr: SocketAddr = "127.0.0.1:323".parse().unwrap();
        let with_max = |max| {
            let mut config = test_config(addr, 3600, 600, 7200);
            config.max_expire_interval = max;
            RtrClient::new(config, updates(1).0)
        };
        let secs = |client: &RtrClient| {
            (
                client.refresh_interval.as_secs(),
                client.retry_interval.as_secs(),
                client.expire_interval.as_secs(),
            )
        };

        // The configured expire is capped at construction.
        assert_eq!(secs(&with_max(Some(1_800))), (3600, 600, 1_800));

        // The advertised expire is capped; refresh drops below the cap.
        let mut client = with_max(Some(1_800));
        client.apply_eod_timers(3600, 600, 7200);
        assert_eq!(secs(&client), (1_799, 600, 1_800));

        // An advertised expire under the cap is honoured as-is.
        let mut client = with_max(Some(1_800));
        client.apply_eod_timers(0, 0, 900);
        assert_eq!(secs(&client), (899, 600, 900));

        // Unset: the advertised expire lands verbatim.
        let mut client = with_max(None);
        client.apply_eod_timers(3600, 600, 7200);
        assert_eq!(secs(&client), (3600, 600, 7200));
    }

    /// §6 minimum Refresh and Retry Interval is 1 s: a configured zero is
    /// raised to it instead of polling or reconnecting with no delay, and
    /// the minimum itself is kept.
    #[test]
    fn configured_zero_refresh_and_retry_raise_to_the_section_6_minimum() {
        let addr: SocketAddr = "127.0.0.1:323".parse().unwrap();
        let intervals = |refresh, retry| {
            let client = RtrClient::new(test_config(addr, refresh, retry, 3600), updates(1).0);
            (client.refresh_interval, client.retry_interval)
        };
        let one = Duration::from_secs(1);
        assert_eq!(intervals(0, 0), (one, one));
        assert_eq!(intervals(1, 1), (one, one));
        assert_eq!(
            intervals(60, 5),
            (Duration::from_secs(60), Duration::from_secs(5))
        );
    }

    /// §6 maximum Retry Interval is 7200 s. Retry is consumed before any
    /// End of Data can lower it, so a larger configured value would park
    /// the reconnect sleep at tokio's far-future deadline and the client
    /// would never retry. It is clamped down with a warning naming both
    /// values; the maximum itself is kept silently.
    #[test]
    fn configured_retry_is_capped_at_the_section_6_maximum() {
        use std::sync::{Arc, Mutex};
        use tracing::field::{Field, Visit};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Metadata, Subscriber};

        #[derive(Default)]
        struct Fields(Vec<(String, String)>);
        impl Visit for Fields {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                self.0.push((field.name().to_owned(), format!("{value:?}")));
            }
        }
        struct Capture(Arc<Mutex<Vec<Fields>>>);
        impl Subscriber for Capture {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, event: &Event<'_>) {
                let mut fields = Fields::default();
                event.record(&mut fields);
                self.0.lock().unwrap().push(fields);
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }

        let addr: SocketAddr = "127.0.0.1:323".parse().unwrap();
        let retry =
            |secs| RtrClient::new(test_config(addr, 60, secs, 3600), updates(1).0).retry_interval;
        let captured = Arc::new(Mutex::new(Vec::new()));
        let capped = tracing::subscriber::with_default(Capture(Arc::clone(&captured)), || {
            // Sibling tests reach the same warn! callsite on threads with no
            // subscriber, which can cache it as disabled process-wide. Warm
            // it here and rebuild its interest against this subscriber.
            retry(0);
            tracing::callsite::rebuild_interest_cache();
            captured.lock().unwrap().clear();
            retry(10_000_000_000)
        });
        assert_eq!(capped, Duration::from_secs(7_200));
        let events = captured.lock().unwrap();
        assert_eq!(events.len(), 1);
        let has =
            |name: &str, value: &str| events[0].0.iter().any(|(n, v)| n == name && v == value);
        assert!(has("timer", "\"retry\""));
        assert!(has("value", "10000000000"));
        assert!(has("bounded", "7200"));

        assert_eq!(retry(7_200), Duration::from_secs(7_200));
        assert_eq!(retry(7_201), Duration::from_secs(7_200));
        assert_eq!(retry(u64::MAX), Duration::from_secs(7_200));
    }

    /// Guard, not a regression test: refresh has no configured ceiling
    /// because it is first used after an End of Data, and End of Data
    /// lowers it below the bounded expire even when the cache omits every
    /// timer. That ordering is what keeps the refresh deadline addition
    /// from overflowing; set the field directly so the guard holds even if
    /// construction ever bounds refresh too.
    #[test]
    fn unbounded_refresh_is_lowered_below_expire_at_end_of_data() {
        let addr: SocketAddr = "127.0.0.1:323".parse().unwrap();
        let mut client = RtrClient::new(test_config(addr, u64::MAX, 600, 3600), updates(1).0);
        client.refresh_interval = Duration::from_secs(u64::MAX);
        client.apply_eod_timers(0, 0, 0);
        assert!(client.refresh_interval < client.expire_interval);
        assert_eq!(client.refresh_interval, Duration::from_secs(3_599));
        let _ = TokioInstant::now() + client.refresh_interval;
    }

    /// A configured expire of zero is raised to the §6 minimum of 600 s:
    /// left alone it would arm expiry at the End of Data instant itself
    /// whenever the cache omits its expire, flushing the table just
    /// fetched and reconnecting once a second. A value above the §6
    /// two-day maximum is clamped down to it (the retention the cache
    /// could legally ask for, and an `Instant` the timer can hold). A
    /// non-zero value below the minimum is kept, as at End of Data:
    /// expiring early is safe.
    #[test]
    fn configured_expire_is_bounded_to_the_section_6_range() {
        let addr: SocketAddr = "127.0.0.1:323".parse().unwrap();
        let expire = |secs| {
            RtrClient::new(test_config(addr, 60, 5, secs), updates(1).0)
                .expire_interval
                .as_secs()
        };
        assert_eq!(expire(0), 600);
        assert_eq!(expire(1), 1);
        assert_eq!(expire(300), 300);
        assert_eq!(expire(7_200), 7_200);
        assert_eq!(expire(172_800), 172_800);
        assert_eq!(expire(172_801), 172_800);
        assert_eq!(expire(u64::MAX), 172_800);
    }

    /// `max_expire_interval` is bounded the same way, and the bounded
    /// ceiling is what End of Data clamps to: `Some(0)` no longer forces
    /// an immediate expiry after every transaction, and a ceiling above
    /// two days is the two-day maximum.
    #[test]
    fn configured_max_expire_is_bounded_to_the_section_6_range() {
        let addr: SocketAddr = "127.0.0.1:323".parse().unwrap();
        let with_max = |max| {
            let mut config = test_config(addr, 60, 5, 7_200);
            config.max_expire_interval = Some(max);
            RtrClient::new(config, updates(1).0)
        };

        let mut client = with_max(0);
        assert_eq!(client.expire_interval.as_secs(), 600);
        client.apply_eod_timers(0, 0, 7_200);
        assert_eq!(client.expire_interval.as_secs(), 600);

        let mut client = with_max(u64::MAX);
        assert_eq!(client.expire_interval.as_secs(), 7_200);
        client.apply_eod_timers(0, 0, 200_000);
        assert_eq!(client.expire_interval.as_secs(), 172_800);

        // A ceiling inside the range is applied verbatim.
        let mut client = with_max(900);
        assert_eq!(client.expire_interval.as_secs(), 900);
        client.apply_eod_timers(0, 0, 7_200);
        assert_eq!(client.expire_interval.as_secs(), 900);
    }

    /// A configured expire (or ceiling) not above the refresh or retry is
    /// left as configured at construction — no data is held, so no
    /// expiry is armed — and the existing End of Data rule lowers
    /// refresh/retry below it at the first point data exists. This
    /// guards that decision; it is not a regression test.
    #[test]
    fn configured_expire_ordering_is_enforced_at_end_of_data() {
        let addr: SocketAddr = "127.0.0.1:323".parse().unwrap();
        let secs = |client: &RtrClient| {
            (
                client.refresh_interval.as_secs(),
                client.retry_interval.as_secs(),
                client.expire_interval.as_secs(),
            )
        };

        let mut client = RtrClient::new(test_config(addr, 3_600, 600, 60), updates(1).0);
        assert_eq!(secs(&client), (3_600, 600, 60));
        assert!(client.data_expires_at.is_none());
        client.apply_eod_timers(0, 0, 0);
        assert_eq!(secs(&client), (59, 59, 60));

        let mut config = test_config(addr, 3_600, 600, 7_200);
        config.max_expire_interval = Some(120);
        let mut client = RtrClient::new(config, updates(1).0);
        assert_eq!(secs(&client), (3_600, 600, 120));
        assert!(client.data_expires_at.is_none());
        client.apply_eod_timers(0, 0, 0);
        assert_eq!(secs(&client), (119, 119, 120));
    }

    /// §6 timer acceptance rules, asserted on the effective intervals:
    /// zero fields stay "not provided" (configured values untouched),
    /// values above the §6 maxima clamp down, an expire below the §6
    /// minimum is honored as-is (expiring early is safe), and a
    /// refresh/retry not below the expire is lowered (§6: "Caches MUST
    /// set Expire Interval to a value larger than both").
    #[test]
    fn eod_timer_bounds_and_relationships() {
        let addr: SocketAddr = "127.0.0.1:323".parse().unwrap();
        let new_client = || RtrClient::new(test_config(addr, 3600, 600, 7200), updates(1).0);
        let secs = |client: &RtrClient| {
            (
                client.refresh_interval.as_secs(),
                client.retry_interval.as_secs(),
                client.expire_interval.as_secs(),
            )
        };

        // Zeros mean "not provided": configured values stay (#740).
        let mut client = new_client();
        client.apply_eod_timers(0, 0, 0);
        assert_eq!(secs(&client), (3600, 600, 7200));

        // Values above the §6 maxima clamp down to them.
        let mut client = new_client();
        client.apply_eod_timers(100_000, 10_000, 200_000);
        assert_eq!(secs(&client), (86_400, 7_200, 172_800));

        // The maxima themselves are legal and adopted verbatim.
        let mut client = new_client();
        client.apply_eod_timers(86_400, 7_200, 172_800);
        assert_eq!(secs(&client), (86_400, 7_200, 172_800));

        // Expire below the §6 minimum of 600 is used as-is — never
        // raised — and drags the (configured) refresh/retry below it.
        let mut client = new_client();
        client.apply_eod_timers(0, 0, 300);
        assert_eq!(secs(&client), (299, 299, 300));

        // Refresh/retry at or above a legal expire are lowered below it.
        let mut client = new_client();
        client.apply_eod_timers(7_200, 6_000, 3_600);
        assert_eq!(secs(&client), (3_599, 3_599, 3_600));
    }

    /// 8210bis §12 code table: codes 2, 4, and 12 are non-fatal (retain);
    /// every other assigned code — and any unassigned code, per the §12
    /// invalid-Error-Report rule — is fatal (flush). Code 0 is the one
    /// code whose two consequences differ: §5.3 makes it a report of a
    /// stale session, so the epoch goes but the data stays. Data expiry
    /// flushes; transport loss and other local guards retain.
    #[test]
    fn error_code_disposition_table() {
        use SessionEndDisposition::{FlushAndDrop, ResyncAndRetain, RetainAndRetry};

        for code in 0..=13u16 {
            let expected = match code {
                0 => ResyncAndRetain,
                2 | 4 | 10 | 12 => RetainAndRetry,
                _ => FlushAndDrop,
            };
            let error = RtrError::ServerError {
                code,
                text: String::new(),
            };
            assert_eq!(error.disposition(), expected, "error code {code}");
        }
        // Unassigned code: invalid Error Report → drop + flush (§12).
        assert_eq!(
            RtrError::ServerError {
                code: 255,
                text: String::new(),
            }
            .disposition(),
            FlushAndDrop
        );
        // §5.1 mismatch: the epoch is void, the validated data is not.
        assert_eq!(
            RtrError::SessionIdMismatch {
                expected: Some(7),
                got: 9,
                pdu: vec![],
            }
            .disposition(),
            ResyncAndRetain
        );
        // Expiry (§6) is the only clock that drops validated data.
        assert_eq!(RtrError::Expired.disposition(), FlushAndDrop);
        // Cache Shutdown (§8.6) still flushes: the operator asked for it.
        assert_eq!(
            RtrError::ServerError {
                code: 13,
                text: String::new(),
            }
            .disposition(),
            FlushAndDrop
        );
        // Transport loss and local guards retain until expiry.
        assert_eq!(RtrError::ConnectionClosed.disposition(), RetainAndRetry);
        assert_eq!(
            RtrError::Decode(RtrDecodeError::InvalidPrefix).disposition(),
            FlushAndDrop
        );
        assert_eq!(RtrError::TransactionTimeout.disposition(), RetainAndRetry);
        assert_eq!(
            RtrError::TransactionLimit("record budget exceeded").disposition(),
            RetainAndRetry
        );
        assert_eq!(
            RtrError::VersionMismatch {
                expected: 2,
                got: 1
            }
            .disposition(),
            RetainAndRetry
        );
        assert_eq!(
            RtrError::AspaProviderList { pdu: vec![] }.disposition(),
            RetainAndRetry
        );
    }

    /// Establish an epoch with held data, deliver an Error Report with
    /// `code` while the session is idle, and assert the 8210bis §12
    /// disposition end to end: fatal codes flush (`ServerDown`)
    /// immediately, non-fatal codes retain; in both cases the client
    /// answers a received Error Report with NOTHING (§5.11) and then
    /// retries — resuming the held epoch for codes 2/10/12, falling back to
    /// v1 for code 4, and resynchronizing from scratch for fatal codes.
    ///
    /// Code 0 retains its data but not its epoch (§5.3): it reports a
    /// stale session, so the client resynchronizes like a fatal code but
    /// keeps the held set live like a non-fatal one.
    async fn drive_received_error_code(code: u16) {
        let flush = !matches!(code, 0 | 2 | 4 | 10 | 12);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        // Long expire interval: any flush observed is eager, never the
        // expiry path. Zero retry: reconnect immediately.
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;

        write_pdu(
            &mut stream,
            RtrPdu::ErrorReport {
                code,
                pdu: vec![],
                text: format!("error code {code}"),
            },
        )
        .await;

        // §5.11: an Error Report MUST NOT be answered with an Error
        // Report — the client closes without writing anything.
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "code {code}: client replied to an Error Report");

        if flush {
            let update = timeout(Duration::from_secs(2), vrp_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                update,
                VrpUpdate::ServerDown { server: addr },
                "code {code}: expected an eager flush"
            );
        }

        let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream2).await;
        match code {
            // Non-fatal, session state intact: resume the held epoch.
            2 | 10 | 12 => {
                assert_eq!(version, crate::rtr_codec::RTR_VERSION_2, "code {code}");
                assert_eq!(
                    pdu,
                    RtrPdu::SerialQuery {
                        session_id: 7,
                        serial: 100,
                    },
                    "code {code}: expected the held epoch to resume"
                );
            }
            // Non-fatal, but the version was rejected: v1 fallback.
            4 => {
                assert_eq!(version, crate::rtr_codec::RTR_VERSION);
                assert_eq!(pdu, RtrPdu::ResetQuery);
            }
            // Fatal (and code 0, which retains its data): epoch-less —
            // full resynchronization.
            _ => {
                assert_eq!(version, crate::rtr_codec::RTR_VERSION_2, "code {code}");
                assert_eq!(pdu, RtrPdu::ResetQuery, "code {code}");
            }
        }
        assert!(
            vrp_rx.try_recv().is_err(),
            "code {code}: unexpected extra update"
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// A short enclosed PDU in a report at the negotiated version keeps
    /// its normal code disposition: code 13 (Cache Shutdown) still flushes.
    #[tokio::test]
    async fn cache_shutdown_with_short_enclosed_pdu_still_flushes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
        write_pdu(
            &mut stream,
            RtrPdu::ErrorReport {
                code: 13,
                pdu: vec![0x02],
                text: "cache shutdown".to_string(),
            },
        )
        .await;

        let update = timeout(Duration::from_secs(2), vrp_rx.recv())
            .await
            .expect("code 13 with a short enclosed PDU did not flush held data")
            .unwrap();
        assert_eq!(update, VrpUpdate::ServerDown { server: addr });

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Full received-error-code disposition matrix, codes 0 through 13,
    /// driven through the in-process server.
    #[tokio::test]
    async fn received_error_report_disposition_matrix() {
        for code in 0..=13 {
            drive_received_error_code(code).await;
        }
    }

    /// Pinned: Cache Restart (code 12, 8210bis §8.5) RETAINS the cache's
    /// data and resyncs — the cache intends to come back before expiry.
    #[tokio::test]
    async fn cache_restart_code_12_retains_and_resyncs() {
        drive_received_error_code(12).await;
    }

    /// Pinned: Cache Shutdown (code 13, 8210bis §8.6) FLUSHES the
    /// cache's data immediately — the operator wants clients to flush.
    #[tokio::test]
    async fn cache_shutdown_code_13_flushes_immediately() {
        drive_received_error_code(13).await;
    }

    /// Server-scoped flush through a real [`VrpManager`]: two caches
    /// loaded, cache A sends Cache Shutdown (13) → A's VRPs and ASPAs
    /// are gone immediately (validation flips for A-only routes), B's
    /// data is intact, no expire wait.
    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "two full cache lifecycles driven against one real VrpManager"
    )]
    async fn cache_shutdown_flushes_only_that_caches_data() {
        use rustbgpd_wire::{Ipv4Prefix, Prefix, RpkiValidation};

        use crate::vrp_manager::VrpManager;

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        let (attachment, vrp_tx, _queries) = CacheInventoryAttachment::new([addr_a, addr_b]);
        let (rib_tx, mut rib_rx) = mpsc::channel(16);
        let manager_handle = tokio::spawn(VrpManager::new(attachment, rib_tx).run());

        // expire 3600: the flush below must be eager, not expiry.
        let client_a = zero_retry_client(addr_a, vrp_tx.clone());
        let client_b = zero_retry_client(addr_b, vrp_tx);
        let handle_a = tokio::spawn(client_a.run());
        let handle_b = tokio::spawn(client_b.run());

        // Cache A: one VRP and one ASPA record.
        let (mut stream_a, _) = listener_a.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream_a).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream_a,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::Aspa {
                    flags: 1,
                    customer_asn: 65001,
                    provider_asns: vec![65010],
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 100,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ],
        )
        .await;
        let update = timeout(Duration::from_secs(2), rib_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let table = update.vrps.unwrap().table;
        assert_eq!(table.len(), 1);
        let aspa_table = update.aspas.unwrap().table;
        assert_eq!(aspa_table.len(), 1);

        // Cache B: a different VRP.
        let (mut stream_b, _) = listener_b.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream_b).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream_b,
            &[
                RtrPdu::CacheResponse { session_id: 21 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 114, 0),
                    asn: 65002,
                },
                RtrPdu::EndOfData {
                    session_id: 21,
                    serial: 50,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ],
        )
        .await;
        let update = timeout(Duration::from_secs(2), rib_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let table = update.vrps.unwrap().table;
        assert_eq!(table.len(), 2);

        let route_a = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let route_b = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, 0), 24));
        assert_eq!(table.validate(&route_a, 65001), RpkiValidation::Valid);
        assert_eq!(table.validate(&route_b, 65002), RpkiValidation::Valid);

        // Cache A shuts down deliberately (§8.6).
        write_pdu(
            &mut stream_a,
            RtrPdu::ErrorReport {
                code: 13,
                pdu: vec![],
                text: "Cache Shutdown".to_string(),
            },
        )
        .await;

        // A's data — and only A's — is flushed immediately: validation
        // flips to NotFound for the A-only route, B's stays Valid.
        let update = timeout(Duration::from_secs(2), rib_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let table = update.vrps.unwrap().table;
        assert_eq!(table.len(), 1);
        assert_eq!(table.validate(&route_a, 65001), RpkiValidation::NotFound);
        assert_eq!(table.validate(&route_b, 65002), RpkiValidation::Valid);
        let aspa_table = update.aspas.unwrap().table;
        assert!(aspa_table.is_empty());

        handle_a.abort();
        handle_b.abort();
        manager_handle.abort();
        let _ = handle_a.await;
        let _ = handle_b.await;
        let _ = manager_handle.await;
    }

    /// 8210bis §7: a PDU whose Protocol Version differs from the
    /// negotiated one after negotiation completes → the client drops the
    /// session, SHOULD-sending Error Report code 8 ("Unexpected Protocol
    /// Version") first. Held data is retained (the epoch itself is not
    /// invalidated) and resumes on reconnect.
    #[tokio::test]
    async fn unexpected_version_pdu_triggers_error_report_8() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;

        // v1 PDU inside a negotiated-v2 session.
        let offending_pdu = RtrPdu::SerialNotify {
            session_id: 7,
            serial: 101,
        };
        write_pdu_version(
            &mut stream,
            offending_pdu.clone(),
            crate::rtr_codec::RTR_VERSION,
        )
        .await;

        let mut offending = Vec::new();
        offending_pdu
            .encode_with_version(&mut offending, crate::rtr_codec::RTR_VERSION)
            .unwrap();
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::ErrorReport {
                code: 8,
                pdu: offending,
                text: "unexpected protocol version".to_string(),
            }
        );

        // Retention: no flush, and the held epoch resumes.
        let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read_pdu(&mut stream2).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// 8210bis §7/§12: a malformed Prefix frame is classified by the version
    /// guard first. After v2 negotiation, any other version gets code 8
    /// and retains the held data, even an unknown version. Only a
    /// frame at the negotiated version is flush-worthy corrupt Prefix data.
    #[tokio::test]
    async fn wrong_version_malformed_prefix_uses_version_error_and_retains() {
        use crate::rtr_codec::{PDU_IPV4_PREFIX, RTR_VERSION};

        for (got_version, expected_code, expected_text) in [
            (RTR_VERSION, 8, "unexpected protocol version"),
            (3, 8, "unexpected protocol version"),
            (255, 8, "unexpected protocol version"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (vrp_tx, mut vrp_rx) = updates(8);
            let client = zero_retry_client(addr, vrp_tx);
            let client_handle = tokio::spawn(client.run());

            let (mut stream, _) = listener.accept().await.unwrap();
            establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;

            let mut offending = vec![got_version, PDU_IPV4_PREFIX, 0, 0];
            offending.extend_from_slice(&19u32.to_be_bytes());
            offending.resize(19, 0xaa);
            stream.write_all(&offending).await.unwrap();

            assert_eq!(
                read_pdu(&mut stream).await,
                RtrPdu::ErrorReport {
                    code: expected_code,
                    pdu: offending,
                    text: expected_text.to_string(),
                }
            );

            // Retention: no flush, and the held v2 epoch resumes.
            let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                read_pdu(&mut stream2).await,
                RtrPdu::SerialQuery {
                    session_id: 7,
                    serial: 100,
                }
            );
            assert!(vrp_rx.try_recv().is_err());

            client_handle.abort();
            let _ = client_handle.await;
        }
    }

    /// A lower-version malformed Prefix frame during negotiation is a
    /// version refusal, not corrupt Prefix data: the client falls back to v1
    /// without flushing held data.
    #[tokio::test]
    async fn lower_version_malformed_prefix_during_negotiation_falls_back() {
        use crate::rtr_codec::{PDU_IPV4_PREFIX, RTR_VERSION, RTR_VERSION_2};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut stream).await,
            (RTR_VERSION_2, RtrPdu::ResetQuery)
        );
        let mut frame = vec![RTR_VERSION, PDU_IPV4_PREFIX, 0, 0];
        frame.extend_from_slice(&19u32.to_be_bytes());
        frame.resize(19, 0xaa);
        stream.write_all(&frame).await.unwrap();

        let (mut v1, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("the client did not fall back to v1 after the malformed v1 Prefix")
            .unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v1).await,
            (RTR_VERSION, RtrPdu::ResetQuery)
        );
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// 8210bis §12 code 5: a PDU type not known by the receiver → the
    /// client sends Error Report code 5 ("Unsupported PDU Type") with
    /// the offending frame embedded, then drops the session. Held data
    /// is retained.
    #[tokio::test]
    async fn unsupported_pdu_type_triggers_error_report_5() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;

        // A v2 frame with an unassigned PDU type (99).
        let bogus_frame = [crate::rtr_codec::RTR_VERSION_2, 99, 0, 0, 0, 0, 0, 8];
        stream.write_all(&bogus_frame).await.unwrap();

        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::ErrorReport {
                code: 5,
                pdu: bogus_frame.to_vec(),
                text: "unsupported PDU type".to_string(),
            }
        );

        // Retention: no flush, and the held epoch resumes.
        let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read_pdu(&mut stream2).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// 8210bis §5.11/§7: even an Error Report that is itself erroneous
    /// (here: a version byte the session did not negotiate) MUST NOT be
    /// answered with an Error Report — the session is simply dropped.
    #[tokio::test]
    async fn version_mismatched_error_report_gets_no_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;

        // StayRTR-style: an Error Report stamped with version 0 inside a
        // negotiated-v2 session.
        write_pdu_version(
            &mut stream,
            RtrPdu::ErrorReport {
                code: 8,
                pdu: vec![],
                text: "Bad protocol version".to_string(),
            },
            0,
        )
        .await;

        // No reply of any kind; the client just closes.
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "client answered an Error Report with a PDU");

        // Version mismatch retains: the held epoch resumes at its own
        // version.
        let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream2).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION_2);
        assert_eq!(
            pdu,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Error Report emission is best-effort: a cache that triggers a
    /// session-ending error and then never reads again must not block
    /// the drop — the client still tears down and retries promptly.
    #[tokio::test]
    async fn error_report_emission_is_best_effort_when_server_stops_reading() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;

        write_pdu(
            &mut stream,
            RtrPdu::SerialNotify {
                session_id: 7,
                serial: 101,
            },
        )
        .await;
        assert_eq!(
            read_pdu(&mut stream).await,
            RtrPdu::SerialQuery {
                session_id: 7,
                serial: 100,
            }
        );

        // Session-ID mismatch — and from here on the server never reads
        // another byte.
        write_pdu(&mut stream, RtrPdu::CacheResponse { session_id: 9 }).await;

        // The drop still completes promptly. The mismatch retains the
        // held data, so the reconnect — not a `ServerDown` — is the
        // observable that the teardown was not blocked.
        let (mut stream2, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .expect("session drop was blocked by error-report emission")
            .unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        assert!(vrp_rx.try_recv().is_err());

        client_handle.abort();
        let _ = client_handle.await;
    }

    #[test]
    fn serial_not_before_rfc1982_boundaries() {
        // Same serial: not a regression.
        assert!(serial_not_before(100, 100));
        // Forward step, including across the u32 wrap.
        assert!(serial_not_before(100, 101));
        assert!(serial_not_before(u32::MAX, 0));
        assert!(serial_not_before(u32::MAX, (1 << 31) - 2));
        // Backward step, including across the wrap, is a regression.
        assert!(!serial_not_before(101, 100));
        assert!(!serial_not_before(0, u32::MAX));
        // Exactly half the number space away is undefined in RFC 1982;
        // treated as a regression (the conservative reading).
        assert!(!serial_not_before(0, 1 << 31));
    }

    fn host_prefixes_and_end_of_data(serial: u32, last_octets: &[u8]) -> Vec<RtrPdu> {
        let mut pdus = vec![RtrPdu::CacheResponse { session_id: 7 }];
        pdus.extend(last_octets.iter().map(|&last| RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 32,
            max_len: 32,
            prefix: Ipv4Addr::new(203, 0, 113, last),
            asn: 65001,
        }));
        pdus.push(RtrPdu::EndOfData {
            session_id: 7,
            serial,
            refresh: 60,
            retry: 0,
            expire: 3600,
        });
        pdus
    }

    /// A panic inside a session is a lost session, not a dead client. The
    /// manager sees an ordinary disconnect and keeps the cache's data, with
    /// nothing published in the gap; the client comes back and
    /// resynchronizes with a Reset Query, because the held serial may be
    /// ahead of what the manager received.
    #[tokio::test]
    async fn panic_in_a_session_retains_data_and_resynchronizes_with_a_reset_query() {
        use std::sync::Mutex;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (attachment, handle, _queries) = CacheInventoryAttachment::new([addr]);
        let (table_tx, mut table_rx) = mpsc::channel(8);
        let transitions = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&transitions);
        let manager = tokio::spawn(
            crate::VrpManager::new(attachment, table_tx)
                .with_connectivity_observer(move |_, connected| {
                    seen.lock().unwrap().push(connected);
                })
                .run(),
        );

        // The expire observer runs at start and inside each End of Data
        // commit: the third call panics in the second transaction, before
        // its update is delivered.
        let expire_calls = AtomicUsize::new(0);
        let restarts = Arc::new(AtomicUsize::new(0));
        let restart_counter = Arc::clone(&restarts);
        let client = zero_retry_client(addr, handle)
            .with_expire_observer(move |_| {
                assert!(
                    expire_calls.fetch_add(1, Ordering::SeqCst) != 2,
                    "injected RTR client panic"
                );
            })
            .with_restart_observer(move || {
                restart_counter.fetch_add(1, Ordering::SeqCst);
            });
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(&mut stream, &host_prefixes_and_end_of_data(100, &[1])).await;
        assert_eq!(table_rx.recv().await.unwrap().vrps.unwrap().table.len(), 1);

        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        write_pdus(&mut stream, &host_prefixes_and_end_of_data(101, &[2])).await;

        let (mut stream2, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("the client did not reconnect after its panic")
            .unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        assert_eq!(restarts.load(Ordering::SeqCst), 1);
        // The panic closed the old connection.
        assert_eq!(stream.read(&mut [0u8; 1]).await.unwrap(), 0);

        // The next table the manager publishes is the resynchronized one:
        // the retained data was neither flushed nor changed in between.
        write_pdus(&mut stream2, &host_prefixes_and_end_of_data(101, &[3, 4])).await;
        let table = table_rx.recv().await.unwrap().vrps.unwrap().table;
        let state = |last| {
            let host = rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, last), 32);
            table.validate(&rustbgpd_wire::Prefix::V4(host), 65001)
        };
        assert_eq!(table.len(), 2);
        for last in [3, 4] {
            assert_eq!(state(last), rustbgpd_wire::RpkiValidation::Valid);
        }
        // Neither the replaced entry nor the undelivered delta is present.
        for last in [1, 2] {
            assert_eq!(state(last), rustbgpd_wire::RpkiValidation::NotFound);
        }
        assert_eq!(*transitions.lock().unwrap(), [true, false, true]);

        client_handle.abort();
        let _ = client_handle.await;
        manager.abort();
    }

    /// Data held when the client panics keeps its original expiry: with
    /// the cache unreachable afterwards (every later dial panics too), the
    /// client flushes the cache's data exactly at the expire interval of
    /// the last End of Data, as it does across failed reconnects.
    #[tokio::test(start_paused = true)]
    async fn data_held_across_a_panic_is_flushed_at_its_original_expiry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let dials = AtomicUsize::new(0);
        let restarts = Arc::new(AtomicUsize::new(0));
        let restart_counter = Arc::clone(&restarts);
        let client = RtrClient::new(test_config(addr, 60, 5, 3600), vrp_tx)
            .with_dialer(move |remote| {
                let first = dials.fetch_add(1, Ordering::SeqCst) == 0;
                async move {
                    assert!(first, "injected RTR client panic");
                    TcpStream::connect(remote).await
                }
            })
            .with_restart_observer(move || {
                restart_counter.fetch_add(1, Ordering::SeqCst);
            });
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 5, 120).await;
        let accepted_at = TokioInstant::now();
        drop(stream);

        assert_eq!(
            vrp_rx.recv().await,
            Some(VrpUpdate::ServerDown { server: addr })
        );
        assert_eq!(
            accepted_at.elapsed(),
            Duration::from_secs(120),
            "flushed at the End of Data expire, neither earlier nor later"
        );
        assert!(restarts.load(Ordering::SeqCst) > 0);

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// A full table of host prefixes with the given End of Data timers.
    fn timed_table(serial: u32, hosts: &[u8], retry: u32, expire: u32) -> Vec<RtrPdu> {
        let mut pdus = host_prefixes_and_end_of_data(serial, hosts);
        *pdus.last_mut().unwrap() = RtrPdu::EndOfData {
            session_id: 7,
            serial,
            refresh: 3600,
            retry,
            expire,
        };
        pdus
    }

    fn host_entry_32(last: u8) -> VrpEntry {
        entry(Ipv4Addr::new(203, 0, 113, last), 32, 32, 65001)
    }

    /// The listed expire is the one the held data has, not the configured one:
    /// a serial query answered by a new End of Data moves it.
    #[tokio::test(start_paused = true)]
    async fn cache_inventory_lists_the_expire_from_the_last_end_of_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (attachment, handle, queries) = CacheInventoryAttachment::new([addr]);
        let (table_tx, mut table_rx) = mpsc::channel(8);
        let manager = tokio::spawn(crate::VrpManager::new(attachment, table_tx).run());
        let client = RtrClient::new(test_config(addr, 3600, 600, 600), handle);
        let client_handle = tokio::spawn(client.run());
        let listed = async || {
            let row = queries.list().await.unwrap().rows.remove(0);
            row.accepted
                .map(|data| (data.age_seconds, data.effective_expire_seconds))
        };

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        assert_eq!(listed().await, None);
        write_pdus(&mut stream, &timed_table(100, &[1], 5, 7200)).await;
        table_rx.recv().await.unwrap();
        assert_eq!(listed().await, Some((0, Some(7200))));
        tokio::time::advance(Duration::from_secs(17)).await;
        assert_eq!(listed().await, Some((17, Some(7200))));

        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        write_pdus(&mut stream, &timed_table(101, &[2], 5, 1800)).await;
        table_rx.recv().await.unwrap();
        assert_eq!(listed().await, Some((0, Some(1800))));

        client_handle.abort();
        manager.abort();
    }

    /// The manager loses one serial delta to a panic. The cache's previous
    /// table stays published; the client is driven to a Reset Query on the
    /// same session exactly one retry interval later (not left sending
    /// Serial Queries whose answers the manager drops); the full table ends
    /// the wait and is published once, with the difference between the two
    /// tables as its delta; and serial queries resume from it.
    #[tokio::test(start_paused = true)]
    async fn lost_update_is_resynchronized_with_a_reset_query_after_the_retry_interval() {
        use std::sync::Mutex;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (attachment, handle, _queries) = CacheInventoryAttachment::new([addr]);
        let (table_tx, mut table_rx) = mpsc::channel(8);
        let resyncs = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&resyncs);
        let manager = crate::VrpManager::new(attachment, table_tx)
            .with_resync_observer(move |_, pending| seen.lock().unwrap().push(pending));
        let faults = Arc::clone(&manager.injected_faults);
        let manager = tokio::spawn(manager.run());
        let client = RtrClient::new(test_config(addr, 3600, 600, 7200), handle);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(&mut stream, &timed_table(100, &[1], 5, 600)).await;
        assert_eq!(table_rx.recv().await.unwrap().vrps.unwrap().table.len(), 1);

        faults.store(1, Ordering::SeqCst);
        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        let mut delta = timed_table(101, &[2], 5, 600);
        delta.remove(0);
        delta.insert(0, RtrPdu::CacheResponse { session_id: 7 });
        write_pdus(&mut stream, &delta).await;
        let lost_at = TokioInstant::now();

        let query = timeout(Duration::from_secs(60), read_pdu(&mut stream))
            .await
            .expect("the client was not driven to resynchronize");
        assert_eq!(query, RtrPdu::ResetQuery);
        assert_eq!(lost_at.elapsed(), Duration::from_secs(5));
        assert_eq!(*resyncs.lock().unwrap(), [true]);
        assert!(table_rx.try_recv().is_err(), "nothing published while held");

        write_pdus(&mut stream, &timed_table(101, &[2, 3], 5, 600)).await;
        let update = table_rx.recv().await.unwrap().vrps.unwrap();
        let mut delta = update
            .delta
            .expect("the replacing table carries its difference");
        delta.sort();
        assert_eq!(delta, [1, 2, 3].map(host_entry_32));
        assert_eq!(update.table.len(), 2);
        assert_eq!(*resyncs.lock().unwrap(), [true, false]);
        assert!(table_rx.try_recv().is_err(), "published once");

        // The epoch is back: the next query is a Serial Query again.
        notify_and_expect_serial_query(&mut stream, 102, 101).await;

        client_handle.abort();
        manager.abort();
    }

    /// A manager that loses every table from a cache keeps that cache's
    /// last applied data only until its original expiry, although the
    /// client's own clock is renewed by each End of Data it believes it
    /// delivered. The client asks again once per retry interval, never
    /// faster.
    #[tokio::test(start_paused = true)]
    async fn manager_that_loses_every_table_drops_the_held_data_at_its_original_expiry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (attachment, handle, _queries) = CacheInventoryAttachment::new([addr]);
        let (table_tx, mut table_rx) = mpsc::channel(8);
        let manager = crate::VrpManager::new(attachment, table_tx);
        let faults = Arc::clone(&manager.injected_faults);
        let manager = tokio::spawn(manager.run());
        let client = RtrClient::new(test_config(addr, 3600, 600, 7200), handle);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(&mut stream, &timed_table(100, &[1], 7, 120)).await;
        assert_eq!(table_rx.recv().await.unwrap().vrps.unwrap().table.len(), 1);
        let accepted_at = TokioInstant::now();

        // Every later table is lost: the cache arms one fault per answer.
        let resets = Arc::new(AtomicUsize::new(0));
        let (reset_count, cache_faults) = (Arc::clone(&resets), Arc::clone(&faults));
        let cache = tokio::spawn(async move {
            cache_faults.store(1, Ordering::SeqCst);
            write_pdu(
                &mut stream,
                RtrPdu::SerialNotify {
                    session_id: 7,
                    serial: 101,
                },
            )
            .await;
            loop {
                let query = read_pdu(&mut stream).await;
                if query == RtrPdu::ResetQuery {
                    reset_count.fetch_add(1, Ordering::SeqCst);
                }
                cache_faults.store(1, Ordering::SeqCst);
                write_pdus(&mut stream, &timed_table(101, &[2], 7, 120)).await;
            }
        });

        // Bounded, so a manager that never drops the data fails the test.
        let update = timeout(Duration::from_secs(1000), table_rx.recv())
            .await
            .expect("the held data was never dropped")
            .unwrap()
            .vrps
            .unwrap();
        assert_eq!(
            accepted_at.elapsed(),
            Duration::from_secs(120),
            "dropped at the expiry of the last applied End of Data"
        );
        assert!(update.table.is_empty());
        assert_eq!(update.delta, Some(vec![host_entry_32(1)]));
        // One Reset Query per 7 s retry interval since the first loss.
        assert_eq!(resets.load(Ordering::SeqCst), 17);

        cache.abort();
        client_handle.abort();
        manager.abort();
    }

    /// A Prefix PDU arriving before `CacheResponse` is a protocol violation
    /// (RFC 8210 §8.1/§8.2): the client tears down the session, publishes
    /// nothing from the broken response, and keeps the previously held table.
    #[tokio::test]
    async fn payload_before_cache_response_tears_down_and_retains_held_table() {
        use rustbgpd_wire::{Ipv4Prefix, Prefix, RpkiValidation};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (attachment, handle, _queries) = CacheInventoryAttachment::new([addr]);
        let (table_tx, mut table_rx) = mpsc::channel(8);
        let manager = tokio::spawn(crate::VrpManager::new(attachment, table_tx).run());
        let client_handle = tokio::spawn(zero_retry_client(addr, handle).run());

        let v4_pdu = |ip, asn| RtrPdu::Ipv4Prefix {
            flags: 1,
            prefix_len: 24,
            max_len: 24,
            prefix: ip,
            asn,
        };
        let v4_pfx = |ip| Prefix::V4(Ipv4Prefix::new(ip, 24));
        let eod = |serial| RtrPdu::EndOfData {
            session_id: 7,
            serial,
            refresh: 60,
            retry: 0,
            expire: 3600,
        };
        let p0 = Ipv4Addr::new(203, 0, 113, 0);
        let p1 = Ipv4Addr::new(198, 51, 100, 0);
        let p2 = Ipv4Addr::new(192, 0, 2, 0);
        let p3 = Ipv4Addr::new(198, 18, 0, 0);
        let cr = RtrPdu::CacheResponse { session_id: 7 };

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(&mut stream, &[cr.clone(), v4_pdu(p0, 65001), eod(100)]).await;
        let held = timeout(Duration::from_secs(2), table_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .vrps
            .unwrap()
            .table;
        assert_eq!(held.validate(&v4_pfx(p0), 65001), RpkiValidation::Valid);

        notify_and_expect_serial_query(&mut stream, 101, 100).await;
        // Broken response: Prefix(P1) arrives before CacheResponse, followed
        // by CacheResponse, Prefix(P2), EndOfData.
        write_pdus(
            &mut stream,
            &[v4_pdu(p1, 65002), cr.clone(), v4_pdu(p2, 65003), eod(101)],
        )
        .await;

        let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("payload PDU before CacheResponse did not tear down the session")
            .unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        let published = table_rx.try_recv();
        assert!(
            published.is_err(),
            "no table should be published from a response with a payload before CacheResponse: {published:?}"
        );

        // The full table {P0, P3} changes only P3: the held P0 stayed live in
        // VrpManager, and neither P1 nor P2 was applied.
        write_pdus(
            &mut stream2,
            &[cr, v4_pdu(p0, 65001), v4_pdu(p3, 65004), eod(101)],
        )
        .await;
        let recovered = timeout(Duration::from_secs(2), table_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .vrps
            .unwrap();
        assert_eq!(recovered.delta.map(|changed| changed.len()), Some(1));
        let recovered = recovered.table;
        assert_eq!(
            recovered.validate(&v4_pfx(p0), 65001),
            RpkiValidation::Valid
        );
        assert_eq!(
            recovered.validate(&v4_pfx(p3), 65004),
            RpkiValidation::Valid
        );
        assert_eq!(
            recovered.validate(&v4_pfx(p1), 65002),
            RpkiValidation::NotFound
        );
        assert_eq!(
            recovered.validate(&v4_pfx(p2), 65003),
            RpkiValidation::NotFound
        );

        client_handle.abort();
        manager.abort();
        let _ = client_handle.await;
        let _ = manager.await;
    }

    /// An ASPA PDU arriving before `CacheResponse` is also a protocol
    /// violation that tears down the session and retains the held table.
    #[tokio::test]
    async fn aspa_before_cache_response_tears_down_and_retains_held_table() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
        notify_and_expect_serial_query(&mut stream, 101, 100).await;

        write_pdus(
            &mut stream,
            &[
                RtrPdu::Aspa {
                    flags: 1,
                    customer_asn: 65010,
                    provider_asns: vec![65020],
                },
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 2),
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 101,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ],
        )
        .await;

        let (mut stream2, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("ASPA PDU before CacheResponse did not tear down the session")
            .unwrap();
        assert_eq!(read_pdu(&mut stream2).await, RtrPdu::ResetQuery);
        let published = vrp_rx.try_recv();
        assert!(published.is_err(), "published {published:?}");

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Stale payload PDUs already buffered behind a mid-response `CacheReset`
    /// are dropped on PDU boundaries (without clearing `parse_buf`) until the
    /// replacement `CacheResponse` arrives, so the in-session resync completes.
    #[tokio::test]
    async fn stale_payload_after_mid_response_cache_reset_is_dropped_and_resyncs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let client = zero_retry_client(addr, vrp_tx);
        let client_handle = tokio::spawn(client.run());

        let (mut stream, _) = listener.accept().await.unwrap();
        establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
        notify_and_expect_serial_query(&mut stream, 101, 100).await;

        // Mid-response CacheReset with a trailing stale Prefix PDU packed
        // into the same TCP write so it sits behind CacheReset in parse_buf.
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                host_prefix(1, 10),
                RtrPdu::Aspa {
                    flags: 1,
                    customer_asn: 65_010,
                    provider_asns: vec![65_020],
                },
                RtrPdu::CacheReset,
                host_prefix(1, 11),
            ],
        )
        .await;

        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        assert!(
            vrp_rx.try_recv().is_err(),
            "partial response or Cache Reset published a table"
        );
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 8 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(192, 0, 2, 0),
                    asn: 65099,
                },
                RtrPdu::EndOfData {
                    session_id: 8,
                    serial: 200,
                    refresh: 60,
                    retry: 0,
                    expire: 3600,
                },
            ],
        )
        .await;

        let update = timeout(Duration::from_secs(2), vrp_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![entry(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 65099)],
                aspa_records: vec![],
            }
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// 8210bis §5.8: Error Reports must include at least the first four octets
    /// of the erroneous PDU; embed at least `min(8, buffered)` so corrupt
    /// lengths `< 8` (including `0..=3`) still preserve the full 8-octet header.
    #[test]
    fn offending_pdu_bytes_embeds_at_least_eight_buffered_octets() {
        let len_zero = [crate::rtr_codec::RTR_VERSION_2, 4, 0, 0, 0, 0, 0, 0];
        assert_eq!(offending_pdu_bytes(&len_zero), len_zero.to_vec());

        let len_three = [
            crate::rtr_codec::RTR_VERSION_2,
            4,
            0,
            0,
            0,
            0,
            0,
            3,
            0xaa,
            0xbb,
        ];
        assert_eq!(offending_pdu_bytes(&len_three), len_three[..8].to_vec());

        let short_buf = [crate::rtr_codec::RTR_VERSION_2, 4, 0, 0, 0];
        assert_eq!(offending_pdu_bytes(&short_buf), short_buf.to_vec());

        let normal_frame = [
            crate::rtr_codec::RTR_VERSION_2,
            0,
            0,
            7,
            0,
            0,
            0,
            12,
            0,
            0,
            0,
            1,
            0xff,
        ];
        assert_eq!(
            offending_pdu_bytes(&normal_frame),
            normal_frame[..12].to_vec()
        );

        let mut oversized = vec![0x55; ERROR_PDU_TRUNCATE + 64];
        oversized[0] = crate::rtr_codec::RTR_VERSION_2;
        oversized[1] = 4;
        oversized[4..8].copy_from_slice(&100_000_u32.to_be_bytes());
        assert_eq!(offending_pdu_bytes(&oversized).len(), ERROR_PDU_TRUNCATE);
    }

    /// 8210bis §12: Error Code 10 ("Transport Error") is defined from RTR v2
    /// onward; a v1 session must not emit code 10 when a transaction stalls.
    #[tokio::test(start_paused = true)]
    async fn v1_transaction_timeout_omits_code_10_error_report() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, _vrp_rx) = updates(8);
        let mut client = RtrClient::new(test_config(addr, 60, 5, 3600), vrp_tx);
        client.transaction_deadline = Duration::from_secs(10);
        let client_handle = tokio::spawn(client.run());

        // Reject v2 so the client falls back to v1.
        let (mut stream_v2, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream_v2).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION_2);
        assert_eq!(pdu, RtrPdu::ResetQuery);
        write_pdu_version(
            &mut stream_v2,
            RtrPdu::ErrorReport {
                code: 4,
                pdu: vec![],
                text: "Unsupported Protocol Version".to_string(),
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        drop(stream_v2);

        // On the v1 session, stall after reading ResetQuery until deadline.
        let (mut stream_v1, _) = listener.accept().await.unwrap();
        let (version, pdu) = read_pdu_with_version(&mut stream_v1).await;
        assert_eq!(version, crate::rtr_codec::RTR_VERSION);
        assert_eq!(pdu, RtrPdu::ResetQuery);

        advance(Duration::from_secs(11)).await;

        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(2), stream_v1.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            n,
            0,
            "v1 session must not emit Error Report code 10 on TransactionTimeout, got {:?}",
            &buf[..n]
        );

        client_handle.abort();
        let _ = client_handle.await;
    }

    /// Version boundary for `TransactionTimeout` Error Report emission:
    /// versions 0 and 1 emit no report; version 2 emits Error Code 10.
    #[test]
    fn teardown_report_gates_code_10_on_version_2() {
        assert_eq!(
            teardown_report(&RtrError::TransactionTimeout, &[], true, 0),
            None
        );
        assert_eq!(
            teardown_report(
                &RtrError::TransactionTimeout,
                &[],
                true,
                crate::rtr_codec::RTR_VERSION
            ),
            None
        );
        assert_eq!(
            teardown_report(
                &RtrError::TransactionTimeout,
                &[],
                true,
                crate::rtr_codec::RTR_VERSION_2
            ),
            Some((10, Vec::new(), "transaction stalled"))
        );
    }

    /// 8210bis §12: a Prefix PDU whose Length field does not match the
    /// fixed 20-octet IPv4 or 32-octet IPv6 Prefix size is corrupt data
    /// (Error Code 0), which is fatal in both RTR versions: the router
    /// sends code 0, closes, flushes the cache's held data, and
    /// resynchronizes with a Reset Query.
    #[tokio::test(start_paused = true)]
    async fn malformed_prefix_length_is_fatal_corrupt_data_and_flushes_held_table() {
        use crate::rtr_codec::{PDU_IPV4_PREFIX, PDU_IPV6_PREFIX, RTR_VERSION, RTR_VERSION_2};

        for (version, pdu_type, bad_len) in [
            (RTR_VERSION, PDU_IPV4_PREFIX, 19usize),
            (RTR_VERSION, PDU_IPV6_PREFIX, 31usize),
            (RTR_VERSION_2, PDU_IPV4_PREFIX, 19usize),
            (RTR_VERSION_2, PDU_IPV6_PREFIX, 31usize),
            (RTR_VERSION, PDU_IPV4_PREFIX, 65_536),
            (RTR_VERSION, PDU_IPV6_PREFIX, 65_536),
            (RTR_VERSION_2, PDU_IPV4_PREFIX, 65_536),
            (RTR_VERSION_2, PDU_IPV6_PREFIX, 65_536),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (vrp_tx, mut vrp_rx) = updates(8);
            let mut client = zero_retry_client(addr, vrp_tx);
            client.negotiated_version = version;
            let client_handle = tokio::spawn(client.run());

            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(
                read_pdu_with_version(&mut stream).await,
                (version, RtrPdu::ResetQuery)
            );
            write_pdus_version(
                &mut stream,
                &host_prefixes_and_end_of_data(100, &[1]),
                version,
            )
            .await;
            let update = vrp_rx.recv().await.unwrap();
            assert!(matches!(update, VrpUpdate::FullTable { .. }));

            write_pdu_version(
                &mut stream,
                RtrPdu::SerialNotify {
                    session_id: 7,
                    serial: 101,
                },
                version,
            )
            .await;
            assert_eq!(
                read_pdu_with_version(&mut stream).await,
                (
                    version,
                    RtrPdu::SerialQuery {
                        session_id: 7,
                        serial: 100,
                    }
                )
            );

            let mut frame = vec![version, pdu_type, 0, 0];
            frame.extend_from_slice(&u32::try_from(bad_len).unwrap().to_be_bytes());
            // An oversized length must be rejected from the header alone.
            if bad_len <= MAX_PDU_LEN {
                frame.resize(bad_len, 0xaa);
            }
            // One write so the paused clock cannot advance to the
            // transaction deadline between Cache Response and the frame.
            let mut response = Vec::new();
            RtrPdu::CacheResponse { session_id: 7 }
                .encode_with_version(&mut response, version)
                .unwrap();
            response.extend_from_slice(&frame);
            stream.write_all(&response).await.unwrap();

            assert_eq!(
                read_pdu_with_version(&mut stream).await,
                (
                    version,
                    RtrPdu::ErrorReport {
                        code: 0,
                        pdu: frame,
                        text: "corrupt PDU".to_string(),
                    }
                )
            );

            let update = timeout(Duration::from_secs(2), vrp_rx.recv())
                .await
                .expect("malformed Prefix PDU did not flush the held table")
                .unwrap();
            assert_eq!(update, VrpUpdate::ServerDown { server: addr });

            let (mut reconnect, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .expect("client did not reconnect after the fatal Prefix PDU")
                .unwrap();
            assert_eq!(
                read_pdu_with_version(&mut reconnect).await,
                (RTR_VERSION_2, RtrPdu::ResetQuery)
            );

            client_handle.abort();
            let _ = client_handle.await;
        }
    }

    #[test]
    fn record_budget_limit_getter_and_reservation_accounting() {
        let budget = RecordBudget::new(10);
        assert_eq!(budget.limit(), 10);

        let mut held = Reservation::charged(&budget, 2, 1);
        assert_eq!(held.announced(), 2);
        let delta = Reservation::charged(&budget, 3, 4);
        held.absorb(delta);
        assert_eq!(budget.used(), 10);
        assert_eq!(held.announced(), 5);
        held.release_withdrawn();
        assert_eq!(budget.used(), 5);
        assert_eq!(held.announced(), 5);
    }

    #[test]
    fn teardown_report_maps_invalid_version_and_skips_incomplete() {
        let frame = [2, 1, 0, 0, 0, 0, 0, 8];
        assert_eq!(
            teardown_report(
                &RtrError::Decode(RtrDecodeError::InvalidVersion(0)),
                &frame,
                false,
                crate::rtr_codec::RTR_VERSION_2,
            ),
            Some((4, frame.to_vec(), "unsupported protocol version"))
        );
        assert_eq!(
            teardown_report(
                &RtrError::Decode(RtrDecodeError::Incomplete),
                &frame,
                false,
                crate::rtr_codec::RTR_VERSION_2,
            ),
            None
        );
    }

    #[test]
    fn should_fallback_requires_a_lower_held_epoch() {
        let mut client = RtrClient::new(
            test_config("127.0.0.1:1".parse().unwrap(), 60, 5, 3600),
            updates(1).0,
        );
        client.negotiated_version = crate::rtr_codec::RTR_VERSION_2;
        client.negotiation_complete = false;
        client.epoch = Some(CacheEpoch {
            version: crate::rtr_codec::RTR_VERSION,
            session_id: 7,
            serial: 1,
            full_table_due: false,
        });
        assert!(client.should_fallback_to_v1(&RtrError::ConnectionClosed));
    }

    #[tokio::test(start_paused = true)]
    async fn disconnected_at_expiry_boundary_keeps_v2_reprobe_armed() {
        let mut client = RtrClient::new(
            test_config("127.0.0.1:1".parse().unwrap(), 60, 5, 3600),
            updates(1).0,
        );
        let now = TokioInstant::now();
        client.negotiated_version = crate::rtr_codec::RTR_VERSION_2;
        client.v2_reprobe_at = Some(now);
        client.data_expires_at = Some(now + Duration::from_secs(5));
        client.retry_interval = Duration::from_secs(5);
        client.handle_disconnected_session(false).await;
        assert_eq!(
            client.negotiated_version,
            crate::rtr_codec::RTR_VERSION_2,
            "expiry at the retry boundary must not re-arm v1"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn v1_session_returns_at_due_reprobe_before_next_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, _updates) = updates(8);
        let mut client = RtrClient::new(test_config(addr, 1, 1, 3600), vrp_tx);
        client.negotiated_version = crate::rtr_codec::RTR_VERSION;
        client.v2_reprobe_at = Some(TokioInstant::now());
        let (connected, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut server = accepted.unwrap().0;
        let mut stream = connected.unwrap();
        let handle = tokio::spawn(async move { client.run_session(&mut stream).await });

        assert_eq!(
            read_pdu_with_version(&mut server).await,
            (crate::rtr_codec::RTR_VERSION, RtrPdu::ResetQuery)
        );
        write_pdus_version(
            &mut server,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 1,
                    retry: 1,
                    expire: 3600,
                },
            ],
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        let result = timeout(Duration::from_secs(2), handle)
            .await
            .expect("v1 session did not return at the due v2 re-probe")
            .expect("session task panicked");
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn fatal_error_report_sends_one_flush_disconnect_update() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (raw_tx, mut raw_rx) = mpsc::channel(16);
        let (resync, resync_rx) =
            tokio::sync::watch::channel(crate::vrp_manager::ResyncRequests::new());
        let _resync = resync;
        let handle = CacheUpdateHandle(raw_tx, resync_rx);
        let task = tokio::spawn(zero_retry_client(addr, handle).run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdu(
            &mut stream,
            RtrPdu::ErrorReport {
                code: 13,
                pdu: vec![],
                text: "shutdown".into(),
            },
        )
        .await;
        let (mut reconnect, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("client did not reconnect after fatal Error Report")
            .unwrap();
        assert_eq!(read_pdu(&mut reconnect).await, RtrPdu::ResetQuery);

        let mut disconnected = Vec::new();
        let mut events = Vec::new();
        while let Ok(update) = raw_rx.try_recv() {
            if let EnhancedVrpUpdate::Disconnected { flush, .. } = &update {
                disconnected.push(*flush);
            }
            events.push(update);
        }
        assert_eq!(
            disconnected,
            vec![true],
            "fatal Error Report must yield one flush disconnect: {events:?}"
        );
        task.abort();
        let _ = task.await;
    }

    fn v6_prefix(flags: u8, last: u16) -> RtrPdu {
        RtrPdu::Ipv6Prefix {
            flags,
            prefix_len: 128,
            max_len: 128,
            prefix: std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, last),
            asn: 65_002,
        }
    }

    #[tokio::test]
    async fn ipv6_prefixes_apply_announcements() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let task = tokio::spawn(RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx).run());

        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let prefix = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                v6_prefix(1, 1),
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;
        let update = timeout(Duration::from_secs(2), vrp_rx.recv())
            .await
            .expect("IPv6 table was not published")
            .unwrap();
        assert_eq!(
            update,
            VrpUpdate::FullTable {
                server: addr,
                entries: vec![VrpEntry {
                    prefix: std::net::IpAddr::V6(prefix),
                    prefix_len: 128,
                    max_len: 128,
                    origin_asn: 65_002,
                }],
                aspa_records: vec![],
            }
        );
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn ipv6_payload_before_cache_response_tears_down_without_error_report() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let task = tokio::spawn(zero_retry_client(addr, vrp_tx).run());
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                v6_prefix(1, 1),
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("session did not tear down")
            .expect("read failed");
        assert_eq!(
            n,
            0,
            "IPv6 payload before CacheResponse must close without an Error Report: {:?}",
            &buf[..n]
        );
        assert!(vrp_rx.try_recv().is_err());
        task.abort();
        let _ = task.await;
    }

    async fn run_full_table_case(limit: usize, payloads: Vec<RtrPdu>, publish: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut client = zero_retry_client(addr, vrp_tx);
        client.max_transaction_records = limit;
        let task = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        let mut pdus = vec![RtrPdu::CacheResponse { session_id: 7 }];
        pdus.extend(payloads);
        pdus.push(RtrPdu::EndOfData {
            session_id: 7,
            serial: 1,
            refresh: 60,
            retry: 0,
            expire: 3600,
        });
        write_pdus(&mut stream, &pdus).await;
        if publish {
            let update = timeout(Duration::from_secs(2), vrp_rx.recv())
                .await
                .expect("table at exact record limit was not published")
                .unwrap();
            assert!(matches!(update, VrpUpdate::FullTable { .. }));
        } else {
            let (mut next, _) = timeout(Duration::from_secs(2), listener.accept())
                .await
                .expect("record budget overrun did not drop the connection")
                .unwrap();
            assert_eq!(read_pdu(&mut next).await, RtrPdu::ResetQuery);
            assert!(vrp_rx.try_recv().is_err());
        }
        task.abort();
        let _ = task.await;
    }

    #[tokio::test(start_paused = true)]
    async fn transaction_record_limit_accepts_exact_limit_and_counts_each_family() {
        run_full_table_case(2, vec![host_prefix(1, 1), host_prefix(1, 2)], true).await;
        run_full_table_case(2, vec![v6_prefix(1, 1), v6_prefix(1, 2)], true).await;
        let aspa = |last: u32| RtrPdu::Aspa {
            flags: 1,
            customer_asn: 65_000 + last,
            provider_asns: vec![65_000],
        };
        run_full_table_case(2, vec![aspa(1), aspa(2)], true).await;

        run_full_table_case(
            2,
            vec![v6_prefix(1, 1), v6_prefix(1, 2), v6_prefix(1, 3)],
            false,
        )
        .await;
        run_full_table_case(2, vec![aspa(1), aspa(2), aspa(3)], false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn byte_budget_accepts_exact_transaction_size() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut client = RtrClient::new(test_config(addr, 60, 5, 120), vrp_tx);
        client.max_transaction_bytes = 8 + 20 + 24;
        let task = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65_001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;
        let update = timeout(Duration::from_secs(2), vrp_rx.recv())
            .await
            .expect("transaction at exact byte budget was not published")
            .unwrap();
        assert!(matches!(update, VrpUpdate::FullTable { .. }));
        task.abort();
        let _ = task.await;
    }

    #[tokio::test(start_paused = true)]
    async fn byte_budget_rejects_complete_transaction_over_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut client = zero_retry_client(addr, vrp_tx);
        client.max_transaction_bytes = 8 + 20 + 24 - 1;
        let task = tokio::spawn(client.run());
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
        write_pdus(
            &mut stream,
            &[
                RtrPdu::CacheResponse { session_id: 7 },
                RtrPdu::Ipv4Prefix {
                    flags: 1,
                    prefix_len: 24,
                    max_len: 24,
                    prefix: Ipv4Addr::new(203, 0, 113, 0),
                    asn: 65_001,
                },
                RtrPdu::EndOfData {
                    session_id: 7,
                    serial: 1,
                    refresh: 60,
                    retry: 5,
                    expire: 120,
                },
            ],
        )
        .await;
        let (mut next, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("byte budget overrun did not drop the connection")
            .unwrap();
        assert_eq!(read_pdu(&mut next).await, RtrPdu::ResetQuery);
        assert!(vrp_rx.try_recv().is_err());
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn v1_fallback_fatal_error_sends_one_flush_disconnect_update() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (raw_tx, mut raw_rx) = mpsc::channel(16);
        let (resync, resync_rx) =
            tokio::sync::watch::channel(crate::vrp_manager::ResyncRequests::new());
        let _resync = resync;
        let handle = CacheUpdateHandle(raw_tx, resync_rx);
        let task = tokio::spawn(zero_retry_client(addr, handle).run());

        let (mut v2, _) = listener.accept().await.unwrap();
        assert_eq!(read_pdu(&mut v2).await, RtrPdu::ResetQuery);
        write_pdu(
            &mut v2,
            RtrPdu::ErrorReport {
                code: 4,
                pdu: vec![],
                text: "unsupported protocol version".into(),
            },
        )
        .await;
        let (mut v1, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_pdu_with_version(&mut v1).await,
            (crate::rtr_codec::RTR_VERSION, RtrPdu::ResetQuery)
        );
        write_pdu_version(
            &mut v1,
            RtrPdu::ErrorReport {
                code: 13,
                pdu: vec![],
                text: "shutdown".into(),
            },
            crate::rtr_codec::RTR_VERSION,
        )
        .await;
        let (mut after, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("client did not continue after fatal v1 fallback Error Report")
            .unwrap();
        assert_eq!(read_pdu(&mut after).await, RtrPdu::ResetQuery);

        let mut disconnected = Vec::new();
        let mut events = Vec::new();
        while let Ok(update) = raw_rx.try_recv() {
            if let EnhancedVrpUpdate::Disconnected { flush, .. } = &update {
                disconnected.push(*flush);
            }
            events.push(update);
        }
        assert_eq!(
            disconnected,
            vec![false, true],
            "v1 fallback fatal Error Report must add one flush disconnect: {events:?}"
        );
        task.abort();
        let _ = task.await;
    }

    #[derive(Clone, Debug, Default)]
    struct CapturedFields(Vec<(String, String)>);

    impl tracing::field::Visit for CapturedFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.push((field.name().to_owned(), value.to_owned()));
        }
    }

    struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<CapturedFields>>>);

    impl LogCapture {
        fn scoped(self) -> tracing::dispatcher::DefaultGuard {
            // With only one subscriber, a sibling test without one can disable
            // a new callsite for every thread. Make tracing consult both.
            static SECOND: std::sync::LazyLock<tracing::Dispatch> =
                std::sync::LazyLock::new(|| {
                    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
                });
            std::sync::LazyLock::force(&SECOND);
            let guard = tracing::subscriber::set_default(self);
            tracing::callsite::rebuild_interest_cache();
            guard
        }
    }

    impl tracing::Subscriber for LogCapture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut fields = CapturedFields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn log_fields(events: &[CapturedFields], name: &str) -> Vec<String> {
        events
            .iter()
            .flat_map(|fields| {
                fields
                    .0
                    .iter()
                    .filter(|(field, _)| field == name)
                    .map(|(_, value)| value.clone())
            })
            .collect()
    }

    #[test]
    fn log_capture_keeps_a_warning_first_reached_on_another_thread() {
        fn report(text: &str) {
            tracing::warn!(text, "RTR error report received");
        }
        let captured = std::sync::Arc::default();
        let _guard = LogCapture(std::sync::Arc::clone(&captured)).scoped();
        std::thread::spawn(|| report("other cache")).join().unwrap();
        report("cache shutdown");
        assert_eq!(
            log_fields(&captured.lock().unwrap(), "text"),
            ["cache shutdown"]
        );
    }

    /// Run one real `RtrClient` session through `connect_and_run` with a mock
    /// cache that sends an Error Report, once on the fetch path and once after
    /// an established epoch on the idle path.
    async fn capture_error_report_logs(text: &str, idle: bool) -> Vec<CapturedFields> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, vrp_rx) = updates(8);
        let mut client = zero_retry_client(addr, vrp_tx);
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let _guard = LogCapture(std::sync::Arc::clone(&captured)).scoped();
        let report_text = text.to_string();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut vrp_rx = vrp_rx;
            if idle {
                establish_epoch_with_timers(&mut stream, &mut vrp_rx, 0, 3600).await;
            } else {
                assert_eq!(read_pdu(&mut stream).await, RtrPdu::ResetQuery);
            }
            write_pdu(
                &mut stream,
                RtrPdu::ErrorReport {
                    code: 2,
                    pdu: vec![],
                    text: report_text,
                },
            )
            .await;
            let mut probe = [0u8; 1];
            let _ = stream.read(&mut probe).await;
        });
        client.connect_and_run().await.unwrap();
        server.await.unwrap();
        captured.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn error_report_logs_escape_controls_and_bidi() {
        let hostile = "first\nsecond\r\t\u{1b}[31m\u{202e}tail";
        let escaped = "first\\nsecond\\r\\t\\u{1b}[31m\\u{202e}tail";
        for idle in [false, true] {
            let logs = capture_error_report_logs(hostile, idle).await;
            for field in ["text", "error"] {
                let values = log_fields(&logs, field);
                assert!(!values.is_empty(), "idle={idle} field={field}: {logs:?}");
                for value in values {
                    assert!(!value.contains('\n'), "idle={idle} {field}: {value:?}");
                    assert!(!value.contains('\r'), "idle={idle} {field}: {value:?}");
                    assert!(!value.contains('\t'), "idle={idle} {field}: {value:?}");
                    assert!(!value.contains('\u{1b}'), "idle={idle} {field}: {value:?}");
                    assert!(
                        !value.contains('\u{202e}'),
                        "idle={idle} {field}: {value:?}"
                    );
                }
            }
            assert!(
                log_fields(&logs, "text")
                    .iter()
                    .any(|value| value.contains(escaped)),
                "idle={idle}: {logs:?}"
            );
            assert!(
                log_fields(&logs, "error")
                    .iter()
                    .any(|value| { value.contains(&format!("server error (code 2): {escaped}")) }),
                "idle={idle}: {logs:?}"
            );
        }
    }

    #[tokio::test]
    async fn error_report_logs_bound_long_text_with_a_marker() {
        let logs = capture_error_report_logs(&"x".repeat(65_519), false).await;
        let text = log_fields(&logs, "text")
            .into_iter()
            .find(|value| value.contains('x'))
            .expect("error report text log field");
        assert!(text.len() <= 512, "len={} {text:?}", text.len());
        assert!(text.ends_with("..."), "{text:?}");
        let error = log_fields(&logs, "error")
            .into_iter()
            .find(|value| value.contains("server error"))
            .expect("session error log field");
        let trimmed = error
            .strip_prefix("server error (code 2): ")
            .unwrap_or(&error);
        assert!(trimmed.len() <= 512, "len={} {trimmed:?}", trimmed.len());
        assert!(trimmed.ends_with("..."), "{trimmed:?}");
    }

    #[tokio::test]
    async fn error_report_short_text_is_logged_unchanged() {
        let logs = capture_error_report_logs("cache shutdown", false).await;
        assert!(
            log_fields(&logs, "text")
                .iter()
                .any(|value| value == "cache shutdown"),
            "{logs:?}"
        );
        assert!(
            log_fields(&logs, "error")
                .iter()
                .any(|value| value == "server error (code 2): cache shutdown"),
            "{logs:?}"
        );
    }

    #[test]
    fn server_error_keeps_public_text_and_display_verbatim() {
        let text = "first\nsecond\r\t\u{1b}[31m\u{202e}tail";
        let error = RtrError::ServerError {
            code: 2,
            text: text.to_string(),
        };
        let RtrError::ServerError { text: stored, .. } = &error else {
            unreachable!("constructed ServerError");
        };
        assert_eq!(stored, text);
        assert_eq!(error.to_string(), format!("server error (code 2): {text}"));
    }

    #[test]
    fn sanitized_error_text_never_splits_an_escape_sequence() {
        let escaped = sanitized_error_text(&"\u{1b}".repeat(200));
        assert_eq!(escaped.matches("\\u{1b}").count(), 84, "{escaped:?}");
        assert_eq!(escaped.len(), 84 * 6 + 3, "{escaped:?}");
        assert!(escaped.ends_with("..."), "{escaped:?}");
        assert!(escaped.is_ascii(), "{escaped:?}");

        let exact = "x".repeat(MAX_LOGGED_ERROR_TEXT_BYTES);
        assert_eq!(sanitized_error_text(&exact), exact);
        let cut = "x".repeat(MAX_LOGGED_ERROR_TEXT_BYTES + 1);
        assert_eq!(
            sanitized_error_text(&cut),
            format!(
                "{}...",
                "x".repeat(MAX_LOGGED_ERROR_TEXT_BYTES - ERROR_TEXT_TRUNCATION_MARK.len())
            )
        );
    }

    fn field_value<'a>(fields: &'a CapturedFields, name: &str) -> Option<&'a str> {
        fields
            .0
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    fn event_with_message<'a>(events: &'a [CapturedFields], message: &str) -> &'a CapturedFields {
        events
            .iter()
            .find(|fields| field_value(fields, "message") == Some(message))
            .unwrap_or_else(|| panic!("missing log event {message:?}: {events:?}"))
    }

    fn encode_pdus_version(pdus: &[RtrPdu], version: u8) -> Vec<u8> {
        let mut buf = Vec::new();
        for pdu in pdus {
            pdu.encode_with_version(&mut buf, version).unwrap();
        }
        buf
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        (stream, peer)
    }

    async fn fetch_direct(
        client: &mut RtrClient,
        response: &[RtrPdu],
        query: QueryKind,
    ) -> Result<(), RtrError> {
        let (mut stream, mut peer) = tcp_pair().await;
        let bytes = encode_pdus_version(response, client.negotiated_version);
        peer.write_all(&bytes).await.unwrap();
        let mut read_buf = vec![0u8; 8192];
        let mut parse_buf = Vec::new();
        client
            .fetch_until_end_of_data(&mut stream, &mut read_buf, &mut parse_buf, query)
            .await
    }

    #[tokio::test]
    async fn run_logs_connection_failure_and_retries() {
        use std::sync::Mutex;
        use tokio::sync::oneshot;

        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (vrp_tx, _vrp_rx) = updates(4);
        let dials = Arc::new(AtomicUsize::new(0));
        let (second_tx, second_rx) = oneshot::channel();
        let second_tx = Arc::new(Mutex::new(Some(second_tx)));
        let counter = Arc::clone(&dials);
        let signal = Arc::clone(&second_tx);
        let client = zero_retry_client(addr, vrp_tx).with_dialer(move |_| {
            let attempt = counter.fetch_add(1, Ordering::SeqCst);
            let signal = Arc::clone(&signal);
            async move {
                if attempt == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "refused",
                    ));
                }
                if let Some(tx) = signal.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                std::future::pending().await
            }
        });
        let captured = Arc::new(Mutex::new(Vec::new()));
        let _guard = LogCapture(Arc::clone(&captured)).scoped();
        let task = tokio::spawn(client.run());
        timeout(Duration::from_secs(10), second_rx)
            .await
            .expect("the client did not retry after the refused connection")
            .unwrap();
        task.abort();
        let _ = task.await;
        let events = captured.lock().unwrap().clone();
        let failed = event_with_message(&events, "RTR connection failed");
        assert_eq!(field_value(failed, "error"), Some("refused"));
        assert_eq!(field_value(failed, "server"), Some("127.0.0.1:1"));
    }

    #[tokio::test]
    async fn named_cache_logs_configured_name_and_connected_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let internal: SocketAddr = "[::1]:0".parse().unwrap();
        let (vrp_tx, _vrp_rx) = updates(8);
        let mut client = RtrClient::new(
            test_config(internal, 60, 5, 3600).with_cache_label("cache.example:3323"),
            vrp_tx,
        )
        .with_dialer(move |_| async move { TcpStream::connect(peer_addr).await });
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _guard = LogCapture(Arc::clone(&captured)).scoped();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let _ = timeout(Duration::from_secs(10), client.connect_and_run())
            .await
            .expect("named cache connect stalled");
        server.await.unwrap();
        let events = captured.lock().unwrap().clone();
        let connected = event_with_message(&events, "RTR connected");
        assert_eq!(field_value(connected, "cache"), Some("cache.example:3323"));
        let expected = peer_addr.to_string();
        assert_eq!(field_value(connected, "server"), Some(expected.as_str()));
        for event in &events {
            assert!(
                event.0.iter().all(|(_, value)| value != "[::1]:0"),
                "internal key leaked into log event: {event:?}"
            );
        }
    }

    #[tokio::test]
    async fn v1_fallback_dial_failure_logs_and_retains_state() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (vrp_tx, _vrp_rx) = updates(8);
        let dials = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dials);
        let mut client = zero_retry_client(addr, vrp_tx).with_dialer(move |remote| {
            let attempt = counter.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 1 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "refused",
                    ))
                } else {
                    TcpStream::connect(remote).await
                }
            }
        });
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _guard = LogCapture(Arc::clone(&captured)).scoped();
        let server = tokio::spawn(async move {
            use crate::rtr_codec::RTR_VERSION_2;
            let (mut v2, _) = listener.accept().await.unwrap();
            assert_eq!(
                read_pdu_with_version(&mut v2).await,
                (RTR_VERSION_2, RtrPdu::ResetQuery)
            );
            write_pdu(
                &mut v2,
                RtrPdu::ErrorReport {
                    code: 4,
                    pdu: vec![],
                    text: "Unsupported Protocol Version".to_string(),
                },
            )
            .await;
        });
        timeout(Duration::from_secs(10), client.connect_and_run())
            .await
            .expect("v1 fallback dial failure stalled")
            .unwrap();
        server.await.unwrap();
        assert_eq!(client.negotiated_version, crate::rtr_codec::RTR_VERSION);
        assert!(client.epoch.is_none());
        assert!(client.v2_reprobe_at.is_some());
        let events = captured.lock().unwrap().clone();
        let failed = event_with_message(&events, "RTR reconnection for v1 fallback failed");
        assert_eq!(field_value(failed, "error"), Some("refused"));
    }

    #[tokio::test]
    async fn full_table_over_per_cache_record_limit_reports_message_and_publishes_nothing() {
        use std::sync::Mutex;

        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (vrp_tx, mut vrp_rx) = updates(8);
        let budget = RecordBudget::new(100);
        let observed = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&observed);
        let mut client = zero_retry_client(addr, vrp_tx)
            .with_record_limits(2, Arc::clone(&budget))
            .with_record_limit_observer(move |kind| sink.lock().unwrap().push(kind));
        let response = [
            RtrPdu::CacheResponse { session_id: 7 },
            host_prefix(1, 1),
            host_prefix(1, 2),
            host_prefix(1, 3),
        ];
        let err = fetch_direct(&mut client, &response, QueryKind::Reset)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RtrError::RecordLimit("full table exceeds the per-cache record limit")
        ));
        assert!(vrp_rx.try_recv().is_err());
        assert_eq!(budget.used(), 0);
        assert_eq!(*observed.lock().unwrap(), [RecordLimitKind::PerCache]);
    }

    #[tokio::test]
    async fn fetch_rejects_session_id_mismatches_without_publishing() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();

        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut client = zero_retry_client(addr, vrp_tx);
        client.epoch = Some(CacheEpoch {
            version: crate::rtr_codec::RTR_VERSION_2,
            session_id: 7,
            serial: 100,
            full_table_due: false,
        });
        let err = timeout(
            Duration::from_secs(10),
            fetch_direct(
                &mut client,
                &[RtrPdu::CacheResponse { session_id: 9 }],
                QueryKind::Serial,
            ),
        )
        .await
        .expect("session mismatch did not end fetch")
        .unwrap_err();
        assert!(matches!(
            err,
            RtrError::SessionIdMismatch {
                expected: Some(7),
                got: 9,
                ..
            }
        ));
        assert!(client.epoch.is_some());
        assert!(vrp_rx.try_recv().is_err());

        let (vrp_tx, mut vrp_rx) = updates(8);
        let mut client = zero_retry_client(addr, vrp_tx);
        let err = timeout(
            Duration::from_secs(10),
            fetch_direct(
                &mut client,
                &[
                    RtrPdu::CacheResponse { session_id: 7 },
                    RtrPdu::EndOfData {
                        session_id: 9,
                        serial: 1,
                        refresh: 60,
                        retry: 0,
                        expire: 120,
                    },
                ],
                QueryKind::Reset,
            ),
        )
        .await
        .expect("session mismatch did not end fetch")
        .unwrap_err();
        assert!(matches!(
            err,
            RtrError::SessionIdMismatch {
                expected: Some(7),
                got: 9,
                ..
            }
        ));
        assert!(vrp_rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_next_query_returns_expired_at_data_deadline() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (mut stream, _peer) = tcp_pair().await;
        let (handle, _holder) = updates(4);
        let mut client = zero_retry_client(addr, handle);
        client.refresh_interval = Duration::from_secs(10);
        client.data_expires_at = Some(TokioInstant::now() + Duration::from_secs(5));
        let mut read_buf = [0u8; 64];
        let mut parse_buf = Vec::new();
        let err = client
            .wait_for_next_query(&mut stream, &mut read_buf, &mut parse_buf)
            .await
            .unwrap_err();
        assert!(matches!(err, RtrError::Expired));
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_next_query_survives_closed_resync_channel() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (mut stream, _peer) = tcp_pair().await;
        let (handle, holder) = updates(4);
        let mut client = zero_retry_client(addr, handle);
        client.refresh_interval = Duration::from_secs(10);
        drop(holder);
        let mut read_buf = [0u8; 64];
        let mut parse_buf = Vec::new();
        let query = client
            .wait_for_next_query(&mut stream, &mut read_buf, &mut parse_buf)
            .await
            .unwrap();
        assert_eq!(query, QueryKind::Reset);
    }
}
