//! Compact FIB status rows shared by the runtime reconciler and the API.
//!
//! A row stores its prefix inline and the remaining fields in a shared
//! [`FibStatusValue`]. Adjacent installed rows with equal values share one
//! allocation, and the API projects only the rows it returns to protobuf.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::ops::{Deref, DerefMut, Index};
use std::sync::Arc;

use rustbgpd_rib::route::AspaContextId;
use rustbgpd_wire::Prefix;

use crate::proto;

/// Shared immutable label (table name or reason) for FIB status rows.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FibStatusText(Arc<str>);

impl FibStatusText {
    /// Build one shared label; clone the result per row instead of
    /// allocating a string per row.
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self(Arc::from(text))
    }

    /// The label text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when both labels share the same allocation.
    #[must_use]
    pub fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl From<&str> for FibStatusText {
    fn from(text: &str) -> Self {
        Self::new(text)
    }
}

impl From<String> for FibStatusText {
    fn from(text: String) -> Self {
        Self::new(text.as_str())
    }
}

impl Deref for FibStatusText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for FibStatusText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for FibStatusText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for FibStatusText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<str> for FibStatusText {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for FibStatusText {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for FibStatusText {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

/// High-level install state surfaced through gRPC/CLI and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FibRuntimeState {
    Installed,
    Rejected,
    Failed,
    Unresolved,
}

impl FibRuntimeState {
    /// The numeric enum value in `proto::FibRouteState`.
    #[must_use]
    pub const fn as_proto_i32(self) -> i32 {
        match self {
            Self::Installed => proto::FibRouteState::Installed as i32,
            Self::Rejected => proto::FibRouteState::Rejected as i32,
            Self::Failed => proto::FibRouteState::Failed as i32,
            Self::Unresolved => proto::FibRouteState::Unresolved as i32,
        }
    }

    /// Decode a `proto::FibRouteState` numeric value.
    #[must_use]
    pub fn from_proto_i32(state: i32) -> Option<Self> {
        match proto::FibRouteState::try_from(state) {
            Ok(proto::FibRouteState::Installed) => Some(Self::Installed),
            Ok(proto::FibRouteState::Rejected) => Some(Self::Rejected),
            Ok(proto::FibRouteState::Failed) => Some(Self::Failed),
            Ok(proto::FibRouteState::Unresolved) => Some(Self::Unresolved),
            Ok(proto::FibRouteState::Unspecified) | Err(_) => None,
        }
    }
}

/// Sampling metadata for high-cardinality FIB status reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibRuntimeSampling {
    pub sampled_rows: u64,
    pub suppressed_rows: u64,
    pub total_rows: u64,
    pub max_routes: u32,
    pub sample_limit: u32,
}

/// Canonical next-hop set for a status row.
///
/// Single-path rows keep the address inline; only multipath rows allocate a
/// shared slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FibNextHops {
    None,
    Single(IpAddr),
    Multi(Arc<[IpAddr]>),
}

impl FibNextHops {
    /// The rendered next-hop list.
    #[must_use]
    pub fn as_slice(&self) -> &[IpAddr] {
        match self {
            Self::None => &[],
            Self::Single(next_hop) => std::slice::from_ref(next_hop),
            Self::Multi(next_hops) => next_hops,
        }
    }
}

impl Deref for FibNextHops {
    type Target = [IpAddr];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[IpAddr]> for FibNextHops {
    fn as_ref(&self) -> &[IpAddr] {
        self.as_slice()
    }
}

impl From<Vec<IpAddr>> for FibNextHops {
    fn from(next_hops: Vec<IpAddr>) -> Self {
        let mut iter = next_hops.into_iter();
        match (iter.next(), iter.next()) {
            (None, _) => Self::None,
            (Some(only), None) => Self::Single(only),
            (Some(first), Some(second)) => {
                let mut hops = Vec::with_capacity(2 + iter.len());
                hops.push(first);
                hops.push(second);
                hops.extend(iter);
                Self::Multi(Arc::from(hops))
            }
        }
    }
}

/// Shared non-prefix fields of a FIB status row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibStatusValue {
    /// Table label.
    pub table_name: FibStatusText,
    /// Table identifier within the FIB configuration.
    pub table_id: u32,
    /// Route metric of the table.
    pub metric: u32,
    /// Kernel route protocol number (`rt_protos`) stamped on this table's rows.
    pub protocol: u8,
    /// Single representative next-hop, kept for back-compat — the selected best
    /// route's next-hop, a member of `next_hops` for installed rows (not
    /// necessarily `next_hops[0]`, which is canonically sorted). `None` for
    /// drops with no next-hop.
    pub next_hop: Option<IpAddr>,
    /// All equal-cost next-hops for this row (unicast multipath / ECMP),
    /// canonically sorted. One entry == single-path; empty for drops with no
    /// next-hop.
    pub next_hops: FibNextHops,
    /// Source peer address.
    pub peer: Option<IpAddr>,
    /// Interned interface of a scoped (IPv6 link-local) `peer`, recorded with
    /// its route.
    pub peer_scope: AspaContextId,
    /// High-level install state.
    pub state: FibRuntimeState,
    /// Reason for the state.
    pub reason: FibStatusText,
    /// Sampling metadata for high-cardinality drops.
    pub sampling: Option<Box<FibRuntimeSampling>>,
    /// What kept the route out, for the reasons that name something.
    pub detail: Option<Box<str>>,
}

/// Operator-visible state for one projected FIB row.
///
/// The prefix stays inline; every other field lives in a shared
/// [`FibStatusValue`] behind an `Arc`, so a full table keeps one small slot
/// per installed row and adjacent equal values share one allocation.
#[derive(Debug, Clone)]
pub struct FibRuntimeStatus {
    /// Route prefix.
    pub prefix: Prefix,
    value: Arc<FibStatusValue>,
}

impl PartialEq for FibRuntimeStatus {
    fn eq(&self, other: &Self) -> bool {
        self.prefix == other.prefix
            && (Arc::ptr_eq(&self.value, &other.value) || self.value == other.value)
    }
}

impl Eq for FibRuntimeStatus {}

impl FibRuntimeStatus {
    /// Build a row that owns a fresh shared value allocation.
    #[must_use]
    pub fn new(prefix: Prefix, value: FibStatusValue) -> Self {
        Self {
            prefix,
            value: Arc::new(value),
        }
    }

    /// Build a row that reuses an existing shared value allocation.
    #[must_use]
    pub fn with_shared_value(prefix: Prefix, value: Arc<FibStatusValue>) -> Self {
        Self { prefix, value }
    }

    /// The shared value allocation storing this row's non-prefix fields.
    #[must_use]
    pub fn shared_value(&self) -> &Arc<FibStatusValue> {
        &self.value
    }

    /// True when both rows reuse the same value allocation.
    #[must_use]
    pub fn shares_value(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.value, &other.value)
    }

    /// Interface of the scoped source peer, if any.
    #[must_use]
    pub fn peer_interface(&self) -> Option<Arc<str>> {
        if self.value.peer_scope == AspaContextId::DEFAULT {
            None
        } else {
            self.value.peer_scope.peer_interface()
        }
    }
}

impl Deref for FibRuntimeStatus {
    type Target = FibStatusValue;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl DerefMut for FibRuntimeStatus {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.value)
    }
}

/// Immutable, cheaply cloneable sequence of FIB status rows.
///
/// Rows live in shared `Arc` pages. A publication is split into fixed
/// logical pages of `FIB_STATUS_PAGE_ROWS` rows, and each page refers to
/// one or more immutable row spans (ranges of an `Arc` page). Reconciliation
/// reuses spans from the previous publication even when rows are inserted or
/// removed near the front: page boundaries do not move row data.
#[derive(Debug, Clone)]
pub struct FibStatusRows {
    pages: Arc<[FibStatusPage]>,
    spans: Arc<[FibStatusSpan]>,
    len: usize,
}

const FIB_STATUS_PAGE_ROWS: usize = 256;
const FIB_STATUS_MAX_SPANS_PER_PAGE: usize = 8;
const FIB_STATUS_LOOKAHEAD: usize = 16;

#[derive(Debug, Clone)]
struct FibStatusSpan {
    rows: Arc<[FibRuntimeStatus]>,
    start: usize,
    len: usize,
}

#[derive(Debug, Clone, Copy)]
struct FibStatusPage {
    span_start: usize,
    span_len: usize,
    len: usize,
}

#[cfg(test)]
thread_local! {
    static FIB_STATUS_RETAINED_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_retained_rows() {
    FIB_STATUS_RETAINED_ROWS.with(|count| count.set(0));
}

#[cfg(test)]
fn retained_rows() -> usize {
    FIB_STATUS_RETAINED_ROWS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn note_retained_rows(rows: usize) {
    FIB_STATUS_RETAINED_ROWS.with(|count| count.set(count.get() + rows));
}

impl Default for FibStatusRows {
    fn default() -> Self {
        Self::from(Vec::new())
    }
}

impl FibStatusRows {
    /// One iterator over the rows in order.
    pub fn iter(&self) -> impl Iterator<Item = &FibRuntimeStatus> + '_ {
        FibStatusRowsIter {
            rows: self,
            span_index: 0,
            offset: 0,
            remaining: self.len,
        }
    }

    /// The first row, if any.
    #[must_use]
    pub fn first(&self) -> Option<&FibRuntimeStatus> {
        self.get(0)
    }

    /// Number of rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True when there are no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Row at `index` in publication order.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&FibRuntimeStatus> {
        if index >= self.len {
            return None;
        }
        let (span, offset) = self.locate(index)?;
        let span = &self.spans[span];
        Some(&span.rows[span.start + offset])
    }

    fn locate(&self, index: usize) -> Option<(usize, usize)> {
        let page_index = index / FIB_STATUS_PAGE_ROWS;
        let page = self.pages.get(page_index)?;
        let mut offset = index % FIB_STATUS_PAGE_ROWS;
        debug_assert!(offset < page.len);
        for span_index in page.span_start..page.span_start + page.span_len {
            let span = &self.spans[span_index];
            if offset < span.len {
                return Some((span_index, offset));
            }
            offset -= span.len;
        }
        None
    }

    /// Build a publication from the previous one and a new ordered row
    /// stream. Rows equal to untouched previous rows are reused through page
    /// slices; a small change copies only the changed rows (and at most a
    /// bounded number of rows to keep each page's span list short).
    #[must_use]
    pub fn reconcile(previous: &Self, rows: impl IntoIterator<Item = FibRuntimeStatus>) -> Self {
        let mut builder = FibStatusRowsBuilder::new();
        let mut prev_idx = 0usize;
        let mut next_expected = 0usize;
        let mut exact = true;
        let mut run: Option<(usize, usize)> = None;
        for row in rows {
            let rank = status_rank(&row);
            while prev_idx < previous.len
                && previous
                    .get(prev_idx)
                    .is_some_and(|prev| status_rank(prev) < rank)
            {
                prev_idx += 1;
            }
            let mut matched = None;
            if prev_idx < previous.len && previous.get(prev_idx).is_some_and(|prev| prev == &row) {
                matched = Some(prev_idx);
                prev_idx += 1;
            } else if matches!(
                row.state,
                FibRuntimeState::Installed | FibRuntimeState::Unresolved
            ) {
                while let Some(prev) = previous.get(prev_idx) {
                    if status_rank(prev) != rank {
                        break;
                    }
                    if prev == &row {
                        matched = Some(prev_idx);
                        prev_idx += 1;
                        break;
                    }
                    match status_key(&row).cmp(&status_key(prev)) {
                        Ordering::Less => break,
                        Ordering::Equal => {
                            prev_idx += 1;
                            break;
                        }
                        Ordering::Greater => prev_idx += 1,
                    }
                }
            } else {
                let mut offset = 1usize;
                while offset <= FIB_STATUS_LOOKAHEAD {
                    let Some(candidate) = previous.get(prev_idx.saturating_add(offset)) else {
                        break;
                    };
                    if status_rank(candidate) != rank {
                        break;
                    }
                    if candidate == &row {
                        matched = Some(prev_idx + offset);
                        prev_idx += offset + 1;
                        break;
                    }
                    offset += 1;
                }
            }
            if let Some(index) = matched {
                if index == next_expected {
                    next_expected += 1;
                } else {
                    exact = false;
                }
                match run {
                    Some((start, len)) if start + len == index => {
                        run = Some((start, len + 1));
                    }
                    Some((start, len)) => {
                        builder.add_reuse_range(previous, start, len);
                        run = Some((index, 1));
                    }
                    None => run = Some((index, 1)),
                }
            } else {
                exact = false;
                if let Some((start, len)) = run.take() {
                    builder.add_reuse_range(previous, start, len);
                }
                builder.push_new(row);
            }
        }
        if exact && next_expected == previous.len {
            return previous.clone();
        }
        if let Some((start, len)) = run.take() {
            builder.add_reuse_range(previous, start, len);
        }
        builder.finish()
    }

    /// The same rows after other leading rejections.
    #[must_use]
    pub fn with_rejections(&self, rejections: Vec<FibRuntimeStatus>) -> Self {
        let old = self
            .iter()
            .take_while(|row| row.state == FibRuntimeState::Rejected)
            .count();
        let mut builder = FibStatusRowsBuilder::new();
        for row in rejections {
            builder.push_new(row);
        }
        builder.add_reuse_range(self, old, self.len - old);
        builder.finish()
    }

    /// Patch installed-only rows from a clean full publication.
    ///
    /// `changes` maps route identity `(table_id, metric, prefix address,
    /// prefix length)` to its new installed row (`Some`) or its removal
    /// (`None`). Leading rejections are kept unchanged. The remaining
    /// rows must be installed and sorted in `FibRouteKey` order. Untargeted rows keep their existing spans and row
    /// allocations. Returns `None` when the patch cannot be applied
    /// safely, so the caller can fall back to a full pass.
    #[must_use]
    pub fn patch_installed(
        &self,
        changes: &BTreeMap<(u32, u32, IpAddr, u8), Option<FibRuntimeStatus>>,
    ) -> Option<Self> {
        if changes.is_empty() {
            return Some(self.clone());
        }
        let mut builder = FibStatusRowsBuilder::new();
        let mut cursor = 0;
        for row in self
            .iter()
            .take_while(|row| row.state == FibRuntimeState::Rejected)
        {
            // A row that leaves the table can be rejected in the same step.
            if matches!(changes.get(&status_key(row)), Some(Some(_))) {
                return None;
            }
            cursor += 1;
        }
        builder.add_reuse_range(self, 0, cursor);
        for (key, change) in changes {
            let (index, found) = self.find_key(*key, cursor);
            if index > cursor {
                builder.add_reuse_range(self, cursor, index - cursor);
            }
            if found && self.get(index)?.state != FibRuntimeState::Installed {
                return None;
            }
            match change {
                Some(row) if row.state == FibRuntimeState::Installed && status_key(row) == *key => {
                    builder.push_new(row.clone());
                }
                None if found => {}
                _ => return None,
            }
            cursor = index + usize::from(found);
        }
        if cursor < self.len {
            builder.add_reuse_range(self, cursor, self.len - cursor);
        }
        Some(builder.finish())
    }

    /// Patch a clean publication with two sorted runs after the rejections:
    /// installed rows, then unresolved next hops. A change can move a key
    /// between runs without rebuilding either one.
    #[must_use]
    pub fn patch_forwarding(
        &self,
        changes: &BTreeMap<(u32, u32, IpAddr, u8), Option<FibRuntimeStatus>>,
    ) -> Option<Self> {
        let mut builder = FibStatusRowsBuilder::new();
        let mut cursor = 0;
        for row in self
            .iter()
            .take_while(|r| r.state == FibRuntimeState::Rejected)
        {
            // A row that leaves another run can be rejected in the same step.
            if matches!(changes.get(&status_key(row)), Some(Some(_))) {
                return None;
            }
            cursor += 1;
        }
        builder.add_reuse_range(self, 0, cursor);
        for state in [FibRuntimeState::Installed, FibRuntimeState::Unresolved] {
            let mut end = self.len;
            let mut start = cursor;
            while start < end {
                let mid = start + (end - start) / 2;
                if self.get(mid)?.state == state {
                    start = mid + 1;
                } else {
                    end = mid;
                }
            }
            for (key, change) in changes {
                let (index, found) = self.find_in_range(*key, cursor, end);
                if index > cursor {
                    builder.add_reuse_range(self, cursor, index - cursor);
                }
                if let Some(row) = change {
                    if status_key(row) != *key
                        || !matches!(
                            row.state,
                            FibRuntimeState::Installed | FibRuntimeState::Unresolved
                        )
                    {
                        return None;
                    }
                    if row.state == state {
                        builder.push_new(row.clone());
                    }
                }
                cursor = index + usize::from(found);
            }
            if cursor < end {
                builder.add_reuse_range(self, cursor, end - cursor);
            }
            cursor = end;
        }
        (cursor == self.len).then(|| builder.finish())
    }

    fn find_key(&self, key: (u32, u32, IpAddr, u8), lower: usize) -> (usize, bool) {
        self.find_in_range(key, lower, self.len)
    }

    fn find_in_range(
        &self,
        key: (u32, u32, IpAddr, u8),
        lower: usize,
        upper: usize,
    ) -> (usize, bool) {
        let mut lo = lower;
        let mut hi = upper;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let row = self.get(mid).expect("midpoint lies in publication");
            match status_key(row).cmp(&key) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return (mid, true),
            }
        }
        (lo, false)
    }
}

impl PartialEq for FibStatusRows {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len
            && (Arc::ptr_eq(&self.pages, &other.pages) && Arc::ptr_eq(&self.spans, &other.spans)
                || self.iter().zip(other.iter()).all(|(a, b)| a == b))
    }
}

impl Eq for FibStatusRows {}

impl From<Vec<FibRuntimeStatus>> for FibStatusRows {
    fn from(rows: Vec<FibRuntimeStatus>) -> Self {
        let mut builder = FibStatusRowsBuilder::new();
        for row in rows {
            builder.push_new(row);
        }
        builder.finish()
    }
}

impl Index<usize> for FibStatusRows {
    type Output = FibRuntimeStatus;

    fn index(&self, index: usize) -> &Self::Output {
        self.get(index).unwrap_or_else(|| {
            panic!(
                "FIB status row index {index} out of range for {} rows",
                self.len
            )
        })
    }
}

struct FibStatusRowsIter<'a> {
    rows: &'a FibStatusRows,
    span_index: usize,
    offset: usize,
    remaining: usize,
}

impl<'a> Iterator for FibStatusRowsIter<'a> {
    type Item = &'a FibRuntimeStatus;

    fn next(&mut self) -> Option<Self::Item> {
        while self.span_index < self.rows.spans.len() {
            let span = &self.rows.spans[self.span_index];
            if self.offset < span.len {
                let row = &span.rows[span.start + self.offset];
                self.offset += 1;
                self.remaining -= 1;
                return Some(row);
            }
            self.span_index += 1;
            self.offset = 0;
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for FibStatusRowsIter<'_> {}

// Key ordering mirrors `FibRouteKey` in `src/fib.rs`: table id, metric,
// address (all IPv4 before IPv6, octet order), then prefix length.
fn status_key(row: &FibRuntimeStatus) -> (u32, u32, IpAddr, u8) {
    let addr = match row.prefix {
        Prefix::V4(prefix) => IpAddr::V4(prefix.addr),
        Prefix::V6(prefix) => IpAddr::V6(prefix.addr),
    };
    (row.table_id, row.metric, addr, row.prefix.prefix_len())
}

fn status_rank(row: &FibRuntimeStatus) -> u8 {
    match row.state {
        FibRuntimeState::Rejected => 0,
        FibRuntimeState::Installed => 1,
        FibRuntimeState::Unresolved => 2,
        FibRuntimeState::Failed => 3,
    }
}

struct FibStatusRowsBuilder {
    spans: Vec<FibStatusSpan>,
    pages: Vec<FibStatusPage>,
    pending: Vec<FibRuntimeStatus>,
    total_rows: usize,
    page_span_start: usize,
    page_rows: usize,
}

impl FibStatusRowsBuilder {
    fn new() -> Self {
        Self {
            spans: Vec::new(),
            pages: Vec::new(),
            pending: Vec::new(),
            total_rows: 0,
            page_span_start: 0,
            page_rows: 0,
        }
    }

    fn push_new(&mut self, row: FibRuntimeStatus) {
        self.pending.push(row);
        self.total_rows += 1;
        if self.page_rows + self.pending.len() == FIB_STATUS_PAGE_ROWS {
            self.finish_page();
        }
    }

    fn flush_pending(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let rows = std::mem::take(&mut self.pending);
        let len = rows.len();
        #[cfg(test)]
        note_retained_rows(len);
        self.append_span(Arc::from(rows), 0, len);
    }

    fn append_span(&mut self, rows: Arc<[FibRuntimeStatus]>, start: usize, len: usize) {
        if len == 0 {
            return;
        }
        self.page_rows += len;
        let can_merge = self.spans.len() > self.page_span_start
            && self.spans.last().is_some_and(|last| {
                Arc::ptr_eq(&last.rows, &rows) && last.start + last.len == start
            });
        if can_merge {
            self.spans.last_mut().expect("checked above").len += len;
        } else {
            self.spans.push(FibStatusSpan { rows, start, len });
        }
        if self.spans.len() - self.page_span_start > FIB_STATUS_MAX_SPANS_PER_PAGE {
            self.compact_current_page();
        }
    }

    fn compact_current_page(&mut self) {
        let start = self.page_span_start;
        if self.spans.len() <= start + 1 {
            return;
        }
        let mut rows = Vec::with_capacity(self.page_rows);
        for span in &self.spans[start..] {
            rows.extend(span.rows[span.start..span.start + span.len].iter().cloned());
        }
        let len = rows.len();
        #[cfg(test)]
        note_retained_rows(len);
        self.spans.truncate(start);
        self.spans.push(FibStatusSpan {
            rows: Arc::from(rows),
            start: 0,
            len,
        });
    }

    fn finish_page(&mut self) {
        self.flush_pending();
        if self.page_rows == 0 {
            return;
        }
        let span_len = self.spans.len() - self.page_span_start;
        self.pages.push(FibStatusPage {
            span_start: self.page_span_start,
            span_len,
            len: self.page_rows,
        });
        self.page_span_start = self.spans.len();
        self.page_rows = 0;
    }

    fn add_reuse_range(&mut self, previous: &FibStatusRows, mut start: usize, len: usize) {
        if len == 0 {
            return;
        }
        self.flush_pending();
        self.total_rows += len;
        let mut remaining = len;
        while remaining > 0 {
            if self.page_rows == FIB_STATUS_PAGE_ROWS {
                self.finish_page();
            }
            let (span_index, offset) = previous
                .locate(start)
                .expect("matched range lies in previous publication");
            let span = &previous.spans[span_index];
            let take = remaining
                .min(span.len - offset)
                .min(FIB_STATUS_PAGE_ROWS - self.page_rows);
            self.append_span(Arc::clone(&span.rows), span.start + offset, take);
            start += take;
            remaining -= take;
            if self.page_rows == FIB_STATUS_PAGE_ROWS {
                self.finish_page();
            }
        }
    }

    fn finish(mut self) -> FibStatusRows {
        self.finish_page();
        FibStatusRows {
            pages: Arc::from(self.pages),
            spans: Arc::from(self.spans),
            len: self.total_rows,
        }
    }
}

/// Project one compact FIB status row into the public API row.
#[must_use]
pub fn fib_status_to_proto(status: &FibRuntimeStatus) -> proto::FibRouteStatus {
    #[cfg(test)]
    FIB_STATUS_PROJECTIONS.with(|count| count.set(count.get() + 1));
    let sampling = status.sampling.as_deref();
    proto::FibRouteStatus {
        table_name: status.table_name.as_str().to_owned(),
        table_id: status.table_id,
        metric: status.metric,
        protocol: u32::from(status.protocol),
        prefix: status.prefix.addr_string(),
        prefix_length: u32::from(status.prefix.prefix_len()),
        next_hop: status
            .next_hop
            .map_or_else(String::new, |ip| ip.to_string()),
        next_hops: status.next_hops.iter().map(ToString::to_string).collect(),
        peer_address: status.peer.map_or_else(String::new, |ip| ip.to_string()),
        peer_interface: status
            .peer_interface()
            .as_deref()
            .unwrap_or_default()
            .to_owned(),
        state: status.state.as_proto_i32(),
        reason: status.reason.as_str().to_owned(),
        detail: status.detail.as_deref().unwrap_or_default().to_owned(),
        sampling_sampled_rows: sampling.map_or(0, |s| s.sampled_rows),
        sampling_suppressed_rows: sampling.map_or(0, |s| s.suppressed_rows),
        sampling_total_rows: sampling.map_or(0, |s| s.total_rows),
        sampling_max_routes: sampling.map_or(0, |s| s.max_routes),
        sampling_sample_limit: sampling.map_or(0, |s| s.sample_limit),
        sampling_complete: sampling.is_some_and(|s| s.suppressed_rows == 0),
    }
}

#[cfg(test)]
thread_local! {
    static FIB_STATUS_PROJECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Reset the per-thread proto projection count (tests).
#[cfg(test)]
pub(crate) fn reset_projection_count() {
    FIB_STATUS_PROJECTIONS.with(|count| count.set(0));
}

/// Rows projected to proto on this thread since the last reset (tests).
#[cfg(test)]
pub(crate) fn projection_count() -> usize {
    FIB_STATUS_PROJECTIONS.with(std::cell::Cell::get)
}

const IP_TEXT_CAPACITY: usize = 46;

struct IpText {
    bytes: [u8; IP_TEXT_CAPACITY],
    len: usize,
}

impl IpText {
    fn new(ip: IpAddr) -> Self {
        use std::io::Write as _;
        let mut bytes = [0; IP_TEXT_CAPACITY];
        let mut rest = &mut bytes[..];
        write!(rest, "{ip}").expect("an IP address fits in 46 bytes");
        let len = IP_TEXT_CAPACITY - rest.len();
        Self { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// First 16 bytes of the rendered address, zero-padded; all zero for none.
/// Different keys order as the complete texts do. Equal keys decide nothing
/// for IPv6, whose text can be longer.
pub(crate) fn ip_display_key(ip: Option<IpAddr>) -> [u8; 16] {
    let mut key = [0; 16];
    if let Some(ip) = ip {
        key.copy_from_slice(&IpText::new(ip).bytes[..16]);
    }
    key
}

fn cmp_ip_display(a: IpAddr, b: IpAddr) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    IpText::new(a).as_bytes().cmp(IpText::new(b).as_bytes())
}

fn cmp_optional_ip_display(a: Option<IpAddr>, b: Option<IpAddr>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => cmp_ip_display(a, b),
    }
}

fn cmp_optional_ip_display_to_str(a: Option<IpAddr>, other: &str) -> Ordering {
    match a {
        None => "".cmp(other),
        Some(a) => IpText::new(a).as_bytes().cmp(other.as_bytes()),
    }
}

/// Compare two prefixes as their rendered address strings.
pub(crate) fn cmp_prefix_display(a: Prefix, b: Prefix) -> Ordering {
    cmp_ip_display(prefix_addr(a), prefix_addr(b))
}

/// Compare a prefix's rendered address string to a filter value.
pub(crate) fn cmp_prefix_display_to_str(a: Prefix, other: &str) -> Ordering {
    IpText::new(prefix_addr(a)).as_bytes().cmp(other.as_bytes())
}

pub(crate) fn prefix_addr(prefix: Prefix) -> IpAddr {
    match prefix {
        Prefix::V4(prefix) => IpAddr::V4(prefix.addr),
        Prefix::V6(prefix) => IpAddr::V6(prefix.addr),
    }
}

/// Compare two rows by their rendered next-hop strings.
pub(crate) fn cmp_next_hop_display(a: &FibRuntimeStatus, b: &FibRuntimeStatus) -> Ordering {
    cmp_optional_ip_display(a.next_hop, b.next_hop)
}

/// Compare two rows by their rendered peer address strings.
pub(crate) fn cmp_peer_display(a: &FibRuntimeStatus, b: &FibRuntimeStatus) -> Ordering {
    cmp_optional_ip_display(a.peer, b.peer)
}

/// Compare a row's rendered peer address string to a filter value.
pub(crate) fn cmp_peer_display_to_str(a: &FibRuntimeStatus, other: &str) -> Ordering {
    cmp_optional_ip_display_to_str(a.peer, other)
}

/// Compare two rows by their rendered peer-interface strings.
pub(crate) fn cmp_peer_interface_display(a: &FibRuntimeStatus, b: &FibRuntimeStatus) -> Ordering {
    if a.peer_scope == b.peer_scope {
        return Ordering::Equal;
    }
    a.peer_interface()
        .as_deref()
        .unwrap_or_default()
        .cmp(b.peer_interface().as_deref().unwrap_or_default())
}

/// Compare a row's rendered peer-interface string to a filter value.
pub(crate) fn cmp_peer_interface_display_to_str(a: &FibRuntimeStatus, other: &str) -> Ordering {
    if a.peer_scope == AspaContextId::DEFAULT {
        return "".cmp(other);
    }
    let interface = a.peer_scope.peer_interface();
    interface.as_deref().unwrap_or_default().cmp(other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_status(table_name: FibStatusText, reason: FibStatusText) -> FibRuntimeStatus {
        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            "192.0.2.0".parse().unwrap(),
            24,
        ));
        FibRuntimeStatus::new(
            prefix,
            FibStatusValue {
                table_name,
                table_id: 1000,
                metric: 200,
                protocol: 186,
                next_hop: Some("192.0.2.1".parse().unwrap()),
                next_hops: FibNextHops::Single("192.0.2.1".parse().unwrap()),
                peer: Some("198.51.100.1".parse().unwrap()),
                peer_scope: AspaContextId::DEFAULT,
                state: FibRuntimeState::Installed,
                reason,
                sampling: None,
                detail: None,
            },
        )
    }

    #[test]
    fn installed_rows_stay_compact_and_share_labels() {
        assert!(
            std::mem::size_of::<FibRuntimeStatus>() <= 40,
            "status row grew past its 40-byte budget: {} bytes",
            std::mem::size_of::<FibRuntimeStatus>()
        );
        let table = FibStatusText::new("edge");
        let reason = FibStatusText::new("owned");
        let first = sample_status(table.clone(), reason.clone());
        let second = sample_status(table, reason);
        assert!(first.table_name.same_allocation(&second.table_name));
        assert!(first.reason.same_allocation(&second.reason));
        let expected: [IpAddr; 1] = ["192.0.2.1".parse().unwrap()];
        assert_eq!(first.next_hops.as_slice(), expected.as_slice());
        let proto = fib_status_to_proto(&first);
        assert_eq!(proto.table_name, "edge");
        assert_eq!(proto.next_hops, vec!["192.0.2.1".to_string()]);
        assert_eq!(proto.protocol, 186);

        // A custom table protocol is projected as stored (no default folding).
        let mut custom = first.clone();
        custom.protocol = 201;
        assert_eq!(fib_status_to_proto(&custom).protocol, 201);
    }

    #[test]
    fn display_helpers_match_std_ip_formatting() {
        let samples: &[IpAddr] = &[
            "0.0.0.0".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "255.255.255.255".parse().unwrap(),
            "::".parse().unwrap(),
            "::1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "2001:db8:0:1:2:3:4:5".parse().unwrap(),
            "::ffff:192.0.2.1".parse().unwrap(),
        ];
        for ip in samples {
            let rendered = IpText::new(*ip);
            let expected = ip.to_string();
            assert_eq!(
                rendered.as_bytes(),
                expected.as_bytes(),
                "display form for {ip}"
            );
        }
    }

    #[test]
    fn display_keys_order_random_addresses_as_their_text() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut addresses = vec![None];
        for _ in 0..200 {
            let (high, low) = (next(), next());
            let wide = u128::from(high) << 64 | u128::from(low);
            addresses.extend([
                Some(IpAddr::V4(std::net::Ipv4Addr::from_bits(
                    u32::try_from(high >> 32).unwrap(),
                ))),
                // Small octets, so that one text is often a prefix of another.
                Some(IpAddr::V4(std::net::Ipv4Addr::from_bits(
                    u32::try_from(low >> 32).unwrap() & 0x0303_0f7f,
                ))),
                Some(IpAddr::V6(std::net::Ipv6Addr::from_bits(wide))),
                // One /48: the first 16 bytes of the text are often equal.
                Some(IpAddr::V6(std::net::Ipv6Addr::from_bits(
                    0x2001_0db8_1234 << 80 | wide >> 48 & 0xf_ffff << 64 | wide & 0xff,
                ))),
                Some(IpAddr::V6(
                    std::net::Ipv4Addr::from_bits(u32::try_from(low >> 32).unwrap())
                        .to_ipv6_mapped(),
                )),
            ]);
        }
        let text = |ip: Option<IpAddr>| ip.map_or_else(String::new, |ip| ip.to_string());
        let mut ties = 0;
        for &a in &addresses {
            for &b in &addresses {
                let keys = ip_display_key(a).cmp(&ip_display_key(b));
                ties += usize::from(keys.is_eq() && a != b);
                assert_eq!(
                    keys.then_with(|| cmp_optional_ip_display(a, b)),
                    text(a).cmp(&text(b)),
                    "{a:?} {b:?}"
                );
            }
        }
        assert!(ties > 0, "no pair needed the complete text");
    }

    fn installed_prefix(addr: u32) -> Prefix {
        Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::from(addr),
            32,
        ))
    }

    fn installed_value(next_hop_octet: u8) -> Arc<FibStatusValue> {
        let next_hop = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, next_hop_octet));
        Arc::new(FibStatusValue {
            table_name: FibStatusText::new("edge"),
            table_id: 1000,
            metric: 200,
            protocol: 186,
            next_hop: Some(next_hop),
            next_hops: FibNextHops::Single(next_hop),
            peer: Some("198.51.100.1".parse().unwrap()),
            peer_scope: AspaContextId::DEFAULT,
            state: FibRuntimeState::Installed,
            reason: FibStatusText::new("owned"),
            sampling: None,
            detail: None,
        })
    }

    fn installed_row(addr: u32, value: &Arc<FibStatusValue>) -> FibRuntimeStatus {
        FibRuntimeStatus::with_shared_value(installed_prefix(addr), Arc::clone(value))
    }

    #[test]
    fn rows_index_and_iterate_across_pages() {
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        let value = installed_value(1);
        let rows = FibStatusRows::from(
            (0..600u32)
                .map(|index| installed_row(base + index, &value))
                .collect::<Vec<_>>(),
        );
        assert_eq!(rows.len(), 600);
        assert!(!rows.is_empty());
        assert!(FibStatusRows::default().is_empty());
        assert!(FibStatusRows::default().first().is_none());
        assert_eq!(rows.iter().count(), 600);
        assert_eq!(rows.first(), rows.get(0));
        for (index, row) in rows.iter().enumerate() {
            assert_eq!(row.prefix, rows[index].prefix);
            assert!(Arc::ptr_eq(row.shared_value(), rows[index].shared_value()));
        }
        assert_eq!(rows, rows.clone());
    }

    #[test]
    fn reconcile_reuses_previous_rows_with_front_and_middle_changes() {
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        let value = installed_value(1);
        let changed_value = installed_value(2);
        let mut retained = Vec::new();
        for count in [10_000usize, 40_000] {
            let previous = FibStatusRows::from(
                (0..count)
                    .map(|index| installed_row(base + u32::try_from(index).unwrap(), &value))
                    .collect::<Vec<_>>(),
            );
            let pinned = previous.clone();

            reset_retained_rows();
            let unchanged = FibStatusRows::reconcile(&previous, previous.iter().cloned());
            assert_eq!(unchanged, previous);
            assert!(Arc::ptr_eq(&unchanged.spans, &previous.spans));
            assert!(Arc::ptr_eq(&unchanged.pages, &previous.pages));
            assert_eq!(retained_rows(), 0, "{count} unchanged rows were copied");

            let changed_index = count / 2;
            let mut new_rows = Vec::with_capacity(count + 1);
            new_rows.push(installed_row(base - 1, &value));
            for index in 1..count {
                if index == changed_index {
                    new_rows.push(installed_row(
                        base + u32::try_from(index).unwrap(),
                        &changed_value,
                    ));
                } else {
                    new_rows.push(previous[index].clone());
                }
            }
            new_rows.push(installed_row(base + u32::try_from(count).unwrap(), &value));

            reset_retained_rows();
            let updated = FibStatusRows::reconcile(&previous, new_rows.iter().cloned());
            let copied = retained_rows();
            assert_eq!(updated.len(), count + 1);
            assert!(
                updated
                    .iter()
                    .zip(new_rows.iter())
                    .all(|(actual, expected)| actual == expected)
            );
            assert_eq!(copied, 3, "{count} mixed change copied {copied} rows");
            retained.push(copied);

            assert_eq!(pinned.len(), count);
            assert_eq!(pinned[0], previous[0]);
            assert_eq!(pinned.iter().count(), count);
            assert!(
                updated.spans.iter().any(|span| pinned
                    .spans
                    .iter()
                    .any(|old| Arc::ptr_eq(&span.rows, &old.rows))),
                "mixed publication copied every previous page"
            );
        }
        assert_eq!(retained[0], retained[1]);
    }

    #[test]
    fn repeated_front_changes_keep_page_spans_bounded() {
        let count = 10_000usize;
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        let value = installed_value(1);
        let mut previous = FibStatusRows::from(
            (0..count)
                .map(|index| installed_row(base + u32::try_from(index).unwrap(), &value))
                .collect::<Vec<_>>(),
        );
        let pinned = previous.clone();
        let pinned_first = pinned[0].clone();
        let mut next_front = base - 1;
        let mut saw_compaction = false;
        for pass in 0..48usize {
            reset_retained_rows();
            let inserted = installed_row(next_front, &value);
            let next = FibStatusRows::reconcile(
                &previous,
                std::iter::once(inserted).chain(previous.iter().cloned()),
            );
            previous = next;
            next_front -= 1;
            let copied = retained_rows();
            assert!(
                copied <= 1 + 2 * FIB_STATUS_PAGE_ROWS,
                "insert pass {pass} copied {copied} rows"
            );
            saw_compaction |= copied > 1;
            let pages = previous.len().div_ceil(FIB_STATUS_PAGE_ROWS);
            assert_eq!(previous.pages.len(), pages, "insert pass {pass}");
            for (index, page) in previous.pages.iter().enumerate() {
                assert!(page.len > 0);
                assert!(
                    page.span_len <= FIB_STATUS_MAX_SPANS_PER_PAGE,
                    "page {index} insert pass {pass} has {} spans",
                    page.span_len
                );
            }
        }
        assert!(saw_compaction, "front insertions never compacted a page");
        for pass in 0..48usize {
            reset_retained_rows();
            let next = FibStatusRows::reconcile(&previous, previous.iter().skip(1).cloned());
            previous = next;
            let copied = retained_rows();
            assert!(
                copied <= 2 * FIB_STATUS_PAGE_ROWS,
                "remove pass {pass} copied {copied} rows"
            );
            let pages = previous.len().div_ceil(FIB_STATUS_PAGE_ROWS);
            assert_eq!(previous.pages.len(), pages, "remove pass {pass}");
            for (index, page) in previous.pages.iter().enumerate() {
                assert!(page.len > 0);
                assert!(
                    page.span_len <= FIB_STATUS_MAX_SPANS_PER_PAGE,
                    "page {index} remove pass {pass} has {} spans",
                    page.span_len
                );
            }
        }
        assert_eq!(previous.len(), count);
        assert_eq!(pinned.len(), count);
        assert_eq!(pinned[0], pinned_first);
        assert_eq!(pinned.iter().count(), count);
    }

    #[test]
    fn reconcile_keeps_input_order_even_when_previous_disagrees() {
        let value = installed_value(1);
        let first = installed_row(1, &value);
        let second = installed_row(2, &value);
        let third = installed_row(3, &value);
        let previous = FibStatusRows::from(vec![first.clone(), second.clone()]);
        let next = FibStatusRows::reconcile(
            &previous,
            vec![second.clone(), third.clone(), first.clone()],
        );
        assert_eq!(next.len(), 3);
        assert_eq!(next[0], second);
        assert_eq!(next[1], third);
        assert_eq!(next[2], first);
    }

    #[test]
    fn status_key_order_matches_fib_route_key_order() {
        let value = installed_value(1);
        let prefixes = [
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                std::net::Ipv4Addr::new(10, 0, 0, 0),
                8,
            )),
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                std::net::Ipv4Addr::new(10, 0, 0, 0),
                16,
            )),
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                std::net::Ipv4Addr::new(10, 0, 0, 1),
                32,
            )),
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                std::net::Ipv4Addr::new(192, 0, 2, 0),
                24,
            )),
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                "2001:db8::".parse::<std::net::Ipv6Addr>().unwrap(),
                32,
            )),
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                "2001:db8::".parse::<std::net::Ipv6Addr>().unwrap(),
                128,
            )),
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap(),
                128,
            )),
        ];
        let mut by_prefix = prefixes;
        by_prefix.sort();
        assert_eq!(by_prefix, prefixes);
        let mut rows: Vec<_> = prefixes
            .iter()
            .map(|prefix| FibRuntimeStatus::with_shared_value(*prefix, Arc::clone(&value)))
            .collect();
        rows.sort_by_key(status_key);
        let ordered: Vec<Prefix> = rows.iter().map(|row| row.prefix).collect();
        assert_eq!(ordered, prefixes);
    }

    #[test]
    fn patch_installed_updates_front_middle_and_end_rows() {
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        let count = 600usize;
        let value = installed_value(1);
        let changed_value = installed_value(2);
        let prefixes: Vec<Prefix> = (0..count)
            .map(|index| installed_prefix(base + u32::try_from(index * 2).unwrap()))
            .collect();
        let previous = FibStatusRows::from(
            prefixes
                .iter()
                .map(|prefix| FibRuntimeStatus::with_shared_value(*prefix, Arc::clone(&value)))
                .collect::<Vec<_>>(),
        );
        let pinned = previous.clone();
        let pinned_rows: Vec<FibRuntimeStatus> = previous.iter().cloned().collect();
        for position in [0usize, count / 2, count - 1] {
            let key = status_key(&previous[position]);
            let replacement =
                FibRuntimeStatus::with_shared_value(prefixes[position], Arc::clone(&changed_value));
            let mut changes = BTreeMap::new();
            changes.insert(key, Some(replacement.clone()));
            let replaced = previous.patch_installed(&changes).expect("replace applies");
            assert_eq!(replaced.len(), count);
            assert_eq!(replaced[position], replacement);
            assert!(replaced.iter().enumerate().all(|(index, row)| {
                if index == position {
                    row == &replacement
                } else {
                    row == &pinned_rows[index]
                }
            }));
            assert!(replaced.spans.iter().any(|span| {
                previous
                    .spans
                    .iter()
                    .any(|old| Arc::ptr_eq(&span.rows, &old.rows))
            }));

            let mut remove = BTreeMap::new();
            remove.insert(key, None);
            let removed = previous.patch_installed(&remove).expect("removal applies");
            assert_eq!(removed.len(), count - 1);
            assert!(removed.iter().enumerate().all(|(index, row)| {
                let old_index = if index < position { index } else { index + 1 };
                row == &pinned_rows[old_index]
            }));

            let insert_addr = if position == 0 {
                base - 1
            } else {
                base + u32::try_from(position * 2 - 1).unwrap()
            };
            let inserted = installed_row(insert_addr, &value);
            let mut insert = BTreeMap::new();
            insert.insert(status_key(&inserted), Some(inserted.clone()));
            let added = previous
                .patch_installed(&insert)
                .expect("insertion applies");
            assert_eq!(added.len(), count + 1);
            assert_eq!(added[position], inserted);
            assert!(added.iter().enumerate().all(|(index, row)| {
                let expected = match index.cmp(&position) {
                    Ordering::Equal => &inserted,
                    Ordering::Less => &pinned_rows[index],
                    Ordering::Greater => &pinned_rows[index - 1],
                };
                row == expected
            }));
        }
        assert_eq!(pinned.len(), count);
        assert_eq!(pinned.iter().count(), count);
        assert!(
            pinned
                .iter()
                .zip(pinned_rows.iter())
                .all(|(row, expected)| row == expected)
        );
    }

    #[test]
    fn patch_installed_merges_changes_in_key_order() {
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        let value = installed_value(1);
        let changed_value = installed_value(2);
        let prefixes = [base, base + 4, base + 8].map(installed_prefix);
        let previous = FibStatusRows::from(
            prefixes
                .iter()
                .map(|prefix| FibRuntimeStatus::with_shared_value(*prefix, Arc::clone(&value)))
                .collect::<Vec<_>>(),
        );
        let first_new = installed_row(base + 1, &value);
        let second_new = installed_row(base + 2, &value);
        let replacement = FibRuntimeStatus::with_shared_value(
            installed_prefix(base + 4),
            Arc::clone(&changed_value),
        );
        let mut changes = BTreeMap::new();
        changes.insert(status_key(&first_new), Some(first_new.clone()));
        changes.insert(status_key(&second_new), Some(second_new.clone()));
        changes.insert(status_key(&replacement), Some(replacement.clone()));
        changes.insert(status_key(&previous[2]), None);
        let patched = previous
            .patch_installed(&changes)
            .expect("combined patch applies");
        let expected = [previous[0].clone(), first_new, second_new, replacement];
        assert_eq!(patched.len(), expected.len());
        assert!(
            patched
                .iter()
                .zip(expected.iter())
                .all(|(actual, expected)| actual == expected)
        );
        assert_eq!(previous.len(), 3);
        assert_eq!(previous[1], installed_row(base + 4, &value));
        assert_eq!(previous[2], installed_row(base + 8, &value));
    }

    #[test]
    fn patch_installed_rejects_changes_it_cannot_apply_safely() {
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        let value = installed_value(1);
        let previous = FibStatusRows::from(vec![
            installed_row(base, &value),
            installed_row(base + 1, &value),
        ]);
        let mut changes = BTreeMap::new();
        changes.insert(status_key(&installed_row(base + 2, &value)), None);
        assert!(previous.patch_installed(&changes).is_none());

        changes.clear();
        changes.insert(
            status_key(&installed_row(base, &value)),
            Some(installed_row(base + 1, &value)),
        );
        assert!(previous.patch_installed(&changes).is_none());

        let mut rejected_value = (*value).clone();
        rejected_value.state = FibRuntimeState::Rejected;
        let rejected = FibRuntimeStatus::new(installed_prefix(base), rejected_value);
        changes.clear();
        changes.insert(status_key(&rejected), Some(rejected));
        assert!(previous.patch_installed(&changes).is_none());

        let mut non_installed_value = (*value).clone();
        non_installed_value.state = FibRuntimeState::Rejected;
        let non_installed = FibStatusRows::from(vec![FibRuntimeStatus::new(
            installed_prefix(base),
            non_installed_value,
        )]);
        changes.clear();
        changes.insert(status_key(&installed_row(base, &value)), None);
        assert!(non_installed.patch_installed(&changes).is_none());
    }

    #[test]
    fn a_route_can_move_between_rejected_and_installed_in_one_step() {
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        let value = installed_value(1);
        let mut denied = (*value).clone();
        denied.state = FibRuntimeState::Rejected;
        let denied = Arc::new(denied);
        let rejected = |index| installed_row(base + index, &denied);
        let installed = |index| installed_row(base + index, &value);
        let before = FibStatusRows::from(vec![rejected(2), installed(0), installed(4)]);

        // 2 is permitted now and 4 is rejected.
        let changes = BTreeMap::from([
            (status_key(&installed(2)), Some(installed(2))),
            (status_key(&installed(4)), None),
        ]);
        let after = before
            .with_rejections(vec![rejected(4)])
            .patch_installed(&changes)
            .unwrap();
        assert_eq!(
            after,
            FibStatusRows::from(vec![rejected(4), installed(0), installed(2)])
        );
        let none = before.with_rejections(vec![]);
        assert_eq!(none, FibStatusRows::from(vec![installed(0), installed(4)]));

        // The same beside unresolved next hops: 4 had none, and is rejected.
        let mut unresolved = (*value).clone();
        unresolved.state = FibRuntimeState::Unresolved;
        let unresolved = installed_row(base + 4, &Arc::new(unresolved));
        let after = FibStatusRows::from(vec![installed(0), unresolved])
            .with_rejections(vec![rejected(4)])
            .patch_forwarding(&BTreeMap::from([(status_key(&installed(4)), None)]))
            .unwrap();
        assert_eq!(after, FibStatusRows::from(vec![rejected(4), installed(0)]));
    }

    #[test]
    fn patch_installed_work_stays_bounded_on_large_publications() {
        let base = u32::from(std::net::Ipv4Addr::new(10, 0, 0, 0));
        let value = installed_value(1);
        let changed_value = installed_value(2);
        let mut copied_counts = Vec::new();
        for count in [10_000usize, 40_000] {
            let previous = FibStatusRows::from(
                (0..count)
                    .map(|index| installed_row(base + u32::try_from(index * 2).unwrap(), &value))
                    .collect::<Vec<_>>(),
            );
            let pinned = previous.clone();
            let mid = count / 2;
            let front = installed_row(base - 1, &value);
            let replacement = installed_row(base + u32::try_from(mid * 2).unwrap(), &changed_value);
            let end_key = (
                1000u32,
                200u32,
                IpAddr::V4(std::net::Ipv4Addr::from(
                    base + u32::try_from((count - 1) * 2).unwrap(),
                )),
                32u8,
            );
            let mut changes = BTreeMap::new();
            changes.insert(status_key(&front), Some(front.clone()));
            changes.insert(status_key(&replacement), Some(replacement.clone()));
            changes.insert(end_key, None);
            reset_retained_rows();
            let patched = previous
                .patch_installed(&changes)
                .expect("large patch applies");
            let copied = retained_rows();
            assert_eq!(patched.len(), count);
            assert_eq!(patched[0], front);
            assert_eq!(patched[mid + 1], replacement);
            assert_eq!(patched.iter().count(), count);
            assert_eq!(copied, 2, "{count} rows patch copied {copied} rows");
            assert_eq!(pinned.len(), count);
            assert_eq!(pinned[0], previous[0]);
            assert_eq!(pinned[mid], previous[mid]);
            assert_eq!(pinned[count - 1], previous[count - 1]);
            copied_counts.push(copied);
        }
        assert_eq!(copied_counts[0], copied_counts[1]);
    }
}
