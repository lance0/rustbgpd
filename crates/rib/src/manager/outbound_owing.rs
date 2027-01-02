//! Owed-key sets for private families (ADR-0099 amendment, slice 1b).
//!
//! When a receiver's row credit is spent, a pass over a private family (one
//! the peer holds in its own Adj-RIB-Out) records *which keys* the peer is
//! owed instead of staging them, and the peer stays clean: no whole-peer
//! resync, no grouped-member capture. The resync tick drains owed keys once
//! credit returns, staging each from current state by diff against the
//! peer's admitted Adj-RIB-Out, so superseded versions are never built.
//!
//! - A key is a prefix or NLRI identity. BGP-LS keeps the opaque route key,
//!   including its path ID.
//! - Owing is sticky: while a family owes anything, ordinary passes only
//!   mark its keys; the drain stages them.
//! - A family whose set outgrows its byte cap θ, and every `FlowSpec`,
//!   BGP-LS or RT-Constrain family, owes the whole family instead.
//! - A unicast, labeled-unicast, VPN, EVPN, BGP-LS or `FlowSpec` family owed whole is a row
//!   cursor ([`OwedRows`]):
//!   one list per family, shared by every receiver, of the keys passes
//!   carried since the oldest debt began, in the order they last changed.
//!   The receiver holds a sequence number; a drain step sends the next keys
//!   after it as an ordinary charged envelope, with no operation latch. Its
//!   set drains ahead of the cursor, which lives until the set is empty
//!   and the list has been read to its end. During a paced unicast release,
//!   a caught-up cursor parks until the next batch or the producer seals.
//!   Under a cursor the set takes
//!   no key a pass logged, so ordinary changes stop growing it at θ; it
//!   still takes the keys no list entry after the position names for this
//!   receiver (EVPN: an RT-Constrain restage, up to the table and what the
//!   receiver holds; a fanout parked when the cursor started, one inbound
//!   chunk), and so is not bounded at θ.
//! - RT-Constrain drains as one family-scoped resync under
//!   an operation latch.
//! - A refresh answer and a replay first absorb their family's owed keys
//!   into their own operation, so none is left behind their markers. An
//!   End-of-RIB a hold release freed waits for the drain, which reads the
//!   peer's credit: a cursor family's marker follows its first coverage
//!   ([`MarkerWalk`]), any other is absorbed with its family, one per step.
//! - A key no source still offers and the peer does not hold is cancelled
//!   (the keep-set below mirrors the resync enumeration).
//!
//! # A receiver's EVPN or labeled-unicast debt as one state machine
//!
//! Written for EVPN; a labeled-unicast family (always private, so a group
//! member can owe it) follows the same table, with no parked fanout, no
//! unlogged restage and no recovery proof.
//!
//! | State | Record | Dirty | Evicted |
//! | --- | --- | --- | --- |
//! | `N` not owing | none | no | no |
//! | `K` keyed | set | no | no |
//! | `C` cursor | whole, live position | no | no |
//! | `W` waiting | whole with a dead position, a keyed set, or none | no | yes |
//! | `D` evicted, dirty | kept (member) or dropped | yes | yes |
//! | `R` ordinary resync | any | yes | no |
//!
//! `evicted` is [`RibManager::owed_row_evicted`]: the receiver's EVPN table
//! is owed to a whole-table unit of the resync tick. The owed-row cap puts
//! a group member that fell behind in `W`. A position is read only
//! through [`RibManager::live_cursor`], which has none for `W` and `D`:
//! the drain, the list trim and its cap, the settle check, an absorption
//! (refused as for capacity) and the shutdown flush all see no cursor. The
//! flush compares the rows such a receiver was sent instead
//! ([`RibManager::sent_close_flush`]). For `R` the same comparison
//! covers only `FlowSpec`: changes can bypass even a live cursor.
//!
//! | Event | `K`/`C` | `W` | `D` |
//! | --- | --- | --- | --- |
//! | EVPN pass, parked slice | mark or log | nothing staged; an unlogged key joins the set | out of scope, left dirty |
//! | drain step | sends | none for EVPN | none |
//! | cap pass | `C` behind: `W` (member) or `D` | skipped | skipped |
//! | tick, unit admissible | – | `D` (one capture, lowest first), then its unit | unit: `N`, End-of-RIB behind it |
//! | tick, channel full or operation live | – | stays `W`, no capture | refused before the build, stays `D` |
//! | tick, channel gone | dropped | dropped | dropped, record and mark together |
//! | tick inside an EVPN selection hold | waits | stays `W` | stays `D`, nothing built |
//! | dirty resync inside the hold (`R`) | records a held EVPN rebuild if it holds EVPN rows or a private recovery proof | – | – |
//! | hold release | inventory logged | owes whole, position dead; next tick promotes | unchanged; next tick builds |
//! | peer refresh | absorbs the debt | deferred to the unit | deferred to the unit |
//! | operator refresh, failed send | `R` | `D` (that turn's one capture) | `D` |
//! | operator replay, limit recovery | absorbs the debt | absorption refused as for capacity; stays `W` | as any dirty peer |
//! | forced resync (ORF IMMEDIATE) | covers the record | record covered, stays evicted: one more unit | left to the tick |
//! | selection-partial mark (unicast, VPN) | `R` | `D`, no capture | `D` |
//! | regroup | `R` | `R` (mark and record dropped) | `R` |
//! | session end or registration | `N` | `N` | `N` |
//! | shutdown flush | set and remainder | set only | set only |
//!
//! The replay and limit-recovery row does not occur for labeled debt: an
//! operator replay and the outbound prefix limits cover IPv4 and IPv6
//! unicast only.
//!
//! VPN debt follows unicast instead: a receiver holds VPN privately only
//! while it is outside every update group, so the cap marks it dirty in
//! the pass (`D`, no table walk) and `W` does not occur. A dirty resync
//! inside a VPN selection hold is kept dirty by the selection-partial rule
//! (`selection_resync_held`), as for unicast, so no held VPN rebuild is
//! recorded and an evicted receiver's unit does not wait for a VPN hold.
//! Its export can change with every winner unchanged: an RT-Constrain
//! membership change and an ORR topology change make it dirty, and a
//! policy dataset swap runs a targeted pass whose keys the pass logs.
//!
//! A unit that builds an evicted receiver is the only exit from `W`/`D`
//! besides a session end, and it runs only when EVPN is enumerated
//! ([`RibManager::resync_unit_held`]), so the dead position is never read
//! again and the withdrawals its dropped entries named are sent by that
//! unit's diff against what the receiver holds. A regroup's `R` is resynced
//! in its own transaction: outside a hold that resync is the exit, inside
//! one it records a held EVPN rebuild instead.
//!
//! A held rebuild ([`RibManager::held_rebuilds`]) owes a diff against
//! the receiver's admitted EVPN rows. Other families retain their ordinary
//! resync and refresh behavior. Its EVPN cursor is dead. When selection
//! stages EVPN, the tick can run its rebuild on the same terms as an evicted
//! receiver. If a waiter re-arms the hold before admission, only EVPN waits
//! again. A session change drops the rebuild and a regroup takes it into its resync.
//!
//! Inside the hold the tick is not armed for `W` or `D` on their own
//! account. A ROUTE-REFRESH pending from such a receiver keeps it armed
//! through the deferred-refresh lane: each tick re-defers the answer and
//! builds nothing, until the release or the deferral timeout. During an
//! ordinary unicast or VPN selection hold a unit can run and stay dirty for
//! that family. While a paced unicast release is publishing a family the
//! receiver can send, `W` and `D` wait for its final batch. Other receivers'
//! evictions remain eligible under the usual EVPN selection rule.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::ops::Bound;
use std::sync::Arc;

use rustbgpd_wire::{Afi, EvpnRouteKey, Prefix, Safi, VpnRouteKey};
use tracing::debug;

mod private_resend;

use super::RibManager;
use super::distribution::OutboundCommitFailure;
use super::initial_member_replay::{PacedFallbackCause, PacedJob};
use crate::PeerId;
use crate::fast_hash::{FastMap, FastSet};
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::outbound_credit::{CHUNK_ROWS, OutboundOperation, OutboundSlot};
use crate::route::{BgpLsFamily, BgpLsRouteKey, FlowSpecKey};

/// Order the opaque identity for marker sweeps, without ordering public
/// route keys or copying payload bytes into either index.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct BgpLsRow(BgpLsRouteKey);

impl Ord for BgpLsRow {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let (a, b) = (&self.0, &other.0);
        a.family
            .cmp(&b.family)
            .then_with(|| a.nlri.nlri_type.cmp(&b.nlri.nlri_type))
            .then_with(|| a.nlri.route_distinguisher.cmp(&b.nlri.route_distinguisher))
            .then_with(|| a.nlri.payload.cmp(&b.nlri.payload))
            .then_with(|| a.path_id.cmp(&b.path_id))
    }
}

impl PartialOrd for BgpLsRow {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// AFI and SAFI are fixed by the list. Share the variable-length rule
/// between the sequence and identity indexes, never per receiver.
pub(super) type FlowRow = (
    Option<rustbgpd_wire::RouteDistinguisher>,
    Arc<rustbgpd_wire::FlowSpecRule>,
);

/// An owed-key set drained oldest first: insert-if-absent, remove and pop
/// in amortized O(1). A key keeps its place while it stays owed, so keys
/// re-marked on every pass never overtake an older one: any key is popped
/// within as many pops as there were keys ahead of it.
pub(super) struct OwedKeys<K> {
    /// Keys in marking order with their mark sequence; an entry whose
    /// sequence no longer matches `live` was removed (or re-marked later)
    /// and is skipped.
    order: std::collections::VecDeque<(K, u64)>,
    live: FastMap<K, u64>,
    next: u64,
}

impl<K> Default for OwedKeys<K> {
    fn default() -> Self {
        Self {
            order: std::collections::VecDeque::new(),
            live: FastMap::default(),
            next: 0,
        }
    }
}

impl<K: Clone + Eq + Hash> OwedKeys<K> {
    fn len(&self) -> usize {
        self.live.len()
    }

    fn insert(&mut self, key: K) {
        if self.live.contains_key(&key) {
            return;
        }
        let sequence = self.next;
        self.next = self.next.wrapping_add(1);
        self.live.insert(key.clone(), sequence);
        self.order.push_back((key, sequence));
    }

    fn remove(&mut self, key: &K) {
        if self.forget(key) {
            self.compact();
            self.shrink();
        }
    }

    /// [`Self::remove`] for a set that only drains (one kept under a
    /// cursor): no compaction and no capacity release, each of
    /// which moves a share of the set in one call. The set is freed when
    /// its last key leaves.
    fn remove_draining(&mut self, key: &K) {
        if self.forget(key) && self.live.is_empty() {
            self.clear();
        }
    }

    /// Forget `key` and pop the dead entries at the front of the queue,
    /// each once in the set's life. Returns whether the key was owed.
    fn forget(&mut self, key: &K) -> bool {
        if self.live.remove(key).is_none() {
            return false;
        }
        while self
            .order
            .front()
            .is_some_and(|(key, sequence)| self.live.get(key) != Some(sequence))
        {
            self.order.pop_front();
        }
        true
    }

    /// The oldest owed key.
    fn pop(&mut self) -> Option<K> {
        while let Some((key, sequence)) = self.order.pop_front() {
            if self.live.get(&key) == Some(&sequence) {
                self.live.remove(&key);
                return Some(key);
            }
        }
        None
    }

    /// Every owed key, oldest first.
    fn iter(&self) -> impl Iterator<Item = &K> {
        self.order
            .iter()
            .filter(|(key, sequence)| self.live.get(key) == Some(sequence))
            .map(|(key, _)| key)
    }

    /// Drop stale entries once they outnumber the live keys.
    fn compact(&mut self) {
        if self.order.len() > 2 * self.live.len() + 64 {
            let live = &self.live;
            self.order
                .retain(|(key, sequence)| live.get(key) == Some(sequence));
        }
    }

    /// Capacity-based byte estimate, including queue and map slack.
    fn bytes(&self) -> usize {
        self.order.capacity() * std::mem::size_of::<(K, u64)>()
            + self.live.capacity() * (std::mem::size_of::<(K, u64)>() + 1)
    }

    /// Release a drained set's peak capacity.
    fn shrink(&mut self) {
        let len = self.live.len();
        if self.order.capacity() > 4 * len + 64 {
            self.compact();
            self.order.shrink_to(2 * len);
        }
        if self.live.capacity() > 4 * len + 64 {
            self.live.shrink_to(2 * len);
        }
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Most list entries one [`OwedRows::trim`] drops. A cursor that leaves (a
/// flap, an eviction, the last one catching up) can put a table of entries
/// behind every other cursor at once; they are dropped this many per trim,
/// and two per key logged, never in one turn.
const TRIM_ROWS: usize = 4 * CHUNK_ROWS;

/// Keys a list may hold beyond twice its family's peak ([`OwedRows::peak`])
/// at the end of a pass: a receiver with more entries than that after its
/// cursor is resynced instead ([`RibManager::cap_owed_rows`]).
const OWED_ROWS_SLACK: usize = 4 * CHUNK_ROWS;

/// Most rows a receiver's VPN, labeled or EVPN table may hold for a cursor
/// step to size it for the rest of the walk
/// ([`RibManager::presize_walk_table`]): that one rebuild moves at most
/// these index entries. An EVPN table's slab may also move its first
/// segment once, at most 2,048 slots (holes included), as any EVPN insert
/// that grows that segment does.
const PRESIZE_ROWS: usize = 2 * CHUNK_ROWS;

/// Keys of one AFI's list a cursor walk must have read before the rows
/// that AFI's table holds give its acceptance rate. Read in alternating
/// steps of at most [`CHUNK_ROWS`] keys, two AFIs that accept every key
/// both pass this count at no more than [`CHUNK_ROWS`] keys each, so the
/// table still holds at most [`PRESIZE_ROWS`] rows when both are read.
const PRESIZE_SAMPLE_KEYS: usize = CHUNK_ROWS / 2;

/// Rows one AFI's walk must have added to the table for its rate to
/// count: the rate of a sample with this many accepted rows is within
/// about 6% (one standard error), however few keys the receiver accepts.
/// An AFI that has not reached it adds nothing to the estimate.
const PRESIZE_SAMPLE_ROWS: usize = CHUNK_ROWS / 4;

#[cfg(test)]
thread_local! {
    /// Tests: while set, no cursor step on this thread presizes (the
    /// control a presized table is compared with).
    pub(super) static PRESIZE_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// How far one AFI of a receiver's cursor walk has read, for the presize
/// estimate ([`RibManager::presize_walk_table`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalkSample {
    /// No live cursor, or nothing ahead of it: adds nothing to the
    /// estimate and does not hold it back.
    Done,
    /// Fewer than [`PRESIZE_SAMPLE_KEYS`] keys read: the estimate waits.
    Unread,
    /// Enough keys read, too few rows committed for a rate: adds nothing.
    Sparse,
    /// `rows` committed over `slots` list positions passed, `ahead`
    /// positions still to pass.
    Sampled {
        rows: usize,
        slots: usize,
        ahead: usize,
    },
}

impl WalkSample {
    /// The AFI's walk has committed `rows` to the table in its own cursor
    /// steps ([`PeerOwing::walk_rows`]), which read `read` keys
    /// ([`PeerOwing::walk_read`]) over `slots` list positions
    /// ([`PeerOwing::walk_slots`]); its Loc-RIB holds `keys`; `entries`
    /// positions of its starting log are ahead of its live cursor, if any
    /// (none for a cursor without one). The counts come from the cursor
    /// steps alone, so rows that reach the table any other way (held
    /// before the walk, staged from the receiver's own set, withdrawn)
    /// never count as rows the walk read keys for. The rate is per
    /// position, holes included, because the positions ahead are what it
    /// multiplies. A key logged again after the starting log leaves a hole
    /// there, but it also moves the list head, and the walk then makes no
    /// estimate (`entries` is zero): the keys it moved may be the ones the
    /// receiver now denies, or now accepts, after the rows were counted.
    /// The positions ahead are also at most the Loc-RIB's keys not yet read
    /// (a key read twice understates them).
    /// `slots` is at least `read` (each key read holds its own position),
    /// so this estimate is never above one per key read. Keys logged after
    /// the starting log are not counted: the list is in arrival order
    /// across passes, so its first keys are a sample of no later pass.
    fn of(rows: usize, read: usize, slots: usize, keys: usize, entries: Option<u64>) -> Self {
        let Some(entries) = entries else {
            return Self::Done;
        };
        let unread = keys.saturating_sub(read);
        let ahead = usize::try_from(entries).map_or(unread, |entries| entries.min(unread));
        if ahead == 0 {
            Self::Done
        } else if read < PRESIZE_SAMPLE_KEYS {
            Self::Unread
        } else if rows < PRESIZE_SAMPLE_ROWS {
            Self::Sparse
        } else {
            Self::Sampled {
                rows,
                slots: slots.max(read),
                ahead,
            }
        }
    }

    fn sampled(self) -> bool {
        matches!(self, Self::Sampled { .. })
    }

    /// This AFI's rows per list position passed, times its positions ahead.
    fn rate_ahead(self) -> usize {
        match self {
            Self::Sampled { rows, slots, ahead } => rows.saturating_mul(ahead) / slots,
            _ => 0,
        }
    }

    /// Rows still to come: [`Self::rate_ahead`], never more than one row a
    /// key. An Add-Path receiver's paths per key vary along the list: a key
    /// whose paths change moves to its back, leaving a hole that the keys
    /// ahead still count. So the estimate takes at most one row a key, and
    /// the steps grow the table past it.
    fn rows_ahead(self) -> usize {
        match self {
            Self::Sampled { ahead, .. } => self.rate_ahead().min(ahead),
            _ => 0,
        }
    }

    /// Every AFI of the table read, and at least one with a rate.
    fn complete(samples: [Self; 2]) -> bool {
        !samples.contains(&Self::Unread) && samples.iter().any(|sample| sample.sampled())
    }
}

/// The keys of one cursor family that passes carried while some receiver owed
/// the family whole, in the order they last changed: a key that changes
/// again moves to the back. A receiver's debt is every entry after its
/// cursor, so a key changed behind a cursor is visited again and one changed
/// ahead of it is visited once, at its newest state.
///
/// Each key has one entry, moved in O(log n) when the key is logged again,
/// so the list has no dead entries to compact. A marker sweep also counts
/// keys it skips. Both indexes are ordered maps: they have no capacity to
/// rehash or relocate as the list grows or shrinks, and they free their
/// nodes as entries leave. So no call does list work that grows with the
/// table: a logged key moves one entry and drops at most two, and a trim
/// drops at most [`TRIM_ROWS`].
pub(super) struct OwedRows<K> {
    /// Each key by the sequence it was last logged at.
    order: BTreeMap<u64, K>,
    /// The sequence each key is held at.
    live: BTreeMap<K, u64>,
    /// Sequence of the newest entry ever logged; it never goes back, so a
    /// cursor taken from it stays valid across a trim.
    head: u64,
    /// A phased unicast release can append another batch after consumers reach the head.
    release_open: bool,
    /// The slowest cursor at the last trim (the head with no cursor):
    /// entries up to it are behind every cursor and wait to be dropped.
    floor: u64,
    /// The most keys one pass has accounted for while a cursor was held:
    /// the family's Loc-RIB after the pass plus the keys the pass carried,
    /// so the rows a pass withdrew still count. The cap is taken from it:
    /// one large withdrawal, flap or selection release never exceeds it,
    /// and only fresh keys rotating past a receiver that falls behind do.
    /// Zero again once the list is freed.
    peak: usize,
    /// Receivers whose cursor [`RibManager::owe_whole_family`] started at
    /// this position and whose starting log is still to be written
    /// ([`RibManager::seal_walk_starts`]).
    starting: Vec<(PeerId, u64)>,
    /// Most entries one `touch` or `trim` has dropped.
    #[cfg(test)]
    pub(super) dropped_max: usize,
}

impl<K> Default for OwedRows<K> {
    fn default() -> Self {
        Self {
            order: BTreeMap::new(),
            live: BTreeMap::new(),
            head: 0,
            release_open: false,
            floor: 0,
            peak: 0,
            starting: Vec::new(),
            #[cfg(test)]
            dropped_max: 0,
        }
    }
}

impl<K: Clone + Ord> OwedRows<K> {
    /// Give a fresh walk a deterministic sample without moving the log head.
    #[cfg(test)]
    pub(super) fn sort_starting_log(&mut self) {
        for ((&position, entry), (key, index)) in self.order.iter_mut().zip(&mut self.live) {
            entry.clone_from(key);
            *index = position;
        }
    }

    /// The cursor of a receiver that has caught up.
    pub(super) fn head(&self) -> u64 {
        self.head
    }

    /// Distinct keys held, those still to be dropped included.
    pub(super) fn len(&self) -> usize {
        self.live.len()
    }

    /// Whether entries behind every cursor are still to be dropped.
    pub(super) fn trimming(&self) -> bool {
        self.order
            .first_key_value()
            .is_some_and(|(sequence, _)| *sequence <= self.floor)
    }

    /// Log `key` as changed now: its entry moves to the back. While entries
    /// wait to be dropped two go with each key logged, so the list does not
    /// grow until they are gone.
    fn touch(&mut self, key: K) {
        self.head += 1;
        let key = if let Some(logged) = self.live.insert(key.clone(), self.head) {
            // BTreeMap retains the original key. Reuse its twin so both
            // indexes still share a single rule after a change.
            self.order.remove(&logged).expect("live row has a sequence")
        } else {
            key
        };
        self.order.insert(self.head, key);
        self.drop_some(2);
    }

    /// Drop up to `most` of the oldest entries behind every cursor.
    fn drop_behind(&mut self, most: usize) -> usize {
        let mut dropped = 0;
        while dropped < most
            && let Some(entry) = self.order.first_entry()
            && *entry.key() <= self.floor
        {
            self.live.remove(&entry.remove());
            dropped += 1;
        }
        dropped
    }

    /// [`Self::drop_behind`] for a `touch` or a `trim`, whose drops are
    /// bounded whatever the list holds.
    fn drop_some(&mut self, most: usize) {
        let dropped = self.drop_behind(most);
        #[cfg(test)]
        {
            self.dropped_max = self.dropped_max.max(dropped);
        }
        #[cfg(not(test))]
        let _ = dropped;
    }

    fn cap(&self) -> usize {
        2 * self.peak + OWED_ROWS_SLACK
    }

    /// With more than `cap` keys held: the sequence of the newest entry
    /// that has to go for `cap` to be left. A cursor before it has more
    /// than `cap` entries after it; a cursor at or past it has not. Reads
    /// the entries over the cap, which a pass that ended at or under the
    /// cap exceeds by at most the keys it logged.
    fn over(&self, cap: usize) -> Option<u64> {
        let over = self.len().checked_sub(cap).filter(|over| *over != 0)?;
        self.order.keys().nth(over - 1).copied()
    }

    fn cutoff(&self) -> Option<(usize, u64)> {
        let cap = self.cap();
        self.over(cap).map(|cut| (cap, cut))
    }

    /// Drop the oldest entries behind every cursor until `cap` are left:
    /// at most the keys the pass logged, as [`Self::over`] reads.
    fn drop_over(&mut self, cap: usize) {
        self.drop_behind(self.len().saturating_sub(cap));
    }

    /// Up to `count` keys after `cursor`, oldest first, and the cursor past
    /// them (the head when none is left).
    fn after(&self, cursor: u64, count: usize) -> (Vec<K>, u64) {
        let mut entries = self.order.range(cursor.saturating_add(1)..);
        let mut keys = Vec::new();
        let mut last = cursor;
        for (sequence, key) in entries.by_ref().take(count) {
            keys.push(key.clone());
            last = *sequence;
        }
        if entries.next().is_none() {
            last = self.head;
        }
        (keys, last)
    }

    /// Unlike sequence order, key order cannot change under a rewrite.
    /// Charge even entries pinned by another reader against the visit cap.
    /// `add` reports when this page has spent its row or rule budget.
    fn sweep(
        &self,
        from: u64,
        bounds: Option<&(K, K)>,
        mut add: impl FnMut(&K) -> bool,
    ) -> (usize, Option<(K, K)>) {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        // New, higher keys must not keep extending the sweep and pinning
        // its sequence position until even a reading peer is evicted.
        let (start, through) = match bounds {
            Some((after, through)) => (Excluded(after), through),
            None => (
                Unbounded,
                self.live.last_key_value().expect("debt past cursor").0,
            ),
        };
        let mut entries = self.live.range((start, Included(through)));
        let mut read = 0;
        for (visit, (key, &sequence)) in entries.by_ref().enumerate() {
            let full = sequence > from && {
                read += 1;
                add(key)
            };
            if full || visit + 1 == CHUNK_ROWS {
                return (read, entries.next().map(|_| (key.clone(), through.clone())));
            }
        }
        (read, None)
    }

    /// Drop entries no cursor still waits for, at most [`TRIM_ROWS`] a
    /// call: those up to `floor`, the slowest cursor, or all of them when
    /// no receiver holds one. The peak is cleared when the list has
    /// emptied with no cursor.
    fn trim(&mut self, floor: Option<u64>) {
        self.floor = floor.unwrap_or(self.head);
        self.drop_some(TRIM_ROWS);
        if floor.is_none() && self.order.is_empty() {
            self.peak = 0;
        }
    }

    /// Byte estimate: each key has an entry in both maps, counted at a
    /// B-tree's worst fill (five of eleven slots a leaf) with a quarter
    /// more for the inner nodes.
    #[cfg(test)]
    pub(super) fn bytes(&self) -> usize {
        let entry = std::mem::size_of::<K>() + std::mem::size_of::<u64>();
        self.live.len() * 2 * (entry * 11 / 5 + entry / 4)
    }
}

/// Physical lists with readers. Inactive families reserve no per-peer slots.
#[derive(Clone, Copy)]
enum RowCursor {
    Ipv4Unicast,
    Ipv6Unicast,
    Ipv4Labeled,
    Ipv6Labeled,
    Evpn,
    Vpnv4,
    Vpnv6,
    BgpLs,
    BgpLsVpn,
    Ipv4Flow,
    Ipv6Flow,
    Vpnv4Flow,
    Vpnv6Flow,
}

impl RowCursor {
    const BGP_LS: [Self; 2] = [Self::BgpLs, Self::BgpLsVpn];

    fn bgpls_index(self) -> Option<usize> {
        match self {
            Self::BgpLs => Some(0),
            Self::BgpLsVpn => Some(1),
            _ => None,
        }
    }

    const FLOW: [Self; 4] = [
        Self::Ipv4Flow,
        Self::Ipv6Flow,
        Self::Vpnv4Flow,
        Self::Vpnv6Flow,
    ];

    fn flow_index(self) -> Option<usize> {
        (self as usize).checked_sub(Self::Ipv4Flow as usize)
    }
}

/// Which projection can own the receiver's advertised rows when it is grouped.
#[derive(Clone, Copy)]
enum KeyedOwner {
    UnicastGroup,
    VpnGroup,
    EvpnGroup,
    Peer,
}

/// Minimum live position per active list, also accumulated over paged releases.
pub(super) type CursorFloors = [Option<u64>; OwedFamily::CURSORS.len()];

/// Deferred families skipped or discharged by one resync unit.
pub(super) type HeldRebuilds = [bool; OwedFamily::GROUPED_CURSORS.len()];

/// One family a peer can owe, an index into [`OwedFamily::ALL`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct OwedFamily(u8);

impl OwedFamily {
    pub(super) const IPV4_UNICAST: Self = Self(0);
    pub(super) const IPV6_UNICAST: Self = Self(1);
    pub(super) const IPV4_LABELED: Self = Self(2);
    pub(super) const IPV6_LABELED: Self = Self(3);
    pub(super) const VPNV4: Self = Self(4);
    pub(super) const VPNV6: Self = Self(5);
    pub(super) const EVPN: Self = Self(6);
    pub(super) const IPV4_FLOWSPEC: Self = Self(7);
    pub(super) const IPV6_FLOWSPEC: Self = Self(8);
    pub(super) const BGP_LS: Self = Self(9);
    pub(super) const RTC: Self = Self(10);
    pub(super) const VPNV4_FLOWSPEC: Self = Self(11);
    pub(super) const BGP_LS_VPN: Self = Self(12);
    pub(super) const VPNV6_FLOWSPEC: Self = Self(13);
    const COUNT: u8 = 14;

    /// Every owed family, in drain rotation order.
    pub(super) const ALL: [Self; 14] = [
        Self::IPV4_UNICAST,
        Self::IPV6_UNICAST,
        Self::IPV4_LABELED,
        Self::IPV6_LABELED,
        Self::VPNV4,
        Self::VPNV6,
        Self::EVPN,
        Self::IPV4_FLOWSPEC,
        Self::IPV6_FLOWSPEC,
        Self::BGP_LS,
        Self::RTC,
        Self::VPNV4_FLOWSPEC,
        Self::BGP_LS_VPN,
        Self::VPNV6_FLOWSPEC,
    ];

    /// The owed family of a negotiated `(AFI, SAFI)`.
    pub(super) fn of(family: (Afi, Safi)) -> Option<Self> {
        Some(match family {
            (Afi::Ipv4, Safi::Unicast) => Self::IPV4_UNICAST,
            (Afi::Ipv6, Safi::Unicast) => Self::IPV6_UNICAST,
            (Afi::Ipv4, Safi::LabeledUnicast) => Self::IPV4_LABELED,
            (Afi::Ipv6, Safi::LabeledUnicast) => Self::IPV6_LABELED,
            (Afi::Ipv4, Safi::MplsVpn) => Self::VPNV4,
            (Afi::Ipv6, Safi::MplsVpn) => Self::VPNV6,
            (Afi::L2Vpn, Safi::Evpn) => Self::EVPN,
            (Afi::Ipv4, Safi::FlowSpec) => Self::IPV4_FLOWSPEC,
            (Afi::Ipv6, Safi::FlowSpec) => Self::IPV6_FLOWSPEC,
            (Afi::Ipv4, Safi::FlowSpecVpn) => Self::VPNV4_FLOWSPEC,
            (Afi::Ipv6, Safi::FlowSpecVpn) => Self::VPNV6_FLOWSPEC,
            (Afi::BgpLs, Safi::BgpLs) => Self::BGP_LS,
            (Afi::BgpLs, Safi::BgpLsVpn) => Self::BGP_LS_VPN,
            (Afi::Ipv4, Safi::RtConstrain) => Self::RTC,
            _ => return None,
        })
    }

    /// Every `(AFI, SAFI)` this family covers.
    pub(super) fn afi_safis(self) -> &'static [(Afi, Safi)] {
        match self {
            Self::IPV4_UNICAST => &[(Afi::Ipv4, Safi::Unicast)],
            Self::IPV6_UNICAST => &[(Afi::Ipv6, Safi::Unicast)],
            Self::IPV4_LABELED => &[(Afi::Ipv4, Safi::LabeledUnicast)],
            Self::IPV6_LABELED => &[(Afi::Ipv6, Safi::LabeledUnicast)],
            Self::VPNV4 => &[(Afi::Ipv4, Safi::MplsVpn)],
            Self::VPNV6 => &[(Afi::Ipv6, Safi::MplsVpn)],
            Self::EVPN => &[(Afi::L2Vpn, Safi::Evpn)],
            Self::IPV4_FLOWSPEC => &[(Afi::Ipv4, Safi::FlowSpec)],
            Self::IPV6_FLOWSPEC => &[(Afi::Ipv6, Safi::FlowSpec)],
            Self::VPNV4_FLOWSPEC => &[(Afi::Ipv4, Safi::FlowSpecVpn)],
            Self::VPNV6_FLOWSPEC => &[(Afi::Ipv6, Safi::FlowSpecVpn)],
            Self::BGP_LS => &[(Afi::BgpLs, Safi::BgpLs)],
            Self::BGP_LS_VPN => &[(Afi::BgpLs, Safi::BgpLsVpn)],
            _ => &[(Afi::Ipv4, Safi::RtConstrain)],
        }
    }

    fn bit(self) -> u16 {
        1 << self.0
    }

    /// The unicast families, by AFI index ([`afi_index`]).
    const UNICAST: [Self; 2] = [Self::IPV4_UNICAST, Self::IPV6_UNICAST];

    const LABELED: [Self; 2] = [Self::IPV4_LABELED, Self::IPV6_LABELED];
    const VPN: [Self; 3] = [Self::VPNV4, Self::VPNV6, Self::EVPN];

    /// Families the incremental dataset pass can leave owed without a dirty mark.
    pub(super) const DATASET: [Self; 4] = [
        Self::IPV4_UNICAST,
        Self::IPV6_UNICAST,
        Self::VPNV4,
        Self::VPNV6,
    ];

    pub(super) fn is_unicast(self) -> bool {
        self == Self::IPV4_UNICAST || self == Self::IPV6_UNICAST
    }

    /// The AFI index of a unicast family.
    fn unicast_index(self) -> usize {
        debug_assert!(self.is_unicast());
        usize::from(self == Self::IPV6_UNICAST)
    }

    /// Ownership and optional cursor, indexed by owed-family ID.
    const KEYED: [(KeyedOwner, Option<RowCursor>); Self::ALL.len()] = [
        (KeyedOwner::UnicastGroup, Some(RowCursor::Ipv4Unicast)),
        (KeyedOwner::UnicastGroup, Some(RowCursor::Ipv6Unicast)),
        (KeyedOwner::Peer, Some(RowCursor::Ipv4Labeled)),
        (KeyedOwner::Peer, Some(RowCursor::Ipv6Labeled)),
        (KeyedOwner::VpnGroup, Some(RowCursor::Vpnv4)),
        (KeyedOwner::VpnGroup, Some(RowCursor::Vpnv6)),
        (KeyedOwner::EvpnGroup, Some(RowCursor::Evpn)),
        (KeyedOwner::Peer, Some(RowCursor::Ipv4Flow)),
        (KeyedOwner::Peer, Some(RowCursor::Ipv6Flow)),
        (KeyedOwner::Peer, Some(RowCursor::BgpLs)),
        (KeyedOwner::Peer, None), // RT-Constrain
        (KeyedOwner::Peer, Some(RowCursor::Vpnv4Flow)),
        (KeyedOwner::Peer, Some(RowCursor::BgpLsVpn)),
        (KeyedOwner::Peer, Some(RowCursor::Vpnv6Flow)),
    ];

    const fn private_while_grouped(self) -> bool {
        let index = self.0 as usize;
        Self::KEYED[index].1.is_some()
            && matches!(
                Self::KEYED[index].0,
                KeyedOwner::Peer | KeyedOwner::EvpnGroup
            )
    }

    /// Active families in physical slot order. Unicast slots retain their AFI index.
    const CURSORS: [Self; 13] = Self::cursor_families(false);

    /// Active cursor families that may owe private rows as group members.
    pub(super) const GROUPED_CURSORS: [Self; 9] = Self::cursor_families(true);

    const fn cursor_families<const N: usize>(grouped_only: bool) -> [Self; N] {
        let mut families = [Self::IPV4_UNICAST; N];
        let mut count = 0;
        let mut i = 0;
        while i < Self::KEYED.len() {
            let family = Self::ALL[i];
            if let Some(list) = Self::KEYED[i].1
                && (!grouped_only || family.private_while_grouped())
            {
                if grouped_only {
                    families[count] = family;
                } else {
                    families[list as usize] = family;
                }
                count += 1;
            }
            i += 1;
        }
        assert!(count == N);
        families
    }

    const EVPN_CURSOR: usize = RowCursor::Evpn as usize;
    /// The first of the two labeled lists, which follow by AFI index.
    const LABELED_CURSOR: usize = RowCursor::Ipv4Labeled as usize;
    /// The first of the two VPN lists ([`RibManager::owed_vpn_rows`]),
    /// which follow by AFI index.
    const VPN_CURSOR: usize = RowCursor::Vpnv4 as usize;

    fn row_cursor(self) -> Option<RowCursor> {
        Self::KEYED.get(usize::from(self.0))?.1
    }

    fn cursor_index(self) -> Option<usize> {
        self.row_cursor().map(|cursor| cursor as usize)
    }

    pub(super) fn has_cursor(self) -> bool {
        self.row_cursor().is_some()
    }

    /// A `FlowSpec` family, global (SAFI 133) or VPN (SAFI 134).
    pub(super) fn is_flowspec(self) -> bool {
        matches!(
            self,
            Self::IPV4_FLOWSPEC | Self::IPV6_FLOWSPEC | Self::VPNV4_FLOWSPEC | Self::VPNV6_FLOWSPEC
        )
    }

    /// The owed unicast family of `prefix`.
    pub(super) fn unicast_of(prefix: &Prefix) -> Self {
        match prefix {
            Prefix::V4(_) => Self::IPV4_UNICAST,
            Prefix::V6(_) => Self::IPV6_UNICAST,
        }
    }

    pub(super) fn labeled_of(prefix: &Prefix) -> Self {
        match prefix {
            Prefix::V4(_) => Self::IPV4_LABELED,
            Prefix::V6(_) => Self::IPV6_LABELED,
        }
    }

    pub(super) fn vpn_of(key: &VpnRouteKey) -> Self {
        match key.prefix.family() {
            rustbgpd_wire::VpnAddressFamily::V4 => Self::VPNV4,
            rustbgpd_wire::VpnAddressFamily::V6 => Self::VPNV6,
        }
    }

    /// Bytes per key that size the 64-key floor of the byte cap.
    fn key_cost(self) -> usize {
        let entry = match self {
            Self::VPNV4 | Self::VPNV6 => std::mem::size_of::<(VpnRouteKey, u64)>(),
            Self::EVPN => std::mem::size_of::<(EvpnRouteKey, u64)>(),
            _ => std::mem::size_of::<(Prefix, u64)>(),
        };
        2 * entry + 1
    }
}

/// One owed key with its family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum OwedKey {
    Unicast(Prefix),
    Labeled(Prefix),
    Vpn(VpnRouteKey),
    Evpn(EvpnRouteKey),
}

impl OwedKey {
    pub(super) fn family(&self) -> OwedFamily {
        match self {
            Self::Unicast(prefix) => OwedFamily::unicast_of(prefix),
            Self::Labeled(prefix) => OwedFamily::labeled_of(prefix),
            Self::Vpn(key) => OwedFamily::vpn_of(key),
            Self::Evpn(_) => OwedFamily::EVPN,
        }
    }

    /// The key as the oracles render it.
    #[cfg(test)]
    fn render(&self) -> String {
        match self {
            Self::Unicast(prefix) | Self::Labeled(prefix) => prefix.to_string(),
            Self::Vpn(key) => format!("{key:?}"),
            Self::Evpn(key) => format!("{key:?}"),
        }
    }
}

/// One initial table, not a moving target. Keep normal sequence order
/// through the first head (including its presize sample). If still behind,
/// pin the sequence cursor and visit the remaining debt by key. At the end
/// advance only to the sweep's starting head: a later rewrite behind `after`
/// must still drain. Covered survives a refused marker, not a new obligation.
#[derive(Default)]
enum MarkerWalk {
    #[default]
    Idle,
    Ordered(u64),
    Sweep {
        epoch: u64,
        after: Option<Box<SweepRange>>,
    },
    Covered,
}

/// Allocated only for a sweep that spans pages. Flow rules share the list's Arc.
enum SweepRange {
    Prefix((Prefix, Prefix)),
    Vpn((VpnRouteKey, VpnRouteKey)),
    Evpn((EvpnRouteKey, EvpnRouteKey)),
    Flow((FlowRow, FlowRow)),
    BgpLs((BgpLsRow, BgpLsRow)),
}

/// Everything one peer owes, fenced to the session it was recorded for.
pub(super) struct PeerOwing {
    session_id: u64,
    unicast: [OwedKeys<Prefix>; 2],
    /// Subset of `unicast` exempt from a GR selection hold (local host and
    /// BLACKHOLE routes, `helpers::unicast_deferral_exempt`), classified when
    /// marked: they drain inside a hold, the rest wait for its release.
    unicast_exempt: [OwedKeys<Prefix>; 2],
    labeled: [OwedKeys<Prefix>; 2],
    vpn: [OwedKeys<VpnRouteKey>; 2],
    evpn: OwedKeys<EvpnRouteKey>,
    /// A bit per [`OwedFamily`] owed whole. For a cursor family the bit
    /// says `cursor` is live.
    whole: u16,
    /// Subset of `whole`: the walk sends rows again that the receiver
    /// already holds (a forced resync left to a first table's pages).
    resend: u16,
    /// The forced walk still has pages to send. Once through, a capacity
    /// repair sends only differences, but the change log still owes `resend`.
    resend_pages: bool,
    resync: Option<Box<private_resend::PrivateResync>>,
    /// The owed families in which the receiver may still hold what an
    /// earlier policy let through. A family leaves the set once the table was
    /// read under the policy of now and every change logged by then was sent:
    /// only the log has the routes that left ahead of the scan.
    unsettled: u16,
    /// The `unsettled` families whose marker walk had started when the policy
    /// changed again. End-of-RIB still follows that walk, or changes that come
    /// faster than it ends would hold it back. The next one covers the change.
    walk_again: u16,
    /// Since when, while `unsettled` names a family.
    unsettled_since: Option<tokio::time::Instant>,
    /// Per cursor family ([`OwedFamily::CURSORS`]) owed whole: the
    /// [`OwedRows`] sequence drained up to.
    cursor: [u64; OwedFamily::CURSORS.len()],
    marker: [MarkerWalk; OwedFamily::CURSORS.len()],
    /// Per cursor family: how far past `cursor` the current selection hold
    /// has read for the rows it exempts (unicast only: EVPN has none).
    /// `cursor` does not move in a hold, so the release reads the held rows
    /// again.
    hold_cursor: [u64; OwedFamily::CURSORS.len()],
    /// Per cursor family: keys its current walk's cursor steps have read,
    /// for the presize rate ([`RibManager::presize_walk_table`]).
    /// [`Self::start_cursor`], the only start, resets it; nothing reads it
    /// without a live cursor.
    walk_read: [usize; OwedFamily::CURSORS.len()],
    /// Per cursor family: rows those same cursor steps committed to the
    /// receiver's table for its AFI, each step's growth across its own
    /// commit. Rows staged any other way are not in it. Reset with
    /// [`Self::walk_read`].
    walk_rows: [usize; OwedFamily::CURSORS.len()],
    /// Per cursor family: the list head once the walk's starting log is
    /// written, the end of the only entries ahead of the cursor that are
    /// in an order independent of what the receiver accepts (one pass
    /// logs its keys from a hash set; across passes the list is in arrival
    /// order). The presize extrapolates its rate over no entry past it.
    /// Zero (no estimate) until [`RibManager::seal_walk_starts`] sets it,
    /// for a cursor started by an owed set's byte cap, whose keys ahead
    /// are all later arrivals, and once a change no pass logged (an
    /// unlogged mark, a resync the walk outlives) reaches the receiver.
    /// The estimate also needs the list head still here: a key logged
    /// after it may have changed what the receiver accepts ahead. Reset
    /// with [`Self::walk_read`].
    walk_head: [u64; OwedFamily::CURSORS.len()],
    /// Per cursor family: list positions those same cursor steps passed,
    /// holes included (each step's position after it less its position
    /// before), the presize rate's denominator. Reset with
    /// [`Self::walk_read`].
    walk_slots: [usize; OwedFamily::CURSORS.len()],
    /// Per cursor family: the cursor was started by
    /// [`RibManager::owe_whole_family`] and waits for its starting log
    /// ([`RibManager::seal_walk_starts`] seals only such a cursor, once).
    /// Cleared by every other start, so a byte-cap cursor started later at
    /// the same position is never sealed by an older queued entry.
    walk_starting: [bool; OwedFamily::CURSORS.len()],
    /// The drain's rotation cursor over [`OwedFamily::ALL`].
    next_family: u8,
}

/// Which owed keys of a family a drain step may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DrainScope {
    /// Every owed key (or the whole family).
    All,
    /// Only keys exempt from the family's selection hold.
    Exempt,
}

fn afi_index(prefix: &Prefix) -> usize {
    usize::from(matches!(prefix, Prefix::V6(_)))
}

/// The AFI index of a VPN list within [`RibManager::owed_vpn_rows`].
fn vpn_list(list: RowCursor) -> usize {
    list as usize - OwedFamily::VPN_CURSOR
}

impl PeerOwing {
    fn new(session_id: u64) -> Self {
        Self {
            session_id,
            unicast: Default::default(),
            unicast_exempt: Default::default(),
            labeled: Default::default(),
            vpn: Default::default(),
            evpn: OwedKeys::default(),
            whole: 0,
            resend: 0,
            resend_pages: false,
            resync: None,
            unsettled: 0,
            walk_again: 0,
            unsettled_since: None,
            cursor: Default::default(),
            marker: Default::default(),
            hold_cursor: Default::default(),
            walk_read: Default::default(),
            walk_rows: Default::default(),
            walk_head: Default::default(),
            walk_slots: Default::default(),
            walk_starting: Default::default(),
            next_family: 0,
        }
    }

    /// Where a drain step of cursor `index` reads from: past what the
    /// current hold already read when `held`.
    fn cursor_from(&self, index: usize, held: bool) -> u64 {
        if held {
            self.cursor[index].max(self.hold_cursor[index])
        } else {
            self.cursor[index]
        }
    }

    pub(super) fn is_whole(&self, family: OwedFamily) -> bool {
        self.whole & family.bit() != 0
    }

    /// Whether what `family` owes is sent even where the receiver holds it.
    fn resends(&self, family: OwedFamily) -> bool {
        self.resend & family.bit() != 0
    }

    /// Owe the tables under a policy or view that changed at `since`.
    fn unsettle(&mut self, since: tokio::time::Instant) {
        if self.unsettled == 0 {
            self.unsettled_since = Some(since);
        }
        for family in OwedFamily::DATASET {
            if self.owes(family) {
                self.unsettled |= family.bit();
                let index = family
                    .cursor_index()
                    .expect("dataset families have cursors");
                if !matches!(self.marker[index], MarkerWalk::Idle) {
                    self.walk_again |= family.bit();
                }
            }
        }
    }

    /// Owed keys of `family` exempt from its selection hold.
    fn exempt_len(&self, family: OwedFamily) -> usize {
        match family {
            OwedFamily::IPV4_UNICAST => self.unicast_exempt[0].len(),
            OwedFamily::IPV6_UNICAST => self.unicast_exempt[1].len(),
            _ => 0,
        }
    }

    fn keyed_len(&self, family: OwedFamily) -> usize {
        match family {
            OwedFamily::IPV4_UNICAST => self.unicast[0].len(),
            OwedFamily::IPV6_UNICAST => self.unicast[1].len(),
            OwedFamily::IPV4_LABELED => self.labeled[0].len(),
            OwedFamily::IPV6_LABELED => self.labeled[1].len(),
            OwedFamily::VPNV4 => self.vpn[0].len(),
            OwedFamily::VPNV6 => self.vpn[1].len(),
            OwedFamily::EVPN => self.evpn.len(),
            _ => 0,
        }
    }

    pub(super) fn owes(&self, family: OwedFamily) -> bool {
        self.is_whole(family) || self.keyed_len(family) != 0
    }

    fn is_empty(&self) -> bool {
        self.whole == 0 && OwedFamily::ALL.iter().all(|&f| self.keyed_len(f) == 0)
    }

    /// Owe `key`, updating its hold exemption without changing its FIFO place.
    fn insert(&mut self, key: OwedKey, exempt: bool) {
        match key {
            OwedKey::Unicast(prefix) => {
                let index = afi_index(&prefix);
                self.unicast[index].insert(prefix);
                if exempt {
                    self.unicast_exempt[index].insert(prefix);
                } else {
                    self.unicast_exempt[index].remove(&prefix);
                }
            }
            OwedKey::Labeled(prefix) => self.labeled[afi_index(&prefix)].insert(prefix),
            OwedKey::Vpn(key) => {
                let index = usize::from(OwedFamily::vpn_of(&key) == OwedFamily::VPNV6);
                self.vpn[index].insert(key);
            }
            OwedKey::Evpn(key) => self.evpn.insert(key),
        }
    }

    fn remove(&mut self, key: &OwedKey) {
        match key {
            OwedKey::Unicast(prefix) => {
                let index = afi_index(prefix);
                if self.is_whole(OwedFamily::UNICAST[index]) {
                    // Kept under a cursor, the sets only drain.
                    self.unicast[index].remove_draining(prefix);
                    self.unicast_exempt[index].remove_draining(prefix);
                } else {
                    self.unicast[index].remove(prefix);
                    self.unicast_exempt[index].remove(prefix);
                }
            }
            // Kept under a cursor, the set only drains.
            OwedKey::Labeled(prefix) if self.is_whole(OwedFamily::labeled_of(prefix)) => {
                self.labeled[afi_index(prefix)].remove_draining(prefix);
            }
            OwedKey::Labeled(prefix) => self.labeled[afi_index(prefix)].remove(prefix),
            OwedKey::Vpn(key) => {
                let family = OwedFamily::vpn_of(key);
                let index = usize::from(family == OwedFamily::VPNV6);
                if self.is_whole(family) {
                    // Kept under a cursor, the set only drains.
                    self.vpn[index].remove_draining(key);
                } else {
                    self.vpn[index].remove(key);
                }
            }
            // Kept under a cursor, the set only drains.
            OwedKey::Evpn(key) if self.is_whole(OwedFamily::EVPN) => {
                self.evpn.remove_draining(key);
            }
            OwedKey::Evpn(key) => self.evpn.remove(key),
        }
    }

    fn set_bytes(&self, family: OwedFamily) -> usize {
        match family {
            OwedFamily::IPV4_UNICAST => self.unicast[0].bytes() + self.unicast_exempt[0].bytes(),
            OwedFamily::IPV6_UNICAST => self.unicast[1].bytes() + self.unicast_exempt[1].bytes(),
            OwedFamily::IPV4_LABELED => self.labeled[0].bytes(),
            OwedFamily::IPV6_LABELED => self.labeled[1].bytes(),
            OwedFamily::VPNV4 => self.vpn[0].bytes(),
            OwedFamily::VPNV6 => self.vpn[1].bytes(),
            OwedFamily::EVPN => self.evpn.bytes(),
            _ => 0,
        }
    }

    /// The record, its owned sweep ranges and every owed set. The rule
    /// behind a `FlowSpec` range's `Arc` is shared with the list.
    #[cfg(test)]
    pub(super) fn bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .marker
                .iter()
                .filter_map(|walk| match walk {
                    MarkerWalk::Sweep {
                        after: Some(range), ..
                    } => Some(std::mem::size_of_val(&**range)),
                    _ => None,
                })
                .sum::<usize>()
            + OwedFamily::ALL
                .iter()
                .map(|&family| self.set_bytes(family))
                .sum::<usize>()
    }

    /// Forget everything owed for `family`, freeing its set.
    fn clear_family(&mut self, family: OwedFamily) {
        if let Some(index) = family.cursor_index() {
            self.end_cursor(index);
        } else {
            self.whole &= !family.bit();
        }
        match family {
            OwedFamily::IPV4_UNICAST => {
                self.unicast[0].clear();
                self.unicast_exempt[0].clear();
            }
            OwedFamily::IPV6_UNICAST => {
                self.unicast[1].clear();
                self.unicast_exempt[1].clear();
            }
            OwedFamily::IPV4_LABELED => self.labeled[0].clear(),
            OwedFamily::IPV6_LABELED => self.labeled[1].clear(),
            OwedFamily::VPNV4 => self.vpn[0].clear(),
            OwedFamily::VPNV6 => self.vpn[1].clear(),
            OwedFamily::EVPN => self.evpn.clear(),
            _ => {}
        }
    }

    /// Owe `family` whole: its set is dropped.
    fn flip_whole(&mut self, family: OwedFamily) {
        debug_assert!(!family.has_cursor(), "a cursor family starts a cursor");
        self.clear_family(family);
        self.whole |= family.bit();
    }

    /// Owe cursor family `index` whole from `head` of its [`OwedRows`]: every key
    /// a later pass carries. The keys already owed stay in their set, which
    /// takes no logged key from here on and drains ahead of the cursor; the
    /// cursor ends when the set is empty and the list has been read to its
    /// end.
    fn start_cursor(&mut self, index: usize, head: u64) {
        self.whole |= OwedFamily::CURSORS[index].bit();
        (self.cursor[index], self.hold_cursor[index]) = (head, 0);
        self.forget_walk_sample(index);
        self.walk_starting[index] = false;
    }

    /// Drop the presize sample of cursor family `index`'s walk: with no
    /// starting log ([`Self::walk_head`] zero) its walk makes no estimate.
    /// A start keeps waiting for its starting log
    /// ([`Self::walk_starting`] is left as it is).
    fn forget_walk_sample(&mut self, index: usize) {
        (self.walk_read[index], self.walk_rows[index]) = (0, 0);
        (self.walk_head[index], self.walk_slots[index]) = (0, 0);
    }

    /// The cursor of `index` caught up with its list.
    fn end_cursor(&mut self, index: usize) {
        self.whole &= !OwedFamily::CURSORS[index].bit();
        self.resend &= self.whole;
        self.marker[index] = MarkerWalk::Idle;
        (self.cursor[index], self.hold_cursor[index]) = (0, 0);
    }

    /// Up to `count` of `family`'s oldest keys, restricted to the exempt
    /// subset only while the selection hold requires it.
    fn pop_keys(&mut self, family: OwedFamily, count: usize, scope: DrainScope) -> Vec<OwedKey> {
        fn pop<K: Clone + Eq + Hash>(
            set: &mut OwedKeys<K>,
            count: usize,
            wrap: impl Fn(K) -> OwedKey,
            into: &mut Vec<OwedKey>,
        ) {
            into.extend(std::iter::from_fn(|| set.pop()).take(count).map(wrap));
            set.shrink();
        }
        let mut keys = Vec::new();
        match family {
            OwedFamily::IPV4_UNICAST | OwedFamily::IPV6_UNICAST => {
                let index = usize::from(family == OwedFamily::IPV6_UNICAST);
                let (set, other) = if scope == DrainScope::All {
                    (&mut self.unicast[index], &mut self.unicast_exempt[index])
                } else {
                    (&mut self.unicast_exempt[index], &mut self.unicast[index])
                };
                for prefix in std::iter::from_fn(|| set.pop()).take(count) {
                    other.remove(&prefix);
                    keys.push(OwedKey::Unicast(prefix));
                }
                set.shrink();
                other.shrink();
            }
            OwedFamily::IPV4_LABELED => {
                pop(&mut self.labeled[0], count, OwedKey::Labeled, &mut keys);
            }
            OwedFamily::IPV6_LABELED => {
                pop(&mut self.labeled[1], count, OwedKey::Labeled, &mut keys);
            }
            OwedFamily::VPNV4 => pop(&mut self.vpn[0], count, OwedKey::Vpn, &mut keys),
            OwedFamily::VPNV6 => pop(&mut self.vpn[1], count, OwedKey::Vpn, &mut keys),
            OwedFamily::EVPN => pop(&mut self.evpn, count, OwedKey::Evpn, &mut keys),
            _ => {}
        }
        keys
    }

    /// Up to `count` keys of `family`, oldest first, left in place.
    fn copy_keys(&self, family: OwedFamily, scope: DrainScope, count: usize) -> Vec<OwedKey> {
        match family {
            OwedFamily::IPV4_UNICAST | OwedFamily::IPV6_UNICAST => {
                let index = usize::from(family == OwedFamily::IPV6_UNICAST);
                let set = if scope == DrainScope::Exempt {
                    &self.unicast_exempt[index]
                } else {
                    &self.unicast[index]
                };
                set.iter()
                    .take(count)
                    .copied()
                    .map(OwedKey::Unicast)
                    .collect()
            }
            OwedFamily::IPV4_LABELED => self.labeled[0]
                .iter()
                .take(count)
                .copied()
                .map(OwedKey::Labeled)
                .collect(),
            OwedFamily::IPV6_LABELED => self.labeled[1]
                .iter()
                .take(count)
                .copied()
                .map(OwedKey::Labeled)
                .collect(),
            OwedFamily::VPNV4 => self.vpn[0]
                .iter()
                .take(count)
                .copied()
                .map(OwedKey::Vpn)
                .collect(),
            OwedFamily::VPNV6 => self.vpn[1]
                .iter()
                .take(count)
                .copied()
                .map(OwedKey::Vpn)
                .collect(),
            OwedFamily::EVPN => self
                .evpn
                .iter()
                .take(count)
                .copied()
                .map(OwedKey::Evpn)
                .collect(),
            _ => Vec::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn rendered(&self) -> Vec<((u16, u8), Option<String>)> {
        let mut out = Vec::new();
        for family in OwedFamily::ALL {
            let afi_safi = wire(family.afi_safis()[0]);
            if self.is_whole(family) {
                for &afi_safi in family.afi_safis() {
                    out.push((wire(afi_safi), None));
                }
            }
            out.extend(
                self.copy_keys(family, DrainScope::All, usize::MAX)
                    .iter()
                    .map(|key| (afi_safi, Some(key.render()))),
            );
        }
        out
    }
}

/// Owed keys (family, rendered key) and whole families (`None`) recorded
/// for one peer since the oracles last read them.
#[cfg(test)]
pub(super) type OwingLog = std::collections::BTreeSet<((u16, u8), Option<String>)>;

/// What a private-family producer may do for one family toward one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwingGate {
    /// Stage up to `row_budget` rows, counted per complete key; then owe
    /// the rest. `usize::MAX`: the family is not owed-key managed (out of
    /// scope, a dirty or forced peer, or closing) and keeps slice 1a's path.
    Stream { row_budget: usize },
    /// Mark the keys owed and stage nothing.
    Owe,
    /// The family is owed whole: stage nothing, mark nothing.
    Whole,
}

impl OwingGate {
    pub(super) const UNBOUNDED: Self = Self::Stream {
        row_budget: usize::MAX,
    };
}

/// Borrowed proof that the whole owed family can be read, including any
/// remaining rows of its shared list. No rows have been staged yet.
pub(super) struct OwedAbsorption<'a> {
    family: OwedFamily,
    owing: &'a PeerOwing,
    cursor: Option<u64>,
}

/// One drain step, a barrier's absorption or a close flush, run through the
/// distribution member body for one peer and one family.
pub(super) struct OwingDrain {
    pub(super) peer: PeerId,
    pub(super) family: OwedFamily,
    /// The family's resync enumeration instead of keys.
    pub(super) whole: bool,
    /// Rows to stage, counted per complete key.
    pub(super) budget: usize,
    /// Daemon shutdown: keep withdrawals and the announcements of keys they
    /// move; the other keys stay owed.
    pub(super) close: bool,
    /// A reserved slot of the operation the drain joins (an absorption).
    pub(super) slot: Option<OutboundSlot>,
    /// Send unicast rows the receiver already holds again.
    pub(super) resend: bool,
    pub(super) unicast: HashSet<Prefix>,
    pub(super) labeled: FastSet<Prefix>,
    pub(super) vpn: FastSet<VpnRouteKey>,
    pub(super) evpn: HashSet<EvpnRouteKey>,
    pub(super) flowspec: HashSet<FlowSpecKey>,
    pub(super) bgpls: HashSet<BgpLsRouteKey>,
    /// Keys the body left unstaged; they stay owed.
    pub(super) unstaged: Vec<OwedKey>,
    /// How the body ended: `Some(Ok)` committed or found nothing to send,
    /// `Some(Err)` a refused commit, `None` nothing ran.
    pub(super) outcome: Option<Result<(), OutboundCommitFailure>>,
}

impl OwingDrain {
    fn new(peer: PeerId, family: OwedFamily, budget: usize) -> Self {
        Self {
            peer,
            family,
            whole: false,
            budget,
            close: false,
            slot: None,
            resend: false,
            unicast: HashSet::new(),
            labeled: FastSet::default(),
            vpn: FastSet::default(),
            evpn: HashSet::new(),
            flowspec: HashSet::new(),
            bgpls: HashSet::new(),
            unstaged: Vec::new(),
            outcome: None,
        }
    }

    fn whole(peer: PeerId, family: OwedFamily) -> Self {
        debug_assert!(!family.has_cursor(), "a cursor family drains by cursor");
        let mut drain = Self::new(peer, family, usize::MAX);
        drain.whole = true;
        drain
    }

    fn keyed(peer: PeerId, family: OwedFamily, budget: usize, keys: Vec<OwedKey>) -> Self {
        let mut drain = Self::new(peer, family, budget);
        drain.add_keys(keys);
        drain
    }

    fn add_keys(&mut self, keys: Vec<OwedKey>) {
        for key in keys {
            match key {
                OwedKey::Unicast(prefix) => self.unicast.insert(prefix),
                OwedKey::Labeled(prefix) => self.labeled.insert(prefix),
                OwedKey::Vpn(key) => self.vpn.insert(key),
                OwedKey::Evpn(key) => self.evpn.insert(key),
            };
        }
    }
}

/// Stage `keys` toward one peer within `budget` rows: all at once when
/// unbounded, else one complete key at a time, stopping after the first key
/// whose rows bring the total to the budget. `stage` stages a key set and
/// returns the rows it added. Returns the keys left unstaged.
pub(super) fn stage_within_budget<K, S>(
    keys: &std::collections::HashSet<K, S>,
    budget: usize,
    mut stage: impl FnMut(&std::collections::HashSet<K, S>) -> usize,
) -> Vec<K>
where
    K: Clone + Eq + Hash,
    S: std::hash::BuildHasher + Default,
{
    if budget == usize::MAX {
        stage(keys);
        return Vec::new();
    }
    let mut one = std::collections::HashSet::with_capacity_and_hasher(1, S::default());
    let mut rows = 0usize;
    let mut unstaged = Vec::new();
    for key in keys {
        if rows >= budget {
            unstaged.push(key.clone());
            continue;
        }
        one.clear();
        one.insert(key.clone());
        rows = rows.saturating_add(stage(&one));
    }
    unstaged
}

/// Whether a refused commit is a capacity or credit refusal the drain
/// retries; anything else escalates to a resync.
fn retryable(failure: OutboundCommitFailure) -> bool {
    failure == OutboundCommitFailure::WriterUnavailable
        || failure == super::outbound_credit::CREDIT_REFUSAL
}

impl RibManager {
    /// Fix the 64-key floor of every family's owed-set byte cap at `bytes`.
    /// For tests, the bench and the oracle.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub fn with_owing_theta_floor(mut self, bytes: usize) -> Self {
        self.owing_theta_floor = Some(bytes);
        self
    }

    pub(super) fn owing(&self, peer: PeerId) -> Option<&PeerOwing> {
        self.outbound_credit.get(&peer)?.owing.as_deref()
    }

    fn take_owing(&mut self, peer: PeerId) -> Option<Box<PeerOwing>> {
        self.outbound_credit.get_mut(&peer)?.owing.take()
    }

    /// Store `owing` back, dropping it once it owes nothing.
    fn put_owing(&mut self, peer: PeerId, mut owing: Box<PeerOwing>) {
        if owing.unsettled != 0 {
            for family in OwedFamily::DATASET {
                if owing.unsettled & family.bit() != 0 && !owing.owes(family) {
                    owing.unsettled &= !family.bit();
                }
            }
        }
        owing.walk_again &= owing.unsettled;
        if owing.unsettled == 0 {
            owing.resync = None;
        } else if let Some(job) = owing.resync.as_mut()
            && job.done.is_some()
            && (self.outbound_channel_full(peer) || !self.loc_rib.first_table_open(peer))
        {
            // The last page can have taken the final slot. A full writer
            // gets no further page turn until it starts reading again. Once
            // the pages are through, a restart hold can keep the rest back.
            job.done = None;
        }
        if owing.unsettled == 0
            && let Some(since) = owing.unsettled_since.take()
            && let Some(work) = self.source_departure.as_mut()
        {
            work.unsettled.entry(peer).or_insert(since);
        }
        if !owing.is_empty()
            && let Some(entry) = self.outbound_credit.get_mut(&peer)
        {
            entry.owing = Some(owing);
            self.owing_peers.insert(peer);
        } else {
            self.owing_peers.remove(&peer);
        }
        self.refresh_eor_retry(peer);
    }

    fn stop_vpn_tables(&mut self, peer: PeerId) {
        for family in OwedFamily::VPN.into_iter().chain(OwedFamily::LABELED) {
            self.loc_rib.set_vpn_scan(peer, family.afi_safis()[0], None);
        }
    }

    pub(super) fn private_discovery_open(&self, peer: PeerId) -> bool {
        OwedFamily::VPN
            .into_iter()
            .chain(OwedFamily::LABELED)
            .any(|family| self.vpn_discovery(peer, family.afi_safis()[0]).is_some())
    }

    /// Drop everything `peer` owes (a session ended or registered, a
    /// regroup, an escalation). Returns whether it owed anything.
    pub(super) fn drop_peer_owing(&mut self, peer: PeerId) -> bool {
        self.stop_vpn_tables(peer);
        self.owing_peers.remove(&peer);
        self.loc_rib.stop_first_table_scan(peer);
        if self.owed_row_evicted.remove(&peer) {
            self.wake_evicted_late_join(peer);
        }
        let mut held = false;
        for peers in &mut self.held_rebuilds {
            held |= peers.remove(&peer);
        }
        let Some(owing) = self.take_owing(peer) else {
            if held {
                self.refresh_eor_retry(peer);
            }
            return held;
        };
        if OwedFamily::CURSORS
            .iter()
            .any(|&family| owing.is_whole(family))
        {
            self.trim_owed_rows();
        }
        self.refresh_eor_retry(peer);
        true
    }

    /// Whether `peer` still owes rows of a forced resync that was left to the
    /// pages of its first table.
    pub(super) fn owes_resend(&self, peer: PeerId) -> bool {
        self.owing(peer).is_some_and(|owing| owing.resend != 0)
    }

    /// `peer` is about to lose what it owes to a resync within its session.
    /// A forced resync it had not finished passes to that one.
    pub(super) fn pass_on_resend(&mut self, peer: PeerId) {
        if self.owes_resend(peer) {
            self.force_outbound_peers.insert(peer);
        }
    }

    /// Something else sends the rest of `peer`'s first table in one turn.
    pub(super) fn end_first_table(&mut self, peer: PeerId, cause: PacedFallbackCause) {
        let job = self.first_table_job(peer);
        if self.loc_rib.stop_first_table_scan(peer) {
            self.note_paced_fallback(job, cause, peer);
        }
    }

    fn first_table_job(&self, peer: PeerId) -> PacedJob {
        if self.loc_rib.private_reload_open(peer) {
            PacedJob::ReloadBuild
        } else {
            PacedJob::InitialReplay
        }
    }

    /// Start the open scan over without discarding queued keys or moving the
    /// change-log cursors. On exhaustion the caller owes a whole resync.
    pub(super) fn rewind_first_table(&mut self, peer: PeerId, cause: PacedFallbackCause) -> bool {
        let limit = super::initial_member_replay::MAX_REARMS;
        let Some(read) = self.loc_rib.restart_first_table(peer, limit) else {
            self.end_first_table(peer, PacedFallbackCause::Lag);
            return false;
        };
        if read {
            self.note_paced_fallback(self.first_table_job(peer), cause, peer);
        }
        self.begin_limit_recheck(peer);
        true
    }

    /// Whether a resync of `peer` leaves its unicast rows to the pages of its
    /// first table. They start over, so that they carry what the resync is
    /// for: `force` sends the rows it already holds again. Otherwise the
    /// resync sends the rest of the table in one turn.
    pub(super) fn restart_first_table(&mut self, peer: PeerId, force: bool) -> bool {
        if !self.loc_rib.first_table_open(peer) {
            return false;
        }
        let cause = if force {
            PacedFallbackCause::ForcedResync
        } else {
            PacedFallbackCause::AlreadyDirty
        };
        // A client that never was in a group has no regroup residue. Only a
        // whole resync settles a prefix limit set since the join.
        debug_assert!(!self.pending_extra_withdraws.contains_key(&peer));
        // A resync that a selection hold of another family keeps open would
        // block the pages until the release.
        let one_turn =
            self.outbound_prefix_limits.contains_key(&peer) || self.selection_resync_held(peer);
        let Some(families) = self.first_table_families(peer).filter(|_| !one_turn) else {
            self.end_first_table(peer, cause);
            return false;
        };
        // One that became sendable since the join is part of the table too. No
        // log has the changes that the client missed while it was dirty, so
        // the rows it already holds of that family are owed by key, and so
        // are its recorded denials and role blocks: one whose route left would
        // otherwise stay and hide the next one of that path. At most a page
        // of keys; a refresh behind its ORF gate can have left more.
        let mut held = Vec::new();
        for &family in &families {
            if self.owing(peer).is_some_and(|owing| owing.is_whole(family)) {
                continue;
            }
            let (afi, _) = family.afi_safis()[0];
            let out = self.adj_ribs_out.get(&peer).into_iter();
            let prefixes = out.flat_map(|out| out.unicast_prefixes(afi));
            let start = crate::update::route_query_start_prefix(None, Some(afi));
            let start = (
                start.map_or(Bound::Unbounded, Bound::Included),
                Bound::Unbounded,
            );
            let of_family = |prefix: &Prefix| matches!(prefix, Prefix::V6(_)) == (afi == Afi::Ipv6);
            let denied = self.policy_filtered_routes.get(&peer).into_iter();
            let denied = denied
                .flat_map(|history| history.range(start))
                .map(|(&prefix, _)| prefix)
                .take_while(of_family);
            let blocked = self.peer_otc_blocked.get(&peer).into_iter();
            let blocked = blocked
                .flat_map(|blocked| blocked.range(start))
                .map(|(&prefix, _)| prefix)
                .take_while(of_family);
            let before = held.len();
            held.extend(
                prefixes
                    .chain(denied)
                    .chain(blocked)
                    .take(REGISTRATION_PAGE_SIZE + 1)
                    .map(OwedKey::Unicast),
            );
            if held.len() - before > REGISTRATION_PAGE_SIZE {
                self.end_first_table(peer, cause);
                return false;
            }
        }
        // Resyncs that arrive faster than the pages end in one turn, as they
        // do for a grouped member's replay.
        // Before its first page the client holds nothing to send again.
        let waits = self.first_table_waits(peer);
        if !self.rewind_first_table(peer, cause) {
            return false;
        }
        for family in families {
            self.owe_whole_family(peer, family);
        }
        self.reinsert_owed(peer, held);
        if !waits {
            self.unsettle(peer);
        }
        if force
            && !waits
            && let Some(mut owing) = self.take_owing(peer)
        {
            // Until each family's walk ends: a route can leave ahead of the
            // scan and come back as it was behind it.
            let [ipv4, ipv6] = OwedFamily::UNICAST.map(OwedFamily::bit);
            owing.resend = owing.whole & (ipv4 | ipv6);
            owing.resend_pages = true;
            self.put_owing(peer, owing);
        }
        true
    }

    /// A raise or removal must not restart a forced walk partway through:
    /// it would send the earlier pages yet again.
    pub(super) fn resending_first_table(&self, peer: PeerId) -> bool {
        self.owing(peer).is_some_and(|owing| owing.resend_pages)
    }

    /// The unicast families of `peer`'s first table. `None` when an ORF keeps
    /// one of them back, or a restart selection hold does without a live
    /// sibling family beside it.
    fn first_table_families(&self, peer: PeerId) -> Option<Vec<OwedFamily>> {
        self.first_table_families_in(peer, None)
    }

    fn orr_vantage_in(
        &self,
        peer: PeerId,
        pending: Option<&super::LiveSessionRecord>,
    ) -> Option<std::net::IpAddr> {
        match pending {
            Some(record) => record.orr_vantage,
            None => self.peer_orr_vantage.get(&peer).copied(),
        }
    }

    fn export_policy_in<'a>(
        &'a self,
        peer: PeerId,
        pending: Option<&'a super::LiveSessionRecord>,
    ) -> Option<&'a super::PolicyChain> {
        match pending {
            Some(record) => record.export_policy.as_ref(),
            None => self.export_policy_for(peer),
        }
    }

    /// [`Self::first_table_families`] before registration installs the
    /// session's peer maps, when `pending` supplies its negotiated families.
    fn first_table_families_in(
        &self,
        peer: PeerId,
        pending: Option<&super::LiveSessionRecord>,
    ) -> Option<Vec<OwedFamily>> {
        let sendable = match pending {
            Some(record) => Some(record.sendable_families.as_slice()),
            None => self.peer_sendable_families.get(&peer).map(Vec::as_slice),
        };
        let sendable = sendable.unwrap_or(&[]);
        let orf = self.peer_orf_pending.get(&peer);
        let selection = self.selection_deferral.as_ref();
        let mut families = Vec::new();
        for &family in sendable {
            if family.1 != Safi::Unicast {
                continue;
            }
            if orf.is_some_and(|gated| gated.contains(&family)) {
                return None;
            }
            if selection.is_some_and(|selection| selection.may_hold_family(family))
                && !self
                    .live_family_beside_hold(family)
                    .is_some_and(|other| sendable.contains(&other))
            {
                return None;
            }
            families.push(OwedFamily::of(family).expect("unicast can be owed"));
        }
        Some(families)
    }

    /// The unicast families of `peer`'s private first table when it goes out
    /// in pages, or `None` when it goes out in one turn. `pending` is the
    /// record of a waiting registration; its session state is read from the
    /// record until registration installs the peer maps. In doubt it returns
    /// `None`, so a busy walk never admits a client that would send its table
    /// in one turn.
    pub(super) fn first_table_page_families(
        &self,
        peer: PeerId,
        pending: Option<&super::LiveSessionRecord>,
    ) -> Option<Vec<OwedFamily>> {
        let families = self.first_table_families_in(peer, pending)?;
        // A session with Add-Path send, an ORR vantage, a peer-context export
        // policy, conditional advertisements, or slow-peer isolation, or that
        // started as the only neighbor, never joins an update group, so a
        // waiting one needs no look at the group it would get.
        let eligible_private = self.started_alone(peer, pending)
            || self.orr_vantage_in(peer, pending).is_some()
            || self
                .export_policy_in(peer, pending)
                .is_some_and(super::PolicyChain::requires_peer_context)
            || self.peer_has_conditional_advertisements(peer)
            || self.slow_isolated_peers.contains(&peer)
            || families.iter().any(|family| {
                self.add_path_send_max_for_family_in(peer, family.afi_safis()[0], pending) > 0
            });
        if self.loc_rib.len() < self.initial_member_replay_min_routes()
            || !eligible_private
            || self.grouped_member_of(peer).is_some()
            || self
                .adj_ribs_out
                .get(&peer)
                .is_some_and(|out| !out.is_empty())
        {
            return None;
        }
        (self.owes_no_resync(peer) && self.private_pages_allowed(peer, &families, pending))
            .then_some(families)
    }

    /// Whether the unicast `families` of `peer`, which is in no update group,
    /// can go out in pages.
    fn private_pages_allowed(
        &self,
        peer: PeerId,
        families: &[OwedFamily],
        pending: Option<&super::LiveSessionRecord>,
    ) -> bool {
        !families.is_empty()
            && !self.outbound_closing
            // Registration installs the credit entry of a waiting session.
            && (pending.is_some() || self.outbound_credit.contains_key(&peer))
            && !self.outbound_prefix_limits.contains_key(&peer)
            && !self.configured_outbound_limit(peer)
    }

    /// Start `peer`'s export-policy reload in pages, if it was in no update
    /// group `before` the change and is in none now. The new policy is
    /// installed. The caller next marks `peer` dirty and runs its resync,
    /// which leaves unicast to the open scan ([`Self::restart_first_table`]):
    /// every key of the Loc-RIB is compared with what the client was sent. A
    /// clean client was sent no other key, and the change log has the later
    /// removals. When this declines, the resync sends the difference in one
    /// turn.
    pub(super) fn start_private_reload(&mut self, peer: PeerId, before: Option<usize>) {
        if before.is_some()
            || self.grouped_member_of(peer).is_some()
            || self.loc_rib.first_table_open(peer)
            || self.loc_rib.len() < self.initial_member_replay_min_routes()
        {
            return;
        }
        if self.owes_no_resync(peer) && self.open_private_scan(peer) {
            #[cfg(test)]
            super::slice_timing::record_work("paged_private_reloads", 1);
        } else {
            self.note_paced_fallback(
                PacedJob::ReloadBuild,
                PacedFallbackCause::IneligibleShape,
                peer,
            );
        }
    }

    /// A reload requires a clean client. A resync also visits what a dirty
    /// client held when it lost its cursor.
    fn open_private_scan(&mut self, peer: PeerId) -> bool {
        // What a regroup left behind can name rows without a route.
        let residue = self.pending_extra_withdraws.contains_key(&peer)
            || self.pending_group_admitted.contains_key(&peer)
            || self.pending_regroup_baseline.contains_key(&peer);
        // The paged return of a slow client to its group reads a table that is
        // complete under this policy.
        let returns_to_group =
            self.slow_isolated_peers.contains(&peer) && self.slow_rejoin_key(peer).is_some();
        let Some(families) = self.first_table_families(peer).filter(|families| {
            !residue && !returns_to_group && self.private_pages_allowed(peer, families, None)
        }) else {
            return false;
        };
        for family in families {
            self.owe_whole_family(peer, family);
        }
        self.unsettle(peer);
        self.loc_rib.start_first_table_scan(peer, true);
        true
    }

    /// The policy of `peer` changed, and what it owes carries the difference.
    /// It is pending until that was sent, also when the client is not dirty.
    pub(super) fn unsettle(&mut self, peer: PeerId) {
        // `dirty_since` outlives its episode.
        let dirty = self.dirty_peers.contains(&peer);
        let marked = self.dirty_since.get(&peer).filter(|_| dirty);
        let since = marked.map_or_else(tokio::time::Instant::now, |episode| episode.since);
        self.pend_live_replay(peer, since);
        self.unsettle_since(peer, since);
    }

    /// A source departure ended: its last pages can have logged more for
    /// these `clients`.
    pub(super) fn unsettle_all(&mut self, clients: HashMap<PeerId, tokio::time::Instant>) {
        for (peer, since) in clients {
            self.unsettle_since(peer, since);
        }
    }

    fn unsettle_since(&mut self, peer: PeerId, since: tokio::time::Instant) {
        if let Some(mut owing) = self.take_owing(peer) {
            owing.unsettle(since);
            self.put_owing(peer, owing);
        }
    }

    /// Whether the log up to a fixed point completes `family`: for
    /// End-of-RIB, or for a policy change whose table scan is through.
    fn cursor_walks_to_mark(&self, peer: PeerId, owing: &PeerOwing, family: OwedFamily) -> bool {
        let pair = family.afi_safis()[0];
        self.eor_waits_only_on_cursor(peer, pair)
            || (owing.unsettled & family.bit() != 0
                && !self.loc_rib.first_table_open(peer)
                && !self.owed_release_open(pair))
    }

    /// Clients that may still hold what an earlier policy let through although
    /// they are not dirty, each with the start of that change.
    pub(super) fn private_reloads(
        &self,
    ) -> impl Iterator<Item = (PeerId, tokio::time::Instant)> + '_ {
        let departing = self.source_departure.iter();
        let waiting = departing.flat_map(|work| work.unsettled.keys());
        let peers = self.owing_peers.iter().chain(
            // Each client once: a later change can owe again.
            waiting.filter(|peer| !self.owing_peers.contains(peer)),
        );
        peers.filter_map(|&peer| Some((peer, self.private_reload_since(peer)?)))
    }

    pub(super) fn private_reload_since(&self, peer: PeerId) -> Option<tokio::time::Instant> {
        let departing = self.source_departure.as_ref();
        let waiting = departing.and_then(|work| work.unsettled.get(&peer).copied());
        let waiting = waiting.filter(|_| self.outbound_peers.contains_key(&peer));
        waiting.or_else(|| self.owing(peer)?.unsettled_since)
    }

    /// Whether the busy registration walk may take `record` in pages without
    /// holding queued input. Registration also sends every other negotiated
    /// family in that turn, so only IPv4/IPv6 unicast may have rows; an empty
    /// `FlowSpec` table is allowed as in a grouped client's paced shape.
    pub(super) fn first_table_walk_pages(
        &self,
        peer: PeerId,
        record: &super::LiveSessionRecord,
    ) -> bool {
        if self.first_table_page_families(peer, Some(record)).is_none() {
            return false;
        }
        let empty_flowspec = self.loc_rib.flowspec_len() == 0;
        record.sendable_families.iter().all(|&family| {
            matches!(family, (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast))
                || (empty_flowspec
                    && matches!(
                        family,
                        (Afi::Ipv4 | Afi::Ipv6, Safi::FlowSpec | Safi::FlowSpecVpn)
                    ))
        })
    }

    /// Start `peer`'s first table in pages, in the send of a fresh
    /// registration: owe its unicast families whole, so that every later
    /// change is logged for it, and read their keys from the Loc-RIB a page
    /// at a time ([`Self::take_first_table_page`]). `false` when the table
    /// has to go out in this turn.
    pub(super) fn start_first_table(&mut self, peer: PeerId) -> bool {
        let Some(families) = self.first_table_page_families(peer, None) else {
            return false;
        };
        for family in families {
            self.owe_whole_family(peer, family);
        }
        self.loc_rib.start_first_table_scan(peer, false);
        #[cfg(test)]
        super::slice_timing::record_work("paged_first_tables", 1);
        true
    }

    /// Labeled unicast is private even beside a grouped VPN. Only registration
    /// starts it: Route Target interest never gates or restarts this scan.
    pub(super) fn start_private_labeled_tables(&mut self, peer: PeerId) -> bool {
        if self.loc_rib.labeled_len() < self.initial_member_replay_min_routes()
            || !self
                .peer_sendable_families
                .get(&peer)
                .is_some_and(|families| families.iter().any(|f| f.1 == Safi::LabeledUnicast))
        {
            return false;
        }
        if !self.owing_peer_in_scope(peer)
            || self.peer_labeled_add_path_send(peer)
            || self.outbound_prefix_limits.contains_key(&peer)
            || self
                .adj_ribs_out
                .get(&peer)
                .is_some_and(|out| out.labeled_len() != 0)
            || OwedFamily::LABELED
                .into_iter()
                .any(|family| self.owes(peer, family.afi_safis()[0]))
        {
            self.note_paced_fallback(
                PacedJob::InitialReplay,
                PacedFallbackCause::IneligibleShape,
                peer,
            );
            return false;
        }
        self.start_private_scans(peer, &OwedFamily::LABELED);
        true
    }

    /// A fresh session or its first interest has no earlier private rows to
    /// withdraw. Subscribe before reading buckets: changes behind the scan
    /// and withdrawals then follow the inventory in the ordinary owed log.
    pub(super) fn start_private_vpn_tables(&mut self, peer: PeerId) -> bool {
        let Some(sendable) = self.peer_sendable_families.get(&peer) else {
            return false;
        };
        let vpn = sendable.iter().any(|f| f.1 == Safi::MplsVpn);
        let evpn = sendable.contains(&(Afi::L2Vpn, Safi::Evpn));
        let min = self.initial_member_replay_min_routes();
        if !(vpn && self.loc_rib.vpn_len() >= min || evpn && self.loc_rib.evpn_len() >= min) {
            return false;
        }
        if !self.owing_peer_in_scope(peer)
            || self.owing(peer).is_some_and(|owing| {
                OwedFamily::ALL
                    .into_iter()
                    .any(|family| !OwedFamily::LABELED.contains(&family) && owing.owes(family))
            })
            || self.outbound_prefix_limits.contains_key(&peer)
            || (vpn
                && (self.vpn_grouped_member_of(peer).is_some()
                    || self.peer_vpn_add_path_send(peer)))
            || (evpn
                && (!self.owing_family_in_scope(peer, OwedFamily::EVPN)
                    || self.evpn_recovery_reset_pending(peer)))
            || self
                .adj_ribs_out
                .get(&peer)
                .is_some_and(|out| out.vpn_len() != 0 || out.evpn_len() != 0)
        {
            self.note_paced_fallback(
                PacedJob::InitialReplay,
                PacedFallbackCause::IneligibleShape,
                peer,
            );
            return false;
        }
        self.start_private_scans(peer, &OwedFamily::VPN);
        true
    }

    fn start_private_scans(&mut self, peer: PeerId, families: &[OwedFamily]) {
        for &family in families {
            let pair = family.afi_safis()[0];
            if self.peer_sendable_families[&peer].contains(&pair) && !self.selection_deferred(pair)
            {
                self.loc_rib.set_vpn_scan(peer, pair, Some((0, 0)));
                self.owe_whole_family(peer, family);
            }
        }
    }

    /// Compare `peer`'s VPN table with its changed interest in pages, as far
    /// as it is still owed whole: its own scan starts over. Returns the VPN
    /// families that it is not owed whole.
    pub(super) fn restart_vpn_scans(&mut self, peer: PeerId) -> Vec<OwedFamily> {
        let mut settled = Vec::new();
        for family in [OwedFamily::VPNV4, OwedFamily::VPNV6] {
            let pair = family.afi_safis()[0];
            if self.owing(peer).is_some_and(|o| o.is_whole(family)) {
                // The End-of-RIB waits for the new pages too.
                self.restart_marker_walk(peer, pair);
                self.loc_rib.restart_vpn_scan(peer, pair);
            } else if self.peer_sendable_families[&peer].contains(&pair) {
                settled.push(family);
            }
        }
        settled
    }

    fn vpn_discovery(&self, peer: PeerId, pair: (Afi, Safi)) -> Option<u16> {
        match pair.1 {
            Safi::MplsVpn | Safi::Evpn | Safi::LabeledUnicast => {
                self.loc_rib.vpn_scan_rewinds(peer, pair)
            }
            _ => None,
        }
    }

    /// Keep the private cursors enrolled until the family inventory is complete.
    pub(super) fn set_owed_release_open(&mut self, family: (Afi, Safi), open: bool) {
        if let Some(family) = OwedFamily::of(family).filter(|family| family.is_unicast()) {
            self.owed_rows[family.unicast_index()].release_open = open;
        }
    }

    pub(super) fn owed_release_open(&self, family: (Afi, Safi)) -> bool {
        OwedFamily::of(family).is_some_and(|family| {
            family.is_unicast() && self.owed_rows[family.unicast_index()].release_open
        })
    }

    fn owed_rows_head(&self, list: RowCursor) -> u64 {
        match list {
            RowCursor::Evpn => self.owed_evpn_rows.head(),
            _ if let Some(i) = list.bgpls_index() => self.owed_bgpls_rows[i].head(),
            _ if let Some(i) = list.flow_index() => self.owed_flowspec_rows[i].head(),
            RowCursor::Vpnv4 | RowCursor::Vpnv6 => self.owed_vpn_rows[vpn_list(list)].head(),
            _ => self.owed_rows[list as usize].head(),
        }
    }

    fn owed_rows_starting(&mut self, list: RowCursor) -> &mut Vec<(PeerId, u64)> {
        match list {
            RowCursor::Evpn => &mut self.owed_evpn_rows.starting,
            _ if let Some(i) = list.bgpls_index() => &mut self.owed_bgpls_rows[i].starting,
            _ if let Some(i) = list.flow_index() => &mut self.owed_flowspec_rows[i].starting,
            RowCursor::Vpnv4 | RowCursor::Vpnv6 => &mut self.owed_vpn_rows[vpn_list(list)].starting,
            _ => &mut self.owed_rows[list as usize].starting,
        }
    }

    /// A pass has just logged keys in `list`: for every cursor
    /// [`Self::owe_whole_family`] started there since the last such log,
    /// this was its starting log. In production that is a selection
    /// release, which logs its whole inventory from one hash set right
    /// after owing the family (`recompute_released_selection_family`).
    /// The walk's estimate may extrapolate up to the head
    /// ([`PeerOwing::walk_head`]), and never past it: later passes append
    /// in arrival order. A receiver whose walk has since ended or
    /// restarted is skipped, and so is one whose cursor no longer waits for
    /// its starting log ([`PeerOwing::walk_starting`]): a later byte-cap
    /// start at the same position is not this entry's walk.
    fn seal_walk_starts(&mut self, list: RowCursor) {
        let starting = std::mem::take(self.owed_rows_starting(list));
        if starting.is_empty() {
            return;
        }
        let (index, head) = (list as usize, self.owed_rows_head(list));
        for (peer, start) in starting {
            self.replacement_checkpoint(false);
            if let Some(owing) = self
                .outbound_credit
                .get_mut(&peer)
                .and_then(|entry| entry.owing.as_deref_mut())
                && owing.is_whole(OwedFamily::CURSORS[index])
                && owing.cursor[index] == start
                && owing.walk_starting[index]
            {
                owing.walk_starting[index] = false;
                owing.walk_head[index] = head;
            }
        }
    }

    /// Families without a per-peer set copy directly from the shared log.
    /// A barrier takes the suffix in one operation but still serves readiness.
    fn append_log_page<K: Clone + Ord>(
        &self,
        rows: &OwedRows<K>,
        cursor: u64,
        budget: usize,
        mut add: impl FnMut(&K) -> usize,
    ) -> (usize, u64) {
        let mut read = 0usize;
        let mut units = 0;
        for (&sequence, key) in rows.order.range(cursor.saturating_add(1)..) {
            read += 1;
            units += add(key);
            if budget == usize::MAX {
                if read.is_multiple_of(CHUNK_ROWS) {
                    #[cfg(test)]
                    if let Some(observe) = &self.replacement_readiness_test_hook {
                        observe("before_cursor_page_checkpoint");
                    }
                    self.replacement_checkpoint(false);
                    #[cfg(test)]
                    if let Some(observe) = &self.replacement_readiness_test_hook {
                        observe("after_cursor_page_checkpoint");
                    }
                }
            } else if units >= budget || read == CHUNK_ROWS {
                return (read, sequence);
            }
        }
        (read, rows.head())
    }

    /// Append a charged page, or the whole remainder for a barrier. Fit
    /// variable-size rules in log order, before unordered diff staging.
    fn append_cursor(
        &self,
        drain: &mut OwingDrain,
        list: RowCursor,
        cursor: u64,
        scope: DrainScope,
    ) -> (usize, u64) {
        let barrier = drain.budget == usize::MAX;
        if let Some(i) = list.flow_index() {
            return self.append_log_page(
                &self.owed_flowspec_rows[i],
                cursor,
                drain.budget,
                |(rd, rule)| {
                    drain.flowspec.insert(FlowSpecKey {
                        afi: drain.family.afi_safis()[0].0,
                        rd: *rd,
                        rule: rule.as_ref().clone(),
                    });
                    if barrier {
                        0
                    } else {
                        1 + crate::outbound_credit::flowspec_extra(rule)
                    }
                },
            );
        }
        if let Some(i) = list.bgpls_index() {
            return self.append_log_page(&self.owed_bgpls_rows[i], cursor, drain.budget, |row| {
                drain.bgpls.insert(row.0.clone());
                1
            });
        }
        let count = if barrier {
            usize::MAX
        } else {
            self.owing_step_keys(drain.peer, drain.family, drain.budget)
        };
        let (mut keys, position): (Vec<_>, _) = match list {
            RowCursor::Evpn => {
                let (keys, position) = self.owed_evpn_rows.after(cursor, count);
                (keys.into_iter().map(OwedKey::Evpn).collect(), position)
            }
            RowCursor::Vpnv4 | RowCursor::Vpnv6 => {
                let (keys, position) = self.owed_vpn_rows[vpn_list(list)].after(cursor, count);
                (keys.into_iter().map(OwedKey::Vpn).collect(), position)
            }
            _ => {
                let wrap = if drain.family.is_unicast() {
                    OwedKey::Unicast
                } else {
                    OwedKey::Labeled
                };
                let (keys, position) = self.owed_rows[list as usize].after(cursor, count);
                (keys.into_iter().map(wrap).collect(), position)
            }
        };
        if scope == DrainScope::Exempt {
            keys.retain(|key| self.owed_key_exempt(drain.peer, key));
        }
        let read = keys.len();
        drain.add_keys(keys);
        (read, position)
    }

    fn append_sweep(
        &self,
        drain: &mut OwingDrain,
        list: RowCursor,
        from: u64,
        after: Option<&SweepRange>,
    ) -> (usize, Option<SweepRange>) {
        if let Some(i) = list.flow_index() {
            let after = after.map(|key| match key {
                SweepRange::Flow(k) => k,
                _ => unreachable!(),
            });
            let mut units = 0;
            let (read, resume) = self.owed_flowspec_rows[i].sweep(from, after, |(rd, rule)| {
                units += 1 + crate::outbound_credit::flowspec_extra(rule);
                drain.flowspec.insert(FlowSpecKey {
                    afi: drain.family.afi_safis()[0].0,
                    rd: *rd,
                    rule: rule.as_ref().clone(),
                });
                units >= drain.budget
            });
            return (read, resume.map(SweepRange::Flow));
        }
        if let Some(i) = list.bgpls_index() {
            let after = after.map(|key| match key {
                SweepRange::BgpLs(k) => k,
                _ => unreachable!(),
            });
            let (read, resume) = self.owed_bgpls_rows[i].sweep(from, after, |row| {
                drain.bgpls.insert(row.0.clone());
                drain.bgpls.len() >= drain.budget
            });
            return (read, resume.map(SweepRange::BgpLs));
        }
        let count = self.owing_step_keys(drain.peer, drain.family, drain.budget);
        match list {
            RowCursor::Evpn => {
                let after = after.map(|key| match key {
                    SweepRange::Evpn(k) => k,
                    _ => unreachable!(),
                });
                let (read, resume) = self.owed_evpn_rows.sweep(from, after, |key| {
                    drain.evpn.insert(*key);
                    drain.evpn.len() == count
                });
                (read, resume.map(SweepRange::Evpn))
            }
            RowCursor::Vpnv4 | RowCursor::Vpnv6 => {
                let after = after.map(|key| match key {
                    SweepRange::Vpn(k) => k,
                    _ => unreachable!(),
                });
                let (read, resume) = self.owed_vpn_rows[vpn_list(list)].sweep(from, after, |key| {
                    drain.vpn.insert(*key);
                    drain.vpn.len() == count
                });
                (read, resume.map(SweepRange::Vpn))
            }
            _ => {
                let after = after.map(|key| match key {
                    SweepRange::Prefix(k) => k,
                    _ => unreachable!(),
                });
                let (read, resume) = self.owed_rows[list as usize].sweep(from, after, |key| {
                    if drain.family.is_unicast() {
                        drain.unicast.insert(*key);
                        drain.unicast.len() == count
                    } else {
                        drain.labeled.insert(*key);
                        drain.labeled.len() == count
                    }
                });
                (read, resume.map(SweepRange::Prefix))
            }
        }
    }

    pub(super) fn restart_marker_walk(&mut self, peer: PeerId, family: (Afi, Safi)) {
        if let Some(i) = OwedFamily::of(family).and_then(OwedFamily::cursor_index)
            && let Some(owing) = self
                .outbound_credit
                .get_mut(&peer)
                .and_then(|p| p.owing.as_mut())
        {
            owing.marker[i] = MarkerWalk::Idle;
            owing.walk_again &= !OwedFamily::CURSORS[i].bit();
        }
    }

    /// Only later logged changes may follow the marker. In particular the
    /// kept set includes keys a page could not stage, even on its last step.
    /// While a table scan is open, the log alone does not cover the family.
    pub(super) fn owes_before_marker(&self, peer: PeerId, pair: (Afi, Safi)) -> bool {
        if let Some(family) = OwedFamily::of(pair)
            && let Some(i) = family.cursor_index()
            && let Some(owing) = self.owing(peer)
            && matches!(owing.marker[i], MarkerWalk::Covered)
            && !(family.is_unicast() && self.loc_rib.first_table_open(peer))
            && self.live_cursor(peer, owing, i).is_some()
        {
            return owing.keyed_len(family) != 0 || self.owed_release_open(pair);
        }
        self.owes(peer, pair)
    }

    /// `peer`'s position in cursor family `index`'s shared list, or `None`
    /// when `owing` holds no cursor there or the owed-row cap evicted the
    /// receiver ([`Self::owed_row_evicted`]): the entries after an evicted
    /// position were dropped, so nothing reads the list from it. Every
    /// reader of a position asks here first (a drain step through
    /// [`Self::owed_family_drainable`]).
    fn live_cursor(&self, peer: PeerId, owing: &PeerOwing, index: usize) -> Option<u64> {
        (owing.is_whole(OwedFamily::CURSORS[index])
            && !self.owed_row_evicted.contains(&peer)
            && !self.owes_held_rebuild(peer, OwedFamily::CURSORS[index]))
        .then(|| owing.cursor[index])
    }

    /// Whether `peer` owes anything of `family` (keys or the whole family).
    pub(super) fn owes(&self, peer: PeerId, family: (Afi, Safi)) -> bool {
        OwedFamily::of(family).is_some_and(|family| {
            self.owes_held_rebuild(peer, family)
                || self.owing(peer).is_some_and(|owing| owing.owes(family))
        })
    }

    /// Whether `family` toward `peer` is held in the peer's own Adj-RIB-Out
    /// and so may owe keys: group-owned and handoff EVPN families keep
    /// slice 1a's path.
    pub(super) fn owing_family_in_scope(&self, peer: PeerId, family: OwedFamily) -> bool {
        match OwedFamily::KEYED
            .get(usize::from(family.0))
            .map(|spec| spec.0)
        {
            Some(KeyedOwner::UnicastGroup) => self.grouped_member_of(peer).is_none(),
            Some(KeyedOwner::VpnGroup) => self.vpn_grouped_member_of(peer).is_none(),
            Some(KeyedOwner::EvpnGroup) => {
                self.evpn_grouped_member_of(peer).is_none() && !self.has_private_evpn_handoff(peer)
            }
            Some(KeyedOwner::Peer) | None => true,
        }
    }

    /// Whether owed-key management applies to `peer` now: not dirty or
    /// forced (its resync covers every family), not closing.
    pub(super) fn owing_peer_in_scope(&self, peer: PeerId) -> bool {
        self.owes_no_resync(peer) && self.outbound_credit.contains_key(&peer)
    }

    /// Whether no resync covers `peer` and outbound is not closing.
    fn owes_no_resync(&self, peer: PeerId) -> bool {
        !self.outbound_closing
            && !self.dirty_peers.contains(&peer)
            && !self.force_outbound_peers.contains(&peer)
    }

    /// Whether a new route target membership of `peer` can go out as a pass
    /// of the VPN and EVPN rows alone. A receiver that is behind, whose
    /// routes wait for a restart or its release, or that still gets a table
    /// in pages normally takes a resync. While a labeled first table is
    /// open, keep its place and restage just the RT-filtered families.
    pub(super) fn settled_for_membership_change(&self, peer: PeerId) -> bool {
        self.owing_peer_in_scope(peer)
            && !self.selection_deferred_any()
            && self.selection_release_staging.is_none()
            && !self.release_resync_waits(peer)
            && !self.is_initial_member_replay(peer)
            && self.owing(peer).is_none_or(|owing| {
                owing.whole == 0
                    || OwedFamily::LABELED
                        .into_iter()
                        .any(|family| self.vpn_discovery(peer, family.afi_safis()[0]).is_some())
            })
    }

    /// Drop owed state recorded for an earlier session of `peer`.
    fn fence_owing(&mut self, peer: PeerId) {
        let current = self.outbound_session_ids.get(&peer).copied();
        if self
            .owing(peer)
            .is_some_and(|owing| Some(owing.session_id) != current)
        {
            self.drop_peer_owing(peer);
        }
    }

    /// The gate a private-family producer applies before staging `family`
    /// toward `peer`. The credit limit is read from the current peer count
    /// at every call.
    pub(super) fn owing_gate(&mut self, peer: PeerId, family: OwedFamily) -> OwingGate {
        if !self.owing_peer_in_scope(peer) || !self.owing_family_in_scope(peer, family) {
            return OwingGate::UNBOUNDED;
        }
        self.fence_owing(peer);
        if let Some(owing) = self.owing(peer) {
            if owing.is_whole(family) {
                return OwingGate::Whole;
            }
            if owing.keyed_len(family) != 0 {
                return OwingGate::Owe;
            }
        }
        let limit = self.outbound_row_credit();
        let units = self.outbound_credit[&peer].credit.units();
        if units >= limit
            || self.outbound_channel_full(peer)
            || self.eor_retry_precedes_data(peer, family.afi_safis())
        {
            OwingGate::Owe
        } else {
            OwingGate::Stream {
                row_budget: limit - units,
            }
        }
    }

    /// The byte cap of `peer`'s `family` set: a quarter of the family's
    /// Loc-RIB plus the peer's Adj-RIB-Out, in bytes at the per-key cost that
    /// sizes the 64-key floor, and at least that floor.
    fn owing_theta(&self, peer: PeerId, family: OwedFamily) -> usize {
        let floor = self
            .owing_theta_floor
            .unwrap_or_else(|| 64 * family.key_cost());
        let local = self.loc_rib.family_lens();
        let out = self.adj_ribs_out.get(&peer);
        let sent = out.map(crate::adj_rib_out::AdjRibOut::family_lens);
        let pick = |lens: Option<crate::loc_rib::FamilyLens>,
                    f: fn(&crate::loc_rib::FamilyLens) -> usize| {
            lens.as_ref().map_or(0, f)
        };
        let size = match family {
            OwedFamily::IPV4_UNICAST => local.unicast[0] + pick(sent, |l| l.unicast[0]),
            OwedFamily::IPV6_UNICAST => local.unicast[1] + pick(sent, |l| l.unicast[1]),
            OwedFamily::IPV4_LABELED => local.labeled[0] + pick(sent, |l| l.labeled[0]),
            OwedFamily::IPV6_LABELED => local.labeled[1] + pick(sent, |l| l.labeled[1]),
            OwedFamily::VPNV4 => local.vpn[0] + pick(sent, |l| l.vpn[0]),
            OwedFamily::VPNV6 => local.vpn[1] + pick(sent, |l| l.vpn[1]),
            OwedFamily::EVPN => {
                self.loc_rib.evpn_len() + out.map_or(0, crate::adj_rib_out::AdjRibOut::evpn_len)
            }
            _ => 0,
        };
        // A quarter of the family, in the same bytes a key costs at the floor.
        floor.max((size / 4).saturating_mul(family.key_cost()))
    }

    /// Record `keys` as owed to `peer`: each key the peer could still need
    /// is inserted, and one it cannot is cancelled. A set past its byte cap
    /// is replaced by owing its family whole.
    pub(super) fn mark_owed(&mut self, peer: PeerId, keys: impl IntoIterator<Item = OwedKey>) {
        self.mark_owed_inner(peer, keys, false);
    }

    /// [`Self::mark_owed`] for keys no pass logged in the shared list (a
    /// change in what one receiver may be sent, with every winner as it
    /// was): under a cursor they join the receiver's own set, which drains
    /// ahead of the cursor, so a key the cursor has already read is visited
    /// again for this receiver alone.
    pub(super) fn mark_owed_unlogged(
        &mut self,
        peer: PeerId,
        keys: impl IntoIterator<Item = OwedKey>,
    ) {
        self.mark_owed_inner(peer, keys, true);
    }

    fn mark_owed_inner(
        &mut self,
        peer: PeerId,
        keys: impl IntoIterator<Item = OwedKey>,
        unlogged: bool,
    ) {
        let mut keys = keys.into_iter().peekable();
        if keys.peek().is_none() {
            return;
        }
        let session_id = self.outbound_session_ids.get(&peer).copied().unwrap_or(0);
        let mut owing = self
            .take_owing(peer)
            .unwrap_or_else(|| Box::new(PeerOwing::new(session_id)));
        let sendable = self.peer_sendable_families.get(&peer);
        let mut rejected = None;
        let mut pending_otc = None;
        let mut touched = 0u16;
        let mut evpn_cursor_started = false;
        for key in keys {
            self.replacement_checkpoint(false);
            let family = key.family();
            if !sendable.is_some_and(|families| families.contains(&family.afi_safis()[0])) {
                continue;
            }
            if owing.is_whole(family) {
                let Some(index) = family.cursor_index().filter(|_| unlogged) else {
                    continue;
                };
                // What this receiver accepts changed with no key logged, so
                // the rows its walk committed before now are no sample of
                // the keys ahead: the walk makes no estimate.
                owing.forget_walk_sample(index);
            }
            touched |= family.bit();
            if self.owed_key_kept(peer, &key, &mut rejected, &mut pending_otc) {
                #[cfg(test)]
                self.owing_log
                    .entry(peer)
                    .or_default()
                    .insert((wire(family.afi_safis()[0]), Some(key.render())));
                let exempt = self.owed_key_exempt(peer, &key);
                owing.insert(key, exempt);
            } else {
                owing.remove(&key);
            }
        }
        if let Some(mut keys) = rejected {
            super::retire_hash_set(&mut keys, &mut || self.replacement_checkpoint(false));
        }
        if let Some(mut prefixes) = pending_otc {
            super::retire_hash_set(&mut prefixes, &mut || self.replacement_checkpoint(false));
        }
        for family in OwedFamily::ALL {
            // A live cursor stays where it is however large an unlogged
            // mark makes its set: the keys it has not read are named only
            // after its position.
            if touched & family.bit() != 0
                && !owing.is_whole(family)
                && owing.set_bytes(family) > self.owing_theta(peer, family)
            {
                if let Some(list) = family.row_cursor() {
                    owing.start_cursor(list as usize, self.owed_rows_head(list));
                    evpn_cursor_started |= family == OwedFamily::EVPN;
                } else {
                    owing.flip_whole(family);
                }
                self.note_owing_whole(peer, family);
            }
        }
        // A cancellation may have been a family's last owed key: a marker
        // that waited only for those keys leaves once this pass is over.
        let settled = self.eor.owes_peer(peer)
            && OwedFamily::ALL.into_iter().any(|family| {
                touched & family.bit() != 0
                    && !owing.owes(family)
                    && family
                        .afi_safis()
                        .iter()
                        .any(|&afi_safi| self.eor.owes(peer, afi_safi))
            });
        self.put_owing(peer, owing);
        if settled {
            self.defer_eor_settle(peer);
        }
        if evpn_cursor_started {
            self.owe_parked_evpn_fanout(peer);
        }
    }

    /// Re-insert keys a drain popped and did not stage: they were owed.
    fn reinsert_owed(&mut self, peer: PeerId, keys: Vec<OwedKey>) {
        if keys.is_empty() {
            return;
        }
        let session_id = self.outbound_session_ids.get(&peer).copied().unwrap_or(0);
        let mut owing = self
            .take_owing(peer)
            .unwrap_or_else(|| Box::new(PeerOwing::new(session_id)));
        for key in keys {
            // A cursor is already past the key: it goes to the set.
            if key.family().has_cursor() || !owing.is_whole(key.family()) {
                let exempt = self.owed_key_exempt(peer, &key);
                owing.insert(key, exempt);
            }
        }
        self.put_owing(peer, owing);
    }

    /// Owe `family` whole to `peer` (a whole-only family's refusal, a
    /// selection release). A cursor family starts its cursor at the head of
    /// the shared list, so the caller's pass must carry every key the
    /// receiver may lack; a cursor already running is left where it is.
    pub(super) fn owe_whole_family(&mut self, peer: PeerId, family: OwedFamily) {
        let session_id = self.outbound_session_ids.get(&peer).copied().unwrap_or(0);
        let mut owing = self
            .take_owing(peer)
            .unwrap_or_else(|| Box::new(PeerOwing::new(session_id)));
        let started = !owing.is_whole(family);
        if started {
            if let Some(list) = family.row_cursor() {
                let head = self.owed_rows_head(list);
                owing.start_cursor(list as usize, head);
                // The caller's pass logs the keys next: a release's
                // inventory, from one hash set. Only sampled tables
                // need a starting position for the presize estimate.
                if self.walk_table_lens(peer, family).is_some()
                    && self.vpn_discovery(peer, family.afi_safis()[0]).is_none()
                {
                    owing.walk_starting[list as usize] = true;
                    self.owed_rows_starting(list).push((peer, head));
                }
            } else {
                owing.flip_whole(family);
            }
            self.note_owing_whole(peer, family);
        }
        self.put_owing(peer, owing);
        if started && family == OwedFamily::EVPN {
            self.owe_parked_evpn_fanout(peer);
        }
    }

    fn note_owing_whole(&mut self, peer: PeerId, family: OwedFamily) {
        self.metrics.record_rib_outbound_owing_flip();
        #[cfg(test)]
        for &afi_safi in family.afi_safis() {
            self.owing_log
                .entry(peer)
                .or_default()
                .insert((wire(afi_safi), None));
        }
        #[cfg(not(test))]
        let _ = (peer, family);
    }

    /// A resync committed (or found nothing to send) for `peer`: it covered
    /// every family it enumerated. A selection hold can hide rows, and an
    /// open producer can still append more. `FlowSpec` always diffs against
    /// every admitted rule, even during a hold. Discard its old position
    /// (possibly evicted); release enrolls a fresh walk of all winners.
    pub(super) fn owing_resync_covered(&mut self, peer: PeerId) {
        self.settle_limit_inventory(peer, None);
        let first_table = self.loc_rib.first_table_open(peer);
        let Some(mut owing) = self.take_owing(peer) else {
            return;
        };
        let cursors = OwedFamily::CURSORS.map(|family| owing.is_whole(family));
        for family in OwedFamily::ALL {
            if family.is_unicast() && first_table {
                // The resync left these rows to the pages.
                continue;
            }
            if family.is_flowspec()
                || !family.afi_safis().iter().any(|&afi_safi| {
                    self.selection_deferred(afi_safi) || self.owed_release_open(afi_safi)
                })
            {
                let pair = family.afi_safis()[0];
                if self.vpn_discovery(peer, pair).is_some() {
                    self.note_paced_fallback(
                        PacedJob::InitialReplay,
                        PacedFallbackCause::AlreadyDirty,
                        peer,
                    );
                    self.loc_rib.set_vpn_scan(peer, pair, None);
                }
                owing.clear_family(family);
            } else if let Some(index) = family.cursor_index() {
                // The resync restaged the table under what the receiver
                // accepts now (the change that made it dirty included): a
                // walk kept past it makes no estimate from rows before it.
                // Defense in depth: no VPN, labeled or EVPN step runs while
                // the family is deferred, and every way out relogs it.
                owing.forget_walk_sample(index);
            }
        }
        let ended = OwedFamily::CURSORS.map(|family| owing.is_whole(family)) != cursors;
        self.put_owing(peer, owing);
        if ended {
            self.trim_owed_rows();
        }
    }

    /// Whether owed `key` is exempt from a GR selection hold: a local host or
    /// BLACKHOLE route offers it, or `peer` holds a locally sourced row.
    /// Staging uses the original provenance to preserve frozen local rows.
    fn owed_key_exempt(&self, peer: PeerId, key: &OwedKey) -> bool {
        use super::helpers::unicast_deferral_exempt;
        let OwedKey::Unicast(prefix) = key else {
            return false;
        };
        self.ribs
            .get(&super::helpers::LOCAL_PEER)
            .is_some_and(|rib| rib.iter_prefix(prefix).any(unicast_deferral_exempt))
            || self.adj_ribs_out.get(&peer).is_some_and(|out| {
                out.iter_prefix(prefix)
                    .any(|route| route.peer == super::helpers::LOCAL_PEER)
            })
    }

    /// Whether `peer` may still need `key`: the key has a candidate, the
    /// peer holds it, the family carries recovery residue, or a per-key
    /// record (a rejection, an OTC block, a policy denial, a GR carried
    /// withdrawal) still names it. Mirrors the resync enumeration.
    /// Both indexes belong to one peer's immutable marking pass.
    #[expect(
        clippy::too_many_lines,
        reason = "one keep-set preserves lazy overlay lookup and short-circuit order for four typed families"
    )]
    pub(super) fn owed_key_kept(
        &self,
        peer: PeerId,
        key: &OwedKey,
        rejected_index: &mut Option<FastSet<OwedKey>>,
        pending_otc_index: &mut Option<FastSet<Prefix>>,
    ) -> bool {
        use crate::update::ExactExportKey;
        let out = self.adj_ribs_out.get(&peer);
        let rejected = self.peer_unexportable.get(&peer);
        // Normalize path IDs once, only if this pass needs a cancellation lookup.
        let mut was_rejected = || {
            rejected_index
                .get_or_insert_with(|| {
                    rejected
                        .into_iter()
                        .flatten()
                        .filter_map(|key| {
                            self.replacement_checkpoint_at("owing_cancel_overlay", false);
                            match key {
                                ExactExportKey::Unicast(prefix, _) => {
                                    Some(OwedKey::Unicast(*prefix))
                                }
                                ExactExportKey::Labeled(key) => Some(OwedKey::Labeled(key.prefix)),
                                ExactExportKey::Vpn(key) => Some(OwedKey::Vpn(key.nlri_key)),
                                _ => None,
                            }
                        })
                        .collect()
                })
                .contains(key)
        };
        let unicast_residue = || {
            self.pending_extra_withdraws
                .get(&peer)
                .is_some_and(|extras| !extras.unicast.is_empty())
                || self.pending_group_admitted.contains_key(&peer)
                || self.pending_regroup_baseline.contains_key(&peer)
        };
        match key {
            OwedKey::Unicast(prefix) => {
                self.unicast_prefix_peers.prefixes.contains_key(prefix)
                    || out.is_some_and(|out| out.iter_prefix(prefix).next().is_some())
                    || unicast_residue()
                    || was_rejected()
                    || self
                        .peer_otc_blocked
                        .get(&peer)
                        .is_some_and(|blocked| blocked.contains_key(prefix))
                    || pending_otc_index
                        .get_or_insert_with(|| {
                            self.pending_otc_blocked
                                .get(&peer)
                                .into_iter()
                                .flat_map(|pending| pending.keys())
                                .map(|&(prefix, _)| {
                                    self.replacement_checkpoint_at("owing_cancel_overlay", false);
                                    prefix
                                })
                                .collect()
                        })
                        .contains(prefix)
                    || self
                        .policy_filtered_routes
                        .get(&peer)
                        .is_some_and(|history| history.contains_key(prefix))
                    || self.helper_stale_exempt.get(&peer).is_some_and(|carried| {
                        carried
                            .keys
                            .range(super::peer_lifecycle::prefix_keys(*prefix))
                            .next()
                            .is_some()
                    })
            }
            OwedKey::Labeled(prefix) => {
                self.loc_rib.get_labeled(prefix).is_some()
                    || self.peer_labeled_add_path_send(peer)
                    || out.is_some_and(|out| {
                        out.get_labeled(&crate::route::LabeledRibRouteKey {
                            prefix: *prefix,
                            path_id: 0,
                        })
                        .is_some()
                    })
                    || was_rejected()
            }
            OwedKey::Vpn(nlri_key) => {
                self.loc_rib.get_vpn(nlri_key).is_some()
                    || self.peer_vpn_add_path_send(peer)
                    || out.is_some_and(|out| {
                        out.get_vpn(&crate::route::VpnRibRouteKey {
                            nlri_key: *nlri_key,
                            path_id: 0,
                        })
                        .is_some()
                    })
                    || self
                        .pending_extra_withdraws
                        .get(&peer)
                        .is_some_and(|extras| !extras.vpn.is_empty())
                    || self.pending_group_admitted.contains_key(&peer)
                    || self.pending_regroup_baseline.contains_key(&peer)
                    || was_rejected()
            }
            OwedKey::Evpn(evpn_key) => {
                self.loc_rib.get_evpn(evpn_key).is_some()
                    || out.is_some_and(|out| out.get_evpn(evpn_key).is_some())
                    || self.evpn_recovery_handle(peer).is_some_and(|handle| {
                        matches!(self.evpn_recovery.proof(handle), Ok(Some(_)))
                    })
                    || rejected.is_some_and(|keys| keys.contains(&ExactExportKey::Evpn(*evpn_key)))
            }
        }
    }

    /// What of `family`'s owed state toward `peer` may drain now, if
    /// anything. An RFC 5291 initial-advertisement gate holds all of it. A
    /// GR selection hold holds all but what its staging exempts: local host
    /// and BLACKHOLE unicast keys, and `FlowSpec` cursor pages
    /// (staging keeps local rules and withdrawals only). The
    /// other families have no exemption and wait for the release.
    fn owed_drain_scope(
        &self,
        peer: PeerId,
        owing: &PeerOwing,
        family: OwedFamily,
    ) -> Option<DrainScope> {
        if family.afi_safis().iter().any(|afi_safi| {
            self.peer_orf_pending
                .get(&peer)
                .is_some_and(|gated| gated.contains(afi_safi))
        }) {
            return None;
        }
        if !family
            .afi_safis()
            .iter()
            .any(|&afi_safi| self.selection_deferred(afi_safi))
        {
            return Some(DrainScope::All);
        }
        if family.is_unicast() {
            // Inside the hold a cursor reads on for exempt rows only, from
            // where the hold last stopped.
            let index = family.unicast_index();
            return (owing.exempt_len(family) != 0
                || (owing.is_whole(family)
                    && owing.cursor_from(index, true) < self.owed_rows[index].head()))
            .then_some(DrainScope::Exempt);
        }
        let list = family.row_cursor()?;
        (family.is_flowspec()
            && owing.is_whole(family)
            && owing.cursor_from(list as usize, true) < self.owed_rows_head(list))
        .then_some(DrainScope::Exempt)
    }

    /// Whether rows owed to `peer` can go out now, whatever hold another
    /// family is in. No drain runs for a dirty peer, so one that owes these is
    /// not caught up when a row kept back for the hold makes it dirty.
    pub(super) fn owes_sendable_rows(&self, peer: PeerId) -> bool {
        self.owing(peer).is_some_and(|owing| {
            OwedFamily::ALL.iter().any(|&family| {
                owing.owes(family) && self.owed_drain_scope(peer, owing, family).is_some()
            })
        })
    }

    /// Whether `family` of `owing` is drainable now (`latch_free`: a whole
    /// family without a cursor needs `peer`'s operation latch).
    fn owed_family_drainable(
        &self,
        peer: PeerId,
        owing: &PeerOwing,
        family: OwedFamily,
        latch_free: bool,
    ) -> Option<DrainScope> {
        if !owing.owes(family) || (owing.is_whole(family) && !family.has_cursor() && !latch_free) {
            return None;
        }
        // The cap evicted this cursor: the tick's resync sends the family.
        if let Some(index) = family.cursor_index()
            && owing.is_whole(family)
        {
            let at = self.live_cursor(peer, owing, index)?;
            let pair = family.afi_safis()[0];
            if matches!(owing.marker[index], MarkerWalk::Covered)
                && self.eor.owes(peer, pair)
                && self.eor_retry_ready(peer, pair)
            {
                // Leave the next writer slot for the refused marker.
                return None;
            }
            if family.is_unicast()
                && self.owed_rows[index].release_open
                && owing.keyed_len(family) == 0
                && at >= self.owed_rows[index].head()
            {
                // No work until the producer appends or seals the inventory.
                return None;
            }
            if family.is_unicast()
                && owing.keyed_len(family) == 0
                && self.loc_rib.first_table_open(peer)
                && (at >= self.owed_rows[index].head()
                    || !self.loc_rib.private_reload_open(peer)
                    || owing
                        .resync
                        .as_ref()
                        .is_some_and(|job| job.walks_old_rows()))
            {
                // The log follows a first table: its next page is the next
                // work. A reloaded client has its table, so it gets changes
                // from the log while it waits for its pages.
                return None;
            }
        }
        self.owed_drain_scope(peer, owing, family)
    }

    /// Whether `peer` owes a whole family that waits only for its live
    /// operation latch: the resync timer stays armed so the latch release
    /// wakes it.
    fn owing_waits_on_latch(&self, peer: PeerId) -> bool {
        self.owing(peer).is_some_and(|owing| {
            self.outbound_operation_live(peer)
                && OwedFamily::ALL.iter().any(|&family| {
                    owing.is_whole(family)
                        && !family.has_cursor()
                        && self.owed_drain_scope(peer, owing, family).is_some()
                })
        })
    }

    /// Whether any owing peer waits on a live operation latch.
    pub(super) fn owing_latch_pending(&self) -> bool {
        self.owing_peers.iter().any(|&peer| {
            self.replacement_checkpoint(false);
            !self.dirty_peers.contains(&peer)
                && !self.force_outbound_peers.contains(&peer)
                && self.owing_waits_on_latch(peer)
        })
    }

    /// The drain ring visits even peers that did not wake the tick. Both
    /// scheduling and execution must leave the writer to a ready retry.
    fn owing_drain_blocked(&self, peer: PeerId) -> bool {
        self.dirty_peers.contains(&peer)
            || self.force_outbound_peers.contains(&peer)
            || self.eor_retry_precedes_data(peer, &[])
    }

    /// Whether `peer` has owed work the resync tick can run: a runnable
    /// family (a whole family needs its latch free). An End-of-RIB that
    /// waits only for its family's owed keys is covered: no ORF gate and no
    /// armed selection gate holds it, so that family drains whole. Credit
    /// is not part of it: the tick polls for returned credit.
    fn owing_peer_runnable(&self, peer: PeerId) -> bool {
        // A paged replay sends owed rules itself, in turn with its pages. A
        // tick could take every free slot of a slow writer from the pages.
        if self.owing_drain_blocked(peer)
            || (self.is_initial_member_replay(peer) && !self.outbound_closing)
        {
            return false;
        }
        let Some(owing) = self.owing(peer) else {
            return false;
        };
        let latch_free = !self.outbound_operation_live(peer);
        OwedFamily::ALL.iter().any(|&family| {
            self.owed_family_drainable(peer, owing, family, latch_free)
                .is_some()
        })
    }

    /// Whether a list still holds entries behind every cursor: the resync
    /// tick drops them a bounded number at a time.
    pub(super) fn owed_rows_trimming(&self) -> bool {
        self.owed_rows.iter().any(OwedRows::trimming)
            || self.owed_vpn_rows.iter().any(OwedRows::trimming)
            || self.owed_bgpls_rows.iter().any(OwedRows::trimming)
            || self.owed_flowspec_rows.iter().any(OwedRows::trimming)
            || self.owed_evpn_rows.trimming()
    }

    /// Whether any peer has owed work the resync tick can run.
    pub(super) fn owing_runnable(&self) -> bool {
        self.owing_peers.iter().any(|&peer| {
            self.replacement_checkpoint(false);
            self.owing_peer_runnable(peer)
        }) || self
            .loc_rib
            .first_tables()
            .any(|(_, peer)| self.first_table_runnable(peer))
    }

    /// Whether nothing but `peer`'s credit and channel holds the next page of
    /// its first table. A selection hold keeps a family back unless a live
    /// sibling unicast family is also owed; an ORF gate always holds it back.
    fn first_table_runnable(&self, peer: PeerId) -> bool {
        !self.owing_drain_blocked(peer)
            && self.owing(peer).is_some_and(|owing| {
                let orf = self.peer_orf_pending.get(&peer);
                let mut has_live = false;
                for family in OwedFamily::UNICAST {
                    if !owing.is_whole(family) {
                        continue;
                    }
                    let pair = family.afi_safis()[0];
                    if orf.is_some_and(|gated| gated.contains(&pair)) {
                        return false;
                    }
                    if self.owed_drain_scope(peer, owing, family) == Some(DrainScope::All) {
                        has_live = true;
                    } else if !self.selection_deferred(pair) {
                        return false;
                    }
                }
                has_live
            })
    }

    /// The client whose first table goes on: the oldest join that can take
    /// rows. The later ones wait, so the tables finish in join order, and a
    /// client that stops reading holds no other back.
    pub(super) fn next_first_table(&self) -> Option<PeerId> {
        self.loc_rib
            .first_tables()
            .filter(|&(_, peer)| self.owing_has_room(peer) && self.first_table_runnable(peer))
            .min()
            .map(|(_, peer)| peer)
    }

    /// Whether `peer` waits for the first page of its first table and holds
    /// nothing. The scan reads whatever the change log has for it by then. Not
    /// so once a change was denied or blocked for the client: only the log has
    /// the routes of those records that left.
    fn first_table_waits(&self, peer: PeerId) -> bool {
        self.loc_rib.first_table_unread(peer)
            && !self.policy_filtered_routes.contains_key(&peer)
            && !self.peer_otc_blocked.contains_key(&peer)
            && self
                .adj_ribs_out
                .get(&peer)
                .is_none_or(crate::adj_rib_out::AdjRibOut::is_empty)
    }

    /// Owe `peer` the keys of the next page of its first table, once it was
    /// sent the last. Returns whether a page was read.
    pub(super) fn take_first_table_page(&mut self, peer: PeerId) -> bool {
        // Growth moves buckets a few times. Compaction could go on moving them,
        // and later joins wait behind this one: use the scan's shared budget.
        if self.loc_rib.first_table_rewinds(peer)
            >= super::first_group_build::BEHIND_TURNS_BEFORE_SEAL
        {
            self.end_first_table(peer, PacedFallbackCause::Lag);
            self.mark_outbound_dirty(peer);
            return false;
        }
        let Some(owing) = self.owing(peer) else {
            return false;
        };
        let whole = OwedFamily::UNICAST.map(|family| owing.is_whole(family));
        let deferred =
            OwedFamily::UNICAST.map(|family| self.selection_deferred(family.afi_safis()[0]));
        if OwedFamily::UNICAST
            .iter()
            .enumerate()
            .any(|(index, &family)| {
                if deferred[index] {
                    owing.exempt_len(family) != 0
                } else {
                    owing.keyed_len(family) != 0
                }
            })
        {
            return false;
        }
        if owing.resync.as_ref().is_some_and(|job| job.old.is_some()) {
            return self.take_old_page(peer);
        }
        if owing.resend_pages && !self.loc_rib.first_table_pages_left(peer) {
            let mut owing = self.take_owing(peer).expect("open first table");
            owing.resend_pages = false;
            self.put_owing(peer, owing);
            if self.peer_has_outbound_limit_recovery(peer) {
                if !self.rewind_first_table(peer, PacedFallbackCause::PrefixLimit) {
                    self.mark_outbound_dirty(peer);
                }
                return true;
            }
        }
        let starts = self.first_table_waits(peer);
        let multi_path = self.has_unicast_multi_path();
        let ribs = &self.ribs;
        let prefix_peers = &self.unicast_prefix_peers;
        let Some(mut keys) = self.loc_rib.take_first_table_page(peer, |prefix| {
            let index = afi_index(prefix);
            if !whole[index] {
                0
            } else if deferred[index] {
                usize::from(ribs.get(&super::helpers::LOCAL_PEER).is_some_and(|rib| {
                    rib.iter_prefix(prefix)
                        .any(super::helpers::unicast_deferral_exempt)
                }))
            } else {
                Self::unicast_candidate_count_in(ribs, prefix_peers, prefix, multi_path)
            }
        }) else {
            return false;
        };
        // Only the call after the last admitted page closes the scan. An
        // aborted scan leaves the recovery to the resync that replaces it.
        if keys.is_empty() && !self.loc_rib.first_table_open(peer) {
            // What was logged ahead of the scan is still owed: walk it from here.
            for family in OwedFamily::UNICAST {
                self.restart_marker_walk(peer, family.afi_safis()[0]);
            }
            if self.peer_has_outbound_limit_recovery(peer) {
                for (family, covered) in OwedFamily::UNICAST.into_iter().zip(whole) {
                    if covered {
                        self.settle_limit_recovery(peer, family.afi_safis()[0].0);
                    }
                }
            }
            return true;
        }
        if starts && let Some(mut owing) = self.take_owing(peer) {
            // The scan reads every change logged while the client waited.
            for index in (0..2).filter(|&index| whole[index]) {
                owing.start_cursor(index, self.owed_rows[index].head());
            }
            self.put_owing(peer, owing);
        }
        keys.retain(|prefix| {
            let index = afi_index(prefix);
            whole[index]
                && (!deferred[index] || self.owed_key_exempt(peer, &OwedKey::Unicast(*prefix)))
        });
        self.reinsert_owed(peer, keys.into_iter().map(OwedKey::Unicast).collect());
        true
    }

    /// Whether `peer` has row credit and channel room.
    fn owing_has_room(&self, peer: PeerId) -> bool {
        let limit = self.outbound_row_credit();
        self.outbound_credit
            .get(&peer)
            .is_some_and(|entry| entry.credit.units() < limit)
            && !self.outbound_channel_full(peer)
    }

    /// Whether some owing peer could make progress this tick: it has credit,
    /// channel room and runnable work. Read before taking the tick's
    /// executor handoff.
    pub(super) fn owing_tick_due(&self) -> bool {
        self.owing_peers
            .iter()
            .any(|&peer| self.owing_peer_runnable(peer) && self.owing_has_room(peer))
            || self.next_first_table().is_some()
    }

    /// The next family of `peer` the drain can run, and what of it,
    /// rotating from its cursor.
    fn next_owed_family(&mut self, peer: PeerId) -> Option<(OwedFamily, DrainScope)> {
        let latch_free = !self.outbound_operation_live(peer);
        let owing = self.owing(peer)?;
        let start = owing.next_family;
        let (family, scope) = (0..OwedFamily::COUNT)
            .map(|offset| OwedFamily((start + offset) % OwedFamily::COUNT))
            .find_map(|family| {
                self.owed_family_drainable(peer, owing, family, latch_free)
                    .map(|scope| (family, scope))
            })?;
        if let Some(owing) = self
            .outbound_credit
            .get_mut(&peer)
            .and_then(|entry| entry.owing.as_deref_mut())
        {
            owing.next_family = (family.0 + 1) % OwedFamily::COUNT;
        }
        Some((family, scope))
    }

    /// Drain owed keys under the tick's poll budget, round-robin over the
    /// owing peers from [`Self::owing_cursor`]: per peer, with credit, retry
    /// a barrier waiting on an absorption, then run one step of its next
    /// runnable family. Rounds repeat while a step progressed. Returns
    /// whether the budget cut the slice short.
    pub(super) fn drain_owing_bounded(&mut self, poll_start: std::time::Instant) -> bool {
        self.trim_owed_rows();
        loop {
            let mut progressed = false;
            let mut ring: Vec<PeerId> = self.owing_peers.iter().copied().collect();
            if let Some(cursor) = self.owing_cursor {
                let after = ring.partition_point(|peer| *peer <= cursor);
                ring.rotate_left(after);
            }
            // One first table goes on, at its client's place in the ring.
            // The clients behind it still get turns for whatever else they owe.
            let first_table = self.next_first_table();
            self.join_pages_of(first_table);
            ring.retain(|&peer| {
                first_table == Some(peer)
                    || !(self.loc_rib.first_table_open(peer) || self.is_initial_member_replay(peer))
                    || self.owing_peer_runnable(peer)
            });
            for peer in ring {
                self.replacement_checkpoint(false);
                self.owing_cursor = Some(peer);
                progressed |= first_table == Some(peer) && self.take_first_table_page(peer);
                progressed |= self.owing_peer_step(peer);
                if self.poll_budget_spent(poll_start) {
                    self.join_pages_of(None);
                    return true;
                }
            }
            if !progressed {
                self.join_pages_of(None);
                return false;
            }
        }
    }

    /// One peer's turn in [`Self::drain_owing_bounded`]; returns whether it
    /// made progress.
    pub(super) fn owing_peer_step(&mut self, peer: PeerId) -> bool {
        self.fence_owing(peer);
        if self.owing(peer).is_none() {
            self.owing_peers.remove(&peer);
            return false;
        }
        if self.outbound_channel_gone(peer) {
            self.drop_peer_owing(peer);
            return false;
        }
        if self.owing_drain_blocked(peer) {
            return false;
        }
        // Spent credit holds the marker's absorption too: the family it
        // would stage waits for the receiver to read, and only this
        // receiver's own End-of-RIB waits with it.
        let limit = self.outbound_row_credit();
        let units = self
            .outbound_credit
            .get(&peer)
            .map_or(limit, |entry| entry.credit.units());
        if units >= limit || self.outbound_channel_full(peer) {
            return false;
        }
        // One family per step: a waiting marker's family (a cursor family
        // never: its marker follows its own steps) is absorbed whole behind this
        // credit read, and the peer's next owed family waits for its next
        // step and a fresh read.
        if !self.outbound_operation_live(peer) {
            let started = std::time::Instant::now();
            let absorbed = self.absorb_owed_eor(peer);
            if absorbed {
                self.metrics
                    .observe_rib_outbound_owed_drain_step("whole", started.elapsed());
                return true;
            }
        }
        // An absorption that did not send its marker may still have used
        // credit.
        let units = self
            .outbound_credit
            .get(&peer)
            .map_or(limit, |entry| entry.credit.units());
        if units >= limit || self.outbound_channel_full(peer) {
            return false;
        }
        let Some((family, scope)) = self.next_owed_family(peer) else {
            return false;
        };
        // FlowSpec fits whole rules against the remaining weighted units.
        self.owing_drain_step(peer, family, scope, limit - units)
    }

    /// One drain step of `family`'s `scope` toward `peer` within `budget`
    /// rows: the next keys of its set, then of its cursor, or a whole
    /// family of any other kind.
    pub(super) fn owing_drain_step(
        &mut self,
        peer: PeerId,
        family: OwedFamily,
        scope: DrainScope,
        budget: usize,
    ) -> bool {
        let Some(owing) = self.owing(peer) else {
            return false;
        };
        let set_len = if scope == DrainScope::Exempt {
            owing.exempt_len(family)
        } else {
            owing.keyed_len(family)
        };
        let step = match (owing.is_whole(family), family.has_cursor()) {
            (true, false) => "whole",
            (true, true) if set_len == 0 => "cursor",
            _ => "keyed",
        };
        #[cfg(test)]
        let read_before = self.adj_rib_out_commit_stats.owed_drain_rows_read;
        let started = std::time::Instant::now();
        let progressed = match step {
            "whole" => self.owing_whole_step(peer, family),
            "cursor" => self.owing_cursor_step(peer, family, scope, budget),
            _ => self.owing_keyed_step(peer, family, scope, budget),
        };
        self.metrics
            .observe_rib_outbound_owed_drain_step(step, started.elapsed());
        #[cfg(test)]
        {
            let stats = &mut self.adj_rib_out_commit_stats;
            let read = stats.owed_drain_rows_read - read_before;
            stats.owed_drain_steps += usize::from(read != 0);
            stats.owed_drain_step_rows_max = stats.owed_drain_step_rows_max.max(read);
        }
        progressed
    }

    /// One step of a family owed whole that has no cursor:
    /// a family-scoped resync as one whole-table operation.
    fn owing_whole_step(&mut self, peer: PeerId, family: OwedFamily) -> bool {
        if self.outbound_operation_live(peer) {
            return false;
        }
        let mut drain = OwingDrain::whole(peer, family);
        self.distribute_owing_drain(&mut drain);
        match drain.outcome {
            Some(Ok(())) => {
                self.owing_family_settled(peer, family);
                true
            }
            Some(Err(failure)) if !retryable(failure) => {
                self.owing_fallback(peer, failure);
                false
            }
            _ => false,
        }
    }

    /// How many keys of `family` one step toward `peer` takes: the FIFO
    /// batch is fitted before unordered staging, and an unbounded Add-Path
    /// key takes a credit window by itself.
    pub(super) fn owing_step_keys(&self, peer: PeerId, family: OwedFamily, budget: usize) -> usize {
        let add_path = match family {
            OwedFamily::IPV4_LABELED | OwedFamily::IPV6_LABELED => {
                self.peer_labeled_add_path_send(peer)
            }
            OwedFamily::VPNV4 | OwedFamily::VPNV6 => self.peer_vpn_add_path_send(peer),
            _ => family.is_unicast() && self.peer_has_any_add_path_send(peer),
        };
        self.owing_rows_per_key(peer, add_path, family.afi_safis())
            .map_or(1, |rows| CHUNK_ROWS.min((budget / rows).max(1)))
    }

    /// The budget a step of `keys` keys is staged under. An EVPN key stages
    /// at most two rows, so a step fitted by [`Self::owing_step_keys`] is
    /// one staging call; the other families stage key by key.
    fn owing_step_budget(family: OwedFamily, keys: usize, budget: usize) -> usize {
        if family == OwedFamily::EVPN {
            pass_budget(keys, Some(2), budget)
        } else {
            budget
        }
    }

    /// A private first table reads buckets before the ordinary delta log.
    fn append_vpn_inventory(&self, drain: &mut OwingDrain) -> Option<(usize, usize)> {
        let family = drain.family;
        let count = self.owing_step_keys(drain.peer, family, drain.budget);
        self.loc_rib.vpn_scan_page(
            drain.peer,
            family.afi_safis()[0],
            |key| {
                if OwedFamily::vpn_of(&key) == family {
                    drain.vpn.insert(key);
                }
                drain.vpn.len() < count
            },
            |key| {
                drain.evpn.insert(key);
                drain.evpn.len() < count
            },
            |key| {
                if OwedFamily::labeled_of(&key) == family {
                    drain.labeled.insert(key);
                }
                drain.labeled.len() < count
            },
        )
    }

    /// One step of a cursor: the next live keys after it in the
    /// shared list, staged by diff as an ordinary envelope charged against
    /// the peer's credit, with no operation latch. The cursor moves past
    /// what the step read once the envelope is admitted. Inside a selection
    /// hold a unicast step sends only the rows the hold exempts and moves
    /// the hold's own position, so the release reads the held rows again
    /// (EVPN has no exemption and does not step inside its hold).
    fn owing_cursor_step(
        &mut self,
        peer: PeerId,
        family: OwedFamily,
        scope: DrainScope,
        budget: usize,
    ) -> bool {
        let list = family.row_cursor().expect("draining a cursor family");
        let index = list as usize;
        let held = scope == DrainScope::Exempt;
        let owing = self.owing(peer).expect("the peer still owes keys");
        let from = owing.cursor_from(index, held);
        let mut drain = OwingDrain::new(peer, family, budget);
        drain.resend = owing.resends(family);
        let pair = family.afi_safis()[0];
        let waiting = !held && self.cursor_walks_to_mark(peer, owing, family);
        let log_end = self.owed_rows_head(list);
        let (mut next_range, mut next) = (None, None);
        let discovery = self.vpn_discovery(peer, pair);
        let (read, position) = if let Some(rewinds) = discovery {
            if rewinds >= super::first_group_build::BEHIND_TURNS_BEFORE_SEAL {
                self.note_paced_fallback(PacedJob::InitialReplay, PacedFallbackCause::Lag, peer);
                self.loc_rib.set_vpn_scan(peer, pair, None);
                self.mark_outbound_dirty(peer);
                return false;
            }
            next = self.append_vpn_inventory(&mut drain);
            let read = drain.vpn.len() + drain.evpn.len() + drain.labeled.len();
            (read, from)
        } else if waiting && let MarkerWalk::Sweep { epoch, after } = &owing.marker[index] {
            let (read, resume) = self.append_sweep(&mut drain, list, from, after.as_deref());
            next_range = resume;
            (read, if next_range.is_some() { from } else { *epoch })
        } else {
            self.append_cursor(&mut drain, list, from, scope)
        };
        let afi_rows = |manager: &Self| {
            manager
                .walk_table_lens(peer, family)
                .map(|(rows, _)| rows[Self::walk_afi(family)])
        };
        let before = afi_rows(self);
        if read != 0 {
            drain.budget = Self::owing_step_budget(family, read, budget);
            self.distribute_owing_drain(&mut drain);
            match drain.outcome {
                Some(Ok(())) => {}
                Some(Err(failure)) if !retryable(failure) => {
                    self.owing_fallback(peer, failure);
                    return false;
                }
                // Refused for capacity or credit: the cursor stays.
                _ => return false,
            }
        }
        if discovery.is_some() {
            self.loc_rib.set_vpn_scan(peer, pair, next);
            self.reinsert_owed(peer, drain.unstaged);
            self.owing_family_settled(peer, family);
            return true;
        }
        // The rows this step's own commit added to its AFI's table: nothing
        // else stages toward the peer between the two reads.
        let committed = afi_rows(self)
            .zip(before)
            .map(|(after, before)| after.saturating_sub(before));
        // List positions this step passed, holes included.
        let passed = usize::try_from(position.saturating_sub(from)).unwrap_or(usize::MAX);
        if let Some(mut owing) = self.take_owing(peer) {
            if held {
                owing.hold_cursor[index] = position;
            } else {
                (owing.cursor[index], owing.hold_cursor[index]) = (position, 0);
                let walk = &mut owing.marker[index];
                if !waiting {
                    *walk = MarkerWalk::Idle;
                } else if let MarkerWalk::Sweep { after, .. } = walk {
                    match (after, next_range) {
                        (_, None) => *walk = MarkerWalk::Covered,
                        (Some(slot), Some(range)) => **slot = range,
                        (slot, Some(range)) => *slot = Some(Box::new(range)),
                    }
                } else if position < log_end {
                    let anchor = match *walk {
                        MarkerWalk::Ordered(anchor) => anchor,
                        _ => log_end,
                    };
                    *walk = if position >= anchor {
                        MarkerWalk::Sweep {
                            epoch: log_end,
                            after: None,
                        }
                    } else {
                        MarkerWalk::Ordered(anchor)
                    };
                }
                owing.walk_read[index] = owing.walk_read[index].saturating_add(read);
                owing.walk_rows[index] =
                    owing.walk_rows[index].saturating_add(committed.unwrap_or(0));
                owing.walk_slots[index] = owing.walk_slots[index].saturating_add(passed);
            }
            self.put_owing(peer, owing);
        }
        if let Some(committed) = committed
            && !held
        {
            self.presize_walk_table(peer, family, from, [read, passed], committed);
        }
        // A key the envelope left out stays owed in the peer's own set.
        self.reinsert_owed(peer, drain.unstaged);
        self.owing_family_settled(peer, family);
        true
    }

    /// The receiver's own tables a cursor walk of `family` fills, as rows
    /// per AFI (`[IPv4, IPv6]`; EVPN's one list is the first) and distinct
    /// keys: VPN, labeled and EVPN. Unicast has none here: its route slab
    /// is sized from the Loc-RIB when the table is created.
    fn walk_table_lens(&self, peer: PeerId, family: OwedFamily) -> Option<([usize; 2], usize)> {
        use crate::adj_rib_out::AdjRibOut;
        let lens: fn(&AdjRibOut) -> ([usize; 2], usize) = match family {
            OwedFamily::VPNV4 | OwedFamily::VPNV6 => {
                |out| (out.family_lens().vpn, out.vpn_key_len())
            }
            OwedFamily::IPV4_LABELED | OwedFamily::IPV6_LABELED => {
                |out| (out.family_lens().labeled, out.labeled_key_len())
            }
            OwedFamily::EVPN => |out| ([out.evpn_len(), 0], out.evpn_len()),
            _ => return None,
        };
        Some(self.adj_ribs_out.get(&peer).map_or(([0, 0], 0), lens))
    }

    /// Index of `family`'s AFI in [`Self::walk_table_lens`]'s rows.
    fn walk_afi(family: OwedFamily) -> usize {
        usize::from(matches!(
            family,
            OwedFamily::VPNV6 | OwedFamily::IPV6_LABELED
        ))
    }

    /// After a cursor step of `family` into a table still at most
    /// [`PRESIZE_ROWS`] rows, reserve it for the rest of the walk, once:
    /// at the step that completes the sample ([`WalkSample::complete`]:
    /// every AFI filling the table has read [`PRESIZE_SAMPLE_KEYS`] keys or
    /// finished, and one has committed [`PRESIZE_SAMPLE_ROWS`] rows), or
    /// that gives another AFI its rate after that. This step started at
    /// `from`, read `read` keys over `passed` list positions and
    /// committed `committed` rows. Each sampled AFI adds the rows its
    /// cursor steps committed per list position they passed, at most one a
    /// position, times its positions still ahead in the walk's starting
    /// log ([`PeerOwing::walk_head`]): keys logged after it are
    /// in arrival order, so the sample says nothing of them, and they grow
    /// the table by the steps' reserves. The sample must be quiet: an AFI
    /// whose list has had a key logged since its starting log adds
    /// nothing, as does one whose receiver's acceptance changed without a
    /// log (its sample is dropped), since rows counted before such a change
    /// say nothing of the keys ahead after it. A receiver whose export
    /// chain reads a policy dataset makes no estimate: the peer manager
    /// publishes a dataset swap on the shared handle before the RIB hears
    /// of it, so cursor steps in between commit rows at the new contents
    /// with nothing logged. An AFI without a rate adds
    /// nothing, so a table can fall short and grow by the steps' reserves
    /// as before, but is not sized past what one estimate from each AFI's
    /// cumulative rate reads. The key index is sized by the unclamped rate
    /// times the table's keys per row so far, at most the rows reserved.
    /// Per-step reserves of a nearly empty table otherwise double it again
    /// and again in the same steps for every receiver walking the same
    /// list. Past the limit the table grows by those per-step reserves, so
    /// no presize moves more than [`PRESIZE_ROWS`] index entries; an EVPN
    /// slab may also move its first segment once, at most 2,048 slots, as
    /// on any insert that grows it.
    fn presize_walk_table(
        &mut self,
        peer: PeerId,
        family: OwedFamily,
        from: u64,
        [read, passed]: [usize; 2],
        committed: usize,
    ) {
        #[cfg(test)]
        if PRESIZE_OFF.get() {
            return;
        }
        let Some((rows, keys)) = self.walk_table_lens(peer, family) else {
            return;
        };
        let total = rows[0] + rows[1];
        if total > PRESIZE_ROWS
            || self
                .export_policy_for(peer)
                .is_some_and(|chain| chain.compiled().referenced_datasets().next().is_some())
        {
            return;
        }
        let lens = self.loc_rib.family_lens();
        let siblings: [Option<(OwedFamily, usize)>; 2] = match family {
            OwedFamily::VPNV4 | OwedFamily::VPNV6 => [
                Some((OwedFamily::VPNV4, lens.vpn[0])),
                Some((OwedFamily::VPNV6, lens.vpn[1])),
            ],
            OwedFamily::IPV4_LABELED | OwedFamily::IPV6_LABELED => [
                Some((OwedFamily::IPV4_LABELED, lens.labeled[0])),
                Some((OwedFamily::IPV6_LABELED, lens.labeled[1])),
            ],
            _ => [Some((OwedFamily::EVPN, self.loc_rib.evpn_len())), None],
        };
        let Some(owing) = self.owing(peer) else {
            return;
        };
        // Entries of the walk's starting log ([`PeerOwing::walk_head`])
        // ahead of `sibling`'s live cursor, or of `start` when given (the
        // stepping AFI's position before the step). None are counted once
        // a key has been logged in the list since the starting log: the
        // entry it moved, or the key it added, may have changed what the
        // receiver accepts among the keys ahead after the rows were
        // counted, so the AFI adds nothing (the estimate trusts only a
        // quiet sample).
        let entries = |sibling: OwedFamily, start: Option<u64>| {
            let list = sibling.row_cursor()?;
            let position = self.live_cursor(peer, owing, list as usize)?;
            let sealed = owing.walk_head[list as usize];
            Some(if self.owed_rows_head(list) > sealed {
                0
            } else {
                sealed.saturating_sub(start.unwrap_or(position))
            })
        };
        let stepped = Self::walk_afi(family);
        let mut after = [WalkSample::Done; 2];
        let mut prior = [WalkSample::Done; 2];
        for (index, sibling) in siblings.iter().enumerate() {
            let Some((sibling, table)) = *sibling else {
                continue;
            };
            let Some(cursor) = sibling.cursor_index() else {
                continue;
            };
            let (walked, added, slots) = (
                owing.walk_read[cursor],
                owing.walk_rows[cursor],
                owing.walk_slots[cursor],
            );
            after[index] = WalkSample::of(added, walked, slots, table, entries(sibling, None));
            prior[index] = if index == stepped {
                let (walked, added, slots) = (
                    walked.saturating_sub(read),
                    added.saturating_sub(committed),
                    slots.saturating_sub(passed),
                );
                WalkSample::of(added, walked, slots, table, entries(sibling, Some(from)))
            } else {
                after[index]
            };
        }
        let completed =
            !WalkSample::complete(prior) || (!prior[stepped].sampled() && after[stepped].sampled());
        if !WalkSample::complete(after) || !completed {
            return;
        }
        let rows_ahead: usize = after.iter().map(|sample| sample.rows_ahead()).sum();
        // Keys accepted per key read: the rate times the table's keys a
        // row, which no paths-per-key skew moves.
        let rate_ahead: usize = after.iter().map(|sample| sample.rate_ahead()).sum();
        let keys_ahead = (rate_ahead.saturating_mul(keys) / total.max(1)).min(rows_ahead);
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.walk_presizes += 1;
        }
        let readiness = &self.replacement_readiness;
        let mut checkpoint = || super::replacement_readiness_checkpoint(readiness, false);
        let Some(out) = self.adj_ribs_out.get_mut(&peer) else {
            return;
        };
        #[cfg(test)]
        {
            out.walk_presizes += 1;
        }
        match family {
            OwedFamily::VPNV4 | OwedFamily::VPNV6 => {
                out.reserve_vpn_count_with(rows_ahead, keys_ahead, &mut checkpoint);
            }
            OwedFamily::IPV4_LABELED | OwedFamily::IPV6_LABELED => {
                out.reserve_labeled_count_with(rows_ahead, keys_ahead, &mut checkpoint);
            }
            _ => out.reserve_evpn_with(rows_ahead, &mut checkpoint),
        }
    }

    /// One step of `family`'s owed-key set.
    fn owing_keyed_step(
        &mut self,
        peer: PeerId,
        family: OwedFamily,
        scope: DrainScope,
        budget: usize,
    ) -> bool {
        // Without an Add-Path cap a key has no row bound to fit by. The keys
        // of a first table's page have no order to keep, so the step takes
        // them together and leaves those past its budget where they are.
        let uncapped = family.is_unicast()
            && self.loc_rib.first_table_open(peer)
            && self
                .owing_rows_per_key(
                    peer,
                    self.peer_has_any_add_path_send(peer),
                    family.afi_safis(),
                )
                .is_none();
        let (count, budget) = if uncapped {
            (CHUNK_ROWS, budget.min(2 * CHUNK_ROWS))
        } else {
            (self.owing_step_keys(peer, family, budget), budget)
        };
        // Keep unstaged and refused keys in place until admission succeeds.
        let keys = self
            .owing(peer)
            .expect("the peer still owes keys")
            .copy_keys(family, scope, count);
        let popped = keys.len();
        let budget = Self::owing_step_budget(family, popped, budget);
        let mut drain = OwingDrain::keyed(peer, family, budget, keys.clone());
        drain.resend = self.owing(peer).is_some_and(|owing| {
            owing.resends(family) && (owing.resend_pages || !self.loc_rib.first_table_open(peer))
        });
        self.distribute_owing_drain(&mut drain);
        match drain.outcome {
            Some(Ok(())) => {
                let unstaged = drain.unstaged.len();
                let unstaged_keys: FastSet<_> = drain.unstaged.into_iter().collect();
                if let Some(mut owing) = self.take_owing(peer) {
                    for key in &keys {
                        if !unstaged_keys.contains(key) {
                            owing.remove(key);
                        }
                    }
                    self.put_owing(peer, owing);
                }
                self.owing_family_settled(peer, family);
                unstaged < popped
            }
            Some(Err(failure)) if !retryable(failure) => {
                self.owing_fallback(peer, failure);
                false
            }
            _ => false,
        }
    }

    /// The slowest cursor per cursor family, after dropping a bounded
    /// number of the list entries behind it; `None` where no receiver holds
    /// one (that list is being freed).
    pub(super) fn trim_owed_rows(&mut self) -> CursorFloors {
        let mut floors = CursorFloors::default();
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.owed_peer_scans += self.owing_peers.len();
        }
        for &peer in &self.owing_peers {
            self.fold_owed_floors(peer, &mut floors);
        }
        self.trim_at_owed_floors(floors);
        floors
    }

    /// A release classifies its live peers in pages under one distribution
    /// transaction. Fold their cursor positions without another roster walk.
    pub(super) fn collect_owed_floors(&mut self, peer: PeerId, floors: &mut CursorFloors) {
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.owed_peer_scans += 1;
        }
        self.fold_owed_floors(peer, floors);
    }

    fn fold_owed_floors(&self, peer: PeerId, floors: &mut CursorFloors) {
        let Some(owing) = self.owing(peer) else {
            return;
        };
        for (index, floor) in floors.iter_mut().enumerate() {
            if let Some(cursor) = self.live_cursor(peer, owing, index) {
                *floor = Some(floor.map_or(cursor, |floor| floor.min(cursor)));
            }
        }
    }

    fn trim_at_owed_floors(&mut self, floors: CursorFloors) {
        for list in OwedFamily::CURSORS
            .into_iter()
            .filter_map(OwedFamily::row_cursor)
        {
            let index = list as usize;
            match list {
                RowCursor::Evpn => self.owed_evpn_rows.trim(floors[index]),
                _ if let Some(i) = list.bgpls_index() => {
                    self.owed_bgpls_rows[i].trim(floors[index]);
                }
                _ if let Some(i) = list.flow_index() => {
                    self.owed_flowspec_rows[i].trim(floors[index]);
                }
                RowCursor::Vpnv4 | RowCursor::Vpnv6 => {
                    self.owed_vpn_rows[vpn_list(list)].trim(floors[index]);
                }
                _ => self.owed_rows[index].trim(floors[index]),
            }
        }
    }

    /// Whether no cursor list holds a key and no receiver owes anything:
    /// a pass then has nothing to log.
    fn owed_rows_idle(&self) -> bool {
        self.owing_peers.is_empty()
            && self.owed_rows.iter().all(|rows| rows.len() == 0)
            && self.owed_vpn_rows.iter().all(|rows| rows.len() == 0)
            && self.owed_bgpls_rows.iter().all(|rows| rows.len() == 0)
            && self.owed_flowspec_rows.iter().all(|rows| rows.len() == 0)
            && self.owed_evpn_rows.len() == 0
    }

    /// Log after the pass has enrolled every newly refused receiver.
    /// No drain can run between enrollment and publication.
    pub(super) fn log_owed_flowspec_rows(&mut self, keys: &HashSet<FlowSpecKey>) {
        if self.owed_rows_idle() {
            return;
        }
        let floors = self.trim_owed_rows();
        if RowCursor::FLOW
            .iter()
            .all(|&list| floors[list as usize].is_none())
        {
            return;
        }
        let mut carried = [0; 4];
        for key in keys {
            self.replacement_checkpoint(false);
            let Some(list) = OwedFamily::of(key.family()).and_then(OwedFamily::row_cursor) else {
                continue;
            };
            if floors[list as usize].is_some() {
                let i = list.flow_index().expect("FlowSpec family has a rule list");
                self.owed_flowspec_rows[i].touch((key.rd, Arc::new(key.rule.clone())));
                carried[i] += 1;
            }
        }
        let lens = self.loc_rib.family_lens();
        for (i, list) in RowCursor::FLOW.into_iter().enumerate() {
            if carried[i] != 0 {
                let table = if i < 2 {
                    lens.flowspec[i]
                } else {
                    lens.flowspec_vpn[i - 2]
                };
                // A departure selects once, then publishes many pages. Use
                // the same inventory as an unsliced pass, even on page one.
                let keys = self.source_departure.as_ref().map_or(carried[i], |work| {
                    let family = OwedFamily::CURSORS[list as usize].afi_safis()[0];
                    work.family_keys(family).max(carried[i])
                });
                let rows = &mut self.owed_flowspec_rows[i];
                rows.peak = rows.peak.max(table + keys);
                self.cap_owed_rows_of(list);
            }
        }
    }

    /// As for `FlowSpec`, enroll every receiver before logging the pass once.
    pub(super) fn log_owed_bgpls_rows(&mut self, keys: &HashSet<BgpLsRouteKey>) {
        if self.owed_rows_idle() {
            return;
        }
        let floors = self.trim_owed_rows();
        let active = RowCursor::BGP_LS.map(|list| floors[list as usize].is_some());
        if !active.contains(&true) {
            return;
        }
        let mut carried = [0; 2];
        for key in keys {
            self.replacement_checkpoint(false);
            let i = usize::from(key.family == BgpLsFamily::LinkStateVpn);
            if active[i] {
                self.owed_bgpls_rows[i].touch(BgpLsRow(key.clone()));
                carried[i] += 1;
            }
        }
        let table = self.loc_rib.family_lens().bgpls;
        for (i, list) in RowCursor::BGP_LS.into_iter().enumerate() {
            if carried[i] != 0 {
                let rows = &mut self.owed_bgpls_rows[i];
                rows.peak = rows.peak.max(table[i] + carried[i]);
                self.cap_owed_rows_of(list);
            }
        }
    }

    /// An EVPN pass selected `keys` (the keys whose winner changed, or a
    /// selection release's whole inventory): log them once for the
    /// receivers that owe EVPN whole, whose gate stages and marks nothing.
    /// Once per mutation, never per receiver or paced slice. With no such
    /// receiver nothing is logged.
    pub(super) fn log_owed_evpn_rows(&mut self, keys: &HashSet<EvpnRouteKey>) {
        if self.owed_rows_idle() {
            return;
        }
        if self.trim_owed_rows()[OwedFamily::EVPN_CURSOR].is_none() {
            return;
        }
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.owed_evpn_logs += 1;
        }
        for key in keys {
            self.replacement_checkpoint(false);
            self.owed_evpn_rows.touch(*key);
        }
        if !keys.is_empty() {
            self.seal_walk_starts(RowCursor::Evpn);
        }
        let table = self.loc_rib.evpn_len();
        let rows = &mut self.owed_evpn_rows;
        rows.peak = rows.peak.max(table + keys.len());
    }

    /// A unicast pass is about to stage `best_changed` and `all_affected`:
    /// log them once for the receivers that owe their family whole, whose
    /// gate stages and marks nothing. With no such receiver nothing is
    /// logged.
    pub(super) fn log_owed_rows(
        &mut self,
        best_changed: &HashSet<Prefix>,
        all_affected: &HashSet<Prefix>,
    ) {
        if self.owed_rows_idle() {
            return;
        }
        let floors = self.trim_owed_rows();
        let changed = best_changed.iter().chain(
            all_affected
                .iter()
                .filter(|prefix| !best_changed.contains(*prefix)),
        );
        self.log_prefix_keys(0, changed.copied(), floors);
    }

    pub(super) fn log_release_owed_rows(&mut self, keys: &HashSet<Prefix>, floors: CursorFloors) {
        self.trim_at_owed_floors(floors);
        self.log_prefix_keys(0, keys.iter().copied(), floors);
    }

    /// A labeled pass selected among `affected` (every prefix an input
    /// changed for, or a selection release's whole inventory): log them
    /// once for the receivers that owe their family whole, whose gate
    /// stages and marks nothing. Not only the changed winners: an Add-Path
    /// or ORR receiver stages a non-best change, and a receiver that joined
    /// during a hold has none of the unchanged winners. With no such
    /// receiver nothing is logged.
    pub(super) fn log_owed_labeled_rows(&mut self, affected: &HashSet<Prefix>) {
        if self.owed_rows_idle() {
            return;
        }
        let floors = self.trim_owed_rows();
        #[cfg(test)]
        if floors[OwedFamily::LABELED_CURSOR..][..2] != [None, None] {
            self.adj_rib_out_commit_stats.owed_labeled_logs += 1;
        }
        self.log_prefix_keys(OwedFamily::LABELED_CURSOR, affected.iter().copied(), floors);
    }

    /// A VPN pass is about to distribute `affected` (every RD/prefix an
    /// input changed for, a selection release's whole inventory, or the
    /// keys a policy dataset re-evaluation forces): log them once for the
    /// receivers that owe their VPN family whole, whose gate stages and
    /// marks nothing. Not only the changed winners: an Add-Path or ORR
    /// receiver stages a non-best change, a receiver that joined during a
    /// hold has none of the unchanged winners, and a re-evaluation changes
    /// what a receiver may be sent with every winner unchanged. With no
    /// such receiver nothing is logged.
    pub(super) fn log_owed_vpn_rows(&mut self, affected: &HashSet<VpnRouteKey>) {
        if self.owed_rows_idle() {
            return;
        }
        let floors = self.trim_owed_rows();
        let floors = [
            floors[OwedFamily::VPN_CURSOR],
            floors[OwedFamily::VPN_CURSOR + 1],
        ];
        if floors == [None, None] {
            return;
        }
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.owed_vpn_logs += 1;
        }
        let mut carried = [0usize; 2];
        for key in affected {
            self.replacement_checkpoint(false);
            let index = usize::from(OwedFamily::vpn_of(key) == OwedFamily::VPNV6);
            if floors[index].is_some() {
                self.owed_vpn_rows[index].touch(*key);
                carried[index] += 1;
            }
        }
        let table = self.loc_rib.family_lens().vpn;
        for (index, rows) in self.owed_vpn_rows.iter_mut().enumerate() {
            if floors[index].is_some() {
                rows.peak = rows.peak.max(table[index] + carried[index]);
            }
        }
        for (list, carried) in [RowCursor::Vpnv4, RowCursor::Vpnv6]
            .into_iter()
            .zip(carried)
        {
            if carried != 0 {
                self.seal_walk_starts(list);
            }
        }
    }

    /// A VPN pass stages and marks nothing for a receiver that owes the
    /// family whole. Its caller has to log the keys first, or the receiver
    /// never gets their change.
    #[cfg(test)]
    pub(super) fn assert_vpn_rows_logged(&self, peer: PeerId, keys: &HashSet<VpnRouteKey>) {
        let Some(owing) = self.owing(peer) else {
            return;
        };
        for key in keys {
            let index = usize::from(OwedFamily::vpn_of(key) == OwedFamily::VPNV6);
            if let Some(at) = self.live_cursor(peer, owing, OwedFamily::VPN_CURSOR + index) {
                let logged = self.owed_vpn_rows[index].live.get(key);
                assert!(
                    logged.is_some_and(|logged| *logged > at),
                    "{peer}: {key:?} reached a VPN pass without `log_owed_vpn_rows`"
                );
            }
        }
    }

    /// Log `changed` in the two prefix lists that start at slot `first`
    /// (unicast or labeled), each prefix in its AFI's list.
    fn log_prefix_keys(
        &mut self,
        first: usize,
        changed: impl Iterator<Item = Prefix>,
        floors: CursorFloors,
    ) {
        if floors[first..first + 2] == [None, None] {
            return;
        }
        let mut carried = [0usize; 2];
        for prefix in changed {
            self.replacement_checkpoint(false);
            let index = afi_index(&prefix);
            if floors[first + index].is_some() {
                self.owed_rows[first + index].touch(prefix);
                carried[index] += 1;
            }
        }
        let lens = self.loc_rib.family_lens();
        let table = if first == 0 {
            lens.unicast
        } else {
            lens.labeled
        };
        for index in 0..2 {
            if floors[first + index].is_some() {
                let rows = &mut self.owed_rows[first + index];
                rows.peak = rows.peak.max(table[index] + carried[index]);
            }
            if carried[index] != 0 {
                let lists = [
                    RowCursor::Ipv4Unicast,
                    RowCursor::Ipv6Unicast,
                    RowCursor::Ipv4Labeled,
                    RowCursor::Ipv6Labeled,
                ];
                self.seal_walk_starts(lists[first + index]);
            }
        }
    }

    /// After a pass's member loop: a list that outgrew its cap (fresh keys
    /// rotating through the table past a receiver that does not keep up) is
    /// cut back to it. Every receiver with more than the cap after its
    /// cursor is marked dirty, slice 1a's path, in one scan of the owing
    /// receivers and one trim however many are evicted; the entries over
    /// the cap are then behind every cursor and are dropped, at most the
    /// keys this pass logged. Entries an earlier trim left are the oldest,
    /// so they are dropped first and no receiver is evicted for them.
    /// Nothing is built here, and no later pass builds it either: an
    /// evicted receiver is resynced only by the resync tick, one receiver
    /// per unit ([`Self::owed_row_evicted`]). A group member is not made
    /// dirty here either: the capture of its group's table belongs to the
    /// tick too.
    pub(super) fn cap_owed_rows(&mut self) {
        for list in [RowCursor::Ipv4Unicast, RowCursor::Ipv6Unicast] {
            self.cap_owed_rows_of(list);
        }
    }

    /// [`Self::cap_owed_rows`] for the labeled lists, after a labeled
    /// pass's receiver loop.
    pub(super) fn cap_owed_labeled_rows(&mut self) {
        for list in [RowCursor::Ipv4Labeled, RowCursor::Ipv6Labeled] {
            self.cap_owed_rows_of(list);
        }
    }

    /// [`Self::cap_owed_rows`] for the VPN lists, after a VPN pass's
    /// receiver loop.
    pub(super) fn cap_owed_vpn_rows(&mut self) {
        for list in [RowCursor::Vpnv4, RowCursor::Vpnv6] {
            self.cap_owed_rows_of(list);
        }
    }

    /// [`Self::cap_owed_rows`] for the EVPN list, after an EVPN pass's
    /// receiver loop.
    pub(super) fn cap_owed_evpn_rows(&mut self) {
        self.cap_owed_rows_of(RowCursor::Evpn);
    }

    /// A release has logged at most its prefix batch. Only an overflowing
    /// list requires another (paged) pass over the peers.
    pub(super) fn release_owed_over_cap(&self) -> [Option<u64>; 2] {
        [0, 1].map(|index| self.owed_rows[index].over(self.owed_rows[index].cap()))
    }

    pub(super) fn cap_release_owed_peer(
        &mut self,
        job: PacedJob,
        peer: PeerId,
        over: [Option<u64>; 2],
        floors: &mut CursorFloors,
    ) -> bool {
        if let Some(owing) = self.owing(peer) {
            for (index, cut) in over.into_iter().enumerate() {
                if let Some(cut) = cut
                    && self
                        .live_cursor(peer, owing, index)
                        .is_some_and(|at| at < cut)
                {
                    self.evict_owed_cursor(job, peer, OwedFamily::CURSORS[index]);
                    self.collect_owed_floors(peer, floors);
                    return true;
                }
            }
        }
        self.collect_owed_floors(peer, floors);
        false
    }

    pub(super) fn finish_release_owed_cap(&mut self, over: [Option<u64>; 2], floors: CursorFloors) {
        self.trim_at_owed_floors(floors);
        for (rows, cut) in self.owed_rows.iter_mut().zip(over) {
            if cut.is_some() {
                rows.drop_over(rows.cap());
            }
        }
    }

    fn cap_owed_rows_of(&mut self, list: RowCursor) {
        let index = list as usize;
        let family = OwedFamily::CURSORS[index];
        let cutoff = match list {
            RowCursor::Evpn => self.owed_evpn_rows.cutoff(),
            _ if let Some(i) = list.bgpls_index() => self.owed_bgpls_rows[i].cutoff(),
            _ if let Some(i) = list.flow_index() => self.owed_flowspec_rows[i].cutoff(),
            RowCursor::Vpnv4 | RowCursor::Vpnv6 => self.owed_vpn_rows[vpn_list(list)].cutoff(),
            _ => self.owed_rows[index].cutoff(),
        };
        let Some((cap, over)) = cutoff else {
            return;
        };
        #[cfg(test)]
        {
            self.adj_rib_out_commit_stats.owed_peer_scans += self.owing_peers.len();
        }
        let behind: Vec<PeerId> = self
            .owing_peers
            .iter()
            .copied()
            .filter(|&peer| {
                self.owing(peer).is_some_and(|owing| {
                    self.live_cursor(peer, owing, index)
                        .is_some_and(|cursor| cursor < over)
                })
            })
            .collect();
        for peer in behind {
            self.evict_owed_cursor(PacedJob::OwedRows, peer, family);
        }
        self.trim_owed_rows();
        match list {
            RowCursor::Evpn => self.owed_evpn_rows.drop_over(cap),
            _ if let Some(i) = list.bgpls_index() => self.owed_bgpls_rows[i].drop_over(cap),
            _ if let Some(i) = list.flow_index() => self.owed_flowspec_rows[i].drop_over(cap),
            RowCursor::Vpnv4 | RowCursor::Vpnv6 => {
                self.owed_vpn_rows[vpn_list(list)].drop_over(cap);
            }
            _ => self.owed_rows[index].drop_over(cap),
        }
    }

    /// As if new keys had pushed `peer`'s unicast cursor off the change log.
    #[cfg(test)]
    pub(super) fn lose_change_log(&mut self, peer: PeerId) -> bool {
        let lost = OwedFamily::UNICAST.into_iter().find(|&family| {
            self.owing(peer).is_some_and(|owing| {
                let index = family.unicast_index();
                self.live_cursor(peer, owing, index).is_some()
            })
        });
        if let Some(family) = lost {
            self.evict_owed_cursor(PacedJob::OwedRows, peer, family);
            self.trim_owed_rows();
        }
        lost.is_some()
    }

    fn evict_owed_cursor(&mut self, job: PacedJob, peer: PeerId, family: OwedFamily) {
        if self.outbound_channel_gone(peer) {
            self.owing_peers.remove(&peer);
            drop(self.take_owing(peer));
            self.stop_vpn_tables(peer);
            self.loc_rib.stop_first_table_scan(peer);
            self.drop_gone_dirty_peer(peer);
            return;
        }
        if family.is_unicast()
            && self.first_table_waits(peer)
            && let Some(mut owing) = self.take_owing(peer)
        {
            let index = family.unicast_index();
            owing.start_cursor(index, self.owed_rows[index].head());
            self.put_owing(peer, owing);
            return;
        }
        // A regrouped receiver must capture its group's table on the recovery tick.
        if self.grouped_member_of(peer).is_none() {
            let since = self.private_reload_since(peer);
            if self
                .owing(peer)
                .and_then(|owing| owing.resync.as_ref())
                .is_some_and(|job| job.recovering)
            {
                self.initial_member_replays
                    .require_one_turn(peer, self.outbound_session_ids[&peer]);
            }
            self.pass_on_resend(peer);
            self.owing_peers.remove(&peer);
            drop(self.take_owing(peer));
            self.stop_vpn_tables(peer);
            self.loc_rib.stop_first_table_scan(peer);
            if !self.mark_outbound_dirty_since(peer, since) {
                return;
            }
        }
        if self.owed_row_evicted.insert(peer) {
            self.note_paced_fallback(job, PacedFallbackCause::OwedRowCap, peer);
            debug!(%peer, ?family, "owed-row list over its cap — receiver resyncs");
        }
    }

    fn cursor_selection_deferred(&self, family: OwedFamily) -> bool {
        family
            .afi_safis()
            .iter()
            .any(|&pair| self.selection_deferred(pair))
    }

    /// Paced unicast waits for the producer. An eviction waits for EVPN,
    /// BGP-LS and labeled selection because a held resync skips those tables.
    /// Unicast and VPN stay dirty by the selection-partial rule. `FlowSpec`
    /// still sends local rules and withdrawals during its hold.
    pub(super) fn resync_unit_held(&self, peer: PeerId) -> bool {
        if self.release_resync_waits(peer) {
            return true;
        }
        self.owed_row_evicted.contains(&peer)
            && OwedFamily::GROUPED_CURSORS
                .into_iter()
                .filter(|family| !family.is_flowspec())
                .flat_map(OwedFamily::afi_safis)
                .any(|pair| {
                    self.selection_deferred(*pair)
                        && self
                            .peer_sendable_families
                            .get(&peer)
                            .is_some_and(|sendable| sendable.contains(pair))
                })
    }

    pub(super) fn owes_held_rebuild(&self, peer: PeerId, family: OwedFamily) -> bool {
        OwedFamily::GROUPED_CURSORS
            .iter()
            .zip(&self.held_rebuilds)
            .any(|(&held, peers)| held == family && peers.contains(&peer))
    }

    /// An in-hold dirty resync cannot cover the peer's admitted rows of a
    /// deferred family. A private EVPN handoff may hold only a recovery proof.
    pub(super) fn skipped_held_rebuilds(
        &self,
        peer: PeerId,
        evpn_held: bool,
        evpn_recovery: bool,
    ) -> HeldRebuilds {
        OwedFamily::GROUPED_CURSORS.map(|family| match family {
            OwedFamily::EVPN => {
                evpn_held
                    && (evpn_recovery
                        || self
                            .adj_ribs_out
                            .get(&peer)
                            .is_some_and(|out| out.evpn_len() != 0))
            }
            OwedFamily::BGP_LS | OwedFamily::BGP_LS_VPN => {
                self.cursor_selection_deferred(family)
                    && self.adj_ribs_out.get(&peer).is_some_and(|out| {
                        out.family_lens().bgpls[usize::from(family == OwedFamily::BGP_LS_VPN)] != 0
                    })
            }
            OwedFamily::IPV4_LABELED | OwedFamily::IPV6_LABELED => {
                self.cursor_selection_deferred(family)
                    && self.adj_ribs_out.get(&peer).is_some_and(|out| {
                        out.family_lens().labeled[usize::from(family == OwedFamily::IPV6_LABELED)]
                            != 0
                    })
            }
            _ => false,
        })
    }

    /// A skipped family is selection-held; a failed rebuild is restored while
    /// its peer is still dirty. Either hold already blocks the family's marker.
    pub(super) fn record_held_rebuilds(&mut self, peer: PeerId, owed: HeldRebuilds) {
        for (peers, owed) in self.held_rebuilds.iter_mut().zip(owed) {
            if owed {
                peers.insert(peer);
            }
        }
    }

    /// A new waiter can defer selection again after collision staging.
    pub(super) fn held_rebuild_due(&self, peer: PeerId) -> bool {
        OwedFamily::GROUPED_CURSORS
            .iter()
            .zip(&self.held_rebuilds)
            .any(|(&family, peers)| {
                peers.contains(&peer) && !self.cursor_selection_deferred(family)
            })
    }

    /// The dirty resync can discharge only families that are open when it starts.
    /// Its dirty hold keeps their markers blocked until the resync settles them.
    pub(super) fn take_due_held_rebuilds(&mut self, peer: PeerId) -> HeldRebuilds {
        std::array::from_fn(|i| {
            self.held_rebuilds[i].contains(&peer)
                && !self.cursor_selection_deferred(OwedFamily::GROUPED_CURSORS[i])
                && self.held_rebuilds[i].remove(&peer)
        })
    }

    fn rebuild_candidates(&self) -> impl Iterator<Item = &PeerId> {
        let open = OwedFamily::GROUPED_CURSORS
            .into_iter()
            .zip(&self.held_rebuilds)
            .filter(|(family, peers)| !peers.is_empty() && !self.cursor_selection_deferred(*family))
            .flat_map(|(_, peers)| peers);
        self.owed_row_evicted.iter().chain(open)
    }

    /// Whether a group member the cap evicted still waits to be made dirty
    /// and no selection hold keeps it waiting.
    pub(super) fn owed_eviction_pending(&self) -> bool {
        self.rebuild_candidates()
            .any(|&peer| !self.dirty_peers.contains(&peer) && !self.resync_unit_held(peer))
    }

    /// The resync tick makes at most one waiting evicted group member
    /// dirty: one capture of a group's table per tick, ahead of that
    /// receiver's whole-table unit. It takes the lowest receiver whose unit
    /// could be admitted now (no selection hold, room in its channel, no
    /// live whole-table operation) and passes over the rest at no cost, so
    /// no receiver waits behind another, dirty or not, that cannot build.
    /// One scan of the evicted receivers.
    pub(super) fn promote_evicted_receiver(&mut self) {
        let waiting: Vec<PeerId> = self
            .rebuild_candidates()
            .copied()
            .filter(|peer| !self.dirty_peers.contains(peer))
            .collect();
        let mut next = None::<PeerId>;
        for peer in waiting {
            if self.outbound_channel_gone(peer) {
                // Its session is gone: nothing is owed to it.
                self.drop_peer_owing(peer);
            } else if !self.resync_unit_held(peer)
                && !self.outbound_channel_full(peer)
                && !self.outbound_operation_live(peer)
            {
                next = Some(next.map_or(peer, |lowest| lowest.min(peer)));
            }
        }
        if let Some(peer) = next {
            self.mark_outbound_dirty(peer);
        }
    }

    /// After a drain of `family` ended without a refusal: a whole family
    /// clears its bit (a cursor family once its kept set is empty and its
    /// cursor has caught up with the list: until both hold, passes log
    /// their keys for the cursor and the set takes only unlogged marks). An open
    /// release keeps its cursor between batches. After a marker sweep,
    /// later changes keep the cursor alive but no longer block the marker.
    fn owing_family_settled(&mut self, peer: PeerId, family: OwedFamily) {
        if let Some(mut owing) = self.take_owing(peer) {
            let cursor = family.row_cursor();
            let caught_up = cursor.is_some_and(|list| {
                let index = list as usize;
                (!family.is_unicast()
                    || !(self.owed_rows[index].release_open || self.loc_rib.first_table_open(peer)))
                    && self.vpn_discovery(peer, family.afi_safis()[0]).is_none()
                    && owing.keyed_len(family) == 0
                    && self
                        .live_cursor(peer, &owing, index)
                        .is_some_and(|at| at >= self.owed_rows_head(list))
            });
            if let Some(list) = cursor.filter(|_| caught_up) {
                owing.end_cursor(list as usize);
            } else if owing.is_whole(family) && cursor.is_none() {
                owing.clear_family(family);
            }
            self.put_owing(peer, owing);
            if caught_up {
                self.trim_owed_rows();
            }
        }
        if family
            .afi_safis()
            .iter()
            .any(|&pair| self.eor.owes(peer, pair) && !self.owes_before_marker(peer, pair))
        {
            // Every initial row was admitted. A marker the channel refuses
            // (the last envelope may have taken its last slot) waits for
            // the tick's marker retry: a resync would send the table again.
            self.settle_free_eor(peer);
        }
        let pair = family.afi_safis()[0];
        if self
            .owing(peer)
            .is_some_and(|owing| owing.unsettled & family.bit() != 0)
            && !self.owes_before_marker(peer, pair)
            && let Some(mut owing) = self.take_owing(peer)
        {
            if owing.walk_again & family.bit() == 0 {
                owing.unsettled &= !family.bit();
            } else if !(self.eor.owes(peer, pair) && self.eor_retry_ready(peer, pair)) {
                // A refused marker leaves first.
                owing.walk_again &= !family.bit();
                let index = family
                    .cursor_index()
                    .expect("dataset families have cursors");
                owing.marker[index] = MarkerWalk::Idle;
            }
            self.put_owing(peer, owing);
        }
    }

    /// A drain refused for anything but capacity or credit (a missing
    /// encoder, EVPN recovery, a selection gate): owed state cannot make
    /// progress, so the peer resyncs instead.
    pub(super) fn owing_fallback(&mut self, peer: PeerId, failure: OutboundCommitFailure) {
        debug!(%peer, reason = failure.as_str(), "owed keys cannot drain — peer resyncs");
        let since = self.private_reload_since(peer);
        self.pass_on_resend(peer);
        self.drop_peer_owing(peer);
        self.note_paced_fallback(PacedJob::OwedRows, failure.paced_fallback_cause(), peer);
        self.mark_outbound_dirty_since(peer, since);
    }

    /// Mark `peer` dirty. If the resync replaces a policy reload, the client
    /// has been pending `since` the start of that reload.
    pub(super) fn mark_outbound_dirty_since(
        &mut self,
        peer: PeerId,
        since: Option<tokio::time::Instant>,
    ) -> bool {
        let marked = self.mark_outbound_dirty(peer);
        if marked
            && let Some(since) = since
            && let Some(episode) = self.dirty_since.get_mut(&peer)
        {
            episode.since = episode.since.min(since);
        }
        marked
    }

    /// Run `drain` through the distribution member body.
    pub(super) fn distribute_owing_drain(&mut self, drain: &mut OwingDrain) {
        let empty = HashSet::new();
        let targets = HashSet::from([drain.peer]);
        super::with_executor_handoff(|| {
            self.distribute_owing_with_readiness(&empty, &targets, drain);
        });
    }

    /// Copy straight into the drain. A key may be both in the set kept at
    /// overflow and in the log, so count attempts across both, not set size.
    fn copy_barrier_rows<K: Copy + Eq + Hash, S: std::hash::BuildHasher>(
        &self,
        target: &mut HashSet<K, S>,
        kept: &OwedKeys<K>,
        rows: &OwedRows<K>,
        cursor: Option<u64>,
    ) {
        let suffix = cursor
            .into_iter()
            .flat_map(|at| rows.order.range(at.saturating_add(1)..).map(|(_, key)| key));
        for (index, &key) in kept.iter().chain(suffix).enumerate() {
            #[cfg(test)]
            if let Some(observe) = &self.replacement_readiness_test_hook {
                observe("before_barrier_insert");
            }
            target.insert(key);
            if (index + 1).is_multiple_of(CHUNK_ROWS) {
                self.replacement_checkpoint(false);
            }
        }
    }

    // Borrow, never pop: refusal must leave both the set and the cursor intact.
    fn barrier_drain(&self, peer: PeerId, debt: &OwedAbsorption<'_>) -> OwingDrain {
        let OwedAbsorption {
            family,
            owing,
            cursor,
        } = *debt;
        let Some(list) = family.row_cursor() else {
            return OwingDrain::whole(peer, family);
        };
        let mut drain = OwingDrain::new(peer, family, usize::MAX);
        drain.resend = owing.resends(family);
        match list {
            RowCursor::Ipv4Unicast | RowCursor::Ipv6Unicast => self.copy_barrier_rows(
                &mut drain.unicast,
                &owing.unicast[family.unicast_index()],
                &self.owed_rows[list as usize],
                cursor,
            ),
            RowCursor::Ipv4Labeled | RowCursor::Ipv6Labeled => self.copy_barrier_rows(
                &mut drain.labeled,
                &owing.labeled[list as usize - OwedFamily::LABELED_CURSOR],
                &self.owed_rows[list as usize],
                cursor,
            ),
            RowCursor::Vpnv4 | RowCursor::Vpnv6 => {
                let i = vpn_list(list);
                self.copy_barrier_rows(
                    &mut drain.vpn,
                    &owing.vpn[i],
                    &self.owed_vpn_rows[i],
                    cursor,
                );
            }
            RowCursor::Evpn => {
                self.copy_barrier_rows(&mut drain.evpn, &owing.evpn, &self.owed_evpn_rows, cursor);
            }
            RowCursor::BgpLs
            | RowCursor::BgpLsVpn
            | RowCursor::Ipv4Flow
            | RowCursor::Ipv6Flow
            | RowCursor::Vpnv4Flow
            | RowCursor::Vpnv6Flow => {
                // These families start at a cursor, with no explicit keys.
                self.append_cursor(
                    &mut drain,
                    list,
                    cursor.expect("owed log cursor"),
                    DrainScope::All,
                );
            }
        }
        drain
    }

    /// Absorb `peer`'s owed state of `family` into `operation` ahead of the
    /// operation's barrier: the owed keys, or the whole family, are staged
    /// by diff into one envelope on a reserved slot. Nothing owed is a no-op.
    /// `Err` means the owed routes were not admitted, so the caller keeps its
    /// barrier: a capacity or credit refusal leaves the owed state as it
    /// was; any other refusal also escalates the peer to a resync, which
    /// sends the barrier after its own diff.
    pub(super) fn absorb_owed_family(
        &mut self,
        peer: PeerId,
        family: (Afi, Safi),
        operation: &mut OutboundOperation,
    ) -> Result<(), OutboundCommitFailure> {
        let Some(debt) = self.check_owed_absorption(peer, family)? else {
            return Ok(());
        };
        let family = debt.family;
        let mut drain = self.barrier_drain(peer, &debt);
        drain.slot = Some(
            operation
                .slot()
                .ok_or(OutboundCommitFailure::WriterUnavailable)?,
        );
        self.distribute_owing_drain(&mut drain);
        match drain.outcome {
            Some(Ok(())) => {
                if let Some(mut owing) = self.take_owing(peer) {
                    owing.clear_family(family);
                    self.put_owing(peer, owing);
                }
                if family.has_cursor() {
                    self.trim_owed_rows();
                }
                self.reinsert_owed(peer, drain.unstaged);
                Ok(())
            }
            Some(Err(failure)) if retryable(failure) => Err(failure),
            Some(Err(failure)) => {
                self.owing_fallback(peer, failure);
                Err(failure)
            }
            None => Err(OutboundCommitFailure::WriterUnavailable),
        }
    }

    /// Inspect without copying or sending. Multi-family replay checks all
    /// families before it lets the first one consume any owed keys.
    pub(super) fn check_owed_absorption(
        &self,
        peer: PeerId,
        family: (Afi, Safi),
    ) -> Result<Option<OwedAbsorption<'_>>, OutboundCommitFailure> {
        if self.owed_release_open(family) {
            // A refresh cannot absorb the rows of batches still to be published.
            return Err(OutboundCommitFailure::Refused(
                rustbgpd_telemetry::reason_labels::OutboundCommitRefusal::SelectionGate,
            ));
        }
        let Some(family) = OwedFamily::of(family) else {
            return Ok(None);
        };
        // A dirty or forced peer's resync covers what it owes.
        if self.dirty_peers.contains(&peer) || self.force_outbound_peers.contains(&peer) {
            return Ok(None);
        }
        // An answer behind a first table waits for all of it.
        if self.owes_held_rebuild(peer, family)
            || self.vpn_discovery(peer, family.afi_safis()[0]).is_some()
            || (family.is_unicast() && self.loc_rib.first_table_open(peer))
        {
            return Err(super::outbound_credit::CREDIT_REFUSAL);
        }
        let Some(owing) = self.owing(peer).filter(|o| o.owes(family)) else {
            return Ok(None);
        };
        let cursor = if let Some(list) = family.row_cursor().filter(|_| owing.is_whole(family)) {
            // An evicted cursor has no remainder; the tick's resync owns it.
            let pos = self
                .live_cursor(peer, owing, list as usize)
                .ok_or(super::outbound_credit::CREDIT_REFUSAL)?;
            Some(pos)
        } else {
            None
        };
        Ok(Some(OwedAbsorption {
            family,
            owing,
            cursor,
        }))
    }

    /// How many of `families` `peer` owes, each needing one absorption
    /// envelope in an operation.
    pub(super) fn owed_absorptions(&self, peer: PeerId, families: &[(Afi, Safi)]) -> usize {
        families
            .iter()
            .filter(|&&family| self.owes(peer, family))
            .count()
    }

    /// Daemon shutdown began: send every owing peer's owed withdrawals, and
    /// the announcements of keys they move, ahead of its Cease. Keys that
    /// only announce stay owed; a whole family whose latch is busy is
    /// skipped. Nothing waits.
    pub(super) fn owing_close_flush(&mut self) {
        // An eviction drops the whole record of a receiver outside a group.
        let mut peers = self.owing_peers.clone();
        peers.extend(&self.owed_row_evicted);
        peers.extend(&self.dirty_peers);
        peers.extend(self.resync_reconciles().map(|(peer, _)| peer));
        for peer in peers {
            self.fence_owing(peer);
            if self.outbound_channel_gone(peer) {
                self.drop_gone_dirty_peer(peer);
                continue;
            }
            let evicted = self.owed_row_evicted.contains(&peer)
                || self
                    .owing(peer)
                    .and_then(|owing| owing.resync.as_ref())
                    .is_some_and(|job| job.recovering);
            let dirty = self.dirty_peers.contains(&peer);
            let refused = if evicted || dirty {
                self.sent_close_flush(peer, evicted, dirty)
            } else {
                0
            };
            if self.resync_reconcile_since(peer).is_some() && !self.close_flush_has_no_room(peer) {
                self.flush_reconcile_withdrawals(peer);
            }
            if !evicted && self.owing(peer).is_none() {
                // No recorded debt to release, including marker holds.
                continue;
            }
            for family in OwedFamily::ALL {
                let Some(owing) = self.owing(peer) else {
                    break;
                };
                // A dirty peer's FlowSpec cursor can predate the missed
                // change. The sent-row pass already covered every withdrawal;
                // leave announcements and their markers behind the resync.
                if (dirty && family.is_flowspec())
                    || !owing.owes(family)
                    || refused & family.bit() != 0
                {
                    continue;
                }
                if self.close_flush_has_no_room(peer) {
                    break;
                }
                // A cursor's remainder is flushed with the set and stays
                // behind the cursor, which does not move.
                let cursor = family
                    .row_cursor()
                    .and_then(|list| Some((list, self.live_cursor(peer, owing, list as usize)?)));
                let mut popped = Vec::new();
                let mut drain = if owing.is_whole(family) && !family.has_cursor() {
                    if self.outbound_operation_live(peer) {
                        debug!(%peer, ?family, "owed family not flushed at close: a whole-table update is still live");
                        continue;
                    }
                    OwingDrain::whole(peer, family)
                } else {
                    popped = match self
                        .outbound_credit
                        .get_mut(&peer)
                        .and_then(|entry| entry.owing.as_deref_mut())
                    {
                        Some(owing) => owing.pop_keys(family, usize::MAX, DrainScope::All),
                        None => continue,
                    };
                    let mut drain = OwingDrain::keyed(peer, family, usize::MAX, popped.clone());
                    if let Some((list, cursor)) = cursor {
                        self.append_cursor(&mut drain, list, cursor, DrainScope::All);
                    }
                    drain
                };
                drain.close = true;
                self.distribute_owing_drain(&mut drain);
                match drain.outcome {
                    Some(Ok(())) => {
                        let set: FastSet<OwedKey> = popped.into_iter().collect();
                        drain.unstaged.retain(|key| set.contains(key));
                        self.reinsert_owed(peer, drain.unstaged);
                    }
                    _ => self.reinsert_owed(peer, popped),
                }
            }
            // Settle only freed markers; announcements left owed must not be absorbed.
            self.settle_free_eor(peer);
        }
    }

    /// The resync tick may never run. Compare what the receiver was sent
    /// with current state: only those rows can need a withdrawal. A dirty
    /// receiver can miss a `FlowSpec` change without recording debt, and
    /// a rule kept across a restart still filters traffic. Only an eviction
    /// extends the comparison to other tables, and then only up to
    /// [`OWED_ROWS_SLACK`] live rows, all its families counted. Each
    /// family has its own envelope, `FlowSpec` first: one that is refused,
    /// as under a selection hold, stops no other.
    /// During a unicast release a missing winner is no reason to withdraw:
    /// the pass skips the unicast envelope because a receiver evicted outside
    /// a group is dirty. Returns the families refused, as [`OwedFamily::bit`]s:
    /// all of them once the channel has no room.
    fn sent_close_flush(&mut self, peer: PeerId, evicted: bool, dirty: bool) -> u16 {
        /// The families of each Adj-RIB-Out table, `IPv4` before `IPv6`.
        const TABLES: [&[OwedFamily]; 6] = [
            &[
                OwedFamily::IPV4_FLOWSPEC,
                OwedFamily::IPV6_FLOWSPEC,
                OwedFamily::VPNV4_FLOWSPEC,
                OwedFamily::VPNV6_FLOWSPEC,
            ],
            &OwedFamily::UNICAST,
            &[OwedFamily::IPV4_LABELED, OwedFamily::IPV6_LABELED],
            &[OwedFamily::VPNV4, OwedFamily::VPNV6],
            &[OwedFamily::EVPN],
            &[OwedFamily::BGP_LS, OwedFamily::BGP_LS_VPN],
        ];
        let mut refused = 0;
        let tables = if evicted { &TABLES[..] } else { &TABLES[..1] };
        for &table in tables {
            // Only a still-clean member kept tracking private FlowSpec changes
            // after eviction. Defensively require the group and record to
            // survive and no forced resync before trusting that negative.
            if table[0].is_flowspec()
                && !dirty
                && !self.force_outbound_peers.contains(&peer)
                && self.grouped_member_of(peer).is_some()
                && self
                    .owing(peer)
                    .is_some_and(|owing| !table.iter().any(|&f| owing.owes(f)))
            {
                continue;
            }
            // One owner holds the whole table.
            if !self.owing_family_in_scope(peer, table[0]) {
                continue;
            }
            let Some(sent) = self.adj_ribs_out.get(&peer) else {
                break;
            };
            let rows = match table[0] {
                OwedFamily::IPV4_UNICAST => sent.len(),
                OwedFamily::IPV4_LABELED => sent.labeled_len(),
                OwedFamily::VPNV4 => sent.vpn_len(),
                OwedFamily::EVPN => sent.evpn_len(),
                OwedFamily::BGP_LS => sent.bgpls_len(),
                _ => sent.flowspec_len(),
            };
            if rows == 0 {
                continue;
            }
            if rows > OWED_ROWS_SLACK && !table[0].is_flowspec() {
                debug!(%peer, family = ?table[0], rows, "sent rows not compared at close: owed withdrawals may be unsent");
                continue;
            }
            if self.close_flush_has_no_room(peer) {
                return u16::MAX;
            }
            #[cfg(test)]
            super::grouped_move_work::count("close rows walked", rows);
            for mut drain in Self::sent_key_drains(peer, table, sent) {
                if self.close_flush_has_no_room(peer) {
                    return u16::MAX;
                }
                // Announcements it left out are still part of the lost debt,
                // and a refused envelope changes nothing: neither is recorded.
                self.distribute_owing_drain(&mut drain);
                if !matches!(drain.outcome, Some(Ok(()))) {
                    refused |= drain.family.bit();
                }
            }
        }
        refused
    }

    /// Whether `peer`'s channel can admit no envelope, counted as a refusal.
    fn close_flush_has_no_room(&self, peer: PeerId) -> bool {
        let full = self.outbound_channel_full(peer);
        if full {
            let _ = self.outbound_commit_failed(peer, OutboundCommitFailure::WriterUnavailable);
        }
        full
    }

    /// One close drain per family of `table` with every key `sent` holds, in
    /// one walk. A family with no key has none. The walk goes through the
    /// table's index: the unicast slab keeps the slots of a table that shrank.
    /// It answers no readiness query; the drains after it do.
    fn sent_key_drains(
        peer: PeerId,
        table: &[OwedFamily],
        sent: &crate::adj_rib_out::AdjRibOut,
    ) -> Vec<OwingDrain> {
        let mut drains: Vec<OwingDrain> = table
            .iter()
            .map(|&family| {
                let mut drain = OwingDrain::new(peer, family, usize::MAX);
                drain.close = true;
                drain
            })
            .collect();
        match table[0] {
            OwedFamily::IPV4_UNICAST => {
                for (_, route) in sent.iter_unicast_in_key_order() {
                    drains[afi_index(&route.prefix)]
                        .unicast
                        .insert(route.prefix);
                }
            }
            OwedFamily::IPV4_LABELED => {
                for route in sent.iter_labeled() {
                    let prefix = route.nlri.key();
                    drains[afi_index(&prefix)].labeled.insert(prefix);
                }
            }
            OwedFamily::VPNV4 => {
                for route in sent.iter_vpn() {
                    let key = route.nlri.key();
                    let index = usize::from(OwedFamily::vpn_of(&key) == OwedFamily::VPNV6);
                    drains[index].vpn.insert(key);
                }
            }
            OwedFamily::EVPN => {
                for route in sent.iter_evpn() {
                    drains[0].evpn.insert(route.key());
                }
            }
            OwedFamily::BGP_LS => {
                for route in sent.iter_bgpls() {
                    let index = usize::from(route.family == BgpLsFamily::LinkStateVpn);
                    drains[index].bgpls.insert(route.key());
                }
            }
            _ => {
                for route in sent.iter_flowspec() {
                    let index =
                        usize::from(route.afi == Afi::Ipv6) + 2 * usize::from(route.rd.is_some());
                    drains[index].flowspec.insert(route.selection_key());
                }
            }
        }
        drains.retain(|drain| {
            !(drain.unicast.is_empty()
                && drain.labeled.is_empty()
                && drain.vpn.is_empty()
                && drain.evpn.is_empty()
                && drain.bgpls.is_empty()
                && drain.flowspec.is_empty())
        });
        drains
    }

    /// Owed state toward `peer` for tests and the oracles: every key and
    /// whole family owed now or marked since the last read.
    #[cfg(test)]
    pub(super) fn take_owing_log(&mut self, peer: PeerId) -> Vec<((u16, u8), Option<String>)> {
        let mut log = self.owing_log.remove(&peer).unwrap_or_default();
        if let Some(owing) = self.owing(peer) {
            log.extend(owing.rendered());
        }
        log.into_iter().collect()
    }

    /// Test-only snapshot of keys still ahead of the sweep. Compare typed
    /// keys before rendering: printed addresses need not sort in wire order.
    #[cfg(test)]
    pub(super) fn sweep_unread(&self, peer: PeerId) -> OwingLog {
        let mut unread = OwingLog::new();
        let Some(owing) = self.owing(peer) else {
            return unread;
        };
        for family in [
            OwedFamily::IPV4_UNICAST,
            OwedFamily::IPV6_UNICAST,
            OwedFamily::EVPN,
        ] {
            let pair = wire(family.afi_safis()[0]);
            let i = family.cursor_index().unwrap();
            let bounds = match &owing.marker[i] {
                MarkerWalk::Sweep { after, .. } => after.as_deref(),
                MarkerWalk::Covered => {
                    // The marker itself may have to retry.
                    unread.insert((pair, None));
                    continue;
                }
                _ => continue,
            };
            unread.insert((pair, None));
            let from = owing.cursor[i] + 1;
            if family.is_unicast() {
                for (_, key) in self.owed_rows[i].order.range(from..) {
                    if bounds.is_none_or(
                        |b| matches!(b, SweepRange::Prefix((lo, hi)) if lo < key && key <= hi),
                    ) {
                        unread.insert((pair, Some(key.to_string())));
                    }
                }
            } else {
                for (_, key) in self.owed_evpn_rows.order.range(from..) {
                    if bounds.is_none_or(
                        |b| matches!(b, SweepRange::Evpn((lo, hi)) if lo < key && key <= hi),
                    ) {
                        unread.insert((pair, Some(format!("{key:?}"))));
                    }
                }
            }
        }
        unread
    }

    /// P3 compares only these still-pending keys against older versions.
    /// Its generator drives unicast and EVPN, never the other cursors.
    #[cfg(test)]
    pub(super) fn post_marker_keys(&self, peer: PeerId) -> Vec<((u16, u8), String)> {
        let mut keys = Vec::new();
        let Some(owing) = self.owing(peer) else {
            return keys;
        };
        for family in [
            OwedFamily::IPV4_UNICAST,
            OwedFamily::IPV6_UNICAST,
            OwedFamily::EVPN,
        ] {
            let pair = family.afi_safis()[0];
            let i = family.cursor_index().unwrap();
            if !matches!(owing.marker[i], MarkerWalk::Covered)
                || self.eor.owes(peer, pair)
                || self.owes_before_marker(peer, pair)
            {
                continue;
            }
            let from = owing.cursor[i] + 1;
            if family.is_unicast() {
                keys.extend(
                    self.owed_rows[i]
                        .order
                        .range(from..)
                        .map(|(_, k)| (wire(pair), k.to_string())),
                );
            } else {
                keys.extend(
                    self.owed_evpn_rows
                        .order
                        .range(from..)
                        .map(|(_, k)| (wire(pair), format!("{k:?}"))),
                );
            }
        }
        keys
    }

    /// Bytes `peer`'s owed state holds.
    #[cfg(test)]
    pub(super) fn owing_bytes(&self, peer: PeerId) -> usize {
        self.owing(peer).map_or(0, PeerOwing::bytes)
    }

    /// Keys of `family` owed to `peer`.
    #[cfg(test)]
    pub(super) fn owed_key_count(&self, peer: PeerId, family: OwedFamily) -> usize {
        self.owing(peer).map_or(0, |owing| owing.keyed_len(family))
    }

    /// Whether `peer`'s EVPN cursor has read past `key`'s list entry.
    #[cfg(test)]
    pub(super) fn owed_evpn_cursor_passed(&self, peer: PeerId, key: &EvpnRouteKey) -> bool {
        self.owing(peer).is_some_and(|owing| {
            owing.is_whole(OwedFamily::EVPN)
                && self
                    .owed_evpn_rows
                    .live
                    .get(key)
                    .is_some_and(|logged| *logged <= owing.cursor[OwedFamily::EVPN_CURSOR])
        })
    }

    /// Keys `peer`'s cursor steps of `family` have read for the presize
    /// sample ([`PeerOwing::walk_read`]).
    #[cfg(test)]
    pub(super) fn walk_keys_read(&self, peer: PeerId, family: OwedFamily) -> usize {
        let index = family.cursor_index().expect("a cursor family");
        self.owing(peer).map_or(0, |owing| owing.walk_read[index])
    }

    /// Whether `family` is owed whole to `peer`.
    #[cfg(test)]
    pub(super) fn owes_whole(&self, peer: PeerId, family: OwedFamily) -> bool {
        self.owing(peer).is_some_and(|owing| owing.is_whole(family))
    }

    /// The VPN cursor state against full scans, for tests that run the
    /// actor loop: the owing index names exactly the receivers with a
    /// record; each VPN list is one entry per key, of its own AFI, at or
    /// before its head, with every live position at or before it; an
    /// evicted VPN receiver is dirty (it is outside every group); and every
    /// row in which a clean, single-path receiver with no export policy
    /// differs from the Loc-RIB, in a VPN family it is sent and no hold or
    /// ORF gate withholds, is named by its debt: its kept set, or the list
    /// after its live position.
    #[cfg(test)]
    #[expect(
        clippy::too_many_lines,
        reason = "one full-scan check of the index, the lists and every receiver's debt"
    )]
    pub(super) fn assert_owed_vpn_index(&self) {
        use crate::route::VpnRibRouteKey;
        let recorded: std::collections::BTreeSet<PeerId> = self
            .outbound_credit
            .iter()
            .filter(|(_, entry)| entry.owing.is_some())
            .map(|(&peer, _)| peer)
            .collect();
        assert_eq!(
            self.owing_peers
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            recorded,
            "the owing index names exactly the receivers with a record"
        );
        let families = [OwedFamily::VPNV4, OwedFamily::VPNV6];
        for (index, rows) in self.owed_vpn_rows.iter().enumerate() {
            assert_eq!(rows.order.len(), rows.live.len(), "one entry per key");
            for (sequence, key) in &rows.order {
                assert_eq!(rows.live.get(key), Some(sequence));
                assert!(*sequence <= rows.head);
                assert_eq!(OwedFamily::vpn_of(key), families[index], "its own AFI");
            }
            for &peer in &self.owing_peers {
                if let Some(owing) = self.owing(peer)
                    && let Some(at) = self.live_cursor(peer, owing, OwedFamily::VPN_CURSOR + index)
                {
                    assert!(at <= rows.head, "{peer}: a position past the head");
                }
            }
        }
        for &peer in &self.owed_row_evicted {
            if self.vpn_grouped_member_of(peer).is_none() && !self.outbound_channel_gone(peer) {
                assert!(
                    self.dirty_peers.contains(&peer),
                    "{peer}: evicted, not dirty"
                );
            }
        }
        for &peer in self.outbound_peers.keys() {
            if self.outbound_closing
                || self.dirty_peers.contains(&peer)
                || self.force_outbound_peers.contains(&peer)
                || self.owed_row_evicted.contains(&peer)
                || self.peer_vpn_add_path_send(peer)
                || self.peer_orr_vantage.contains_key(&peer)
                || self.export_policy_for(peer).is_some()
                || self.vpn_grouped_member_of(peer).is_some()
            {
                continue;
            }
            for (index, family) in families.into_iter().enumerate() {
                let pair = family.afi_safis()[0];
                let sendable = self
                    .peer_sendable_families
                    .get(&peer)
                    .is_some_and(|families| families.contains(&pair));
                let gated = self
                    .peer_orf_pending
                    .get(&peer)
                    .is_some_and(|gated| gated.contains(&pair));
                if !sendable || gated || self.selection_deferred(pair) {
                    continue;
                }
                let mut debt: FastSet<VpnRouteKey> = FastSet::default();
                if let Some(owing) = self.owing(peer) {
                    debt.extend(
                        owing
                            .copy_keys(family, DrainScope::All, usize::MAX)
                            .into_iter()
                            .filter_map(|key| match key {
                                OwedKey::Vpn(key) => Some(key),
                                _ => None,
                            }),
                    );
                    if let Some(at) = self.live_cursor(peer, owing, OwedFamily::VPN_CURSOR + index)
                    {
                        debt.extend(self.owed_vpn_rows[index].after(at, usize::MAX).0);
                    }
                }
                let out = self.adj_ribs_out.get(&peer);
                let keys: FastSet<VpnRouteKey> = self
                    .loc_rib
                    .iter_vpn()
                    .map(|route| route.nlri.key())
                    .chain(
                        out.into_iter()
                            .flat_map(|out| out.iter_vpn().map(|route| route.nlri.key())),
                    )
                    .filter(|key| OwedFamily::vpn_of(key) == family)
                    .collect();
                for key in keys {
                    let want = self
                        .loc_rib
                        .get_vpn(&key)
                        .filter(|route| route.peer != peer);
                    let have = out.and_then(|out| {
                        out.get_vpn(&VpnRibRouteKey {
                            nlri_key: key,
                            path_id: 0,
                        })
                    });
                    let same = match (want, have) {
                        (None, None) => true,
                        (Some(want), Some(have)) => {
                            want.nlri == have.nlri
                                && want.peer == have.peer
                                && want.next_hop == have.next_hop
                                && want.attributes == have.attributes
                        }
                        _ => false,
                    };
                    assert!(
                        same || debt.contains(&key),
                        "{peer}: {key:?} differs from the Loc-RIB and no debt names it"
                    );
                }
            }
        }
    }
}

/// A family as the oracles number it.
#[cfg(test)]
fn wire((afi, safi): (Afi, Safi)) -> (u16, u8) {
    (afi as u16, safi as u8)
}

/// What a VPN or labeled pass toward one peer stages after the owed-key
/// gate (P3, P4).
pub(super) enum KeyedPass<'k, T: Clone> {
    /// Out of scope: slice 1a's preflight decides.
    Preflight,
    /// Stage `keys` within `budget` rows; the rest of the pass was marked.
    Stage {
        keys: std::borrow::Cow<'k, T>,
        budget: usize,
    },
    /// Nothing streams: every key was marked owed or its family is whole.
    Skip,
}

/// What a `FlowSpec`, BGP-LS or RT-Constrain pass toward one peer does after
/// the owed-key gate (P5 to P7): these families owe only whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WholePass {
    /// Out of scope: slice 1a's preflight decides.
    Preflight,
    /// Stage the pass; credit holds it.
    Stage,
    /// Owed whole: stage nothing.
    Skip,
}

impl RibManager {
    /// The P3/P4 gate over a pass's `keys` toward `peer`, whose two AFI
    /// families are `families` (`index` picks a key's). `carried` belongs
    /// to the pass and this key set: which of the two AFIs the keys carry,
    /// read once for the first peer that owes one of them whole.
    pub(super) fn owing_keyed_pass<'k, K, S>(
        &mut self,
        peer: PeerId,
        keys: &'k std::collections::HashSet<K, S>,
        families: [OwedFamily; 2],
        index: impl Fn(&K) -> usize,
        owed: impl Fn(&K) -> OwedKey,
        carried: &mut Option<[bool; 2]>,
    ) -> KeyedPass<'k, std::collections::HashSet<K, S>>
    where
        K: Clone + Eq + Hash,
        S: std::hash::BuildHasher + Default + Clone,
    {
        let gates = [
            self.owing_gate(peer, families[0]),
            self.owing_gate(peer, families[1]),
        ];
        if gates.iter().all(|gate| *gate == OwingGate::UNBOUNDED) {
            return KeyedPass::Preflight;
        }
        // Every AFI the pass carries is owed whole (a selection release
        // toward each private receiver): nothing is staged or marked, so
        // the keys are not visited per peer.
        if gates.contains(&OwingGate::Whole) {
            let carried = *carried.get_or_insert_with(|| {
                let mut carried = [false; 2];
                for key in keys {
                    carried[index(key)] = true;
                }
                carried
            });
            if (0..2).all(|afi| !carried[afi] || gates[afi] == OwingGate::Whole) {
                return KeyedPass::Skip;
            }
        }
        let budget = gates
            .iter()
            .filter_map(|gate| match gate {
                OwingGate::Stream { row_budget } => Some(*row_budget),
                _ => None,
            })
            .min();
        if gates
            .iter()
            .all(|gate| matches!(gate, OwingGate::Stream { .. }))
        {
            return KeyedPass::Stage {
                keys: std::borrow::Cow::Borrowed(keys),
                budget: budget.unwrap_or(usize::MAX),
            };
        }
        let sendable = self.peer_sendable_families.get(&peer);
        let mut kept = std::collections::HashSet::with_hasher(S::default());
        let mut marks = Vec::new();
        for key in keys {
            let family = families[index(key)];
            match gates[index(key)] {
                OwingGate::Stream { .. } => {
                    kept.insert(key.clone());
                }
                OwingGate::Owe
                    if sendable
                        .is_some_and(|sendable| sendable.contains(&family.afi_safis()[0])) =>
                {
                    marks.push(owed(key));
                }
                OwingGate::Owe | OwingGate::Whole => {}
            }
        }
        self.mark_owed(peer, marks);
        match budget {
            Some(budget) if !kept.is_empty() => KeyedPass::Stage {
                keys: std::borrow::Cow::Owned(kept),
                budget,
            },
            _ => KeyedPass::Skip,
        }
    }

    /// The P5-P7 gate for a pass without per-receiver key sets toward
    /// `peer`: spent credit or existing whole debt defers the whole pass.
    pub(super) fn owing_whole_pass(&mut self, peer: PeerId, families: &[OwedFamily]) -> WholePass {
        let gates: Vec<(OwedFamily, OwingGate)> = families
            .iter()
            .map(|&family| (family, self.owing_gate(peer, family)))
            .collect();
        if gates.iter().all(|(_, gate)| *gate == OwingGate::UNBOUNDED) {
            return WholePass::Preflight;
        }
        if gates
            .iter()
            .any(|(_, gate)| matches!(gate, OwingGate::Owe | OwingGate::Whole))
        {
            for (family, gate) in gates {
                if gate != OwingGate::UNBOUNDED {
                    self.owe_whole_family(peer, family);
                }
            }
            return WholePass::Skip;
        }
        WholePass::Stage
    }

    /// The P2 gate over a private EVPN pass's `keys` toward `peer`: the
    /// keys to stage and whether a credit budget bounded them, or `None`
    /// when nothing is staged (the keys were owed, the family is owed
    /// whole, or, out of scope, slice 1a's preflight refused). A streaming
    /// peer stages as many keys as its remaining credit holds, two rows a
    /// key at most, and owes the rest. `logged`: the pass logged `keys` for
    /// the cursors ([`Self::log_owed_evpn_rows`]); a restage of one
    /// receiver's view with every winner unchanged did not, so under a
    /// cursor its keys join that receiver's own set.
    pub(super) fn owing_evpn_pass<'k>(
        &mut self,
        peer: PeerId,
        keys: &'k HashSet<EvpnRouteKey>,
        logged: bool,
    ) -> Option<(std::borrow::Cow<'k, HashSet<EvpnRouteKey>>, bool)> {
        match self.owing_gate(peer, OwedFamily::EVPN) {
            OwingGate::Stream { row_budget } if row_budget == usize::MAX => (!self
                .outbound_preflight_refused(peer))
            .then_some((std::borrow::Cow::Borrowed(keys), false)),
            OwingGate::Stream { row_budget } => {
                let fits = (row_budget / 2).max(1);
                if keys.len() <= fits {
                    return Some((std::borrow::Cow::Borrowed(keys), true));
                }
                let mut staged = HashSet::with_capacity(fits);
                let mut marks = Vec::new();
                for &key in keys {
                    if staged.len() < fits {
                        staged.insert(key);
                    } else {
                        marks.push(OwedKey::Evpn(key));
                    }
                }
                self.mark_owed(peer, marks);
                Some((std::borrow::Cow::Owned(staged), true))
            }
            OwingGate::Owe => {
                self.mark_owed(peer, keys.iter().copied().map(OwedKey::Evpn));
                None
            }
            OwingGate::Whole => {
                if !logged {
                    self.mark_owed_unlogged(peer, keys.iter().copied().map(OwedKey::Evpn));
                }
                None
            }
        }
    }

    /// The most rows one key of `families` can stage toward `peer`: a
    /// withdrawal and an announcement per path, at the largest effective
    /// Add-Path cap among the families. A family without an exact limit has
    /// no Add-Path send and one path. `None` for send-all, whose paths per key are unbounded.
    pub(super) fn owing_rows_per_key(
        &self,
        peer: PeerId,
        add_path: bool,
        families: &[(Afi, Safi)],
    ) -> Option<usize> {
        if !add_path {
            return Some(2);
        }
        let limits = self.peer_add_path_send_limits.get(&peer);
        let cap = families
            .iter()
            .map(|family| {
                limits
                    .and_then(|limits| limits.get(family))
                    .copied()
                    .unwrap_or(0)
            })
            .max()
            .unwrap_or(0);
        (cap != u32::MAX)
            .then(|| usize::try_from(cap).ok())
            .flatten()
            .map(|cap| 2 * cap.max(1))
    }

    /// A gated producer's send failed: count a credit refusal that got past
    /// a bounded gate, then take slice 1a's resync path.
    pub(super) fn owing_send_failed(
        &mut self,
        peer: PeerId,
        bounded: bool,
        failure: OutboundCommitFailure,
    ) -> bool {
        if owes_refused_rows(bounded, failure) {
            self.note_paced_fallback(PacedJob::OwedRows, PacedFallbackCause::OutboundCredit, peer);
        }
        self.mark_dirty_after_family_send_failure(peer, failure)
    }
}

/// Whether [`RibManager::owing_send_failed`] counts `failure` as owed rows:
/// a credit refusal of a credit-bounded pass. No other job counts it again.
pub(super) fn owes_refused_rows(bounded: bool, failure: OutboundCommitFailure) -> bool {
    bounded && failure == super::outbound_credit::CREDIT_REFUSAL
}

/// The budget a pass of `keys` keys, at most `rows_per_key` rows each, is
/// staged under: unbounded (one staging call) when `budget` holds them all.
pub(super) fn pass_budget(keys: usize, rows_per_key: Option<usize>, budget: usize) -> usize {
    match rows_per_key {
        Some(rows) if keys.saturating_mul(rows) <= budget => usize::MAX,
        _ => budget,
    }
}

#[cfg(test)]
mod fifo_tests {
    use super::*;

    /// Cases of the list model test: a few seconds unoptimized.
    const MODEL_CASES: usize = 60;

    #[test]
    fn capacity_bytes_include_both_allocations_and_map_control_bytes() {
        fn check<K: Clone + Eq + Hash>() {
            let mut keys = OwedKeys::<K>::default();
            let entry_bytes = std::mem::size_of::<(K, u64)>();
            assert_eq!(keys.bytes(), 0);
            keys.order.reserve(17);
            assert_eq!(keys.bytes(), keys.order.capacity() * entry_bytes);
            keys.live.reserve(37);
            let entries = keys.order.capacity() + keys.live.capacity();
            assert_eq!(keys.bytes(), entries * entry_bytes + keys.live.capacity());
        }

        check::<Prefix>();
        check::<VpnRouteKey>();
        check::<EvpnRouteKey>();
    }

    /// The rows ahead never pass one a key, whatever the sample's rows per
    /// key (an Add-Path receiver's paths per key vary with arrival order).
    /// A walk that has read its sample keys but committed fewer than the
    /// sample rows has no rate. Red without the clamp.
    #[test]
    fn walk_rows_ahead_stay_within_one_a_key() {
        let sample = WalkSample::of(
            4 * CHUNK_ROWS,
            CHUNK_ROWS,
            CHUNK_ROWS,
            100_000,
            Some(50_000),
        );
        assert_eq!(
            sample,
            WalkSample::Sampled {
                rows: 4 * CHUNK_ROWS,
                slots: CHUNK_ROWS,
                ahead: 50_000
            }
        );
        assert_eq!(sample.rate_ahead(), 200_000, "the rate itself");
        assert_eq!(sample.rows_ahead(), 50_000, "four rows a key read as one");
        let quarter = WalkSample::of(
            CHUNK_ROWS / 4,
            CHUNK_ROWS,
            CHUNK_ROWS,
            100_000,
            Some(50_000),
        );
        assert_eq!(quarter.rows_ahead(), 12_500, "the rate below one a key");
        assert_eq!(
            WalkSample::of(
                PRESIZE_SAMPLE_ROWS - 1,
                CHUNK_ROWS,
                CHUNK_ROWS,
                100_000,
                Some(50_000)
            ),
            WalkSample::Sparse,
            "too few rows committed"
        );
        assert_eq!(
            WalkSample::of(
                CHUNK_ROWS,
                PRESIZE_SAMPLE_KEYS - 1,
                CHUNK_ROWS,
                100_000,
                Some(50_000)
            ),
            WalkSample::Unread,
            "too few keys read"
        );
    }

    /// The rate is per list position passed, not per key read. Positions
    /// passed are at least the keys read, so the estimate is never above
    /// the per-key one (`slots == read`) for the same counts. When the
    /// keys logged again after the starting log are the ones the receiver
    /// denies, the keys left in place are its accepted ones: 1,024 read
    /// and accepted over 6,000 positions, 18,000 positions ahead, is about
    /// 3,072 rows, not 18,000. Red with a per-key denominator.
    #[test]
    fn walk_rate_is_per_position_and_never_above_per_key() {
        let holed = WalkSample::of(CHUNK_ROWS, CHUNK_ROWS, 6_000, 24_096, Some(18_000));
        assert_eq!(holed.rows_ahead(), 3_072, "holes passed dilute the rate");
        assert_eq!(
            WalkSample::of(CHUNK_ROWS, CHUNK_ROWS, CHUNK_ROWS, 24_096, Some(18_000)).rows_ahead(),
            18_000,
            "per key, every hole ahead takes the accepted rate"
        );
        for rows in [
            PRESIZE_SAMPLE_ROWS,
            CHUNK_ROWS,
            2 * CHUNK_ROWS,
            4 * CHUNK_ROWS,
        ] {
            for read in [PRESIZE_SAMPLE_KEYS, CHUNK_ROWS, 3 * CHUNK_ROWS] {
                for extra in [0, 1, read / 3, read, 10 * read] {
                    for ahead in [1, 700, 18_000, 200_000] {
                        let per_key = WalkSample::of(rows, read, read, 100_000, Some(ahead));
                        let per_slot =
                            WalkSample::of(rows, read, read + extra, 100_000, Some(ahead));
                        assert!(
                            per_slot.rate_ahead() <= per_key.rate_ahead()
                                && per_slot.rows_ahead() <= per_key.rows_ahead(),
                            "rows {rows} read {read} slots {} ahead {ahead}: {per_slot:?} over {per_key:?}",
                            read + extra
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn family_key_cost_counts_two_entries_and_one_map_control_byte() {
        let prefix = std::mem::size_of::<(Prefix, u64)>();
        let vpn = std::mem::size_of::<(VpnRouteKey, u64)>();
        let evpn = std::mem::size_of::<(EvpnRouteKey, u64)>();
        for (family, entry_bytes) in [
            (OwedFamily::IPV4_UNICAST, prefix),
            (OwedFamily::IPV6_UNICAST, prefix),
            (OwedFamily::IPV4_LABELED, prefix),
            (OwedFamily::IPV6_LABELED, prefix),
            (OwedFamily::VPNV4, vpn),
            (OwedFamily::VPNV6, vpn),
            (OwedFamily::EVPN, evpn),
        ] {
            assert_eq!(
                family.key_cost(),
                entry_bytes + entry_bytes + std::mem::size_of::<u8>(),
                "{family:?}"
            );
        }
    }

    #[test]
    fn unicast_capacity_includes_the_exempt_index_for_each_afi() {
        let capacity_bytes = |keys: &OwedKeys<Prefix>| {
            (keys.order.capacity() + keys.live.capacity()) * std::mem::size_of::<(Prefix, u64)>()
                + keys.live.capacity()
        };
        let mut owing = PeerOwing::new(1);
        for (index, prefix) in [
            Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                std::net::Ipv4Addr::new(192, 0, 2, 1),
                32,
            )),
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
                "2001:db8::1".parse().unwrap(),
                128,
            )),
        ]
        .into_iter()
        .enumerate()
        {
            let key = OwedKey::Unicast(prefix);
            let family = key.family();
            owing.insert(key, false);
            let main_bytes = capacity_bytes(&owing.unicast[index]);
            assert!(main_bytes > 0);
            assert_eq!(owing.set_bytes(family), main_bytes, "{family:?}");
            owing.insert(key, true);
            let exempt_bytes = capacity_bytes(&owing.unicast_exempt[index]);
            assert!(exempt_bytes > 0);
            assert_eq!(owing.keyed_len(family), 1);
            assert_eq!(owing.exempt_len(family), 1);
            assert_eq!(
                owing.set_bytes(family),
                main_bytes + exempt_bytes,
                "{family:?}"
            );
        }
        let v4_bytes = owing.set_bytes(OwedFamily::IPV4_UNICAST);
        owing.clear_family(OwedFamily::IPV6_UNICAST);
        assert_eq!(owing.keyed_len(OwedFamily::IPV6_UNICAST), 0);
        assert_eq!(owing.exempt_len(OwedFamily::IPV6_UNICAST), 0);
        assert_eq!(owing.set_bytes(OwedFamily::IPV6_UNICAST), 0);
        assert_eq!(owing.set_bytes(OwedFamily::IPV4_UNICAST), v4_bytes);
        owing.clear_family(OwedFamily::IPV4_UNICAST);
        assert_eq!(owing.set_bytes(OwedFamily::IPV4_UNICAST), 0);
    }

    #[test]
    fn clearing_a_family_preserves_sibling_whole_and_held_state() {
        let mut owing = PeerOwing::new(1);
        let v4 = RowCursor::Ipv4Flow as usize;
        let v6 = RowCursor::Ipv6Flow as usize;
        owing.start_cursor(v4, 4);
        owing.start_cursor(v6, 6);
        owing.hold_cursor[v6] = 10;
        owing.clear_family(OwedFamily::IPV4_FLOWSPEC);
        assert_eq!(owing.whole, OwedFamily::IPV6_FLOWSPEC.bit());
        assert_eq!(owing.cursor_from(v6, false), 6);
        assert_eq!(owing.cursor_from(v6, true), 10);
    }

    /// A unicast cursor keeps the keys already owed, and ending or clearing
    /// one AFI's cursor leaves the other's position alone.
    #[test]
    fn a_unicast_cursor_keeps_the_set_and_its_sibling() {
        let key = OwedKey::Unicast(Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(192, 0, 2, 1),
            32,
        )));
        let (v4, v6) = (OwedFamily::IPV4_UNICAST, OwedFamily::IPV6_UNICAST);
        for clear in [false, true] {
            let mut owing = PeerOwing::new(1);
            owing.insert(key, true);
            owing.start_cursor(0, 5);
            owing.start_cursor(1, 6);
            owing.hold_cursor[..2].copy_from_slice(&[7, 8]);
            assert_eq!(owing.keyed_len(v4), 1, "the set survives the flip");
            assert_eq!(owing.exempt_len(v4), 1);
            assert_eq!(owing.cursor_from(0, false), 5);
            assert_eq!(owing.cursor_from(0, true), 7);
            if clear {
                owing.clear_family(v4);
                assert_eq!(owing.keyed_len(v4), 0);
            } else {
                owing.end_cursor(0);
                assert_eq!(owing.keyed_len(v4), 1, "ending a cursor keeps the set");
                assert!(owing.owes(v4));
            }
            assert!(!owing.is_whole(v4));
            assert_eq!((owing.cursor[0], owing.hold_cursor[0]), (0, 0));
            assert!(owing.is_whole(v6));
            assert_eq!((owing.cursor[1], owing.hold_cursor[1]), (6, 8));
        }
    }

    fn row(index: u32) -> Prefix {
        Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            std::net::Ipv4Addr::from(0x0a00_0000 + index),
            32,
        ))
    }

    /// The shared list: a key logged again moves to the back, a read
    /// resumes after its cursor and is bounded in keys, and a trim keeps
    /// the head.
    #[test]
    fn owed_rows_move_a_changed_key_to_the_back() {
        let key = row;
        let mut rows = OwedRows::default();
        for index in 0..5 {
            rows.touch(key(index));
        }
        assert_eq!(rows.after(0, 2), (vec![key(0), key(1)], 2));
        // Key 1 changes behind a cursor at 2, key 3 ahead of it.
        rows.touch(key(1));
        rows.touch(key(3));
        assert_eq!(rows.head(), 7);
        assert_eq!(rows.len(), 5);
        assert_eq!(
            rows.after(2, usize::MAX),
            (vec![key(2), key(4), key(1), key(3)], 7)
        );
        assert_eq!(rows.after(0, 2), (vec![key(0), key(2)], 3));
        assert_eq!(rows.after(5, 2), (vec![key(1), key(3)], 7), "the last keys");
        assert_eq!(rows.after(7, 9), (vec![], 7), "caught up");
        rows.trim(Some(5));
        assert_eq!(rows.len(), 2, "keys 1 and 3 are still ahead of a cursor");
        assert_eq!(rows.after(5, 9), (vec![key(1), key(3)], 7));
        rows.trim(None);
        assert_eq!(
            (rows.len(), rows.head()),
            (0, 7),
            "the head never goes back"
        );
        assert_eq!(rows.bytes(), 0);
    }

    /// Work count: no call does list maintenance that grows with the list.
    /// A cursor that reads nothing keeps `ROWS` keys in the list while one
    /// key changes over and over: every change moves that key's one entry,
    /// so the list holds no dead entries and no `touch` drops or scans any.
    /// When the cursor then leaves, the whole list is behind every cursor:
    /// each trim drops at most `TRIM_ROWS` entries and each key logged two,
    /// and the list still empties. Nothing is relocated or rehashed on the
    /// way down: the list has no capacity. Red when changed keys leave dead
    /// entries that one call compacts, and when a trim drops all it can.
    #[test]
    fn no_call_does_list_work_that_grows_with_the_list() {
        const ROWS: u32 = 50_000;
        let mut rows = OwedRows::default();
        for index in 0..ROWS {
            rows.touch(row(index));
        }
        // The stalled cursor sits before the first key.
        rows.trim(Some(0));
        for _ in 0..3 * ROWS {
            rows.touch(row(7));
            assert_eq!(rows.order.len(), rows.len(), "one entry per key");
        }
        rows.trim(Some(0));
        assert_eq!(rows.len(), ROWS as usize);
        assert_eq!(rows.dropped_max, 0, "nothing is behind the cursor");
        // The cursor leaves; another one waits at the head.
        let head = rows.head();
        let mut trims = 0;
        while rows.len() != 0 {
            let before = rows.len();
            rows.trim(Some(head));
            assert!(before - rows.len() <= TRIM_ROWS, "one trim dropped more");
            trims += 1;
        }
        assert_eq!(trims, (ROWS as usize).div_ceil(TRIM_ROWS));
        assert_eq!(rows.dropped_max, TRIM_ROWS);
        // Logging keys while entries wait drops two of them per key, so the
        // list does not grow, and never more.
        let mut rows = OwedRows::default();
        for index in 0..ROWS {
            rows.touch(row(index));
        }
        rows.floor = rows.head();
        for index in 0..1000 {
            let before = rows.len();
            rows.touch(row(ROWS + index));
            assert_eq!(rows.len(), before - 1, "two dropped, one logged");
        }
        assert_eq!(rows.dropped_max, 2);
    }

    /// An entry at the floor is behind every cursor: it still waits to be
    /// dropped, so the tick stays armed for it. Red when the entry at the
    /// floor is not counted: it is never dropped.
    #[test]
    fn an_entry_at_the_floor_still_waits_to_be_dropped() {
        let mut rows = OwedRows::default();
        for index in 0..=u32::try_from(TRIM_ROWS).unwrap() {
            rows.touch(row(index));
        }
        assert!(!rows.trimming(), "no cursor has moved");
        let initial_cap = rows.cap();
        rows.peak = rows.len();
        let active_cap = rows.cap();
        // The only cursor catches up: one trim leaves the newest entry.
        rows.trim(Some(rows.head()));
        assert_eq!(rows.len(), 1);
        assert!(rows.trimming(), "the entry at the floor");
        rows.trim(Some(rows.head()));
        assert_eq!(rows.len(), 0);
        assert!(!rows.trimming());
        assert_eq!(rows.cap(), active_cap, "the cursor still owns the peak");
        rows.trim(None);
        assert_eq!(rows.cap(), initial_cap, "the next reader starts fresh");
    }

    /// The cap reads the entries over it and no more: a cursor before the
    /// newest of them has more than the cap after it, one at or past it has
    /// not, and the entries over the cap are dropped once they are behind
    /// every cursor. Red when a cursor with exactly the cap after it is
    /// evicted, and when entries a cursor still waits for are dropped.
    #[test]
    fn the_cap_names_the_cursors_with_more_than_it_after_them() {
        let mut rows = OwedRows::default();
        for index in 0..10 {
            rows.touch(row(index));
        }
        assert_eq!(rows.over(10), None);
        assert_eq!(rows.over(11), None);
        // Three entries over a cap of seven: sequences 1, 2 and 3.
        assert_eq!(rows.over(7), Some(3));
        assert_eq!(rows.after(3, usize::MAX).0.len(), 7, "a cursor at 3 keeps");
        assert_eq!(rows.after(2, usize::MAX).0.len(), 8, "one at 2 is evicted");
        // A key logged again leaves no entry at its old sequence.
        rows.touch(row(1));
        assert_eq!(rows.over(7), Some(4), "sequences 1, 3 and 4 are left");
        // With a cursor at 3 only the entries behind it go.
        rows.trim(Some(3));
        assert_eq!(rows.len(), 8);
        rows.touch(row(20));
        rows.touch(row(21));
        rows.floor = 3;
        rows.drop_over(7);
        assert_eq!(rows.len(), 10, "nothing a cursor waits for is dropped");
        rows.floor = 6;
        rows.drop_over(7);
        assert_eq!(rows.len(), 7);
        assert_eq!(rows.after(6, usize::MAX).0.len(), 7);
    }

    /// The list against a model, under random operations: keys logged,
    /// steps of random size (with keys logged between a step's read and
    /// its cursor move), cursors that start and leave, and bounded trims.
    /// Every key logged after a cursor started is read after its last
    /// change before that cursor has caught up, no key is read without a
    /// change, and no key a cursor still waits for is dropped.
    #[test]
    fn the_list_matches_a_model_under_random_operations() {
        type Cursor = Option<(u64, HashSet<Prefix>)>;
        fn trim(rows: &mut OwedRows<Prefix>, cursors: &[Cursor]) {
            rows.trim(cursors.iter().flatten().map(|(cursor, _)| *cursor).min());
        }
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut random = move |below: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % below
        };
        let (mut reads, mut catch_ups) = (0usize, 0usize);
        for _ in 0..MODEL_CASES {
            let mut rows = OwedRows::default();
            let keyspace = 1 + random(9000);
            let mut cursors: Vec<Cursor> = vec![None; 5];
            for _ in 0..3000 {
                match random(10) {
                    0..=3 => {
                        let key = row(u32::try_from(random(keyspace)).unwrap());
                        rows.touch(key);
                        for (_, pending) in cursors.iter_mut().flatten() {
                            pending.insert(key);
                        }
                    }
                    4..=6 => {
                        let index = usize::try_from(random(5)).unwrap();
                        let Some((cursor, mut pending)) = cursors[index].take() else {
                            continue;
                        };
                        let count = usize::try_from(1 + random(2000)).unwrap();
                        let (keys, last) = rows.after(cursor, count);
                        assert!(keys.len() <= count);
                        for key in &keys {
                            assert!(pending.remove(key), "read with no change: {key}");
                        }
                        reads += keys.len();
                        // Keys logged between the read and the cursor move.
                        for _ in 0..random(3) {
                            let key = row(u32::try_from(random(keyspace)).unwrap());
                            rows.touch(key);
                            pending.insert(key);
                            for (_, pending) in cursors.iter_mut().flatten() {
                                pending.insert(key);
                            }
                        }
                        if last >= rows.head() {
                            assert!(pending.is_empty(), "caught up, {} unread", pending.len());
                            catch_ups += 1;
                            trim(&mut rows, &cursors);
                        } else {
                            cursors[index] = Some((last, pending));
                        }
                    }
                    7 => {
                        let index = usize::try_from(random(5)).unwrap();
                        if cursors[index].is_none() {
                            cursors[index] = Some((rows.head(), HashSet::new()));
                        }
                    }
                    8 => {
                        let index = usize::try_from(random(5)).unwrap();
                        if cursors[index].take().is_some() {
                            trim(&mut rows, &cursors);
                        }
                    }
                    _ => trim(&mut rows, &cursors),
                }
                assert_eq!(rows.order.len(), rows.live.len());
                for (cursor, pending) in cursors.iter().flatten() {
                    for key in pending {
                        let logged = rows.live.get(key).expect("a pending key was dropped");
                        assert!(logged > cursor, "a pending key behind its cursor");
                    }
                }
                assert!(rows.dropped_max <= TRIM_ROWS);
            }
        }
        assert!(
            reads > 1000 && catch_ups > 100,
            "{reads} reads, {catch_ups}"
        );
    }

    /// Work count: a set kept under a unicast cursor only drains, and no
    /// removal rebuilds it. Steps of one chunk remove its keys oldest
    /// first: no call changes a capacity or drops more than its own entry
    /// from the queue while keys are left, and the set is freed when its
    /// last key leaves. Red when a removal compacts the queue or releases
    /// capacity as the set shrinks: one call moves a share of the set.
    #[test]
    fn a_set_kept_under_a_cursor_drains_without_rebuilding() {
        const KEYS: u32 = 50_000;
        let family = OwedFamily::IPV4_UNICAST;
        let mut owing = PeerOwing::new(1);
        for index in 0..KEYS {
            owing.insert(OwedKey::Unicast(row(index)), index % 3 == 0);
        }
        owing.start_cursor(0, 0);
        let shape = |owing: &PeerOwing| {
            [&owing.unicast[0], &owing.unicast_exempt[0]]
                .map(|set| (set.order.capacity(), set.live.capacity(), set.order.len()))
        };
        let mut left = KEYS as usize;
        while left != 0 {
            for key in owing.copy_keys(family, DrainScope::All, CHUNK_ROWS) {
                let before = shape(&owing);
                owing.remove(&key);
                left -= 1;
                let sets = [&owing.unicast[0], &owing.unicast_exempt[0]];
                for ((set, before), after) in sets.into_iter().zip(before).zip(shape(&owing)) {
                    if set.len() == 0 {
                        assert_eq!(set.bytes(), 0, "an empty set is freed");
                        continue;
                    }
                    // A removal may leave a tombstone, which the map
                    // counts against its capacity; nothing is reallocated.
                    assert!(
                        after.0 == before.0 && before.1 - after.1 <= 1,
                        "a capacity changed with {} keys left: {before:?} to {after:?}",
                        set.len()
                    );
                    assert!(
                        before.2 - after.2 <= 1,
                        "{} entries moved",
                        before.2 - after.2
                    );
                }
            }
            assert_eq!(owing.keyed_len(family), left);
        }
        assert_eq!(owing.set_bytes(family), 0);
        assert!(owing.is_whole(family), "the cursor is ended by its step");
    }

    /// As above for the EVPN set, whose removal has its own arm: under a
    /// cursor it only drains, with no compaction and no capacity release.
    #[test]
    fn an_evpn_set_kept_under_a_cursor_drains_without_rebuilding() {
        const KEYS: u32 = 50_000;
        let family = OwedFamily::EVPN;
        let key = |index: u32| {
            rustbgpd_wire::EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
                rd: rustbgpd_wire::RouteDistinguisher([0; 8]),
                ethernet_tag: rustbgpd_wire::EthernetTagId(index),
                originator_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            })
            .key()
        };
        let mut owing = PeerOwing::new(1);
        for index in 0..KEYS {
            owing.insert(OwedKey::Evpn(key(index)), false);
        }
        owing.start_cursor(OwedFamily::EVPN_CURSOR, 0);
        let shape = |owing: &PeerOwing| {
            let set = &owing.evpn;
            (set.order.capacity(), set.live.capacity(), set.order.len())
        };
        let mut left = KEYS as usize;
        while left != 0 {
            for key in owing.copy_keys(family, DrainScope::All, CHUNK_ROWS) {
                let before = shape(&owing);
                owing.remove(&key);
                left -= 1;
                if left == 0 {
                    assert_eq!(owing.set_bytes(family), 0, "an empty set is freed");
                    continue;
                }
                let after = shape(&owing);
                assert!(
                    after.0 == before.0 && before.1 - after.1 <= 1,
                    "a capacity changed with {left} keys left: {before:?} to {after:?}"
                );
                assert!(
                    before.2 - after.2 <= 1,
                    "{} entries moved",
                    before.2 - after.2
                );
            }
            assert_eq!(owing.keyed_len(family), left);
        }
        assert!(owing.is_whole(family), "the cursor is ended by its step");
    }

    /// As above for a labeled set, whose removal has its own arm, in each
    /// AFI.
    #[test]
    fn a_labeled_set_kept_under_a_cursor_drains_without_rebuilding() {
        const KEYS: u32 = 50_000;
        let v6 = |index: u32| {
            let address = (0x2001_0db8_u128 << 96) | u128::from(index);
            Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(address.into(), 128))
        };
        let families = [OwedFamily::IPV4_LABELED, OwedFamily::IPV6_LABELED];
        for (afi, family) in families.into_iter().enumerate() {
            let key = |index: u32| if afi == 0 { row(index) } else { v6(index) };
            let mut owing = PeerOwing::new(1);
            for index in 0..KEYS {
                owing.insert(OwedKey::Labeled(key(index)), false);
            }
            owing.start_cursor(OwedFamily::LABELED_CURSOR + afi, 0);
            let shape = |owing: &PeerOwing| {
                let set = &owing.labeled[afi];
                (set.order.capacity(), set.live.capacity(), set.order.len())
            };
            let mut left = KEYS as usize;
            while left != 0 {
                for key in owing.copy_keys(family, DrainScope::All, CHUNK_ROWS) {
                    let before = shape(&owing);
                    owing.remove(&key);
                    left -= 1;
                    if left == 0 {
                        assert_eq!(owing.set_bytes(family), 0, "an empty set is freed");
                        continue;
                    }
                    let after = shape(&owing);
                    assert!(
                        after.0 == before.0 && before.1 - after.1 <= 1,
                        "a capacity changed with {left} keys left: {before:?} to {after:?}"
                    );
                    assert!(
                        before.2 - after.2 <= 1,
                        "{} entries moved",
                        before.2 - after.2
                    );
                }
                assert_eq!(owing.keyed_len(family), left);
            }
            assert!(owing.is_whole(family), "the cursor is ended by its step");
        }
    }

    /// As above for a VPN set, whose removal has its own arm, in each AFI.
    #[test]
    fn a_vpn_set_kept_under_a_cursor_drains_without_rebuilding() {
        const KEYS: u32 = 50_000;
        let vpn = |afi: usize, index: u32| VpnRouteKey {
            route_distinguisher: rustbgpd_wire::RouteDistinguisher([0, 0, 0, 0, 0, 0, 0, 1]),
            prefix: if afi == 0 {
                rustbgpd_wire::VpnPrefix::v4(std::net::Ipv4Addr::from(0x0a00_0000 + index), 32)
                    .unwrap()
            } else {
                let address = (0x2001_0db8_u128 << 96) | u128::from(index);
                rustbgpd_wire::VpnPrefix::v6(address.into(), 128).unwrap()
            },
        };
        let families = [OwedFamily::VPNV4, OwedFamily::VPNV6];
        for (afi, family) in families.into_iter().enumerate() {
            let mut owing = PeerOwing::new(1);
            for index in 0..KEYS {
                owing.insert(OwedKey::Vpn(vpn(afi, index)), false);
            }
            owing.start_cursor(OwedFamily::VPN_CURSOR + afi, 0);
            let shape = |owing: &PeerOwing| {
                let set = &owing.vpn[afi];
                (set.order.capacity(), set.live.capacity(), set.order.len())
            };
            let mut left = KEYS as usize;
            while left != 0 {
                for key in owing.copy_keys(family, DrainScope::All, CHUNK_ROWS) {
                    let before = shape(&owing);
                    owing.remove(&key);
                    left -= 1;
                    if left == 0 {
                        assert_eq!(owing.set_bytes(family), 0, "an empty set is freed");
                        continue;
                    }
                    let after = shape(&owing);
                    assert!(
                        after.0 == before.0 && before.1 - after.1 <= 1,
                        "a capacity changed with {left} keys left: {before:?} to {after:?}"
                    );
                    assert!(
                        before.2 - after.2 <= 1,
                        "{} entries moved",
                        before.2 - after.2
                    );
                }
                assert_eq!(owing.keyed_len(family), left);
            }
            assert!(owing.is_whole(family), "the cursor is ended by its step");
        }
    }

    #[test]
    fn canceled_tail_compaction_has_linear_hash_work() {
        #[derive(Clone)]
        struct CountedKey<'a> {
            value: usize,
            hashes: &'a std::cell::Cell<usize>,
        }

        impl PartialEq for CountedKey<'_> {
            fn eq(&self, other: &Self) -> bool {
                self.value == other.value
            }
        }

        impl Eq for CountedKey<'_> {}

        impl Hash for CountedKey<'_> {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.hashes.set(self.hashes.get() + 1);
                self.value.hash(state);
            }
        }

        const LIVE: usize = 1_024;
        const CHURN: usize = 4 * LIVE;
        let hashes = std::cell::Cell::new(0);
        let key = |value| CountedKey {
            value,
            hashes: &hashes,
        };
        let mut keys = OwedKeys::default();
        for value in 0..LIVE {
            keys.insert(key(value));
        }
        hashes.set(0);
        for value in LIVE..LIVE + CHURN {
            keys.insert(key(value));
            keys.remove(&key(value));
        }
        // Leave room for map growth as well as the amortized compaction scans.
        assert!(
            hashes.get() <= 12 * CHURN,
            "{} hashes for {CHURN} canceled tail keys",
            hashes.get()
        );
        assert_eq!(keys.len(), LIVE);
        assert!(keys.order.len() <= 2 * LIVE + 64);
        assert!(keys.iter().map(|key| key.value).eq(0..LIVE));
    }

    #[test]
    fn gradual_drain_shrinks_with_linear_queue_reallocation_work() {
        const PEAK: usize = 4_096;
        let mut keys = OwedKeys::default();
        for key in 0..PEAK {
            keys.insert(key);
        }
        let mut reallocated_entries = 0;
        for key in 0..PEAK {
            let capacity = keys.order.capacity();
            keys.remove(&key);
            let bound = 4 * keys.len() + 64;
            assert!(keys.order.capacity() <= bound);
            assert!(
                keys.live.capacity() <= bound,
                "{} map slots for {} live keys exceed {bound}",
                keys.live.capacity(),
                keys.len()
            );
            if keys.order.capacity() < capacity {
                // A capacity reduction may move every retained queue entry.
                reallocated_entries += keys.order.len();
            }
        }
        assert!(
            reallocated_entries <= 2 * PEAK,
            "{reallocated_entries} entries across queue capacity reductions"
        );
        assert_eq!(keys.len(), 0);
        assert!(keys.order.capacity() <= 64);
        assert!(keys.live.capacity() <= 64);
    }

    #[test]
    fn bulk_pop_releases_peak_capacity_with_small_or_empty_remainders() {
        let family = OwedFamily::IPV4_LABELED;
        let expected: Vec<_> = (0..1_024_u32)
            .map(|index| {
                OwedKey::Labeled(Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                    std::net::Ipv4Addr::from(0x0a00_0000 + index),
                    32,
                )))
            })
            .collect();
        for remaining in [16, 0] {
            let mut owing = PeerOwing::new(1);
            for &key in &expected {
                owing.insert(key, false);
            }
            let count = expected.len() - remaining;
            assert_eq!(
                owing.pop_keys(family, count, DrainScope::All),
                expected[..count]
            );
            assert_eq!(
                owing.copy_keys(family, DrainScope::All, usize::MAX),
                expected[count..]
            );
            let keys = &owing.labeled[0];
            assert_eq!(keys.len(), remaining);
            assert!(keys.order.capacity() <= 4 * remaining + 64);
            assert!(keys.live.capacity() <= 4 * remaining + 64);
        }
    }

    #[test]
    fn marks_keep_fifo_order_and_canceled_entries_are_compacted() {
        let mut keys = OwedKeys::default();
        keys.insert(0);
        keys.insert(1);
        keys.insert(0);
        keys.remove(&1);
        keys.insert(2);
        keys.insert(1);
        for key in 3..1_000 {
            keys.insert(key);
            keys.remove(&key);
        }
        assert!(keys.order.len() <= 2 * keys.live.len() + 64);
        assert_eq!(keys.pop(), Some(0));
        assert_eq!(keys.pop(), Some(2));
        assert_eq!(keys.pop(), Some(1));
        assert_eq!(keys.pop(), None);
    }

    #[test]
    fn exempt_index_preserves_normal_fifo_and_updates_existing_marks() {
        let key = |index| {
            OwedKey::Unicast(Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
                std::net::Ipv4Addr::new(192, 0, 2, index),
                32,
            )))
        };
        let mut owing = PeerOwing::new(1);
        let family = OwedFamily::IPV4_UNICAST;
        owing.insert(key(1), false);
        owing.insert(key(2), true);
        assert_eq!(owing.copy_keys(family, DrainScope::All, 1), [key(1)]);
        assert_eq!(owing.copy_keys(family, DrainScope::Exempt, 1), [key(2)]);
        owing.insert(key(1), true);
        assert_eq!(owing.keyed_len(family), 2);
        assert_eq!(owing.exempt_len(family), 2);
        assert_eq!(
            owing.copy_keys(family, DrainScope::All, 2),
            [key(1), key(2)]
        );
        owing.remove(&key(2));
        assert_eq!(owing.copy_keys(family, DrainScope::Exempt, 1), [key(1)]);
        owing.insert(key(1), false);
        assert_eq!(owing.exempt_len(family), 0);
        assert_eq!(owing.keyed_len(family), 1);
    }
}

#[cfg(test)]
mod family_tests {
    use super::*;

    #[test]
    fn cursor_slots_and_private_group_ownership_match_enabled_families() {
        use OwedFamily as F;
        assert_eq!(
            F::CURSORS,
            [
                F::IPV4_UNICAST,
                F::IPV6_UNICAST,
                F::IPV4_LABELED,
                F::IPV6_LABELED,
                F::EVPN,
                F::VPNV4,
                F::VPNV6,
                F::BGP_LS,
                F::BGP_LS_VPN,
                F::IPV4_FLOWSPEC,
                F::IPV6_FLOWSPEC,
                F::VPNV4_FLOWSPEC,
                F::VPNV6_FLOWSPEC,
            ]
        );
        assert_eq!(
            F::GROUPED_CURSORS,
            [
                F::IPV4_LABELED,
                F::IPV6_LABELED,
                F::EVPN,
                F::IPV4_FLOWSPEC,
                F::IPV6_FLOWSPEC,
                F::BGP_LS,
                F::VPNV4_FLOWSPEC,
                F::BGP_LS_VPN,
                F::VPNV6_FLOWSPEC
            ]
        );
        for family in F::ALL {
            assert_eq!(
                family.cursor_index(),
                F::CURSORS.iter().position(|&active| active == family),
                "{family:?}",
            );
            assert_eq!(
                family.private_while_grouped(),
                matches!(family, F::IPV4_LABELED | F::IPV6_LABELED | F::EVPN)
                    || family.is_flowspec()
                    || matches!(family, F::BGP_LS | F::BGP_LS_VPN),
                "{family:?}",
            );
        }
    }

    /// Every `FlowSpec` family a rule can carry has its own owed family, and
    /// the table is a consistent index. A new AFI fails the known-set check
    /// until someone decides whether its `FlowSpec` families are owed.
    #[test]
    fn every_flowspec_family_has_an_owed_family() {
        let afis: Vec<Afi> = (0..=u16::MAX).filter_map(Afi::from_u16).collect();
        assert_eq!(
            afis,
            [Afi::Ipv4, Afi::Ipv6, Afi::L2Vpn, Afi::BgpLs],
            "a new AFI: decide whether its FlowSpec families are owed"
        );
        let rd = rustbgpd_wire::RouteDistinguisher([0, 0, 0, 0, 0, 0, 0, 1]);
        let mut flowspec = HashSet::new();
        for afi in [Afi::Ipv4, Afi::Ipv6] {
            for rd in [None, Some(&rd)] {
                let family = crate::route::flowspec_family(afi, rd);
                let owed = OwedFamily::of(family)
                    .unwrap_or_else(|| panic!("{family:?} has no owed family"));
                assert!(owed.is_flowspec(), "{family:?}");
                assert_eq!(owed.afi_safis(), [family]);
                flowspec.insert(owed);
            }
        }
        assert_eq!(
            flowspec,
            OwedFamily::ALL
                .into_iter()
                .filter(|family| family.is_flowspec())
                .collect()
        );
        assert_eq!(OwedFamily::ALL.len(), usize::from(OwedFamily::COUNT));
        assert!(
            u32::from(OwedFamily::COUNT) <= u16::BITS,
            "`whole` is a u16"
        );
        for (index, family) in OwedFamily::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(family.0), index);
            for &afi_safi in family.afi_safis() {
                assert_eq!(OwedFamily::of(afi_safi), Some(family), "{afi_safi:?}");
            }
        }
    }
}
