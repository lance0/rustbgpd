//! Bounded, ordered VRP table listing and process-local table versions.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use rustbgpd_wire::Prefix;

use super::{BucketIndex, IndexedNetwork, VrpEntry, VrpGroup, VrpTable, mask_v4, mask_v6};

/// Maximum number of effective rows a single [`VrpTable::list_page`] call
/// examines before stopping with a continuation cursor. Moving a filter that
/// matches nothing through a large table therefore costs a bounded scan per
/// page instead of one whole-table pass.
pub const VRP_LIST_SCAN_BUDGET: usize = 4096;

/// Which VRP prefixes a [`VrpTable::list_page`] prefix filter selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VrpListMatch {
    /// VRPs whose prefix covers the queried prefix (equal or less specific).
    Covering,
    /// VRPs whose prefix equals the queried prefix or is more specific.
    Below,
}

/// One page of effective VRPs in listing order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrpListPage {
    /// Effective rows on this page, ordered IPv4 before IPv6, then prefix
    /// address, prefix length, origin ASN, and maximum length. Duplicate
    /// origins for one prefix are collapsed to the greatest maximum length.
    pub rows: Vec<VrpEntry>,
    /// Last row examined when the listing continues, or `None` when the
    /// listing is complete. The next page starts strictly after this row,
    /// including when `rows` is empty because a filter's scan budget ran out.
    pub next: Option<VrpEntry>,
}

pub(super) fn next_table_version() -> u64 {
    static NEXT_VERSION: AtomicU64 = AtomicU64::new(1);
    NEXT_VERSION.fetch_add(1, AtomicOrdering::Relaxed)
}

impl PartialEq for VrpTable {
    fn eq(&self, other: &Self) -> bool {
        self.v4_count == other.v4_count
            && self.v6_count == other.v6_count
            && self.v4 == other.v4
            && self.v6 == other.v6
            && self.v4_index == other.v4_index
            && self.v6_index == other.v6_index
            && self.v4_lengths == other.v4_lengths
            && self.v6_lengths == other.v6_lengths
    }
}

impl Eq for VrpTable {}

#[cfg(test)]
thread_local! {
    pub(crate) static LIST_SCAN_VISITS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[inline]
fn record_list_visit() {
    #[cfg(test)]
    LIST_SCAN_VISITS.with(|visits| visits.set(visits.get() + 1));
}

type ListKey = (u128, u8, u32, u8);

fn family_of_ip(prefix: IpAddr) -> u8 {
    match prefix {
        IpAddr::V4(_) => 0,
        IpAddr::V6(_) => 1,
    }
}

fn family_of_prefix(prefix: &Prefix) -> u8 {
    match prefix {
        Prefix::V4(_) => 0,
        Prefix::V6(_) => 1,
    }
}

fn cursor_key(cursor: &VrpEntry) -> ListKey {
    match cursor.prefix {
        IpAddr::V4(addr) => (
            u128::from(u32::from(addr)),
            cursor.prefix_len,
            cursor.origin_asn,
            cursor.max_len,
        ),
        IpAddr::V6(addr) => (
            u128::from(addr),
            cursor.prefix_len,
            cursor.origin_asn,
            cursor.max_len,
        ),
    }
}

fn entry_from_key(family: u8, key: ListKey) -> VrpEntry {
    let (network, prefix_len, origin_asn, max_len) = key;
    let prefix = if family == 0 {
        IpAddr::V4(Ipv4Addr::from(
            u32::try_from(network).expect("IPv4 network fits u32"),
        ))
    } else {
        IpAddr::V6(Ipv6Addr::from(network))
    };
    VrpEntry {
        prefix,
        prefix_len,
        max_len,
        origin_asn,
    }
}

trait ListNet: IndexedNetwork {
    const FAMILY: u8;
    fn widen(self) -> u128;
    fn mask_addr(self, len: u8) -> Self;
}

impl ListNet for u32 {
    const FAMILY: u8 = 0;

    fn widen(self) -> u128 {
        u128::from(self)
    }

    fn mask_addr(self, len: u8) -> Self {
        mask_v4(Ipv4Addr::from(self), len)
    }
}

impl ListNet for u128 {
    const FAMILY: u8 = 1;

    fn widen(self) -> u128 {
        self
    }

    fn mask_addr(self, len: u8) -> Self {
        mask_v6(Ipv6Addr::from(self), len)
    }
}

struct ListPageState {
    rows: Vec<VrpEntry>,
    limit: usize,
    origin_asn: Option<u32>,
    visited: usize,
    last: Option<VrpEntry>,
    next: Option<VrpEntry>,
    stopped: bool,
}

impl ListPageState {
    fn new(limit: usize, origin_asn: Option<u32>) -> Self {
        Self {
            rows: Vec::new(),
            limit,
            origin_asn,
            visited: 0,
            last: None,
            next: None,
            stopped: false,
        }
    }

    /// Consume rows until the walker ends or a page/scan bound stops it. The
    /// returned flag says whether the walker still has a row after stopping.
    fn consume_until_stopped<I: Iterator<Item = VrpEntry>>(&mut self, walk: &mut I) -> bool {
        while let Some(entry) = walk.next() {
            self.visited += 1;
            record_list_visit();
            if self.origin_asn.is_none_or(|asn| asn == entry.origin_asn) {
                self.rows.push(entry.clone());
            }
            self.last = Some(entry);
            if self.rows.len() >= self.limit || self.visited >= VRP_LIST_SCAN_BUDGET {
                self.stopped = true;
                return walk.next().is_some();
            }
        }
        false
    }

    fn finish_single<I: Iterator<Item = VrpEntry>>(&mut self, walk: &mut I) {
        let more = self.consume_until_stopped(walk);
        if self.stopped && more {
            self.next = self.last.clone();
        }
    }
}

impl VrpTable {
    /// Process-local identity of this immutable table build, distinct from
    /// every other [`VrpTable`] built in the process. Listing continuation
    /// tokens name it so a page walk fails rather than splice across table
    /// versions.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Return one bounded page of effective VRPs in listing order.
    ///
    /// `filter` selects `Covering` (VRPs whose prefix covers the queried
    /// prefix) or `Below` (VRPs equal to or more specific than it). The
    /// optional `origin_asn` filter applies on top and treats AS0 as a real
    /// value. Rows are ordered IPv4 before IPv6, then prefix address, prefix
    /// length, origin ASN, and max length. A single call examines at most
    /// [`VRP_LIST_SCAN_BUDGET`] effective rows; `after` resumes strictly after
    /// the last row a previous page examined. `limit` is clamped to at least
    /// one row.
    #[must_use]
    pub fn list_page(
        &self,
        filter: Option<(Prefix, VrpListMatch)>,
        origin_asn: Option<u32>,
        after: Option<&VrpEntry>,
        limit: usize,
    ) -> VrpListPage {
        let mut state = ListPageState::new(limit.max(1), origin_asn);
        match filter {
            Some((prefix, VrpListMatch::Covering)) => {
                if after
                    .is_some_and(|cursor| family_of_ip(cursor.prefix) != family_of_prefix(&prefix))
                {
                    return VrpListPage {
                        rows: Vec::new(),
                        next: None,
                    };
                }
                self.list_covering_page(prefix, after, &mut state);
            }
            Some((prefix, VrpListMatch::Below)) => {
                if after
                    .is_some_and(|cursor| family_of_ip(cursor.prefix) > family_of_prefix(&prefix))
                {
                    return VrpListPage {
                        rows: Vec::new(),
                        next: None,
                    };
                }
                self.list_below_page(prefix, after, &mut state);
            }
            None => self.list_all_families(after, &mut state),
        }
        VrpListPage {
            rows: state.rows,
            next: state.next,
        }
    }

    fn list_covering_page(
        &self,
        prefix: Prefix,
        after: Option<&VrpEntry>,
        state: &mut ListPageState,
    ) {
        match prefix {
            Prefix::V4(route) => {
                let mut walk = CoveringWalk::<u32>::new(
                    &self.v4,
                    &self.v4_index,
                    &self.v4_lengths,
                    u32::from(route.addr),
                    route.len,
                    after,
                );
                state.finish_single(&mut walk);
            }
            Prefix::V6(route) => {
                let mut walk = CoveringWalk::<u128>::new(
                    &self.v6,
                    &self.v6_index,
                    &self.v6_lengths,
                    u128::from(route.addr),
                    route.len,
                    after,
                );
                state.finish_single(&mut walk);
            }
        }
    }

    fn list_below_page(&self, prefix: Prefix, after: Option<&VrpEntry>, state: &mut ListPageState) {
        let family = family_of_prefix(&prefix);
        let after_same = after.filter(|cursor| family_of_ip(cursor.prefix) == family);
        match prefix {
            Prefix::V4(route) => {
                let start = mask_v4(route.addr, route.len);
                let end = if route.len == 0 {
                    u32::MAX
                } else if route.len >= 32 {
                    start
                } else {
                    start | (u32::MAX >> route.len)
                };
                let mut walk = HeapWalk::<u32>::new(
                    &self.v4,
                    &self.v4_lengths,
                    after_same,
                    Some((u128::from(start), u128::from(end))),
                    route.len,
                );
                state.finish_single(&mut walk);
            }
            Prefix::V6(route) => {
                let start = mask_v6(route.addr, route.len);
                let end = if route.len == 0 {
                    u128::MAX
                } else if route.len >= 128 {
                    start
                } else {
                    start | (u128::MAX >> route.len)
                };
                let mut walk = HeapWalk::<u128>::new(
                    &self.v6,
                    &self.v6_lengths,
                    after_same,
                    Some((start, end)),
                    route.len,
                );
                state.finish_single(&mut walk);
            }
        }
    }

    fn list_all_families(&self, after: Option<&VrpEntry>, state: &mut ListPageState) {
        for family in 0u8..=1 {
            if after.is_some_and(|cursor| family_of_ip(cursor.prefix) > family) {
                continue;
            }
            let after_same = after.filter(|cursor| family_of_ip(cursor.prefix) == family);
            let more = if family == 0 {
                let mut walk =
                    HeapWalk::<u32>::new(&self.v4, &self.v4_lengths, after_same, None, 0);
                state.consume_until_stopped(&mut walk)
            } else {
                let mut walk =
                    HeapWalk::<u128>::new(&self.v6, &self.v6_lengths, after_same, None, 0);
                state.consume_until_stopped(&mut walk)
            };
            if state.stopped {
                if more || (family == 0 && self.v6_has_listed_row()) {
                    state.next = state.last.clone();
                }
                break;
            }
        }
    }

    fn v6_has_listed_row(&self) -> bool {
        let mut walk = HeapWalk::<u128>::new(&self.v6, &self.v6_lengths, None, None, 0);
        walk.next().is_some()
    }
}

#[derive(Clone, Copy)]
struct HeapSlot {
    len: u8,
    group: usize,
    auth: usize,
}

struct HeapWalk<'a, N: ListNet> {
    buckets: &'a [Vec<VrpGroup<N>>],
    slots: Vec<HeapSlot>,
    heap: BinaryHeap<Reverse<(ListKey, usize)>>,
    range: Option<(u128, u128)>,
    marker: PhantomData<N>,
}

impl<'a, N: ListNet> HeapWalk<'a, N> {
    fn new(
        buckets: &'a [Vec<VrpGroup<N>>],
        lengths: &[u8],
        after: Option<&VrpEntry>,
        range: Option<(u128, u128)>,
        min_len: u8,
    ) -> Self {
        let after_key = after
            .filter(|cursor| family_of_ip(cursor.prefix) == N::FAMILY)
            .map(cursor_key);
        let mut walk = Self {
            buckets,
            slots: Vec::new(),
            heap: BinaryHeap::new(),
            range,
            marker: PhantomData,
        };
        for &len in lengths {
            if len < min_len {
                continue;
            }
            let bucket = &buckets[len as usize];
            if let Some((group, auth)) = seek_bucket(bucket, len, after_key, range) {
                let mut slot = HeapSlot { len, group, auth };
                if let Some(key) = advance_to_valid(&mut slot, buckets, range) {
                    let id = walk.slots.len();
                    walk.slots.push(slot);
                    walk.heap.push(Reverse((key, id)));
                }
            }
        }
        walk
    }
}

fn seek_bucket<N: ListNet>(
    bucket: &[VrpGroup<N>],
    len: u8,
    after: Option<ListKey>,
    range: Option<(u128, u128)>,
) -> Option<(usize, usize)> {
    let mut lower = range.map_or(0, |(start, _)| start);
    if let Some((addr, alen, _, _)) = after {
        if len < alen {
            lower = lower.max(addr.checked_add(1)?);
        } else {
            lower = lower.max(addr);
        }
    }
    if range.is_some_and(|(_, end)| lower > end) {
        return None;
    }
    let mut group = bucket.partition_point(|group| group.network.widen() < lower);
    loop {
        let current = bucket.get(group)?;
        if range.is_some_and(|(_, end)| current.network.widen() > end) {
            return None;
        }
        if let Some((addr, alen, aasn, amax)) = after
            && len == alen
            && current.network.widen() == addr
        {
            let auths = &current.auths;
            let auth = auths.partition_point(|a| (a.origin_asn, a.max_len) <= (aasn, amax));
            if auth < auths.len() {
                return Some((group, auth));
            }
            group += 1;
            continue;
        }
        return Some((group, 0));
    }
}

fn advance_to_valid<N: ListNet>(
    slot: &mut HeapSlot,
    buckets: &[Vec<VrpGroup<N>>],
    range: Option<(u128, u128)>,
) -> Option<ListKey> {
    loop {
        let bucket = &buckets[slot.len as usize];
        let group = bucket.get(slot.group)?;
        let network = group.network.widen();
        if range.is_some_and(|(_, end)| network > end) {
            return None;
        }
        if let Some(auth) = group.auths.get(slot.auth) {
            return Some((network, slot.len, auth.origin_asn, auth.max_len));
        }
        slot.group += 1;
        slot.auth = 0;
    }
}

impl<N: ListNet> Iterator for HeapWalk<'_, N> {
    type Item = VrpEntry;

    fn next(&mut self) -> Option<Self::Item> {
        let Reverse((key, id)) = self.heap.pop()?;
        let entry = entry_from_key(N::FAMILY, key);
        let mut slot = self.slots[id];
        slot.auth += 1;
        if let Some(next_key) = advance_to_valid(&mut slot, self.buckets, self.range) {
            self.slots[id] = slot;
            self.heap.push(Reverse((next_key, id)));
        }
        Some(entry)
    }
}

struct CoveringWalk<'a, N: ListNet> {
    buckets: &'a [Vec<VrpGroup<N>>],
    indices: &'a [BucketIndex],
    lengths: &'a [u8],
    route_addr: N,
    route_len: u8,
    next_len_pos: usize,
    current: Option<(u8, usize)>,
    auth: usize,
    marker: PhantomData<N>,
}

impl<'a, N: ListNet> CoveringWalk<'a, N> {
    fn new(
        buckets: &'a [Vec<VrpGroup<N>>],
        indices: &'a [BucketIndex],
        lengths: &'a [u8],
        route_addr: N,
        route_len: u8,
        after: Option<&VrpEntry>,
    ) -> Self {
        let mut walk = Self {
            buckets,
            indices,
            lengths,
            route_addr,
            route_len,
            next_len_pos: lengths.len(),
            current: None,
            auth: 0,
            marker: PhantomData,
        };
        let cursor = after
            .filter(|cursor| family_of_ip(cursor.prefix) == N::FAMILY)
            .map(cursor_key);
        for (index, &len) in lengths.iter().enumerate() {
            if len > route_len {
                break;
            }
            let network = route_addr.mask_addr(len);
            if let Some((caddr, clen, casn, cmax)) = cursor {
                let base = (network.widen(), len);
                let cursor_base = (caddr, clen);
                if base < cursor_base {
                    continue;
                }
                if base == cursor_base {
                    if let Some(group) =
                        indices[len as usize].lookup(&buckets[len as usize], network)
                    {
                        let auths = &buckets[len as usize][group].auths;
                        let auth =
                            auths.partition_point(|a| (a.origin_asn, a.max_len) <= (casn, cmax));
                        if auth < auths.len() {
                            walk.current = Some((len, group));
                            walk.auth = auth;
                            walk.next_len_pos = index + 1;
                            return walk;
                        }
                    }
                    continue;
                }
            }
            if let Some(group) = indices[len as usize].lookup(&buckets[len as usize], network) {
                walk.current = Some((len, group));
                walk.auth = 0;
                walk.next_len_pos = index + 1;
                return walk;
            }
        }
        walk
    }
}

impl<N: ListNet> Iterator for CoveringWalk<'_, N> {
    type Item = VrpEntry;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some((len, group_index)) = self.current {
                let group = &self.buckets[len as usize][group_index];
                if let Some(auth) = group.auths.get(self.auth) {
                    self.auth += 1;
                    let key = (group.network.widen(), len, auth.origin_asn, auth.max_len);
                    return Some(entry_from_key(N::FAMILY, key));
                }
                self.current = None;
            }
            let len = *self.lengths.get(self.next_len_pos)?;
            self.next_len_pos += 1;
            if len > self.route_len {
                return None;
            }
            let network = self.route_addr.mask_addr(len);
            if let Some(group) =
                self.indices[len as usize].lookup(&self.buckets[len as usize], network)
            {
                self.current = Some((len, group));
                self.auth = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix, Prefix};

    use super::*;
    use crate::vrp::{VRP_LIST_SCAN_BUDGET, VrpListMatch};

    fn list_order(left: &VrpEntry, right: &VrpEntry) -> Ordering {
        left.prefix
            .cmp(&right.prefix)
            .then(left.prefix_len.cmp(&right.prefix_len))
            .then_with(|| left.origin_asn.cmp(&right.origin_asn))
            .then(left.max_len.cmp(&right.max_len))
    }

    fn v4(addr: Ipv4Addr, prefix_len: u8, max_len: u8, origin_asn: u32) -> VrpEntry {
        VrpEntry {
            prefix: IpAddr::V4(addr),
            prefix_len,
            max_len,
            origin_asn,
        }
    }

    fn v6(addr: Ipv6Addr, prefix_len: u8, max_len: u8, origin_asn: u32) -> VrpEntry {
        VrpEntry {
            prefix: IpAddr::V6(addr),
            prefix_len,
            max_len,
            origin_asn,
        }
    }

    fn plain_effective_rows(entries: &[VrpEntry]) -> Vec<VrpEntry> {
        let mut groups: BTreeMap<(IpAddr, u8, u32), u8> = BTreeMap::new();
        for entry in entries {
            let valid = match entry.prefix {
                IpAddr::V4(_) => entry.prefix_len <= 32,
                IpAddr::V6(_) => entry.prefix_len <= 128,
            };
            if !valid {
                continue;
            }
            let canonical = entry.clone().canonical();
            groups
                .entry((canonical.prefix, canonical.prefix_len, canonical.origin_asn))
                .and_modify(|max_len| *max_len = (*max_len).max(canonical.max_len))
                .or_insert(canonical.max_len);
        }
        let mut rows: Vec<VrpEntry> = groups
            .into_iter()
            .map(|((prefix, prefix_len, origin_asn), max_len)| VrpEntry {
                prefix,
                prefix_len,
                max_len,
                origin_asn,
            })
            .collect();
        rows.sort_by(list_order);
        rows
    }

    fn covers(row: &VrpEntry, query: &Prefix) -> bool {
        match (row.prefix, query) {
            (IpAddr::V4(row_prefix), Prefix::V4(query)) => {
                row.prefix_len <= query.len
                    && mask_v4(query.addr, row.prefix_len) == u32::from(row_prefix)
            }
            (IpAddr::V6(row_prefix), Prefix::V6(query)) => {
                row.prefix_len <= query.len
                    && mask_v6(query.addr, row.prefix_len) == u128::from(row_prefix)
            }
            _ => false,
        }
    }

    fn below(row: &VrpEntry, query: &Prefix) -> bool {
        match (row.prefix, query) {
            (IpAddr::V4(row_prefix), Prefix::V4(query)) => {
                row.prefix_len >= query.len
                    && mask_v4(row_prefix, query.len) == u32::from(query.addr)
            }
            (IpAddr::V6(row_prefix), Prefix::V6(query)) => {
                row.prefix_len >= query.len
                    && mask_v6(row_prefix, query.len) == u128::from(query.addr)
            }
            _ => false,
        }
    }

    fn expected_rows(
        entries: &[VrpEntry],
        filter: Option<(Prefix, VrpListMatch)>,
        origin_asn: Option<u32>,
    ) -> Vec<VrpEntry> {
        plain_effective_rows(entries)
            .into_iter()
            .filter(|row| origin_asn.is_none_or(|asn| row.origin_asn == asn))
            .filter(|row| match filter {
                None => true,
                Some((prefix, VrpListMatch::Covering)) => covers(row, &prefix),
                Some((prefix, VrpListMatch::Below)) => below(row, &prefix),
            })
            .collect()
    }

    fn collect_pages(
        table: &VrpTable,
        filter: Option<(Prefix, VrpListMatch)>,
        origin_asn: Option<u32>,
        limit: usize,
    ) -> Vec<VrpEntry> {
        let mut rows = Vec::new();
        let mut after: Option<VrpEntry> = None;
        let mut last_emitted: Option<VrpEntry> = None;
        let mut steps = 0usize;
        loop {
            let page = table.list_page(filter, origin_asn, after.as_ref(), limit);
            assert!(
                page.rows.len() <= limit,
                "page returned more than its limit"
            );
            for row in &page.rows {
                if let Some(previous) = &last_emitted {
                    assert_eq!(
                        list_order(previous, row),
                        Ordering::Less,
                        "emitted rows are not strictly ordered"
                    );
                }
                last_emitted = Some(row.clone());
            }
            rows.extend(page.rows);
            match page.next {
                Some(next) => {
                    if let Some(previous) = &after {
                        assert_eq!(
                            list_order(previous, &next),
                            Ordering::Less,
                            "continuation cursor did not advance"
                        );
                    }
                    after = Some(next);
                }
                None => break,
            }
            steps += 1;
            assert!(steps < 100_000, "listing did not terminate");
        }
        rows
    }

    fn generated_entries(count: usize, seed: u64) -> Vec<VrpEntry> {
        let mut state = seed;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state
        };
        let asns = [0u32, 1, 2, 42, 64_496, 64_497, 65_000];
        let mut entries = Vec::with_capacity(count + 8);
        for index in 0..count {
            let bits = next();
            let asn = if index % 17 == 0 {
                0
            } else {
                asns[usize::try_from(bits % asns.len() as u64).expect("bounded")]
            };
            if bits & 1 == 0 {
                let prefix_len = u8::try_from((bits >> 8) % 33).expect("bounded");
                let addr =
                    Ipv4Addr::from(u32::try_from((bits >> 16) & 0xffff_ffff).expect("bounded"));
                let max_len = prefix_len + u8::try_from((bits >> 48) % 12).expect("bounded");
                entries.push(v4(addr, prefix_len, max_len, asn));
            } else {
                let prefix_len = u8::try_from((bits >> 8) % 129).expect("bounded");
                let addr = Ipv6Addr::from((u128::from(next()) << 64) ^ u128::from(next()));
                let max_len = prefix_len + u8::try_from((bits >> 48) % 12).expect("bounded");
                entries.push(v6(addr, prefix_len, max_len, asn));
            }
        }
        entries.extend([
            v4(Ipv4Addr::UNSPECIFIED, 0, 32, 64_496),
            v4(Ipv4Addr::BROADCAST, 32, 32, 0),
            v4(Ipv4Addr::new(10, 1, 2, 3), 24, 48, 64_497),
            v4(Ipv4Addr::new(10, 1, 2, 3), 24, 24, 64_497),
            v6(Ipv6Addr::UNSPECIFIED, 0, 128, 64_496),
            v6(
                Ipv6Addr::new(
                    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                ),
                128,
                128,
                0,
            ),
            v6("2001:db8::1".parse().unwrap(), 48, 64, 42),
            v6("2001:db8::1".parse().unwrap(), 48, 48, 42),
        ]);
        entries
    }

    fn sample_prefixes() -> Vec<Prefix> {
        vec![
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8)),
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 2, 3), 32)),
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 129), 24)),
            Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)),
            Prefix::V6(Ipv6Prefix::new("2001:db8::dead".parse().unwrap(), 32)),
            Prefix::V6(Ipv6Prefix::new("2001:db8::1".parse().unwrap(), 128)),
        ]
    }

    #[test]
    fn listing_order_pages_and_filters_match_plain_sorted_rows() {
        for seed in 0..12u64 {
            let entries = generated_entries(120, 0x5EED_C0DE + seed);
            let table = VrpTable::new(entries.clone());
            for limit in [1usize, 7, 1000] {
                assert_eq!(
                    collect_pages(&table, None, None, limit),
                    expected_rows(&entries, None, None),
                    "whole table seed {seed} limit {limit}"
                );
            }
            for prefix in sample_prefixes() {
                for mode in [VrpListMatch::Covering, VrpListMatch::Below] {
                    let filter = Some((prefix, mode));
                    for origin in [None, Some(0), Some(42), Some(999_999)] {
                        assert_eq!(
                            collect_pages(&table, filter, origin, 3),
                            expected_rows(&entries, filter, origin),
                            "filter {prefix} {mode:?} origin {origin:?} seed {seed}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn empty_table_and_empty_filter_results_complete_without_a_token() {
        let empty = VrpTable::new(Vec::new());
        for filter in [
            None,
            Some((
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
                VrpListMatch::Covering,
            )),
            Some((
                Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)),
                VrpListMatch::Below,
            )),
        ] {
            let page = empty.list_page(filter, None, None, 10);
            assert_eq!(page.rows.len(), 0);
            assert!(page.next.is_none());
        }
        let table = VrpTable::new(vec![v4(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 1)]);
        let page = table.list_page(None, Some(2), None, 10);
        assert_eq!(page.rows.len(), 0);
        assert!(page.next.is_none());
    }

    #[test]
    fn table_versions_are_unique_while_content_equality_is_preserved() {
        let first = VrpTable::new(vec![]);
        let second = VrpTable::new(vec![]);
        assert_ne!(first.version(), second.version());
        assert_eq!(first, second);
    }

    fn work_visits(run: impl FnOnce() -> VrpListPage) -> (VrpListPage, usize) {
        LIST_SCAN_VISITS.with(|visits| visits.set(0));
        let page = run();
        let visits = LIST_SCAN_VISITS.with(std::cell::Cell::get);
        (page, visits)
    }

    #[test]
    fn page_work_is_bounded_at_ten_thousand_and_one_million_entries() {
        let small = VrpTable::new(generated_entries(10_000, 0xA11CE));
        let large = VrpTable::new(generated_entries(1_000_000, 0xB0B));
        for table in [&small, &large] {
            let (page, visits) = work_visits(|| table.list_page(None, None, None, 100));
            assert_eq!(page.rows.len(), 100);
            assert!(page.next.is_some());
            assert_eq!(visits, 100, "unfiltered page visits only its rows");

            let (page, visits) =
                work_visits(|| table.list_page(None, Some(4_000_000_000), None, 100));
            assert_eq!(page.rows.len(), 0);
            assert!(page.next.is_some());
            assert_eq!(
                visits, VRP_LIST_SCAN_BUDGET,
                "a missing AS stops at the per-page scan budget"
            );

            let filter = Some((
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)),
                VrpListMatch::Below,
            ));
            let (page, visits) =
                work_visits(|| table.list_page(filter, Some(4_000_000_000), None, 100));
            assert_eq!(page.rows.len(), 0);
            assert!(page.next.is_some());
            assert_eq!(visits, VRP_LIST_SCAN_BUDGET);
        }
    }

    #[test]
    fn budget_stopped_empty_pages_resume_until_the_match() {
        let entries: Vec<VrpEntry> = (1..=10_000u32)
            .map(|asn| v4(Ipv4Addr::new(192, 0, 2, 0), 24, 24, asn))
            .collect();
        let table = VrpTable::new(entries);
        let mut after: Option<VrpEntry> = None;
        let mut empty_pages = 0usize;
        let mut found = Vec::new();
        loop {
            let page = table.list_page(None, Some(10_000), after.as_ref(), 100);
            if page.rows.is_empty() && page.next.is_some() {
                empty_pages += 1;
            }
            found.extend(page.rows);
            match page.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        assert!(empty_pages >= 1, "the scan budget produced no empty page");
        assert_eq!(found, vec![v4(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 10_000)]);
    }
}
