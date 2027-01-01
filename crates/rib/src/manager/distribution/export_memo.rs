//! Memo for policy-modified export attributes.
//!
//! A policy-modified export fanout used to deep-clone the route's
//! `Arc<AttrSet>` once per (route, peer) — 76% of live heap in
//! a modifying-chain RR fanout (2026-07-03 dhat profile, indictment #1) —
//! even though the post-modification attribute set is identical for every
//! peer whose chain evaluation produced the same `RouteModifications`.
//!
//! Soundness: [`rustbgpd_policy::apply_modifications`] is a pure function
//! of `(source attributes, RouteModifications)`. Peer context (address,
//! ASN, group) only influences chain *evaluation*, whose entire output is
//! the `RouteModifications` value itself — so keying on
//! (source-attribute identity, modifications equality) is exact, and
//! peer-varying chains simply land in separate slots.
//!
//! The memo also caches the `AS_PATH` regex-match string per source
//! attribute set (indictment #4: it was rebuilt per (prefix, peer)).
//!
//! Lifetime: the owner decides. A synchronous fanout, refresh or dump may
//! keep it for one pass; a paged build keeps it across actor turns.
//! `FirstGroupBuild` resets it between pages through `page_memo` once it holds
//! more than one page of sources or two pages of outcomes. The check runs
//! before the next page is staged, so it can peak at two pages of sources or
//! three pages of outcomes. Destination prestaging and the clean-transition
//! staging walk keep one until that walk completes or is cancelled, so its size
//! follows the source set they scan; destination prestage retires it page by
//! page. Source-attribute identity is the `Arc` pointer, and each entry pins a
//! clone of the source `Arc` so the pointer cannot be reused and a saved result
//! cannot follow a source that changes underneath it.

use std::sync::{Arc, Weak};

use rustbgpd_policy::{NextHopAction, RouteModifications};

use crate::PeerId;
use crate::attr_set::AttrSet;
use crate::fast_hash::ShardedMap;
use crate::route::Route;
use rustbgpd_wire::Prefix;

/// A separate, weak export partition, not a second owner in the strong
/// ingest table. Only live, fully equal outcomes can be reused. A conflict
/// costs sharing, never a policy decision. Four ways leave room for both
/// generations during a reload without a grow, a sweep or a collision chain.
#[derive(Default)]
pub(in crate::manager) struct ExportIntern {
    pages: Vec<Option<Box<[ExportBucket]>>>,
}

type ExportBucket = [Weak<AttrSet>; 4];

impl ExportIntern {
    // 256K weak slots, allocated in 4 KiB pages on 64-bit hosts. Losing
    // the last route drops the value and its vectors immediately; only
    // the Arc allocation header and inline space can remain until reuse.
    const PAGES: usize = 512;
    const BUCKETS: usize = 128;

    fn intern(&mut self, attrs: &mut Arc<AttrSet>) {
        use std::hash::BuildHasher;

        #[cfg(test)]
        crate::manager::slice_timing::record_work("export_intern_lookups", 1);
        let fingerprint = crate::fast_hash::FastState::default().hash_one(&**attrs);
        self.intern_at(attrs, fingerprint);
    }

    fn intern_at(&mut self, attrs: &mut Arc<AttrSet>, fingerprint: u64) {
        if self.pages.is_empty() {
            self.pages.resize_with(Self::PAGES, || None);
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "only the low 18 bits select slots"
        )]
        let index = fingerprint as usize;
        let page = self.pages[index % Self::PAGES]
            .get_or_insert_with(|| vec![ExportBucket::default(); Self::BUCKETS].into_boxed_slice());
        let bucket = &mut page[index / Self::PAGES % Self::BUCKETS];
        let mut replace = index / (Self::PAGES * Self::BUCKETS) % bucket.len();
        for (i, slot) in bucket.iter().enumerate() {
            if let Some(shared) = slot.upgrade() {
                if shared == *attrs {
                    *attrs = shared;
                    return;
                }
            } else {
                replace = i;
            }
        }
        bucket[replace] = Arc::downgrade(attrs);
    }
}

/// Memoized export-tail results, owned by one pass or by a paged build.
#[derive(Default)]
pub(in crate::manager) struct ExportMemo {
    entries: ShardedMap<usize, MemoEntry>,
    /// Lent by the actor only for synchronous staging, never parked with a job.
    partition: Option<ExportIntern>,
}

/// One target's VPN, labeled, RTC or BGP-LS staging call. Bound the strong
/// scratch by modified rows, not keys (Add-Path), even on a full dump. A
/// policy that reads the AS path adds entries for rows it does not modify, so
/// [`Self::aspath_str`] bounds the entries as well.
/// Only the actor's weak partition survives across targets and calls.
pub(in crate::manager) struct TypedExport<'a> {
    partition: Option<&'a mut ExportIntern>,
    memo: ExportMemo,
    remaining: usize,
}

impl<'a> TypedExport<'a> {
    pub(in crate::manager) fn new(partition: Option<&'a mut ExportIntern>, keys: usize) -> Self {
        #[cfg(test)]
        crate::manager::slice_timing::record_work("typed_export_starts", 1);
        Self {
            partition,
            memo: ExportMemo::default(),
            remaining: if keys > 1 {
                crate::loc_rib::REGISTRATION_PAGE_SIZE
            } else {
                0
            },
        }
    }

    pub(in crate::manager) fn aspath_str(
        &mut self,
        attrs: &Arc<AttrSet>,
        as_path: Option<&rustbgpd_wire::AsPath>,
        checkpoint: &mut impl FnMut(),
    ) -> Arc<str> {
        if self.remaining == 0 || self.partition.is_none() {
            return Arc::from(
                as_path.map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string),
            );
        }
        if self.memo.entries.len() >= crate::loc_rib::REGISTRATION_PAGE_SIZE {
            self.memo.retire_with(checkpoint);
        }
        let entry = ExportMemo::entry(&mut self.memo.entries, attrs);
        if entry.aspath.is_none() {
            let rendered =
                as_path.map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string);
            entry.aspath = Some(Arc::from(rendered));
        }
        entry.aspath.clone().expect("aspath populated just above")
    }

    pub(in crate::manager) fn apply(
        &mut self,
        attrs: &mut Arc<AttrSet>,
        mods: &RouteModifications,
        checkpoint: &mut impl FnMut(),
    ) -> Option<NextHopAction> {
        let Some(partition) = self.partition.as_deref_mut() else {
            // Explain must not perturb the live index.
            return AttrSet::apply_export_modifications(attrs, mods);
        };
        if self.remaining == 0 {
            // Single-key staging needs no memo.
            let nh = AttrSet::apply_export_modifications(attrs, mods);
            partition.intern(attrs);
            return nh;
        }
        // Prefix-dependent policies can yield a different edit for every
        // row of one source. Bound the scan; excess outcomes still intern.
        let (result, nh) =
            ExportMemo::apply_outcome(&mut self.memo.entries, attrs, mods, Some(partition), 4);
        *attrs = result;
        self.remaining -= 1;
        if self.remaining == 0 {
            self.memo.retire_with(checkpoint);
            self.remaining = crate::loc_rib::REGISTRATION_PAGE_SIZE;
        }
        nh
    }

    pub(in crate::manager) fn retire(mut self, checkpoint: &mut impl FnMut()) {
        if !self.memo.entries.is_empty() {
            self.memo.retire_with(checkpoint);
        }
    }
}

struct MemoEntry {
    /// Pins the source allocation so the pointer key stays unique for
    /// the memo's lifetime.
    _source: Arc<AttrSet>,
    /// Rendered `AS_PATH` match string (built at most once per source
    /// attribute set).
    aspath: Option<Arc<str>>,
    /// Distinct post-modification outcomes for this source attribute
    /// set. Expected tiny: one slot per distinct `RouteModifications`
    /// produced by the export chains in this pass.
    modified: Vec<(RouteModifications, Arc<AttrSet>, Option<NextHopAction>)>,
}

/// Destination discovery owns these buffers until the last cleanup page. Ordinary
/// export memos never carry a retirement cursor or maintain an auxiliary index.
#[derive(Default)]
pub(in crate::manager) struct PrestageBuffers {
    pub(super) prefixes: Vec<Prefix>,
    pub(super) memo: ExportMemo,
    shard: usize,
    bucket: usize,
    entry: Option<MemoEntry>,
}

impl PrestageBuffers {
    #[cfg(test)]
    pub(super) fn remaining(&self) -> (usize, usize) {
        (
            self.memo.len() + usize::from(self.entry.is_some()),
            self.memo.outcomes() + self.entry.as_ref().map_or(0, |entry| entry.modified.len()),
        )
    }

    /// A superseding writer or membership change can interrupt any page.
    pub(super) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        crate::manager::retire_vec(&mut self.prefixes, checkpoint);
        if let Some(mut entry) = self.entry.take() {
            crate::manager::retire_vec(&mut entry.modified, checkpoint);
        }
        self.memo.retire_with(checkpoint);
    }

    pub(in crate::manager) fn retire_page(&mut self, budget: &mut usize) -> bool {
        self.retire_page_with(budget, |_, _| {})
    }

    pub(super) fn retire_discovered_page(&mut self, manager: &super::RibManager) -> bool {
        // Observe storage as entries leave, not with a second, unpaged scan.
        #[cfg(feature = "bench-internals")]
        if self.shard == 0 && self.bucket == 0 {
            manager.replacement_capacity(
                "export_memo_entries",
                self.memo.len(),
                self.memo.entries.capacity(),
            );
        }
        let mut budget = crate::loc_rib::REGISTRATION_PAGE_SIZE;
        self.retire_page_with(&mut budget, |len, capacity| {
            manager.replacement_capacity("export_memo_modified", len, capacity);
        })
    }

    fn retire_page_with(
        &mut self,
        budget: &mut usize,
        mut observe: impl FnMut(usize, usize),
    ) -> bool {
        if self.prefixes.capacity() > 0 {
            if *budget == 0 {
                return false;
            }
            // Prefix is Copy. Only its backing allocation needs release.
            *budget -= 1;
            self.prefixes = Vec::new();
        }
        while *budget > 0 {
            if let Some(entry) = &mut self.entry {
                let count = entry.modified.len().min(*budget);
                entry.modified.truncate(entry.modified.len() - count);
                *budget -= count;
                if *budget == 0 {
                    return false;
                }
                *budget -= 1;
                self.entry = None;
                continue;
            }
            let Some(shard) = self.memo.entries.shards_mut().get_mut(self.shard) else {
                // Release the fixed-size shard directory with the walk owner.
                *budget -= 1;
                return true;
            };
            if shard.is_empty() {
                if shard.allocation_size() != 0 {
                    *budget -= 1;
                    *shard = crate::fast_hash::Shard::new();
                }
                self.shard += 1;
                self.bucket = 0;
                continue;
            }
            // Removing the current bucket leaves all other buckets in place.
            // Charge the inspection even when the table is sparse.
            *budget -= 1;
            if let Ok(entry) = shard.get_bucket_entry(self.bucket) {
                let entry = entry.remove().0.1;
                observe(entry.modified.len(), entry.modified.capacity());
                self.entry = Some(entry);
            }
            self.bucket += 1;
        }
        false
    }
}

impl ExportMemo {
    pub(in crate::manager) fn attach(&mut self, partition: &mut ExportIntern) -> bool {
        if self.partition.is_some() {
            return false; // Group staging inside an ordinary fanout.
        }
        self.partition = Some(std::mem::take(partition));
        true
    }

    pub(in crate::manager) fn detach(&mut self, partition: &mut ExportIntern) {
        *partition = self.partition.take().expect("attached export partition");
    }

    pub(super) fn partition(&mut self) -> &mut ExportIntern {
        self.partition.as_mut().expect("attached export partition")
    }

    #[cfg(feature = "bench-internals")]
    pub(in crate::manager) fn record_replacement_capacities(&self, manager: &super::RibManager) {
        manager.replacement_capacity(
            "export_memo_entries",
            self.entries.len(),
            self.entries.capacity(),
        );
        for entry in self.entries.values() {
            manager.replacement_checkpoint(false);
            manager.replacement_capacity(
                "export_memo_modified",
                entry.modified.len(),
                entry.modified.capacity(),
            );
        }
    }

    pub(in crate::manager) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Cached post-modification outcomes across every source entry.
    pub(in crate::manager) fn outcomes(&self) -> usize {
        self.entries
            .values()
            .map(|entry| entry.modified.len())
            .sum()
    }

    pub(in crate::manager) fn retire_with(&mut self, checkpoint: &mut impl FnMut()) {
        for (_, entry) in self.entries.iter_mut() {
            checkpoint();
            while let Some(modified) = entry.modified.pop() {
                drop(modified);
                checkpoint();
            }
        }
        crate::adj_rib_out::release_sharded_map(&mut self.entries, checkpoint);
    }

    fn entry<'a>(
        entries: &'a mut ShardedMap<usize, MemoEntry>,
        attrs: &Arc<AttrSet>,
    ) -> &'a mut MemoEntry {
        entries.get_or_insert_with(Arc::as_ptr(attrs) as usize, || MemoEntry {
            _source: Arc::clone(attrs),
            aspath: None,
            modified: Vec::new(),
        })
    }

    /// `AS_PATH` string for policy regex matching, memoized per source
    /// attribute set.
    pub(in crate::manager) fn aspath_str(&mut self, route: &Route) -> Arc<str> {
        let entry = Self::entry(&mut self.entries, &route.attributes);
        if entry.aspath.is_none() {
            let s = route
                .as_path()
                .map_or_else(String::new, rustbgpd_wire::AsPath::to_aspath_string);
            entry.aspath = Some(Arc::from(s));
        }
        entry.aspath.clone().expect("aspath populated just above")
    }

    /// Clone `route` with the memoized attribute changes. Restore a missing
    /// IPv4 fallback per route after lookup. Empty modifications keep sharing
    /// the original attribute `Arc`.
    pub(in crate::manager) fn apply(
        &mut self,
        route: &Route,
        mods: &RouteModifications,
    ) -> (Route, Option<NextHopAction>) {
        let mut modified = route.clone();
        modified.status.set_llgr_stale(
            modified.status.is_llgr_stale() || route.attributes.summary().llgr_stale(),
        );
        if mods.is_empty() {
            return (modified, None);
        }
        let (attrs, nh) = Self::apply_outcome(
            &mut self.entries,
            &route.attributes,
            mods,
            self.partition.as_mut(),
            usize::MAX,
        );
        modified.attributes = attrs;
        if let Some(NextHopAction::Specific(addr)) = &nh
            && modified.next_hop != *addr
        {
            // A classic route already carries its IPv4 fallback in NEXT_HOP.
            // MP_REACH can carry a four-byte hop without that attribute. Keep
            // it for members without Extended Next Hop, *after* the memo:
            // routes sharing the same source attributes can have different hops.
            if let (Prefix::V4(_), std::net::IpAddr::V4(hop), std::net::IpAddr::V6(_)) =
                (route.prefix, route.next_hop, addr)
                && !modified
                    .attributes
                    .iter()
                    .any(|attr| matches!(attr, rustbgpd_wire::PathAttribute::NextHop(_)))
            {
                AttrSet::edit(&mut modified.attributes, |attrs| {
                    attrs.push(rustbgpd_wire::PathAttribute::NextHop(hop));
                });
                if let Some(partition) = &mut self.partition {
                    partition.intern(&mut modified.attributes);
                }
            }
            modified.next_hop = *addr;
            modified.link_local_next_hop = None;
            modified.next_hop_scope = None;
        }
        (modified, nh)
    }

    /// `source` with non-empty `mods` applied, computed once per
    /// (source allocation, modifications) in this memo, so every hit shares
    /// one allocation.
    pub(in crate::manager) fn apply_attrs(
        &mut self,
        source: &Arc<AttrSet>,
        mods: &RouteModifications,
    ) -> (Arc<AttrSet>, Option<NextHopAction>) {
        Self::apply_outcome(&mut self.entries, source, mods, None, usize::MAX)
    }

    fn apply_outcome(
        entries: &mut ShardedMap<usize, MemoEntry>,
        source: &Arc<AttrSet>,
        mods: &RouteModifications,
        partition: Option<&mut ExportIntern>,
        max_outcomes: usize,
    ) -> (Arc<AttrSet>, Option<NextHopAction>) {
        let entry = Self::entry(entries, source);
        let found = entry.modified.iter().position(|(m, _, _)| m == mods);
        #[cfg(test)]
        crate::manager::slice_timing::record_work(
            "export_memo_outcome_scans",
            found.map_or(entry.modified.len(), |index| index + 1),
        );
        if let Some(index) = found {
            let (_, attrs, nh) = &entry.modified[index];
            return (Arc::clone(attrs), nh.clone());
        }
        let mut attrs = Arc::clone(source);
        let nh = AttrSet::apply_export_modifications(&mut attrs, mods);
        if let Some(partition) = partition {
            partition.intern(&mut attrs);
        }
        if entry.modified.len() < max_outcomes {
            // A whole reload can hold one edit per source. Avoid Vec's
            // four-slot first allocation; distinct edits still grow normally.
            if entry.modified.is_empty() {
                entry.modified.reserve_exact(1);
            }
            entry
                .modified
                .push((mods.clone(), Arc::clone(&attrs), nh.clone()));
        }
        (attrs, nh)
    }
}

/// Fixed slot count of [`ExportAdmission`]: a bounded memory, not a cache
/// whose misses cost correctness.
const ADMISSION_SLOTS: usize = 4096;

/// Cross-call admission into the global intern table for policy outcomes
/// that each staging call produces once (single-route EVPN UPDATEs). It
/// remembers, per fingerprint slot, the receiver that last produced an
/// uninterned outcome and a weak handle to it. A different receiver
/// producing an equal outcome promotes the first allocation into the table,
/// so both rows share it. The same receiver producing it again (a refresh or
/// repeated processing) never promotes: receiver-unique outcomes stay out of
/// the table. A slot collision or fingerprint collision only overwrites the
/// slot; promotion always requires full attribute equality.
#[derive(Default)]
pub(in crate::manager) struct ExportAdmission {
    slots: Vec<Option<(u64, PeerId, std::sync::Weak<AttrSet>)>>,
}

impl ExportAdmission {
    /// The first receiver's equal allocation when `receiver` is the second
    /// distinct receiver to produce `attrs`; otherwise record this sighting.
    pub(in crate::manager) fn observe(
        &mut self,
        attrs: &Arc<AttrSet>,
        receiver: PeerId,
    ) -> Option<Arc<AttrSet>> {
        use std::hash::BuildHasher;
        let fingerprint = crate::fast_hash::FastState::default().hash_one(&**attrs);
        self.observe_fingerprint(fingerprint, attrs, receiver)
    }

    fn observe_fingerprint(
        &mut self,
        fingerprint: u64,
        attrs: &Arc<AttrSet>,
        receiver: PeerId,
    ) -> Option<Arc<AttrSet>> {
        if self.slots.is_empty() {
            self.slots.resize(ADMISSION_SLOTS, None);
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the remainder is below ADMISSION_SLOTS"
        )]
        let slot = &mut self.slots[(fingerprint % ADMISSION_SLOTS as u64) as usize];
        if let Some((seen, first_receiver, first)) = slot
            && *seen == fingerprint
            && *first_receiver != receiver
            && let Some(first) = first.upgrade()
            && *first == **attrs
        {
            *slot = None;
            return Some(first);
        }
        *slot = Some((fingerprint, receiver, Arc::downgrade(attrs)));
        None
    }
}

#[cfg(test)]
mod tests {
    use crate::PeerId;
    use std::net::{IpAddr, Ipv4Addr};

    use rustbgpd_wire::{
        AsPath, AsPathSegment, ExtendedCommunity, Ipv4Prefix, LargeCommunity, Origin,
        PathAttribute, Prefix,
    };

    use super::*;
    use crate::route::RouteOrigin;

    #[test]
    fn export_memo_grows_one_shard_per_insert() {
        crate::fast_hash::assert_growth_bounded(
            "export memo",
            &mut ExportMemo::default(),
            |memo, index| {
                memo.aspath_str(&route(AttrSet::new(attrs(index))));
            },
            |memo| memo.entries.capacity(),
        );
    }

    #[test]
    fn cancelled_prestage_charges_sparse_memo_buckets_and_nested_outcomes() {
        let source = AttrSet::new(attrs(100));
        let mut shard = crate::fast_hash::Shard::with_capacity(512);
        let outcomes = vec![(RouteModifications::default(), Arc::clone(&source), None); 200];
        shard.insert_unique(
            256,
            (
                256,
                MemoEntry {
                    _source: Arc::clone(&source),
                    aspath: None,
                    modified: outcomes,
                },
            ),
            |entry| entry.0 as u64,
        );
        assert!(shard.get_bucket_entry(256).is_ok());
        let mut staging = PrestageBuffers {
            prefixes: Vec::with_capacity(1),
            memo: ExportMemo {
                entries: ShardedMap::One(shard),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut budget = 0;
        assert!(!staging.retire_page(&mut budget));
        assert!(staging.prefixes.capacity() > 0);
        // One release for the prefix buffer, then 256 empty buckets.
        let mut budget = 257;
        assert!(!staging.retire_page(&mut budget));
        assert_eq!(staging.prefixes.capacity(), 0);
        assert_eq!(budget, 0);
        assert_eq!(staging.memo.len(), 1, "holes must consume the first page");
        let mut budget = 101;
        assert!(!staging.retire_page(&mut budget));
        assert_eq!(budget, 0);
        assert_eq!(staging.entry.as_ref().unwrap().modified.len(), 100);
        // The last 100 outcomes, the entry, the shard and the directory.
        let mut budget = 103;
        assert!(staging.retire_page(&mut budget));
        assert_eq!(budget, 0);
        assert_eq!(Arc::strong_count(&source), 1);
    }

    fn attrs(local_pref: u32) -> Vec<PathAttribute> {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65000, 65100, 65200])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(198, 51, 100, 1)),
            PathAttribute::LocalPref(local_pref),
            PathAttribute::Med(50),
            PathAttribute::Communities(vec![0xFDE8_0064]), // 65000:100
        ]
    }

    fn route(attributes: Arc<AttrSet>) -> Route {
        Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24)),
            next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            attributes,
            received_at: crate::route::ReceivedAt::now(),
            origin_type: RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 10),
            is_stale: false,
            status: crate::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: crate::route::AspaContextId::DEFAULT,
        }
    }

    /// The pre-memo export path, duplicated verbatim as the equivalence
    /// oracle: private deep clone + `apply_modifications` per call.
    fn bypass(route: &Route, mods: &RouteModifications) -> (Route, Option<NextHopAction>) {
        let mut modified = route.clone();
        let nh = if mods.is_empty() {
            None
        } else {
            let nh = AttrSet::edit(&mut modified.attributes, |attrs| {
                rustbgpd_policy::apply_modifications(attrs, mods)
            });
            if let Some(NextHopAction::Specific(addr)) = &nh
                && modified.next_hop != *addr
            {
                modified.next_hop = *addr;
                modified.link_local_next_hop = None;
                modified.next_hop_scope = None;
            }
            nh
        };
        (modified, nh)
    }

    fn mods_matrix() -> Vec<RouteModifications> {
        let ext = ExtendedCommunity::new(0x0002_fde8_0000_0007);
        let large = LargeCommunity {
            global_admin: 65000,
            local_data1: 1,
            local_data2: 2,
        };
        vec![
            RouteModifications::default(),
            RouteModifications {
                set_med: Some(200),
                ..Default::default()
            },
            RouteModifications {
                set_local_pref: Some(300),
                communities_add: vec![0xFDE8_03E7], // 65000:999
                ..Default::default()
            },
            RouteModifications {
                communities_remove: vec![0xFDE8_0064], // 65000:100
                ..Default::default()
            },
            RouteModifications {
                extended_communities_add: vec![ext],
                extended_communities_remove: vec![ext],
                large_communities_add: vec![large],
                large_communities_remove: vec![large],
                ..Default::default()
            },
            RouteModifications {
                as_path_prepend: vec![rustbgpd_policy::AsPathPrepend::asn(65000, 3)],
                set_med: Some(0),
                ..Default::default()
            },
            RouteModifications {
                set_next_hop: Some(NextHopAction::Specific(IpAddr::V4(Ipv4Addr::new(
                    203, 0, 113, 9,
                )))),
                ..Default::default()
            },
            RouteModifications {
                set_next_hop: Some(NextHopAction::Self_),
                communities_add: vec![1, 2, 3],
                ..Default::default()
            },
        ]
    }

    #[test]
    fn ipv4_mp_fallback_is_not_shared_by_attribute_identity() {
        let mut input = route(AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]));
        let mut memo = ExportMemo::default();
        let hop = "2001:db8::1".parse().unwrap();
        let mods = RouteModifications {
            set_next_hop: Some(NextHopAction::Specific(hop)),
            ..Default::default()
        };
        for last in [1, 2, 1] {
            let original = Ipv4Addr::new(192, 0, 2, last);
            input.next_hop = IpAddr::V4(original);
            let (out, _) = memo.apply(&input, &mods);
            assert_eq!(out.next_hop, hop);
            assert_eq!(
                out.attributes.as_slice(),
                &[
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::NextHop(original)
                ]
            );
        }
    }

    /// Every (source attrs, modifications) cell must be byte-identical
    /// to the pre-memo private-clone path, on both the miss and the hit.
    #[test]
    fn memo_matches_bypass_across_matrix() {
        for source in [
            attrs(100),
            attrs(50),
            vec![PathAttribute::Origin(Origin::Igp)],
        ] {
            let r = route(AttrSet::new(source));
            for mods in mods_matrix() {
                let mut memo = ExportMemo::default();
                let (expect_route, expect_nh) = bypass(&r, &mods);
                let (miss, miss_nh) = memo.apply(&r, &mods);
                let (hit, hit_nh) = memo.apply(&r, &mods);
                assert_eq!(
                    miss.attributes.as_slice(),
                    expect_route.attributes.as_slice(),
                    "mods {mods:?}"
                );
                assert_eq!(miss.attributes.export_policy_med(), mods.set_med.is_some());
                assert_eq!(miss.next_hop, expect_route.next_hop, "mods {mods:?}");
                assert_eq!(miss_nh, expect_nh, "mods {mods:?}");
                assert_eq!(
                    hit.attributes.as_slice(),
                    expect_route.attributes.as_slice(),
                    "mods {mods:?}"
                );
                assert_eq!(hit.attributes.export_policy_med(), mods.set_med.is_some());
                assert_eq!(hit.next_hop, expect_route.next_hop, "mods {mods:?}");
                assert_eq!(hit_nh, expect_nh, "mods {mods:?}");
                if mods.is_empty() {
                    // No-modification exports keep sharing the source Arc.
                    assert!(Arc::ptr_eq(&miss.attributes, &r.attributes));
                } else {
                    // Hits share the memoized allocation.
                    assert!(Arc::ptr_eq(&miss.attributes, &hit.attributes));
                    assert!(!Arc::ptr_eq(&miss.attributes, &r.attributes));
                }
            }
        }
    }

    /// Distinct modifications against one source attr set — the
    /// peer-varying-chain shape — must land in separate slots, and
    /// distinct source Arcs must never cross-share.
    #[test]
    fn memo_keys_by_source_identity_and_modifications_value() {
        let mut memo = ExportMemo::default();
        let r1 = route(AttrSet::new(attrs(100)));
        // Same content, different allocation: correctness must hold
        // (no sharing expected — identity is the Arc pointer).
        let r2 = route(AttrSet::new(attrs(100)));
        let med100 = RouteModifications {
            set_med: Some(100),
            ..Default::default()
        };
        let med200 = RouteModifications {
            set_med: Some(200),
            ..Default::default()
        };

        let (a, _) = memo.apply(&r1, &med100);
        let (b, _) = memo.apply(&r1, &med200);
        let (c, _) = memo.apply(&r2, &med100);
        assert!(!Arc::ptr_eq(&a.attributes, &b.attributes));
        assert!(!Arc::ptr_eq(&a.attributes, &c.attributes));
        for (staged, source, mods) in [(&a, &r1, &med100), (&b, &r1, &med200), (&c, &r2, &med100)] {
            assert_eq!(
                staged.attributes.as_slice(),
                bypass(source, mods).0.attributes.as_slice()
            );
            assert!(staged.attributes.export_policy_med());
        }
        // Same content from the same source: shared.
        let (a2, _) = memo.apply(&r1, &med100);
        assert!(Arc::ptr_eq(&a.attributes, &a2.attributes));
    }

    #[test]
    fn shared_export_chain_needs_one_outcome_slot_per_source() {
        let sources: Vec<_> = (1..=64).map(|n| route(AttrSet::new(attrs(n)))).collect();
        let edit = RouteModifications {
            communities_add: vec![0xFDE8_03E7],
            ..Default::default()
        };
        let slots = |peers, render_path, attach_partition| {
            let mut memo = ExportMemo::default();
            let mut partition = ExportIntern::default();
            if attach_partition {
                memo.attach(&mut partition);
            }
            if render_path {
                for source in &sources {
                    memo.aspath_str(source);
                }
                assert!(memo.entries.values().all(|e| e.modified.capacity() == 0));
            }
            for source in &sources {
                let (first, _) = memo.apply(source, &edit);
                for _ in 1..peers {
                    let (hit, _) = memo.apply(source, &edit);
                    assert!(Arc::ptr_eq(&hit.attributes, &first.attributes));
                }
            }
            assert_eq!(memo.outcomes(), sources.len());
            let capacity = memo
                .entries
                .values()
                .map(|e| e.modified.capacity())
                .sum::<usize>();
            let other = RouteModifications {
                set_med: Some(200),
                ..Default::default()
            };
            let (second, _) = memo.apply(&sources[0], &other);
            assert!(second.attributes.contains(&PathAttribute::Med(200)));
            assert_eq!(memo.outcomes(), sources.len() + 1);
            capacity
        };
        for peers in [8, 32] {
            assert_eq!(
                [
                    slots(peers, true, false),
                    slots(peers, false, false),
                    slots(peers, false, true),
                    slots(peers, true, true),
                ],
                [sources.len(); 4],
                "{peers} peers: rendered, fresh, attached fresh, attached rendered"
            );
        }
    }

    #[test]
    fn typed_export_prefix_specific_edits_bound_lookup_work() {
        let scans = || {
            crate::manager::slice_timing::group_work()
                .get("export_memo_outcome_scans")
                .copied()
                .unwrap_or_default()
        };
        let mut index = ExportIntern::default();
        let mut export = TypedExport::new(Some(&mut index), 256);
        let source = AttrSet::new(attrs(100));
        let before = scans();
        for med in 0..256 {
            let edits = RouteModifications {
                set_med: Some(med),
                ..Default::default()
            };
            let mut result = Arc::clone(&source);
            export.apply(&mut result, &edits, &mut || {});
            assert!(result.contains(&PathAttribute::Med(med)));
            assert!(result.export_policy_med());
        }
        assert!(scans() - before <= 4 * 256);
        export.retire(&mut || {});
    }

    #[test]
    fn typed_export_bounds_paths_of_rows_it_does_not_modify() {
        let mut checkpoints = 0;
        let page = crate::loc_rib::REGISTRATION_PAGE_SIZE;
        let mut index = ExportIntern::default();
        let mut export = TypedExport::new(Some(&mut index), 2);
        for n in 0..3 * u32::try_from(page).unwrap() {
            let source = AttrSet::new(attrs(n));
            let path = AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![n])],
            };
            let rendered = export.aspath_str(&source, Some(&path), &mut || checkpoints += 1);
            assert_eq!(&*rendered, n.to_string());
            assert!(export.memo.entries.len() <= page);
        }
        // The two full pages before the last one left entry by entry.
        assert!(checkpoints >= 2 * page, "{checkpoints}");
        export.retire(&mut || {});
    }

    #[test]
    fn typed_export_page_releases_scratch_but_reuses_live_results() {
        let mut index = ExportIntern::default();
        let mut export = TypedExport::new(Some(&mut index), 2);
        let source = AttrSet::new(attrs(100));
        let edits = RouteModifications {
            set_med: Some(99),
            ..Default::default()
        };
        let mut held = Arc::clone(&source);
        export.apply(&mut held, &edits, &mut || {});
        let mut transient = Arc::clone(&source);
        export.apply(
            &mut transient,
            &RouteModifications {
                set_med: Some(98),
                ..Default::default()
            },
            &mut || {},
        );
        assert_ne!(held, transient);
        let expired = Arc::downgrade(&transient);
        drop(transient);
        for _ in 2..crate::loc_rib::REGISTRATION_PAGE_SIZE {
            let mut next = Arc::clone(&source);
            export.apply(&mut next, &edits, &mut || {});
            assert!(Arc::ptr_eq(&held, &next));
        }
        assert!(expired.upgrade().is_none());
        let mut next = Arc::clone(&source);
        export.apply(&mut next, &edits, &mut || {});
        assert!(Arc::ptr_eq(&held, &next));
        assert!(next.export_policy_med());
        export.retire(&mut || {});
        assert_eq!(Arc::strong_count(&source), 1);
    }

    /// A specific rewrite changes the primary next hop, so the old link-local
    /// companion and its scope cannot stay paired with the new address. Setting
    /// the same primary keeps the companion that belongs to it.
    #[test]
    fn specific_next_hop_rewrite_clears_link_local_companion_and_scope() {
        let mut route = route(AttrSet::new(attrs(100)));
        route.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            "2001:db8:100::".parse().unwrap(),
            48,
        ));
        let received: IpAddr = "2001:db8::3".parse().unwrap();
        let companion: std::net::Ipv6Addr = "fe80::3".parse().unwrap();
        let scope = Box::new(crate::route::NextHopScope {
            interface: Arc::from("eth0"),
            ifindex: 7,
        });
        route.next_hop = received;
        route.link_local_next_hop = Some(companion);
        route.next_hop_scope = Some(scope.clone());
        let edits = |next_hop| RouteModifications {
            set_next_hop: Some(NextHopAction::Specific(next_hop)),
            ..Default::default()
        };
        let mut memo = ExportMemo::default();

        let (same, _) = memo.apply(&route, &edits(received));
        assert_eq!(same.next_hop, received);
        assert_eq!(same.link_local_next_hop, Some(companion));
        assert_eq!(same.next_hop_scope.as_deref(), Some(scope.as_ref()));

        let replacement: IpAddr = "2001:db8::4".parse().unwrap();
        let (rewritten, _) = memo.apply(&route, &edits(replacement));
        assert_eq!(rewritten.next_hop, replacement);
        assert_eq!(rewritten.link_local_next_hop, None);
        assert_eq!(rewritten.next_hop_scope, None);
    }

    #[test]
    fn shared_results_keep_med_provenance_and_per_outcome_next_hop() {
        let route = route(AttrSet::new(attrs(100)));
        let mut partition = ExportIntern::default();
        let mut memo = ExportMemo::default();
        memo.attach(&mut partition);
        let edits = |hop| RouteModifications {
            set_next_hop: Some(hop),
            ..Default::default()
        };
        let first = edits(NextHopAction::Self_);
        let (a, ah) = memo.apply(&route, &first);
        let lookups = || crate::manager::slice_timing::group_work()["export_intern_lookups"];
        let before = lookups();
        let (hit, _) = memo.apply(&route, &first);
        assert!(Arc::ptr_eq(&a.attributes, &hit.attributes));
        assert_eq!(lookups(), before);
        memo.detach(&mut partition);

        let mut other = ExportMemo::default();
        other.attach(&mut partition);
        // Specific(v4) writes NEXT_HOP. Restating the existing address
        // gives the same attributes as Self_, but a different encoder action.
        let addr = route.next_hop;
        let (b, bh) = other.apply(&route, &edits(NextHopAction::Specific(addr)));
        assert!(Arc::ptr_eq(&a.attributes, &b.attributes));
        assert_eq!(ah, Some(NextHopAction::Self_));
        assert_eq!(bh, Some(NextHopAction::Specific(addr)));
        assert_eq!(b.next_hop, addr);
        let new_addr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let (changed, _) = other.apply(&route, &edits(NextHopAction::Specific(new_addr)));
        assert_eq!(changed.next_hop, new_addr);
        assert!(!Arc::ptr_eq(&a.attributes, &changed.attributes));

        let (c, _) = other.apply(
            &route,
            &RouteModifications {
                set_med: Some(50),
                ..first
            },
        );
        assert_eq!(a.attributes.as_slice(), c.attributes.as_slice());
        assert!(!a.attributes.export_policy_med());
        assert!(c.attributes.export_policy_med());
        assert!(!Arc::ptr_eq(&a.attributes, &c.attributes));
    }

    #[test]
    fn a_removed_control_tag_leaves_the_staged_path_equal() {
        let tag = rustbgpd_wire::LargeCommunity {
            global_admin: 65501,
            local_data1: 102,
            local_data2: 0,
        };
        let mut incoming = route(AttrSet::new(attrs(100)));
        let mut memo = ExportMemo::default();
        let mut partition = ExportIntern::default();
        memo.attach(&mut partition);
        let mods = RouteModifications {
            as_path_prepend: vec![rustbgpd_policy::AsPathPrepend::asn(64496, 1)],
            large_communities_remove: vec![tag],
            ..Default::default()
        };
        let (plain, _) = memo.apply(&incoming, &mods);
        AttrSet::edit(&mut incoming.attributes, |a| {
            a.push(PathAttribute::LargeCommunities(vec![tag]));
        });
        let (mut staged, _) = memo.apply(&incoming, &mods);
        assert!(crate::manager::helpers::routes_equal(&plain, &staged));
        super::super::rs_control::apply_rs_control_egress(&mut staged, 65501, 2);
        assert_eq!(
            staged.as_path().unwrap().to_aspath_string(),
            "65000 65000 64496 65000 65100 65200"
        );
    }

    #[test]
    fn export_intern_collision_cannot_replace_a_route_with_unequal_attributes() {
        let mut partition = ExportIntern::default();
        let mut live = Vec::new();
        for pref in 0..6 {
            let mut set = AttrSet::new(attrs(pref));
            partition.intern_at(&mut set, 0);
            assert_eq!(set.as_slice(), attrs(pref));
            live.push(set);
        }
        let mut equal = AttrSet::new(attrs(5));
        partition.intern_at(&mut equal, 0);
        assert!(Arc::ptr_eq(&equal, &live[5]));
        drop(live);
        let weak = Arc::downgrade(&equal);
        drop(equal);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn aspath_str_memoized_per_source_attr_set() {
        let mut memo = ExportMemo::default();
        let r = route(AttrSet::new(attrs(100)));
        let s1 = memo.aspath_str(&r);
        let s2 = memo.aspath_str(&r);
        assert_eq!(&*s1, "65000 65100 65200");
        assert!(Arc::ptr_eq(&s1, &s2));

        let no_aspath = route(AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]));
        assert_eq!(&*memo.aspath_str(&no_aspath), "");
    }

    fn receiver(host: u8) -> PeerId {
        PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)))
    }

    #[test]
    fn admission_promotes_only_a_second_distinct_receiver() {
        let mut admission = ExportAdmission::default();
        let first = AttrSet::new(attrs(1));
        assert!(admission.observe(&first, receiver(1)).is_none());
        // The same receiver again, as a refresh would: no promotion.
        let again = AttrSet::new(attrs(1));
        assert!(admission.observe(&again, receiver(1)).is_none());
        let second = AttrSet::new(attrs(1));
        let promoted = admission
            .observe(&second, receiver(2))
            .expect("a second receiver promotes");
        assert!(Arc::ptr_eq(&promoted, &again));
    }

    #[test]
    fn admission_never_promotes_on_a_fingerprint_collision() {
        let mut admission = ExportAdmission::default();
        let first = AttrSet::new(attrs(1));
        let other = AttrSet::new(attrs(2));
        assert!(
            admission
                .observe_fingerprint(7, &first, receiver(1))
                .is_none()
        );
        assert!(
            admission
                .observe_fingerprint(7, &other, receiver(2))
                .is_none(),
            "an equal fingerprint is not equal attributes"
        );
    }

    #[test]
    fn admission_ignores_a_dropped_first_outcome() {
        let mut admission = ExportAdmission::default();
        let first = AttrSet::new(attrs(1));
        assert!(admission.observe(&first, receiver(1)).is_none());
        drop(first);
        assert!(
            admission
                .observe(&AttrSet::new(attrs(1)), receiver(2))
                .is_none()
        );
    }
}
