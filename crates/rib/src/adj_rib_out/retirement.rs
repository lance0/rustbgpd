//! Detached private advertisement storage. All readers and writers use the live table.
use super::{
    AdjRibOut, BgpLsRibRoute, BgpLsRouteKey, EvpnRibRoute, FamilyPrefixMap, FlowSpecKey,
    FlowSpecRoute, LabeledBodySlab, LabeledRibRouteKey, LocalExportSource, NextHopAction, PathCell,
    PathList, Prefix, RetirementCheckpoint, RetirementProgress, Route, RouteIndex, RouteRows,
    RouteSlab, RtcRibRoute, RtcRibRouteKey, ShardedMap, SmallVec, VpnKeyLog, VpnRibRoute,
};
use std::collections::hash_map;

#[derive(Default)]
pub(crate) struct BucketCursor {
    shard: usize,
    bucket: usize,
}

impl BucketCursor {
    /// Removal never moves neighboring buckets. Charge every inspected bucket.
    pub(crate) fn next<K, V, const S: usize, const N: usize, const P: usize>(
        &mut self,
        map: &mut ShardedMap<K, V, S, N, P>,
        budget: &mut usize,
    ) -> Option<(K, V)> {
        let shards = map.shards_mut();
        while let Some(shard) = shards.get_mut(self.shard) {
            while !shard.is_empty() && *budget > 0 {
                let bucket = self.bucket;
                self.bucket += 1;
                *budget -= 1;
                debug_assert!(bucket < shard.num_buckets());
                if let Ok(entry) = shard.get_bucket_entry(bucket) {
                    return Some(entry.remove().0);
                }
            }
            if !shard.is_empty() {
                return None;
            }
            self.shard += 1;
            self.bucket = 0;
        }
        None
    }

    pub(crate) fn drain<K, V, const S: usize, const N: usize, const P: usize>(
        &mut self,
        map: &mut ShardedMap<K, V, S, N, P>,
        budget: &mut usize,
        mut retire: impl FnMut(V),
    ) -> bool {
        while let Some((_, value)) = self.next(map, budget) {
            retire(value);
        }
        map.is_empty()
    }
}

/// Give the empty allocation its own budget unit even if the last entry ended a page.
fn retire_field<T>(
    field: &mut Option<T>,
    budget: &mut usize,
    drain: impl FnOnce(&mut T, &mut usize) -> bool,
) -> bool {
    let Some(value) = field.as_mut() else {
        return true;
    };
    if !drain(value, budget) || *budget == 0 {
        return false;
    }
    *budget -= 1;
    *field = None;
    true
}

/// An owned standard map/set iterator scans its buckets once, across all pages.
/// An individual `next()` on sparse storage can still visit many empty buckets.
pub(crate) fn retire_owned_iter<I: ExactSizeIterator>(
    entries: &mut Option<I>,
    budget: &mut usize,
    checkpoint: &mut impl RetirementCheckpoint,
) -> bool {
    retire_field(entries, budget, |iter, budget| {
        let count = (*budget).min(iter.len());
        for entry in iter.by_ref().take(count) {
            drop(entry);
            checkpoint.checkpoint(RetirementProgress::Progress);
        }
        *budget -= count;
        iter.len() == 0
    })
}

fn retire_slab<T>(
    slab: &mut Option<RouteSlab<T>>,
    budget: &mut usize,
    checkpoint: &mut impl RetirementCheckpoint,
) -> bool {
    retire_field(slab, budget, |slab, budget| {
        while *budget > 0 && !slab.retirement_finished() {
            *budget -= 1;
            let slot = slab.pop_retiring_slot();
            let progress = if slot.is_some() {
                RetirementProgress::Progress
            } else {
                RetirementProgress::Boundary
            };
            drop(slot);
            checkpoint.checkpoint(progress);
        }
        slab.retirement_finished()
    })
}

impl BucketCursor {
    fn release_map<K, V, const S: usize, const N: usize, const P: usize>(
        &mut self,
        map: &mut ShardedMap<K, V, S, N, P>,
        budget: &mut usize,
        checkpoint: &mut impl RetirementCheckpoint,
    ) -> bool {
        while let Some(entry) = self.next(map, budget) {
            drop(entry);
            checkpoint.checkpoint(RetirementProgress::Progress);
        }
        if !map.is_empty() {
            return false;
        }
        for shard in map.shards_mut() {
            if shard.allocation_size() > 0 {
                if *budget == 0 {
                    return false;
                }
                *budget -= 1;
                *shard = crate::fast_hash::Shard::new();
                checkpoint.checkpoint(RetirementProgress::Boundary);
            }
        }
        *self = Self::default();
        true
    }

    fn release<K, V, const S: usize, const N: usize, const P: usize>(
        &mut self,
        map: &mut Option<ShardedMap<K, V, S, N, P>>,
        budget: &mut usize,
        checkpoint: &mut impl RetirementCheckpoint,
    ) -> bool {
        retire_field(map, budget, |map, budget| {
            self.release_map(map, budget, checkpoint)
        })
    }

    fn release_rows<V>(
        &mut self,
        rows: &mut Option<RouteRows<V>>,
        budget: &mut usize,
        checkpoint: &mut impl RetirementCheckpoint,
    ) -> bool {
        retire_field(rows, budget, |rows, budget| match rows {
            RouteRows::Hashed(table) => self.release_map(table, budget, checkpoint),
            RouteRows::Ordered(table) => {
                while *budget > 0 && table.pop_first().is_some() {
                    *budget -= 1;
                    checkpoint.checkpoint(RetirementProgress::Progress);
                }
                table.is_empty()
            }
        })
    }
}

pub(crate) struct RetiringAdjRibOut {
    routes: Option<RouteSlab<Route>>,
    local_export_sources: Option<RouteRows<LocalExportSource>>,
    next_hop_overrides: Option<RouteRows<NextHopAction>>,
    self_next_hop: Option<Vec<bool>>,
    received_source_path_ids: Option<Vec<u32>>,
    prefixes: Option<FamilyPrefixMap<PathCell>>,
    path_lists: Option<RouteSlab<PathList>>,
    flowspec: Option<hash_map::IntoIter<FlowSpecKey, FlowSpecRoute>>,
    evpn_index: Option<RouteIndex>,
    evpn_bodies: Option<RouteSlab<EvpnRibRoute>>,
    bgpls: Option<hash_map::IntoIter<BgpLsRouteKey, BgpLsRibRoute>>,
    vpn: Option<RouteIndex>,
    vpn_bodies: Option<RouteSlab<VpnRibRoute>>,
    vpn_paths: Option<ShardedMap<rustbgpd_wire::VpnRouteKey, SmallVec<[u32; 1]>>>,
    labeled_index: Option<ShardedMap<LabeledRibRouteKey, u32>>,
    labeled_bodies: Option<LabeledBodySlab>,
    labeled_paths: Option<ShardedMap<Prefix, SmallVec<[u32; 1]>>>,
    rtc: Option<hash_map::IntoIter<RtcRibRouteKey, RtcRibRoute>>,
    vpn_key_log: Option<Box<VpnKeyLog>>,
    cursor: BucketCursor,
}

impl AdjRibOut {
    /// A group has exactly one VPN slot (path ID zero) per NLRI.
    pub(crate) fn retire_group_vpn_row(
        &mut self,
        budget: &mut usize,
    ) -> Option<(rustbgpd_wire::VpnRouteKey, crate::PeerId)> {
        while *budget > 0 && !self.vpn_bodies.retirement_finished() {
            *budget -= 1;
            if let Some(route) = self.vpn_bodies.pop_retiring_slot() {
                let key = route.key();
                self.vpn_routes
                    .unlink_popped(&key, self.vpn_bodies.slot_count());
                self.vpn_key_path_ids.remove(&key.nlri_key);
                return Some((key.nlri_key, route.peer));
            }
        }
        None
    }

    pub(crate) fn group_vpn_retired(&self) -> bool {
        self.vpn_bodies.retirement_finished()
    }

    pub(crate) fn retire_group_vpn_log(&mut self, budget: &mut usize) -> bool {
        retire_field(&mut self.vpn_key_log, budget, |log, b| log.retire(b))
    }
}

impl VpnKeyLog {
    fn retire(&mut self, budget: &mut usize) -> bool {
        let count = (*budget).min(self.entries.len());
        self.entries.truncate(self.entries.len() - count);
        *budget -= count;
        self.entries.is_empty()
    }
}

impl RetiringAdjRibOut {
    pub(crate) fn new(rib: AdjRibOut) -> Self {
        Self {
            routes: Some(rib.routes),
            local_export_sources: Some(rib.local_export_sources.own),
            next_hop_overrides: Some(rib.next_hop_overrides),
            self_next_hop: Some(rib.self_next_hop),
            received_source_path_ids: Some(rib.received_source_path_ids),
            prefixes: Some(rib.prefix_path_ids),
            path_lists: Some(rib.path_lists),
            flowspec: Some(rib.flowspec_routes.into_iter()),
            evpn_index: Some(rib.evpn_index),
            evpn_bodies: Some(rib.evpn_bodies),
            bgpls: Some(rib.bgpls_routes.into_iter()),
            vpn: Some(rib.vpn_routes),
            vpn_bodies: Some(rib.vpn_bodies),
            vpn_paths: Some(rib.vpn_key_path_ids),
            labeled_index: Some(rib.labeled_index),
            labeled_bodies: Some(rib.labeled_bodies),
            labeled_paths: Some(rib.labeled_key_path_ids),
            rtc: Some(rib.rtc_routes.into_iter()),
            vpn_key_log: rib.vpn_key_log,
            cursor: BucketCursor::default(),
        }
    }

    pub(crate) fn remaining_rows(&self) -> usize {
        self.routes.as_ref().map_or(0, RouteSlab::len)
            + self.flowspec.as_ref().map_or(0, ExactSizeIterator::len)
            + self.evpn_bodies.as_ref().map_or(0, RouteSlab::len)
            + self.bgpls.as_ref().map_or(0, ExactSizeIterator::len)
            + self.vpn_bodies.as_ref().map_or(0, RouteSlab::len)
            + self.labeled_bodies.as_ref().map_or(0, LabeledBodySlab::len)
            + self.rtc.as_ref().map_or(0, ExactSizeIterator::len)
    }

    #[cfg(test)]
    pub(crate) fn labeled_directory_len(&self) -> usize {
        self.labeled_bodies
            .as_ref()
            .map_or(0, LabeledBodySlab::directory_len)
    }

    pub(crate) fn retire_page(
        &mut self,
        budget: &mut usize,
        checkpoint: &mut impl RetirementCheckpoint,
    ) -> bool {
        // Each slab step includes a hole or a spare segment. Path-list elements
        // and self-next-hop flags have no destructors of their own.
        retire_slab(&mut self.routes, budget, checkpoint)
            && self
                .cursor
                .release_rows(&mut self.local_export_sources, budget, checkpoint)
            && self
                .cursor
                .release_rows(&mut self.next_hop_overrides, budget, checkpoint)
            && retire_field(&mut self.self_next_hop, budget, |_, _| true)
            && retire_field(&mut self.received_source_path_ids, budget, |_, _| true)
            && retire_field(&mut self.prefixes, budget, |trie, budget| {
                trie.retire_page(budget, checkpoint)
            })
            && retire_slab(&mut self.path_lists, budget, checkpoint)
            && retire_owned_iter(&mut self.flowspec, budget, checkpoint)
            && self
                .cursor
                .release(&mut self.evpn_index, budget, checkpoint)
            && retire_slab(&mut self.evpn_bodies, budget, checkpoint)
            && retire_owned_iter(&mut self.bgpls, budget, checkpoint)
            && self.cursor.release(&mut self.vpn, budget, checkpoint)
            && retire_slab(&mut self.vpn_bodies, budget, checkpoint)
            && self.cursor.release(&mut self.vpn_paths, budget, checkpoint)
            && self.retire_labeled(budget, checkpoint)
            && self
                .cursor
                .release(&mut self.labeled_paths, budget, checkpoint)
            && retire_owned_iter(&mut self.rtc, budget, checkpoint)
            && retire_field(&mut self.vpn_key_log, budget, |log, b| log.retire(b))
    }

    /// Retire live labeled entries via `labeled_index` so vacant body chunks
    /// are never scanned, then release empty index shards and any pre-allocated
    /// empty body chunks.
    fn retire_labeled(
        &mut self,
        budget: &mut usize,
        checkpoint: &mut impl RetirementCheckpoint,
    ) -> bool {
        if let Some(index) = self.labeled_index.as_mut() {
            while let Some((_key, handle)) = self.cursor.next(index, budget) {
                if let Some(bodies) = self.labeled_bodies.as_mut() {
                    let live = bodies.discard(handle);
                    debug_assert!(live, "labeled index names a live slot");
                }
                checkpoint.checkpoint(RetirementProgress::Progress);
            }
            if !index.is_empty() {
                return false;
            }
        }
        self.cursor
            .release(&mut self.labeled_index, budget, checkpoint)
            && retire_field(&mut self.labeled_bodies, budget, |bodies, budget| {
                while *budget > 0 && bodies.pop_retiring_dir_slot() {
                    *budget -= 1;
                    checkpoint.checkpoint(RetirementProgress::Boundary);
                }
                bodies.directory_empty()
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{BucketCursor, ShardedMap};
    use crate::fast_hash::Shard;

    #[test]
    fn an_empty_historical_shard_spends_a_unit_releasing_its_backing() {
        for capacity in [0, 32_768] {
            let mut table = Some(ShardedMap::<u32, u32>::One(Shard::with_capacity(capacity)));
            assert_eq!(table.as_ref().unwrap().len(), 0);
            let mut cursor = BucketCursor::default();
            let done = cursor.release(&mut table, &mut 1, &mut || {});
            if capacity == 0 {
                assert!(done && table.is_none());
            } else {
                assert!(!done);
                assert_eq!(table.as_ref().unwrap().shards()[0].allocation_size(), 0);
                assert!(cursor.release(&mut table, &mut 1, &mut || {}));
                assert!(table.is_none());
            }
        }
    }
}
