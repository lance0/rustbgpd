//! Detached per-session outbound state. Only the source-departure owner can reach it.

mod readiness;
#[cfg(test)]
mod tests;

use readiness::PageReadiness;
use std::collections::{
    BTreeMap, BTreeSet, HashMap, HashSet, VecDeque, btree_map, hash_map, hash_set,
};

use rustbgpd_policy::NextHopAction;
use rustbgpd_wire::{Prefix, VpnRouteKey};

use super::update_groups::{GroupRibOut, OptionalGroupRetirement, RegroupBaseline};
use super::{ExactExportKey, PeerId, PolicyFilteredBucket, PolicyFilteredRouteKey, RibManager};
use crate::adj_rib_out::{
    AdjRibOut, ClassifiedCheckpoint, RetirementCheckpoint, RetirementProgress, RetiringAdjRibOut,
    retire_owned_iter,
};
use crate::route::{Route, VpnRibRoute};

#[derive(Default)]
pub(super) struct PrivateTables(VecDeque<Table>, PageReadiness);

enum Table {
    Outbound(Box<RetiringAdjRibOut>),
    Regroup(Box<RegroupMaps>),
    Blocked(Option<btree_map::IntoIter<Prefix, HashSet<u32>>>),
    Pending(Option<hash_map::IntoIter<(Prefix, u32), Route>>),
    Rejections(PeerId, hash_set::IntoIter<ExactExportKey>),
    Group(Box<DepartingGroup>),
    Denials {
        prefixes: BTreeMap<Prefix, PolicyFilteredBucket>,
        paths: Option<hash_set::IntoIter<PolicyFilteredRouteKey>>,
    },
}

struct DepartingGroup {
    blocked: Option<hash_map::IntoIter<Prefix, Route>>,
    withdrawn: BTreeSet<super::ExemptKey>,
    table: OptionalGroupRetirement,
}

impl DepartingGroup {
    fn retire(&mut self, budget: &mut usize, checkpoint: &mut impl RetirementCheckpoint) -> bool {
        while *budget > 0 && self.withdrawn.pop_last().is_some() {
            *budget -= 1;
            checkpoint.checkpoint(RetirementProgress::Progress);
        }
        self.withdrawn.is_empty()
            && retire_owned_iter(&mut self.blocked, budget, checkpoint)
            && self.table.retire_page_with(budget, &mut || {
                checkpoint.checkpoint(RetirementProgress::Progress);
            })
            && *budget != 0
    }
}

struct RegroupMaps {
    unicast: Option<hash_map::IntoIter<(Prefix, u32), Route>>,
    next_hops: Option<hash_map::IntoIter<(Prefix, u32), NextHopAction>>,
    vpn: Option<hash_map::IntoIter<VpnRouteKey, VpnRibRoute>>,
}

impl PrivateTables {
    pub(super) fn add_outbound(&mut self, table: AdjRibOut) {
        self.0
            .push_back(Table::Outbound(Box::new(RetiringAdjRibOut::new(table))));
    }

    pub(super) fn add_baseline(&mut self, table: RegroupBaseline) {
        self.0.push_back(Table::Regroup(Box::new(RegroupMaps {
            unicast: Some(table.unicast.into_iter()),
            next_hops: Some(table.next_hop_overrides.into_iter()),
            vpn: Some(table.vpn.into_iter()),
        })));
    }

    pub(super) fn add_otc(
        &mut self,
        blocked: Option<BTreeMap<Prefix, HashSet<u32>>>,
        pending: Option<HashMap<(Prefix, u32), Route>>,
    ) {
        if let Some(map) = blocked {
            self.0.push_back(Table::Blocked(Some(map.into_iter())));
        }
        if let Some(map) = pending {
            self.0.push_back(Table::Pending(Some(map.into_iter())));
        }
    }

    pub(super) fn add_rejections(&mut self, peer: PeerId, keys: HashSet<ExactExportKey>) {
        self.0.push_back(Table::Rejections(peer, keys.into_iter()));
    }

    pub(super) fn add_group(
        &mut self,
        mut group: GroupRibOut,
        withdrawn: BTreeSet<super::ExemptKey>,
    ) {
        self.0.push_back(Table::Group(Box::new(DepartingGroup {
            blocked: group.take_ordinary_otc(),
            withdrawn,
            table: OptionalGroupRetirement::with_refusal(group, None),
        })));
    }

    pub(super) fn add_denials(&mut self, prefixes: BTreeMap<Prefix, PolicyFilteredBucket>) {
        self.0.push_back(Table::Denials {
            prefixes,
            paths: None,
        });
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Move `other`'s tables behind this job's. Finish the returned readiness
    /// owner when this job already parks one.
    #[must_use]
    pub(super) fn append(&mut self, mut other: Self) -> PageReadiness {
        self.0.append(&mut other.0);
        self.1.adopt(other.1)
    }

    /// Entries that can be counted without a walk, to skip an inline attempt that
    /// cannot finish. Sparse indexes and multi-key denial buckets still pay their
    /// actual retirement work.
    pub(super) fn visible_entries(&self) -> usize {
        self.0.iter().map(Table::visible_entries).sum()
    }

    pub(super) fn retire_page(&mut self, manager: &mut RibManager) -> usize {
        let work = super::slice_timing::spend_private_retirement_page(|budget| {
            while *budget > 0 && !self.is_empty() {
                self.retire_front(manager, budget);
            }
        });
        #[cfg(test)]
        RETIRED_WORK.set(RETIRED_WORK.get() + work);
        work
    }

    fn retire_front(&mut self, manager: &mut RibManager, budget: &mut usize) {
        let table = self.0.front_mut().expect("detached private table");
        let stage = match table {
            Table::Outbound(_) => "peer_adj_out_retirement",
            Table::Regroup(_) => "peer_regroup_retirement",
            Table::Denials { .. } => "policy_filtered_history_cleanup",
            Table::Blocked(_) | Table::Pending(_) => super::OTC_BLOCKED_RELEASE,
            Table::Rejections(..) => "exact_rejection_retirement",
            Table::Group(_) => "retirement",
        };
        #[cfg(feature = "bench-internals")]
        let sample = super::bench_support::retirement_begin(|| (table.route_rows(), 0));
        let done = self.1.run(manager, |manager| {
            #[cfg(test)]
            if let Some(observer) = &manager.replacement_readiness_test_hook {
                // Only distinct span markers here. The boundary checkpoint
                // below already reports the stage and serves its query.
                match table {
                    Table::Outbound(_) => observer("peer_adj_out_retirement_before"),
                    Table::Regroup(_) => observer("peer_regroup_retirement_before"),
                    Table::Denials { .. } => observer("policy_filtered_history_cleanup_before"),
                    _ => {}
                }
            }
            let mut checkpoint = ClassifiedCheckpoint(|progress| {
                super::replacement_readiness_cleanup_checkpoint(
                    &manager.replacement_readiness,
                    stage,
                    progress,
                );
            });
            checkpoint.checkpoint(RetirementProgress::Boundary);
            let done = match table {
                Table::Outbound(rib) => rib.retire_page(budget, &mut checkpoint),
                Table::Regroup(maps) => {
                    retire_owned_iter(&mut maps.unicast, budget, &mut checkpoint)
                        && retire_owned_iter(&mut maps.next_hops, budget, &mut checkpoint)
                        && retire_owned_iter(&mut maps.vpn, budget, &mut checkpoint)
                }
                Table::Blocked(entries) => retire_owned_iter(entries, budget, &mut checkpoint),
                Table::Pending(entries) => retire_owned_iter(entries, budget, &mut checkpoint),
                Table::Rejections(peer, keys) => {
                    // Reconnect and selection release are fenced until the
                    // secondary index no longer names the old registration.
                    for key in keys.by_ref().take(*budget) {
                        manager
                            .unicast_release
                            .rejections
                            .record(*peer, &key, false);
                        *budget -= 1;
                        checkpoint.checkpoint(RetirementProgress::Progress);
                    }
                    *budget != 0
                }
                Table::Group(group) => group.retire(budget, &mut checkpoint),
                Table::Denials { prefixes, paths } => loop {
                    if !retire_owned_iter(paths, budget, &mut checkpoint) {
                        break false;
                    }
                    if *budget == 0 {
                        break false;
                    }
                    if prefixes.is_empty() {
                        *budget -= 1;
                        break true;
                    }
                    let (_, bucket) = prefixes.pop_first().expect("nonempty denial history");
                    *budget -= 1;
                    if let PolicyFilteredBucket::Many(keys) = bucket {
                        *paths = Some(keys.into_iter());
                    }
                    checkpoint.checkpoint(RetirementProgress::Progress);
                },
            };
            checkpoint.checkpoint(RetirementProgress::Boundary);
            #[cfg(feature = "bench-internals")]
            if let Some(phase) = match table {
                Table::Outbound(_) => Some(2),
                Table::Regroup(_) => Some(3),
                _ => None,
            } {
                super::bench_support::retirement_page_end(phase, sample, table.route_rows(), done);
            }
            #[cfg(test)]
            if let Some(observer) = &manager.replacement_readiness_test_hook {
                match table {
                    Table::Outbound(_) => observer("peer_adj_out_retirement_after"),
                    Table::Regroup(_) => observer("peer_regroup_retirement_after"),
                    Table::Denials { .. } => observer("policy_filtered_history_cleanup_after"),
                    _ => {}
                }
            }
            manager.replacement_checkpoint(true);
            done
        });
        if done {
            // Those cursors leave one unit for the backing storage here.
            if matches!(table, Table::Group(_) | Table::Rejections(..)) {
                *budget -= 1;
            }
            self.0.pop_front();
        }
    }
}

impl Table {
    fn visible_entries(&self) -> usize {
        match self {
            Self::Denials { prefixes, .. } => prefixes.len(),
            Self::Blocked(rows) => rows.as_ref().map_or(0, ExactSizeIterator::len),
            Self::Pending(rows) => rows.as_ref().map_or(0, ExactSizeIterator::len),
            Self::Rejections(_, rows) => rows.len(),
            Self::Group(group) => {
                group.withdrawn.len()
                    + group.blocked.as_ref().map_or(0, ExactSizeIterator::len)
                    + group.table.visible_entries()
            }
            Self::Regroup(maps) => {
                self.route_rows() + maps.next_hops.as_ref().map_or(0, ExactSizeIterator::len)
            }
            Self::Outbound(_) => self.route_rows(),
        }
    }

    fn route_rows(&self) -> usize {
        match self {
            Self::Outbound(rib) => rib.remaining_rows(),
            Self::Regroup(maps) => {
                maps.unicast.as_ref().map_or(0, ExactSizeIterator::len)
                    + maps.vpn.as_ref().map_or(0, ExactSizeIterator::len)
            }
            _ => 0,
        }
    }
}

#[cfg(test)]
thread_local! {
    static RETIRED_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(in crate::manager) fn take_retired_work() -> usize {
    RETIRED_WORK.replace(0)
}
