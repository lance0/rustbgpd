//! Each client's own record of the paths its export policy denied, after a
//! policy reload moved the client to a shared table.
//!
//! The table has the denials of the whole group, and the commit that moves
//! the clients also completes their counters. The records only remember what
//! each client was told, one entry for every denied path and client, so they
//! follow in pages. A page copies what the table holds when it runs. It
//! can repeat what an update wrote meanwhile, and never undoes it.
//!
//! The pages read a list of prefixes that is complete when the clients move.
//! What input denies later, it also records, so it never adds to the list,
//! and each page finishes at least one entry for one client.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use rustbgpd_wire::Prefix;

use super::{PolicyFilteredBucket, PolicyFilteredRouteKey, RibManager};
use crate::PeerId;
use crate::loc_rib::registration_page_rows;

/// The prefixes that the tables of one move denied a path of.
pub(super) type DeniedPrefixes = Arc<Vec<Prefix>>;

/// Clients of one table whose records are not written yet.
pub(super) struct DenialRecords {
    gid: usize,
    clients: VecDeque<PeerId>,
    /// The list of the move, behind those of earlier moves whose records some
    /// client did not have yet.
    lists: Vec<DeniedPrefixes>,
    /// The first client's place: a list and the next entry in it.
    next: (usize, usize),
}

impl RibManager {
    /// The lists that some of `members` did not finish. Read them before the
    /// members move again: leaving a table drops their places.
    pub(super) fn unfinished_denial_records(&self, members: &[PeerId]) -> Vec<DeniedPrefixes> {
        let unfinished = |job: &&DenialRecords| job.clients.iter().any(|c| members.contains(c));
        let jobs = self.denial_records.iter().filter(unfinished);
        jobs.flat_map(|job| job.lists.iter().map(Arc::clone))
            .collect()
    }

    /// Write the records of `clients`, which just moved to `gid`. Their
    /// records still hold what the previous policy denied.
    pub(super) fn queue_denial_records(
        &mut self,
        gid: usize,
        clients: impl Iterator<Item = PeerId>,
        mut lists: Vec<DeniedPrefixes>,
    ) {
        lists.retain(|list| !list.is_empty());
        let clients: VecDeque<_> = clients.collect();
        if !lists.is_empty() && !clients.is_empty() {
            self.denial_records.push_back(DenialRecords {
                gid,
                clients,
                lists,
                next: (0, 0),
            });
        }
    }

    /// Whether `peer`'s record still lacks denials of its table.
    pub(super) fn denial_record_pending(&self, peer: PeerId) -> bool {
        self.denial_records
            .iter()
            .any(|job| job.clients.contains(&peer))
    }

    /// Whether a page is due.
    pub(super) fn denial_records_runnable(&self) -> bool {
        !self.denial_records.is_empty()
    }

    /// `peer` left its table: whoever takes it writes its record.
    pub(super) fn drop_denial_record(&mut self, peer: PeerId) {
        for job in &mut self.denial_records {
            if job.clients.front() == Some(&peer) {
                job.next = (0, 0);
            }
            job.clients.retain(|&client| client != peer);
        }
        self.denial_records.retain(|job| !job.clients.is_empty());
    }

    /// `gid` is about to deny the paths `current`. Those that it did not deny
    /// until now were accepted by the new policy. A record that is not
    /// written yet can still have one from the previous policy, which would
    /// hide the new denial.
    pub(super) fn forget_renewed_denials<'a>(
        &mut self,
        gid: usize,
        current: &(impl Iterator<Item = &'a PolicyFilteredRouteKey> + Clone),
    ) {
        let Some(group) = self.group_ribs.get(&gid) else {
            return;
        };
        let readiness = &self.replacement_readiness;
        for job in self.denial_records.iter().filter(|job| job.gid == gid) {
            let renewed = current.clone().filter(|key| {
                super::replacement_readiness_checkpoint(readiness, false);
                !group.denies_path(key)
            });
            for key in renewed {
                for &peer in &job.clients {
                    super::replacement_readiness_checkpoint(readiness, false);
                    let Some(record) = self.policy_filtered_routes.get_mut(&peer) else {
                        continue;
                    };
                    let other = |old: &PolicyFilteredRouteKey| {
                        (old.source_peer, old.path_id) != (key.source_peer, key.path_id)
                    };
                    if record
                        .get_mut(&key.prefix)
                        .is_some_and(|paths| !paths.retain(other, &|| {}))
                    {
                        record.remove(&key.prefix);
                        if record.is_empty() {
                            self.policy_filtered_routes.remove(&peer);
                        }
                    }
                }
            }
        }
    }

    /// Write one page of records and return whether there was one. A prefix
    /// with more denied paths than a page has is written whole.
    pub(super) fn advance_denial_records(&mut self) -> bool {
        let page = registration_page_rows();
        let mut budget = page;
        while budget > 0
            && let Some(mut job) = self.denial_records.pop_front()
        {
            let peer = job.clients[0];
            debug_assert_eq!(self.grouped_member_of(peer), Some(job.gid));
            let mut prefixes = HashSet::new();
            let finished = self.next_denied_prefixes(&mut job, &mut prefixes, &mut budget, page);
            if finished {
                job.clients.pop_front();
                job.next = (0, 0);
            }
            let gid = job.gid;
            if !job.clients.is_empty() {
                self.denial_records.push_front(job);
            }
            if !prefixes.is_empty() {
                self.apply_initial_replay_page_policy(peer, gid, &prefixes);
            }
            if !finished {
                break;
            }
        }
        budget < page
    }

    /// Collect the first client's next prefixes. Every entry costs a visit,
    /// also if nothing is left to do for it. Returns whether none are left.
    fn next_denied_prefixes(
        &self,
        job: &mut DenialRecords,
        prefixes: &mut HashSet<Prefix>,
        budget: &mut usize,
        page: usize,
    ) -> bool {
        let group = &self.group_ribs[&job.gid];
        let record = self.policy_filtered_routes.get(&job.clients[0]);
        let mut first = *budget == page;
        // A client with nothing to write still costs a step.
        *budget -= 1;
        while let Some(list) = job.lists.get(job.next.0) {
            let Some(prefix) = list.get(job.next.1) else {
                job.next = (job.next.0 + 1, 0);
                continue;
            };
            #[cfg(test)]
            super::slice_timing::record_work("denial_record_entries", 1);
            self.replacement_checkpoint(false);
            let recorded = record.and_then(|record| record.get(prefix));
            let paths = group.denied_paths(prefix)
                + recorded.map_or(0, |paths| match paths {
                    PolicyFilteredBucket::One(_) => 1,
                    PolicyFilteredBucket::Many(paths) => paths.len(),
                });
            if paths.max(1) > *budget && !first {
                *budget = 0;
                return false;
            }
            first = false;
            job.next.1 += 1;
            if paths != 0 {
                prefixes.insert(*prefix);
            }
            *budget = budget.saturating_sub(paths.max(1));
        }
        true
    }
}
