//! Each client's own record of the paths its export policy denied, after a
//! policy reload moved the client to a shared table.
//!
//! The table has the denials of the whole group, and the commit that moves
//! the clients also completes their counters. The records only remember what
//! each client was told, one entry for every denied path and client, so they
//! follow in pages. A page copies what the table holds when it runs. It
//! can repeat what an update wrote meanwhile, and never undoes it.

use std::collections::{HashSet, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};

use rustbgpd_wire::Prefix;

use super::{PolicyFilteredBucket, RibManager};
use crate::PeerId;
use crate::loc_rib::registration_page_rows;

/// Clients of one table whose records are not written yet.
pub(super) struct DenialRecords {
    gid: usize,
    clients: VecDeque<PeerId>,
    /// The last prefix written for the first client.
    after: Option<Prefix>,
    /// The denied prefixes in order, unless the table keeps them ordered.
    denied: Vec<Prefix>,
}

impl RibManager {
    /// Write the records of `clients`, which just moved to `gid`. Their
    /// records still hold what the previous policy denied.
    pub(super) fn queue_denial_records(
        &mut self,
        gid: usize,
        clients: impl Iterator<Item = PeerId>,
    ) {
        let group = &self.group_ribs[&gid];
        let denies = group.has_policy_filtered_routes();
        let clients: VecDeque<_> = clients
            .filter(|peer| denies || self.policy_filtered_routes.contains_key(peer))
            .collect();
        if clients.is_empty() {
            return;
        }
        let listed = group.unordered_denied_prefixes(&mut || self.replacement_checkpoint(false));
        self.denial_records.push_back(DenialRecords {
            gid,
            clients,
            after: None,
            denied: listed,
        });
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
                job.after = None;
            }
            job.clients.retain(|&client| client != peer);
        }
        self.denial_records.retain(|job| !job.clients.is_empty());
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
                job.after = None;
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

    /// Collect the next prefixes that either the first client's record or the
    /// table has denials for. Returns whether none are left.
    fn next_denied_prefixes(
        &self,
        job: &mut DenialRecords,
        prefixes: &mut HashSet<Prefix>,
        budget: &mut usize,
        page: usize,
    ) -> bool {
        let start = (job.after.map_or(Unbounded, Excluded), Unbounded);
        let record = self.policy_filtered_routes.get(&job.clients[0]);
        let mut recorded = record
            .into_iter()
            .flat_map(|record| record.range(start))
            .map(|(&prefix, paths)| match paths {
                PolicyFilteredBucket::One(_) => (prefix, 1),
                PolicyFilteredBucket::Many(paths) => (prefix, paths.len()),
            })
            .peekable();
        let mut denied = self.group_ribs[&job.gid]
            .denied_paths_after(&job.denied, job.after)
            .peekable();
        // A client with nothing to write still costs a step.
        *budget -= 1;
        loop {
            let next = [recorded.peek(), denied.peek()];
            let Some(prefix) = next.into_iter().flatten().map(|&(prefix, _)| prefix).min() else {
                return true;
            };
            let old = recorded.next_if(|&(other, _)| other == prefix);
            let new = denied.next_if(|&(other, _)| other == prefix);
            let paths: usize = [old, new]
                .into_iter()
                .flatten()
                .map(|(_, paths)| paths)
                .sum();
            if paths > *budget && *budget + 1 < page {
                *budget = 0;
                return false;
            }
            self.replacement_checkpoint(false);
            prefixes.insert(prefix);
            job.after = Some(prefix);
            *budget = budget.saturating_sub(paths.max(1));
            if *budget == 0 {
                return recorded.peek().is_none() && denied.peek().is_none();
            }
        }
    }
}
