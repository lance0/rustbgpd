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
//!
//! A record must be complete before its client moves again: what the client
//! was told in between shows nowhere else. The next reload of the group waits
//! for the pages, and a client that leaves its table alone takes the rest of
//! its record in that turn.

use std::collections::{HashMap, HashSet, VecDeque};

use rustbgpd_wire::Prefix;

use super::{PolicyFilteredBucket, PolicyFilteredRouteKey, RibManager};
use crate::PeerId;
use crate::loc_rib::registration_page_rows;
use crate::update::PeerExportPolicyReplacement;

/// Clients of one table whose records are not written yet.
pub(super) struct DenialRecords {
    gid: usize,
    clients: VecDeque<PeerId>,
    /// The prefixes that the tables of the move denied a path of.
    list: Vec<Prefix>,
    /// The first client's next entry in the list.
    next: usize,
}

#[cfg(test)]
impl DenialRecords {
    pub(super) fn owes(&self, peer: PeerId) -> bool {
        self.clients.contains(&peer)
    }
}

impl RibManager {
    /// Write the records of `clients`, which just moved to `gid`. Their
    /// records still hold what the previous policy denied.
    pub(super) fn queue_denial_records(
        &mut self,
        gid: usize,
        clients: impl Iterator<Item = PeerId>,
        list: Vec<Prefix>,
    ) {
        let clients: VecDeque<_> = clients.collect();
        if !list.is_empty() && !clients.is_empty() {
            self.denial_records.push_back(DenialRecords {
                gid,
                clients,
                list,
                next: 0,
            });
        }
    }

    /// Whether `peer`'s record still lacks denials of its table.
    pub(super) fn denial_record_pending(&self, peer: PeerId) -> bool {
        self.denial_records
            .iter()
            .any(|job| job.clients.contains(&peer))
    }

    /// Whether a client that `replacements` name still lacks denials of its
    /// table. Every admission asks while a reload waits, and the last client
    /// in line is the likeliest.
    pub(super) fn lacks_denial_records(
        &self,
        replacements: &[PeerExportPolicyReplacement],
    ) -> bool {
        let mut waiting = self
            .denial_records
            .iter()
            .flat_map(|job| job.clients.iter().rev());
        waiting.any(|client| replacements.iter().any(|moving| moving.peer == *client))
    }

    /// Whether a page is due.
    pub(super) fn denial_records_runnable(&self) -> bool {
        !self.denial_records.is_empty()
    }

    /// `peer` leaves its table, which still has what its record lacks. One
    /// whose session ended needs no record.
    pub(super) fn settle_denial_record(&mut self, peer: PeerId) {
        let of_peer = |job: &DenialRecords| job.clients.contains(&peer);
        let Some(at) = self.denial_records.iter().position(of_peer) else {
            return;
        };
        let mut job = self.denial_records.remove(at).expect("just found");
        let first = job.clients[0] == peer;
        let next = if first {
            std::mem::take(&mut job.next)
        } else {
            0
        };
        job.clients.retain(|&client| client != peer);
        if self.outbound_peers.contains_key(&peer) {
            for page in job.list[next..].chunks(registration_page_rows()) {
                let prefixes = page.iter().copied().collect();
                self.apply_initial_replay_page_policy(peer, job.gid, &prefixes);
            }
        }
        if !job.clients.is_empty() {
            self.denial_records.insert(at, job);
        }
    }

    /// `gid` is about to deny the paths `current`. Those that it did not deny
    /// until now were accepted by the new policy. A record that is not
    /// written yet can still have one from the previous policy, which would
    /// hide the new denial.
    pub(super) fn forget_renewed_denials<'a>(
        &mut self,
        gid: usize,
        current: impl Iterator<Item = &'a PolicyFilteredRouteKey>,
    ) {
        let Some(group) = self.group_ribs.get(&gid) else {
            return;
        };
        let jobs = self.denial_records.iter().filter(|job| job.gid == gid);
        let mut clients = jobs.flat_map(|job| &job.clients).peekable();
        if clients.peek().is_none() {
            return;
        }
        let readiness = &self.replacement_readiness;
        let mut renewed: HashMap<Prefix, HashSet<(PeerId, u32)>> = HashMap::new();
        for key in current {
            super::replacement_readiness_checkpoint(readiness, false);
            if !group.denies_path(key) {
                let paths = renewed.entry(key.prefix).or_default();
                paths.insert((key.source_peer, key.path_id));
            }
        }
        for &peer in clients {
            let Some(record) = self.policy_filtered_routes.get_mut(&peer) else {
                continue;
            };
            for (prefix, paths) in &renewed {
                super::replacement_readiness_checkpoint(readiness, false);
                let other = |old: &PolicyFilteredRouteKey| {
                    #[cfg(test)]
                    super::slice_timing::record_work("renewed_denial_visits", 1);
                    super::replacement_readiness_checkpoint(readiness, false);
                    !paths.contains(&(old.source_peer, old.path_id))
                };
                if record
                    .get_mut(prefix)
                    .is_some_and(|old| !old.retain(other, &|| {}))
                {
                    record.remove(prefix);
                }
            }
            if record.is_empty() {
                self.policy_filtered_routes.remove(&peer);
            }
        }
    }

    /// Write one page of records and return whether there was one. A prefix
    /// with more denied paths than a page has is written whole, so readiness
    /// is answered inside the page.
    pub(super) fn advance_denial_records(&mut self) -> bool {
        self.denial_records_runnable() && self.with_ingest_readiness(Self::write_denial_page)
    }

    fn write_denial_page(&mut self) -> bool {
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
                job.next = 0;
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
        while let Some(prefix) = job.list.get(job.next) {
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
            job.next += 1;
            if paths != 0 {
                prefixes.insert(*prefix);
            }
            *budget = budget.saturating_sub(paths.max(1));
        }
        true
    }
}
