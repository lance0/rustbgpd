//! A private client's forced resend and recovery after losing the change log.

use std::ops::Bound::{Excluded, Unbounded};

use super::{OwedKey, PacedFallbackCause, PacedJob, PeerId, Prefix, RibManager};
use tokio::sync::oneshot;

/// Only a live resync needs a position in the receiver's old inventory.
#[derive(Default)]
pub(super) struct PrivateResync {
    pub(super) old: Option<OldRows>,
    after: Option<Prefix>,
    /// The client missed changes that only the pages find. If it loses the
    /// change log again, it gets one turn instead of ever new pages.
    pub(super) recovering: bool,
    /// Dropping this releases the background refresher's slot.
    pub(super) done: Option<oneshot::Sender<()>>,
}

#[derive(Clone, Copy)]
pub(super) enum OldRows {
    Sent,
    Denied,
    Blocked,
}

impl PrivateResync {
    /// Whether the walk over the old rows began and is not through. The client
    /// gets no change meanwhile: new rows ahead of the walk could go on
    /// without end. One that waits for its turn still gets them.
    pub(super) fn walks_old_rows(&self) -> bool {
        match self.old {
            None => false,
            Some(OldRows::Sent) => self.after.is_some(),
            Some(_) => true,
        }
    }
}

impl RibManager {
    /// Start only at the two request sites, never on a forced retry handed
    /// back by a failed page. A live scan already rewinds in the scoped pass.
    pub(in crate::manager) fn start_private_resync(&mut self, peer: PeerId, evicted: bool) {
        if self.grouped_member_of(peer).is_some()
            || self.loc_rib.first_table_open(peer)
            || self.owed_row_evicted.contains(&peer)
            || self.one_turn_resync_owed(peer)
        {
            return;
        }
        let threshold = self.initial_member_replay_min_routes();
        let old_large = self
            .adj_ribs_out
            .get(&peer)
            .is_some_and(|out| out.len() >= threshold)
            || self
                .policy_filtered_routes
                .get(&peer)
                .is_some_and(|rows| rows.len() >= threshold)
            || self
                .peer_otc_blocked
                .get(&peer)
                .is_some_and(|rows| rows.len() >= threshold);
        if self.loc_rib.len() < threshold && !old_large {
            return;
        }
        if !self.open_private_scan(peer) {
            // The eviction already counted its lost cursor.
            if !evicted {
                self.note_paced_fallback(
                    PacedJob::ReloadBuild,
                    PacedFallbackCause::IneligibleShape,
                    peer,
                );
            }
            return;
        }
        // What changes from here on is in the change log. Only a dirty client,
        // also one that lost the log, can hold rows that left before.
        if !self.dirty_peers.contains(&peer) {
            return;
        }
        let mut owing = self.take_owing(peer).expect("enrolled unicast");
        owing.resync = Some(Box::new(PrivateResync {
            old: Some(OldRows::Sent),
            recovering: true,
            ..PrivateResync::default()
        }));
        self.put_owing(peer, owing);
    }

    pub(in crate::manager) fn wait_private_resend(
        &mut self,
        peer: PeerId,
        done: oneshot::Sender<()>,
    ) {
        if self.loc_rib.first_table_open(peer)
            && self.owing_has_room(peer)
            && !self.owing_drain_blocked(peer)
        {
            let mut owing = self.take_owing(peer).expect("forced scan");
            owing.resync.get_or_insert_with(Box::default).done = Some(done);
            self.put_owing(peer, owing);
        }
    }

    /// A dirty receiver can still hold a row absent from the Loc-RIB. Read
    /// each ordered index by key, never by offset: a page may remove every
    /// row it visits.
    pub(super) fn take_old_page(&mut self, peer: PeerId) -> bool {
        let Some(state) = self.owing(peer).and_then(|owing| owing.resync.as_deref()) else {
            return false;
        };
        let Some(table) = state.old else { return false };
        let after = state.after;
        let start = (after.map_or(Unbounded, Excluded), Unbounded);
        let budget = crate::loc_rib::registration_page_rows();
        let mut keys = Vec::new();
        let mut last = None;
        let mut visit = |prefix: Prefix| {
            last = Some(prefix);
            if self.loc_rib.get(&prefix).is_none() {
                keys.push(OwedKey::Unicast(prefix));
            }
        };
        let next = match table {
            OldRows::Sent => {
                if let Some(out) = self.adj_ribs_out.get(&peer) {
                    out.unicast_prefixes_after(after)
                        .take(budget)
                        .for_each(visit);
                }
                Some(OldRows::Denied)
            }
            OldRows::Denied => {
                if let Some(rows) = self.policy_filtered_routes.get(&peer) {
                    for (&prefix, _) in rows.range(start).take(budget) {
                        visit(prefix);
                    }
                }
                Some(OldRows::Blocked)
            }
            OldRows::Blocked => {
                if let Some(rows) = self.peer_otc_blocked.get(&peer) {
                    for (&prefix, _) in rows.range(start).take(budget) {
                        visit(prefix);
                    }
                }
                None
            }
        };
        let mut owing = self.take_owing(peer).expect("open scan");
        let state = owing.resync.as_mut().expect("old inventory");
        state.after = last;
        if last.is_none() {
            state.old = next;
        }
        self.put_owing(peer, owing);
        self.reinsert_owed(peer, keys);
        true
    }

    #[cfg(test)]
    pub(in crate::manager) fn reads_old_rows(&self, peer: PeerId) -> bool {
        let job = self.owing(peer).and_then(|owing| owing.resync.as_ref());
        job.is_some_and(|job| job.old.is_some())
    }
}
