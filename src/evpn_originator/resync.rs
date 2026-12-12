//! Keeps the originator's local hosts in line with the kernel.
//!
//! Live observations are the fast path. This compares the held hosts with
//! the kernel at startup, when events were lost, when a bridge port or an
//! instance changes, and once a minute, and feeds the differences through
//! the same handlers as live observations.
//!
//! A live observation processed since the request is newer than the read,
//! so a difference for that MAC is discarded. One processed after the
//! difference is applied corrects it in order.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn::{EvpnInstanceId, EvpnInstanceTable, LocalMacObservation, MacAddress};
use rustbgpd_evpn_linux::{LocalHostChanges, LocalHostReader, LocalHosts};
use tokio::sync::oneshot;
use tokio::time::Instant;
use tracing::{debug, warn};

/// Upper bound on how long an undetected difference can last.
const RESYNC_INTERVAL: Duration = Duration::from_mins(1);
/// Wait after a read that failed, so a kernel that keeps failing is not
/// asked in a loop.
const RETRY_DELAY: Duration = Duration::from_secs(10);
/// Least time between the starts of two reads while losses continue.
const MIN_READ_GAP: Duration = Duration::from_secs(1);
/// Differences applied per actor turn, between turns for live events.
const CHANGES_PER_TURN: usize = 256;

pub(super) struct LocalHostResync {
    reader: Option<LocalHostReader>,
    /// When the next read starts.
    due: Instant,
    /// Earliest start a lost-event signal may ask for.
    earliest: Instant,
    reply: Option<oneshot::Receiver<LocalHostChanges>>,
    /// Differences still to apply.
    changes: Vec<LocalMacObservation>,
    /// MACs with a live observation since the request, until the last
    /// difference is applied.
    touched: HashSet<(EvpnInstanceId, MacAddress)>,
}

impl LocalHostResync {
    pub(super) fn new(reader: Option<LocalHostReader>) -> Self {
        let now = Instant::now();
        Self {
            reader,
            due: now,
            earliest: now,
            reply: None,
            changes: Vec::new(),
            touched: HashSet::new(),
        }
    }

    /// Resolve when the actor has resync work: a reply arrived, a read is
    /// due, or (when `can_apply`) differences are waiting. Returns whether
    /// new differences arrived. Cancel safe.
    pub(super) async fn ready(&mut self, can_apply: bool) -> bool {
        let Some(reader) = &self.reader else {
            return std::future::pending().await;
        };
        let idle = self.reply.is_none() && self.changes.is_empty();
        let reply = async {
            match self.reply.as_mut() {
                Some(reply) => reply.await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            () = reader.resync_needed() => {
                self.due = self.due.min(self.earliest);
            }
            result = reply => {
                self.reply = None;
                match result {
                    Ok(Ok(changes)) => self.changes = changes,
                    Ok(Err(error)) => {
                        warn!(%error, "EVPN originator: local host read failed; nothing changed");
                        self.retry();
                    }
                    Err(_) => self.retry(),
                }
                self.forget_touched_when_idle();
                return !self.changes.is_empty();
            }
            () = std::future::ready(()), if can_apply && !self.changes.is_empty() => {}
            () = tokio::time::sleep_until(self.due), if idle => {}
        }
        false
    }

    fn retry(&mut self) {
        self.due = self.due.min(Instant::now() + RETRY_DELAY);
    }

    fn forget_touched_when_idle(&mut self) {
        if self.reply.is_none() && self.changes.is_empty() {
            self.touched.clear();
        }
    }

    /// Note live observations before they are processed.
    pub(super) fn note_live(&mut self, observations: &[LocalMacObservation]) {
        if self.reply.is_none() && self.changes.is_empty() {
            return;
        }
        self.touched
            .extend(observations.iter().filter_map(host_key));
    }

    /// Next differences to apply, without those a live observation has
    /// overtaken.
    pub(super) fn next_changes(&mut self) -> Vec<LocalMacObservation> {
        let rest = self.changes.len().saturating_sub(CHANGES_PER_TURN);
        let mut batch = self.changes.split_off(rest);
        batch.retain(|change| host_key(change).is_none_or(|key| !self.touched.contains(&key)));
        self.forget_touched_when_idle();
        batch
    }

    /// Start a read if one is due and none is open.
    pub(super) fn start_if_due(&mut self, instances: &Arc<EvpnInstanceTable>, held: &LocalHosts) {
        let Some(reader) = &self.reader else { return };
        let now = Instant::now();
        if self.reply.is_some() || !self.changes.is_empty() || now < self.due {
            return;
        }
        // Set the next due time before the read: a loss signaled while it
        // runs moves `due` forward again and causes another read.
        self.earliest = now + MIN_READ_GAP;
        self.due = now + RESYNC_INTERVAL;
        self.reply = reader.request(Arc::clone(instances), held.clone());
        if self.reply.is_none() {
            debug!("EVPN originator: local host reader is busy or stopped");
            self.due = self.earliest;
        }
    }

    /// Drop an open read and its differences after the instances changed:
    /// they describe the previous bridges and VLANs.
    pub(super) fn restart(&mut self) {
        self.reply = None;
        self.changes.clear();
        self.touched.clear();
        self.due = Instant::now();
    }
}

fn host_key(observation: &LocalMacObservation) -> Option<(EvpnInstanceId, MacAddress)> {
    match *observation {
        LocalMacObservation::Learned { vni, mac, .. }
        | LocalMacObservation::Aged { vni, mac }
        | LocalMacObservation::ObservedOnVxlanPort { vni, mac } => Some((vni, mac)),
        LocalMacObservation::IpAdded { .. } | LocalMacObservation::IpRemoved { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::vni;
    use tokio::sync::Notify;

    fn aged(host: u16) -> LocalMacObservation {
        let [high, low] = host.to_be_bytes();
        LocalMacObservation::Aged {
            vni: vni(100),
            mac: MacAddress::new([2, 0, 0, 0, high, low]),
        }
    }

    /// Differences are applied over several turns, so live events between
    /// those turns still win.
    #[tokio::test(start_paused = true)]
    async fn live_events_win_until_the_last_difference_is_applied() {
        let (reader, mut queries) = LocalHostReader::channel(Arc::new(Notify::new()));
        let mut resync = LocalHostResync::new(Some(reader));
        resync.start_if_due(&Arc::new(EvpnInstanceTable::new()), &LocalHosts::new());
        let query = queries.recv().await.unwrap();
        let hosts = 600u16;
        query
            .reply
            .send(Ok((0..hosts).map(aged).collect()))
            .unwrap();
        assert!(resync.ready(true).await);

        let mut applied = resync.next_changes();
        assert_eq!(applied.len(), CHANGES_PER_TURN);
        let live = resync.changes[0].clone();
        resync.note_live(std::slice::from_ref(&live));
        while !resync.changes.is_empty() {
            resync.ready(true).await;
            applied.extend(resync.next_changes());
        }
        assert_eq!(applied.len(), usize::from(hosts) - 1);
        assert!(!applied.contains(&live));
        assert!(resync.touched.is_empty(), "nothing is kept between reads");
    }
}
