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

use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn::{EvpnInstanceId, EvpnInstanceTable, LocalMacObservation, MacAddress};
use rustbgpd_evpn_linux::{
    DataplaneError, LocalHostChanges, LocalHostIps, LocalHostReader, LocalHosts,
};
use tokio::sync::oneshot;
use tokio::time::Instant;
use tracing::{debug, warn};

/// Upper bound on how long an undetected difference can last.
const RESYNC_INTERVAL: Duration = Duration::from_mins(1);
/// Wait after a read that failed, so a kernel that keeps failing is not
/// asked in a loop.
const RETRY_DELAY: Duration = Duration::from_secs(10);
/// Wait after a lost-event signal, so reads start at most this often while
/// losses continue.
const MIN_READ_GAP: Duration = Duration::from_secs(1);
/// Differences applied per actor turn, between turns for live events.
const CHANGES_PER_TURN: usize = 256;

pub(super) struct LocalHostResync {
    reader: Option<LocalHostReader>,
    /// When the next read starts.
    due: Instant,
    /// No read before this after one that failed.
    retry_at: Instant,
    reply: Option<oneshot::Receiver<LocalHostChanges>>,
    /// Differences still to apply, in FIFO order.
    changes: VecDeque<LocalMacObservation>,
    /// MACs with a live MAC observation since the request.
    touched_mac: HashSet<(EvpnInstanceId, MacAddress)>,
    /// MACs removed live (`Aged` / `ObservedOnVxlanPort`) since the request;
    /// also drops stale comparison IP diffs for that MAC.
    touched_mac_gone: HashSet<(EvpnInstanceId, MacAddress)>,
    /// `(VNI, IP)` pairs with a live IP observation since the request.
    touched_ips: HashSet<(EvpnInstanceId, IpAddr)>,
}

impl LocalHostResync {
    pub(super) fn new(reader: Option<LocalHostReader>) -> Self {
        Self {
            reader,
            due: Instant::now(),
            retry_at: Instant::now(),
            reply: None,
            changes: VecDeque::new(),
            touched_mac: HashSet::new(),
            touched_mac_gone: HashSet::new(),
            touched_ips: HashSet::new(),
        }
    }

    /// Resolve when the actor has resync work: a reply arrived or, when
    /// `can_apply`, differences are waiting or a read is due. Returns
    /// whether new differences arrived. Cancel safe.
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
            // First, so that constant losses cannot hold a finished read back.
            result = reply => {
                self.reply = None;
                match result {
                    Ok(Ok(changes)) => self.changes = VecDeque::from(changes),
                    Ok(Err(DataplaneError::HostBindingPending)) => {
                        debug!("EVPN originator: waiting for the bridge or VLAN inventory");
                        // Publication can precede this reply. Keep its earlier
                        // deadline and let a later notification shorten the fallback.
                        self.due = self.due.min(Instant::now() + RETRY_DELAY);
                    }
                    Ok(Err(error)) => {
                        warn!(%error, "EVPN originator: local host read failed; nothing changed");
                        self.retry();
                    }
                    Err(_) => self.retry(),
                }
                self.forget_touched_when_idle();
                return !self.changes.is_empty();
            }
            () = reader.resync_needed() => {
                let soonest = self.retry_at.max(Instant::now() + MIN_READ_GAP);
                self.due = self.due.min(soonest);
            }
            () = std::future::ready(()), if can_apply && !self.changes.is_empty() => {}
            () = tokio::time::sleep_until(self.due), if idle && can_apply => {}
        }
        false
    }

    fn retry(&mut self) {
        self.retry_at = Instant::now() + RETRY_DELAY;
        self.due = self.retry_at;
    }

    fn forget_touched_when_idle(&mut self) {
        if self.reply.is_none() && self.changes.is_empty() {
            self.touched_mac.clear();
            self.touched_mac_gone.clear();
            self.touched_ips.clear();
        }
    }

    /// Note live observations before they are processed.
    pub(super) fn note_live(&mut self, observations: &[LocalMacObservation]) {
        if self.reply.is_none() && self.changes.is_empty() {
            return;
        }
        for obs in observations {
            match *obs {
                LocalMacObservation::Learned { vni, mac, .. } => {
                    self.touched_mac.insert((vni, mac));
                }
                LocalMacObservation::Aged { vni, mac }
                | LocalMacObservation::ObservedOnVxlanPort { vni, mac } => {
                    self.touched_mac.insert((vni, mac));
                    self.touched_mac_gone.insert((vni, mac));
                }
                LocalMacObservation::IpAdded { vni, ip, .. }
                | LocalMacObservation::IpRemoved { vni, ip, .. } => {
                    self.touched_ips.insert((vni, ip));
                }
            }
        }
    }

    /// Next differences to apply in FIFO order, without those a live
    /// observation has overtaken.
    pub(super) fn next_changes(&mut self) -> Vec<LocalMacObservation> {
        // A turn can end between the IPs of a new host and its MAC. The IPs
        // then wait for it like those of live events.
        let take = self.changes.len().min(CHANGES_PER_TURN);
        let mut batch: Vec<_> = self.changes.drain(..take).collect();
        batch.retain(|change| match *change {
            LocalMacObservation::Learned { vni, mac, .. }
            | LocalMacObservation::Aged { vni, mac }
            | LocalMacObservation::ObservedOnVxlanPort { vni, mac } => {
                !self.touched_mac.contains(&(vni, mac))
            }
            LocalMacObservation::IpAdded { vni, mac, ip } => {
                !self.touched_ips.contains(&(vni, ip))
                    && !self.touched_mac_gone.contains(&(vni, mac))
            }
            LocalMacObservation::IpRemoved { vni, mac, ip } => {
                !self.touched_ips.contains(&(vni, ip))
                    && mac.is_none_or(|m| !self.touched_mac_gone.contains(&(vni, m)))
            }
        });
        self.forget_touched_when_idle();
        batch
    }

    /// Start a read if one is due and none is open. `held` and `held_ips`
    /// must include every live observation received so far, and IPs that
    /// wait for their MAC.
    pub(super) fn start_if_due(
        &mut self,
        instances: &Arc<EvpnInstanceTable>,
        held: &LocalHosts,
        held_ips: impl FnOnce() -> LocalHostIps,
    ) {
        let Some(reader) = &self.reader else { return };
        let now = Instant::now();
        if self.reply.is_some() || !self.changes.is_empty() || now < self.due {
            return;
        }
        // Set the next due time before the read: a loss signaled while it
        // runs moves `due` forward again and causes another read.
        self.due = now + RESYNC_INTERVAL;
        self.reply = reader.request(Arc::clone(instances), held.clone(), held_ips());
        if self.reply.is_none() {
            debug!("EVPN originator: local host reader is busy or stopped");
            self.due = now + MIN_READ_GAP;
        }
    }

    /// Drop an open read and its differences after the instances changed:
    /// they describe the previous bridges and VLANs.
    pub(super) fn restart(&mut self) {
        self.reply = None;
        self.changes.clear();
        self.touched_mac.clear();
        self.touched_mac_gone.clear();
        self.touched_ips.clear();
        self.due = Instant::now();
        self.retry_at = self.due;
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

    type Queries = tokio::sync::mpsc::Receiver<rustbgpd_evpn_linux::LocalHostQuery>;

    fn resync() -> (LocalHostResync, Queries, Arc<Notify>) {
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        (LocalHostResync::new(Some(reader)), queries, needed)
    }

    fn start(resync: &mut LocalHostResync) {
        resync.start_if_due(
            &Arc::new(EvpnInstanceTable::new()),
            &LocalHosts::new(),
            LocalHostIps::new,
        );
    }

    /// Run until a read starts, and return how long that took.
    async fn next_read(resync: &mut LocalHostResync) -> Duration {
        let begin = Instant::now();
        while resync.reply.is_none() {
            resync.ready(true).await;
            start(resync);
        }
        begin.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn losses_start_at_most_one_read_per_second() {
        let (mut resync, mut queries, needed) = resync();
        start(&mut resync);
        for _ in 0..3 {
            let query = queries.recv().await.unwrap();
            query.reply.send(Ok(Vec::new())).unwrap();
            resync.ready(true).await;
            // Losses keep coming, and do not put the read off either.
            needed.notify_one();
            resync.ready(true).await;
            tokio::time::advance(Duration::from_millis(600)).await;
            needed.notify_one();
            let waited = next_read(&mut resync).await;
            assert_eq!(
                waited,
                MIN_READ_GAP.saturating_sub(Duration::from_millis(600))
            );
        }
    }

    /// A loss during the read, or a read longer than the interval, leaves a
    /// due time in the past. The pause after a failure counts from now.
    #[tokio::test(start_paused = true)]
    async fn failed_read_is_retried_after_the_full_pause() {
        for (loss, noted, read_time) in [(true, true, 2), (true, false, 2), (false, false, 90)] {
            let (mut resync, mut queries, needed) = resync();
            start(&mut resync);
            let query = queries.recv().await.unwrap();
            if loss {
                needed.notify_one();
            }
            if noted {
                resync.ready(true).await;
            }
            tokio::time::advance(Duration::from_secs(read_time)).await;
            let error = DataplaneError::Other("refused".to_owned());
            query.reply.send(Err(error)).unwrap();
            resync.ready(true).await;
            assert_eq!(next_read(&mut resync).await, RETRY_DELAY, "loss {loss}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn constant_losses_do_not_hold_a_finished_read_back() {
        let (mut resync, mut queries, needed) = resync();
        start(&mut resync);
        let query = queries.recv().await.unwrap();
        query.reply.send(Ok(vec![aged(1)])).unwrap();
        needed.notify_one();
        assert!(resync.ready(true).await, "the read is handled first");
        assert_eq!(resync.next_changes(), vec![aged(1)]);
        // The loss still causes another read.
        assert_eq!(next_read(&mut resync).await, MIN_READ_GAP);
    }

    #[tokio::test(start_paused = true)]
    async fn busy_reader_is_asked_again_after_a_pause() {
        let (mut resync, mut queries, _needed) = resync();
        start(&mut resync);
        // The model changes while the reader has not taken the request.
        resync.restart();
        start(&mut resync);
        assert!(resync.reply.is_none());
        let abandoned = queries.recv().await.unwrap();
        assert!(abandoned.reply.is_closed());
        assert_eq!(next_read(&mut resync).await, MIN_READ_GAP);
    }

    #[tokio::test(start_paused = true)]
    async fn restart_drops_old_differences_and_touched_hosts() {
        let (mut resync, mut queries, _needed) = resync();
        start(&mut resync);
        resync.note_live(&[aged(1)]);
        let query = queries.recv().await.unwrap();
        query.reply.send(Ok(vec![aged(1), aged(2)])).unwrap();
        assert!(resync.ready(true).await);
        resync.restart();
        assert!(resync.changes.is_empty());

        // Host 1 was touched before the restart, which no longer counts.
        start(&mut resync);
        let query = queries.recv().await.unwrap();
        query.reply.send(Ok(vec![aged(1)])).unwrap();
        assert!(resync.ready(true).await);
        assert_eq!(resync.next_changes(), vec![aged(1)]);
    }

    /// Differences are applied over several turns, so live events between
    /// those turns still win.
    #[tokio::test(start_paused = true)]
    async fn live_events_win_until_the_last_difference_is_applied() {
        let (mut resync, mut queries, _needed) = resync();
        start(&mut resync);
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
        assert!(
            resync.touched_mac.is_empty()
                && resync.touched_mac_gone.is_empty()
                && resync.touched_ips.is_empty(),
            "nothing is kept between reads"
        );
    }

    /// One host can have thousands of IPs. They must not become one turn.
    #[tokio::test(start_paused = true)]
    async fn ips_of_one_host_are_applied_over_several_turns() {
        let (mut resync, mut queries, _needed) = resync();
        start(&mut resync);
        let (vni, mac) = (vni(100), MacAddress::new([2, 0, 0, 0, 0, 1]));
        let ips = (0..1000u32).map(|ip| LocalMacObservation::IpAdded {
            vni,
            mac,
            ip: std::net::Ipv4Addr::from(0x0a00_0000 + ip).into(),
        });
        let mut changes: Vec<_> = ips.collect();
        changes.insert(
            16,
            LocalMacObservation::Learned {
                vni,
                mac,
                ifindex: 22,
            },
        );
        let query = queries.recv().await.unwrap();
        query.reply.send(Ok(changes.clone())).unwrap();
        assert!(resync.ready(true).await);
        let mut applied = Vec::new();
        while !resync.changes.is_empty() {
            let batch = resync.next_changes();
            assert!(batch.len() <= CHANGES_PER_TURN, "{}", batch.len());
            applied.extend(batch);
        }
        assert_eq!(applied, changes, "the order stays");
    }
}
