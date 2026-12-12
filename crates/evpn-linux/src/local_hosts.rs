//! Comparison of the originator's local hosts with the kernel bridge FDB.
//!
//! Neighbor events are the fast path for local hosts, but they are
//! edge-triggered: a host learned before the daemon subscribed produces
//! no event, and a full socket buffer or channel loses some. The
//! originator therefore asks a [`LocalHostReader`] to compare the hosts
//! it holds with the kernel, and gets back only the differences.
//!
//! One bridge FDB dump is not proof that a host is gone. The kernel walks
//! a live list between dump batches, so deletes made during the walk can
//! hide rows that were never touched, and the dump still ends with a clean
//! `NLMSG_DONE`. The dump therefore only finds new hosts. A held host it
//! does not show on its port is moved or removed only by what exact key
//! lookups return.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rustbgpd_evpn::{EvpnInstanceId, EvpnInstanceTable, LocalMacObservation, MacAddress};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::error::DataplaneError;

/// Local hosts by VNI and MAC, with the bridge port each one is on.
pub type LocalHosts = BTreeMap<EvpnInstanceId, BTreeMap<MacAddress, u32>>;

/// Differences that bring the held hosts in line with the kernel, as the
/// `Learned` and `Aged` observations live events would have produced. A
/// held host without an observation is either unchanged or not checked yet;
/// the reader asks for another comparison when it ran out of time.
pub type LocalHostChanges = Result<Vec<LocalMacObservation>, DataplaneError>;

/// One comparison request.
#[derive(Debug)]
pub struct LocalHostQuery {
    /// Instances whose hosts are compared.
    pub instances: Arc<EvpnInstanceTable>,
    /// Hosts the originator holds.
    pub held: LocalHosts,
    /// Where the differences go.
    pub reply: oneshot::Sender<LocalHostChanges>,
}

/// Originator-side handle of the local-host reader task, taken once from
/// [`crate::Dataplane::take_local_host_reader`].
#[derive(Debug)]
pub struct LocalHostReader {
    queries: mpsc::Sender<LocalHostQuery>,
    needed: Arc<Notify>,
}

impl LocalHostReader {
    /// A handle and the requests its reader task must answer. Raising
    /// `needed` asks the originator for a comparison.
    #[must_use]
    pub fn channel(needed: Arc<Notify>) -> (Self, mpsc::Receiver<LocalHostQuery>) {
        let (queries, rx) = mpsc::channel(1);
        (Self { queries, needed }, rx)
    }

    /// Wait until events may have been lost or a bridge port's VNI
    /// changed. A signal raised while nobody waits is kept for the next
    /// call, so one raised during a read always causes another read.
    pub async fn resync_needed(&self) {
        self.needed.notified().await;
    }

    /// Compare `held` with the kernel for the VNIs in `instances`. The
    /// reply is an error, with nothing to apply, unless the whole read
    /// completed. Returns `None` while an abandoned read is still running
    /// or after the reader has stopped.
    #[must_use]
    pub fn request(
        &self,
        instances: Arc<EvpnInstanceTable>,
        held: LocalHosts,
    ) -> Option<oneshot::Receiver<LocalHostChanges>> {
        let (reply, rx) = oneshot::channel();
        self.queries
            .try_send(LocalHostQuery {
                instances,
                held,
                reply,
            })
            .ok()?;
        Some(rx)
    }
}

pub(crate) type HostId = (EvpnInstanceId, MacAddress);

/// Held hosts checked off against the live rows of one dump.
pub(crate) struct HostComparison {
    /// Port, and whether the dump showed the host on it.
    held: BTreeMap<HostId, (u32, bool)>,
    elsewhere: BTreeMap<HostId, u32>,
    /// MACs a row gives to something other than a local host.
    not_local: BTreeSet<HostId>,
}

/// A host the dump alone does not decide.
pub(crate) struct UnseenHost {
    pub(crate) vni: EvpnInstanceId,
    pub(crate) mac: MacAddress,
    pub(crate) held_on: Option<u32>,
    /// Port the dump showed it on, other than `held_on`.
    pub(crate) elsewhere: Option<u32>,
}

impl HostComparison {
    pub(crate) fn new(held: &LocalHosts) -> Self {
        Self {
            held: held
                .iter()
                .flat_map(|(&vni, hosts)| {
                    hosts
                        .iter()
                        .map(move |(&mac, &ifindex)| ((vni, mac), (ifindex, false)))
                })
                .collect(),
            elsewhere: BTreeMap::new(),
            not_local: BTreeSet::new(),
        }
    }

    /// Record one live host row. One host can have several rows, because a
    /// VLAN-unaware bridge keeps static entries per VLAN.
    pub(crate) fn live(&mut self, vni: EvpnInstanceId, mac: MacAddress, ifindex: u32) {
        match self.held.get_mut(&(vni, mac)) {
            Some((port, seen)) if *port == ifindex => *seen = true,
            _ => {
                self.elsewhere.insert((vni, mac), ifindex);
            }
        }
    }

    /// Record a row that gives the MAC to something other than a local host.
    /// Another row of the same MAC may still be live: a host that moved here
    /// from a remote VTEP leaves the VTEP's per-VLAN rows behind.
    #[cfg_attr(
        not(target_os = "linux"),
        allow(dead_code, reason = "only Linux reads rows")
    )]
    pub(crate) fn not_local(&mut self, vni: EvpnInstanceId, mac: MacAddress) {
        self.not_local.insert((vni, mac));
    }

    /// Hosts that are new beyond doubt, then the hosts that need a lookup:
    /// held ones the dump did not show on their port, and any with rows
    /// that contradict each other.
    pub(crate) fn finish(mut self) -> (Vec<LocalMacObservation>, Vec<UnseenHost>) {
        let mut unseen: Vec<_> = self
            .held
            .iter()
            .filter(|(id, (_, seen))| !seen || self.not_local.contains(id))
            .map(|(id, &(held_on, _))| UnseenHost {
                vni: id.0,
                mac: id.1,
                held_on: Some(held_on),
                elsewhere: self.elsewhere.get(id).copied(),
            })
            .collect();
        self.elsewhere.retain(|id, _| !self.held.contains_key(id));
        let disputed = |id: &HostId, _: &mut u32| self.not_local.contains(id);
        unseen.extend(
            self.elsewhere
                .extract_if(.., disputed)
                .map(|((vni, mac), port)| UnseenHost {
                    vni,
                    mac,
                    held_on: None,
                    elsewhere: Some(port),
                }),
        );
        let new = self
            .elsewhere
            .into_iter()
            .map(|((vni, mac), ifindex)| LocalMacObservation::Learned { vni, mac, ifindex })
            .collect();
        (new, unseen)
    }
}
