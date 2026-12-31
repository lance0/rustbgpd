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
//! `NLMSG_DONE`. A held host the dump does not show on its port is
//! therefore looked up by its exact keys before it is moved or removed.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rustbgpd_evpn::{
    BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, LocalMacObservation, MacAddress,
};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::error::DataplaneError;

/// Bridge and VLAN used to classify a local host. A missing bridge means
/// that the VNI alone identifies the instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostBinding {
    /// Configured bridge, shared by every event from this inventory.
    pub bridge: String,
    /// Configured VLAN on that bridge, if any.
    pub vlan: Option<BridgeVlan>,
}

impl HostBinding {
    /// Does this inventory describe the requested bridge selector?
    #[must_use]
    pub fn matches(binding: Option<&Self>, instance: &EvpnInstance) -> bool {
        binding.map(|b| b.bridge.as_str()) == instance.bridge.as_deref()
            && binding.and_then(|b| b.vlan) == instance.bridge_vlan
    }
}

/// Live event with the selector in effect when the kernel row was classified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalMacEvent {
    /// Binding of the observed VNI in the classifying link inventory.
    pub binding: Option<Arc<HostBinding>>,
    /// Learn, withdrawal or address change.
    pub observation: LocalMacObservation,
}

/// Local hosts by VNI and MAC, with the bridge port each one is on.
pub type LocalHosts = BTreeMap<EvpnInstanceId, BTreeMap<MacAddress, u32>>;

/// Held local `(MAC, IP)` bindings by VNI.
pub type LocalHostIps = BTreeMap<EvpnInstanceId, BTreeMap<MacAddress, BTreeSet<IpAddr>>>;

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
    /// `(MAC, IP)` bindings the originator holds, also those of a MAC that
    /// it does not know yet.
    pub held_ips: LocalHostIps,
    /// Where the differences go.
    pub reply: oneshot::Sender<LocalHostChanges>,
}

/// Originator-side handle of the local-host reader task, taken once from
/// `LinuxDataplane::take_local_host_reader`.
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
    /// reply is an error, with nothing to apply, when a kernel read failed.
    /// A read that ran out of time returns what it proved. Returns `None`
    /// while an abandoned read is still running or after the reader has
    /// stopped.
    #[must_use]
    pub fn request(
        &self,
        instances: Arc<EvpnInstanceTable>,
        held: LocalHosts,
        held_ips: LocalHostIps,
    ) -> Option<oneshot::Receiver<LocalHostChanges>> {
        let (reply, rx) = oneshot::channel();
        self.queries
            .try_send(LocalHostQuery {
                instances,
                held,
                held_ips,
                reply,
            })
            .ok()?;
        Some(rx)
    }
}
