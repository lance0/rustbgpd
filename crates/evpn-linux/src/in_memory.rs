//! [`InMemoryDataplane`] — the test fake.
//!
//! Implements [`Dataplane`] without touching netlink. The reconcile
//! actor tests drive this implementation end-to-end:
//!
//! - kernel state lives in a `Mutex<KernelSnapshot>` the test can
//!   pre-load with foreign entries before the actor starts;
//! - probes are static — set per-VNI in the constructor;
//! - apply writes to the snapshot if a matching `inject_failure` rule
//!   doesn't intercept;
//! - kernel events are pumped through an mpsc the test owns.
//!
//! This is the fake the `compute_diff` tests don't need (those are
//! pure); the actor lifecycle tests use it directly.

use std::collections::{BTreeMap, BTreeSet};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustbgpd_evpn::ip_vrf::{
    IpVrf, IpVrfId, IpVrfKernelSnapshot, IpVrfRouteDump, IpVrfStatus, IpVrfTable,
    L3VxlanObservation, VrfObservation,
};
use rustbgpd_evpn::{
    EvpnInstanceId, EvpnInstanceTable, EvpnIpPrefixValue, LocalMacObservation, MacAddress,
    parse_ownership_stamp,
};
use tokio::sync::{mpsc, oneshot};

use crate::dataplane::{
    Dataplane, DataplaneOp, FdbNexthopReferences, KernelEvent, KernelNexthop, KernelNexthopKind,
    NexthopOps, RoutePresence, SelfLegAction, SelfTarget, bridge_row_blocks_self, plan_self_leg,
};
use crate::error::DataplaneError;
use crate::l3_adoption::{
    AdoptedL3Neighbor, AdoptedL3Route, AdoptedL3VxlanFdb, AdoptedL3VxlanFdbTarget, L3AdoptionDump,
    L3FdbDst, L3RowKey, PriorTableRoute, own_route_metric,
};
use crate::local_hosts::{HostBinding, LocalMacEvent};
use crate::nh_id_alloc::NhIdAllocator;
use crate::snapshot::{
    InstanceProbe, InstanceProbes, KernelBridgePortVlanInfo, KernelBridgeVlanFlags,
    KernelBridgeVlanInfo, KernelBridgeVlanTunnelInfo, KernelFdbEntry, KernelFdbFlags,
    KernelLinkInfo, KernelSnapshot, KernelVlanUpperLinkInfo, KernelVrfLinkInfo,
    KernelVxlanLinkInfo, peer_sync_vlan_members,
};

/// Test fake of [`Dataplane`].
///
/// All shared state lives behind one `Mutex` because the actor calls
/// trait methods serially — the lock is uncontended in the actor's
/// happy path. Tests drive concurrent state by holding their own
/// reference (via [`InMemoryDataplane::handle`]) and mutating
/// independently.
#[derive(Debug)]
pub struct InMemoryDataplane {
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) member_peer: Option<netlink_sys::SocketAddr>,
    #[cfg(test)]
    pub(crate) reject_l3_inventory: bool,
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) lose_group_ack: bool,
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) failed_confirmation: Option<DataplaneError>,
    state: Arc<Mutex<State>>,
    events_rx: mpsc::Receiver<KernelEvent>,
    events_tx: mpsc::Sender<KernelEvent>,
    /// Upward `LocalMacEvent` channel — handed to the daemon's
    /// originator via [`Dataplane::take_local_mac_rx`]. Held as
    /// `Option` so the take-once semantic surfaces cleanly: returns
    /// `Some(rx)` on the first call, `None` thereafter.
    local_mac_rx: Option<mpsc::Receiver<LocalMacEvent>>,
    /// Sender side — kept alive on the dataplane so the test handle's
    /// `inject_local_mac_observation` can publish even after the
    /// originator has taken the receiver.
    local_mac_tx: mpsc::Sender<LocalMacEvent>,
}

/// Changes one dump.
type DumpEdit<T> = Box<dyn FnOnce(&mut T) + Send>;

/// Edits that tests queue, one for each following dump.
struct DumpEdits<T>(VecDeque<DumpEdit<T>>);

impl<T> std::fmt::Debug for DumpEdits<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} dump edits", self.0.len())
    }
}

/// What keeps `lookup_l3_row` from proving that a route is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum L3RouteCover {
    UnreachableDefault,
    /// Another program's route with a better metric for each prefix.
    Foreign,
}

#[derive(Debug)]
struct State {
    next_dump_edits: DumpEdits<KernelSnapshot>,
    next_l3_dump_edits: DumpEdits<L3AdoptionDump>,
    kernel: KernelSnapshot,
    snapshot_dump_failures: u32,
    snapshot_dump_calls: u64,
    /// Probe calls still to fail with [`crate::ProbeError::LinkInventory`].
    /// Models an unreadable kernel link inventory; consumed once per
    /// probe call.
    probe_dump_failures: u32,
    l3_nexthop_dump_failure: bool,
    /// Route reads still to fail.
    route_observation_failures: u32,
    /// What every route read returns.
    ip_vrf_routes: IpVrfRouteDump,
    route_observation_reads: usize,
    /// Answer to every route lookup and how long it takes.
    route_lookup_answer: (RoutePresence, Duration),
    /// Prefixes that every lookup finds, whatever the answer above.
    found_routes: BTreeSet<EvpnIpPrefixValue>,
    /// Prefixes looked up, in order.
    route_lookups: Vec<EvpnIpPrefixValue>,
    snapshot_gate: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    l3_dump_gate: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    probes: InstanceProbes,
    host_bindings: HashMap<EvpnInstanceId, Arc<HostBinding>>,
    /// Per-VNI override for whether the fake probe resolves a VXLAN
    /// target. Absent means the fake's bridge/VXLAN target is present.
    probe_target_resolved: BTreeMap<EvpnInstanceId, bool>,
    /// Failure injection — popped FIFO. Each entry is consumed once
    /// per matching `apply` call; once the queue empties, applies
    /// succeed normally. Tests use this to validate the actor's
    /// retry-with-backoff path.
    failures: VecDeque<InjectedFailure>,
    /// Counter — total apply calls (including failed ones). Tests
    /// assert this against expectations.
    apply_count: usize,
    /// Recorded `SetBumPortFlags` calls keyed by ifindex. Tests use
    /// this to assert the reconciler issued the expected per-port
    /// flag triplet — the in-memory backend doesn't have a real
    /// kernel to inspect.
    bum_port_flags: std::collections::BTreeMap<u32, crate::bum_filter::BumPortFlags>,
    /// Recorded `SetAcPortState` calls keyed by ifindex (`true` =
    /// blocked / `BR_STATE_DISABLED`). Tests assert the reconciler
    /// gated the right AC ports; applies are also mirrored into the
    /// fake kernel's `bridge_ports` state.
    ac_port_states: std::collections::BTreeMap<u32, bool>,
    /// Recorded FDB nexthop state — tracks per-VTEP nexthops and
    /// groups installed via [`NexthopOps`]. ADR-0059 slice 3b's
    /// coordinator drives this; tests stage it pre-startup to
    /// exercise the adoption path.
    nexthop_ops: BTreeMap<u32, KernelNexthop>,
    /// Gate 9 L3 kernel route rows, keyed the way the kernel keys
    /// them: `(table_id, prefix)`. `apply` of `AddRemoteIpRoute` /
    /// `RemoveRemoteIpRoute` mutates this map (replace semantics on
    /// add, like the real `.replace()` path), and
    /// `dump_l3_adoption_candidates` reads it live — the ADR-0079
    /// reap re-check depends on the dump reflecting applies/removes
    /// since startup, not a frozen copy.
    l3_routes: BTreeMap<(u32, EvpnIpPrefixValue), InMemoryL3Route>,
    /// Gate 9 L3 neighbor rows keyed `(l3vxlan_ifindex, next_hop)`,
    /// mirroring the kernel's `(dev, dst)` neighbor key.
    l3_neighbors: BTreeMap<(u32, IpAddr), InMemoryL3Neighbor>,
    /// Gate 9 L3VXLAN FDB rows keyed `(l3vxlan_ifindex, router_mac)`,
    /// mirroring the kernel's `(dev, lladdr)` FDB key.
    l3_vxlan_fdb: BTreeMap<(u32, MacAddress), InMemoryL3VxlanFdb>,
    /// Per-IP-VRF readiness verdicts returned by `probe_ip_vrfs`,
    /// staged by tests via [`InMemoryHandle::set_ip_vrf_status`].
    /// VRFs without an entry are absent from the probe result; the
    /// actor omits them from the report (readiness unknown) and treats
    /// them as not-ready for planning.
    ip_vrf_statuses: HashMap<IpVrfId, IpVrfStatus>,
    /// When set, `probe_ip_vrfs` models a failed kernel link
    /// inventory by returning an error.
    ip_vrf_probe_unknown: bool,
    /// `vrf_id → l3vxlan_ifindex` "the device exists" map consulted
    /// by `dump_l3_adoption_candidates` — the fake's stand-in for the
    /// real impl's link-dump name resolution. Deliberately separate
    /// from `ip_vrf_statuses`: a device can resolve to an ifindex
    /// (so its neighbor/FDB rows are dump-visible) while the VRF as a
    /// whole is still `NotReady`, exactly like the kernel.
    l3vxlan_ifindexes: BTreeMap<IpVrfId, u32>,
    /// Staged L3 devices outlive their VRF bindings until explicitly destroyed.
    l3_devices: BTreeSet<u32>,
    /// Pending `dump_l3_adoption_candidates` failures — each call
    /// consumes one and returns `None`, mirroring the apply-side
    /// FIFO injection. Tests use this to validate the "failed dump
    /// leaves the latch unset" path.
    l3_adoption_dump_failures: u32,
    l3_adoption_dump_calls: u64,
    install_l3_fdb_nhg_row_calls: u64,
    add_nexthop_group_calls: u64,
    l3_fdb_lookup_calls: u64,
    l3_fdb_lookup_failures: u32,
    /// Answer of every `lookup_l3_row` instead of the simulated kernel's.
    /// `Err` holds an errno.
    l3_row_lookup_answer: Option<Result<bool, i32>>,
    l3_row_lookup_hanging: Vec<L3RowKey>,
    /// Time each snapshot dump waits before it answers.
    snapshot_delay: std::time::Duration,
    l3_route_cover: Option<L3RouteCover>,
    l3_row_lookups: Vec<L3RowKey>,
    l3_fdb_lookup_failing_mac: Option<(MacAddress, Option<i32>)>,
    l3_fdb_nhg_row_rejections: usize,
    remove_l3_fdb_nhg_row_failures: u32,
    add_nexthop_group_failures: u32,
    #[cfg(all(test, target_os = "linux"))]
    lose_next_nexthop_ack: bool,
    omit_l3_fdb_in_next_dump: BTreeSet<(u32, MacAddress)>,
    /// `(table_id, prefix)` routes hidden from the next adoption census
    /// while remaining in the simulated kernel.
    omit_l3_routes_in_next_census: BTreeSet<(u32, EvpnIpPrefixValue)>,
    /// Keys whose VXLAN `self` leg is stripped from the next `dump_snapshot`
    /// while leaving the bridge-master leg and real kernel row intact
    /// (models a Linux `AF_BRIDGE` full dump skipping a live VXLAN row).
    omit_remote_self_in_next_dump: BTreeSet<(EvpnInstanceId, Option<u16>, MacAddress)>,
    /// Keys whose VXLAN `self` leg is stripped from every `dump_snapshot`
    /// until cleared (for multi-pass backoff/cap tests).
    omit_remote_self_persistent: BTreeSet<(EvpnInstanceId, Option<u16>, MacAddress)>,
    /// Keys completely omitted from the next `dump_snapshot` while staying
    /// intact in the simulated kernel.
    omit_remote_fdb_in_next_dump: BTreeSet<(EvpnInstanceId, Option<u16>, MacAddress)>,
    /// Number of keyed `lookup_remote_fdb` calls issued.
    remote_fdb_lookup_calls: u64,
    /// Pending `lookup_remote_fdb` failures, consumed one per call.
    remote_fdb_lookup_failures: u32,
    /// VNIs whose `lookup_remote_fdb` fails with `LinkNotFound` (simulating a
    /// deleted VXLAN device).
    remote_fdb_lookup_missing_vnis: BTreeSet<EvpnInstanceId>,
    /// MAC whose `lookup_remote_fdb` always fails with a transient I/O error
    /// until cleared.
    remote_fdb_lookup_failing_mac: Option<MacAddress>,
    /// Errno that every `lookup_remote_fdb` returns until cleared.
    remote_fdb_lookup_errno: Option<i32>,
    /// Optional delay before each `lookup_remote_fdb` resolves.
    remote_fdb_lookup_delay: Option<std::time::Duration>,
    /// Number of `dump_owned_nexthops` calls issued.
    owned_nexthops_dump_calls: u64,
    /// Time each `dump_owned_nexthops` call waits before it answers.
    owned_nexthops_dump_delay: Option<std::time::Duration>,
    /// Number of `fdb_nexthop_references` census calls issued.
    fdb_nexthop_references_calls: u64,
    /// Pending `fdb_nexthop_references` failures, consumed FIFO.
    fdb_nexthop_references_failures: VecDeque<DataplaneError>,
    /// Time each `fdb_nexthop_references` call waits before it answers.
    fdb_nexthop_references_delay: Option<std::time::Duration>,
    /// Nexthop IDs whose next `del_nexthop` fails with a scripted error.
    /// Each entry is consumed by one call for that ID.
    del_nexthop_failures: Vec<(u32, ErrorTemplate)>,
    /// Pending lost replies for guarded SELF-leg writes. Each entry is
    /// consumed by the next write that changes the kernel; `true`
    /// applies it before reporting `Unconfirmed`, `false` leaves the
    /// pre-write row in place.
    self_lost_replies: VecDeque<bool>,
    self_unanswered_mac: Option<MacAddress>,
    /// See [`InMemoryHandle::set_silent_removals`].
    silent_removals: Option<(EvpnInstanceId, bool)>,
    silent_waits: Vec<tokio::time::Instant>,
    /// Successful L3 `apply` calls in arrival order. The ADR-0079
    /// reap-order test asserts route → neighbor → FDB teardown
    /// sequencing, which no end-state map can capture.
    l3_op_log: Vec<DataplaneOp>,
}

/// One in-memory kernel route row (the value half of
/// `(table_id, prefix)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InMemoryL3Route {
    /// Kernel route metric: 0 for IPv4, 1024 for IPv6 (the kernel default).
    pub metric: u32,
    /// IPv4 TOS; our writes use 0.
    pub tos: u8,
    /// Output device.
    pub l3vxlan_ifindex: u32,
    /// Representative gateway kept for ADR-0079 scalar adoption and
    /// older tests. For ECMP rows this is the first canonical
    /// next-hop.
    pub next_hop: IpAddr,
    /// Full route target set.
    pub targets: InMemoryL3RouteTargets,
    /// True when the row carries the ADR-0079 marker pair
    /// (`proto bgp` + onlink). Rows written through `apply` are
    /// always marked — the real apply path always writes the markers
    /// — while `pre_load_l3_route` lets tests stage foreign rows.
    pub marked: bool,
}

/// In-memory route target shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InMemoryL3RouteTargets {
    /// Scalar route via one remote VTEP.
    Single { next_hop: IpAddr },
    /// Route-level ECMP over the L3VXLAN device.
    Ecmp { next_hops: Vec<IpAddr> },
}

impl InMemoryL3RouteTargets {
    fn representative_next_hop(&self) -> IpAddr {
        match self {
            Self::Single { next_hop } => *next_hop,
            Self::Ecmp { next_hops } => next_hops[0],
        }
    }
}

/// One in-memory L3 neighbor row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InMemoryL3Neighbor {
    /// Link-layer address the entry resolves to.
    pub router_mac: MacAddress,
    /// True when the row carries `NUD_PERMANENT` + `NTF_EXT_LEARNED`.
    pub marked: bool,
}

/// One in-memory L3VXLAN FDB row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InMemoryL3VxlanFdb {
    /// FDB target shape.
    pub target: InMemoryL3VxlanFdbTarget,
    /// True when the row carries the permanent `extern_learn` marker.
    pub marked: bool,
}

/// In-memory L3VXLAN FDB target shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InMemoryL3VxlanFdbTarget {
    /// Scalar `dst` row.
    SingleDst { dst: L3FdbDst },
    /// `nhid` row pointing at an FDB nexthop group.
    Nhg { nh_id: u32 },
}

#[derive(Debug, Clone)]
struct InjectedFailure {
    /// If `None`, fails the next apply regardless of op shape. If
    /// `Some`, fails only when applying matching ops.
    target: Option<DataplaneOp>,
    error: ErrorTemplate,
}

#[derive(Debug, Clone)]
enum ErrorTemplate {
    Io,
    Other(String),
    Unanswered(String),
    LostReply { applied: bool },
    KernelTooOld,
    LinkNotFound,
    PermissionDenied,
}

impl ErrorTemplate {
    fn realize(&self) -> DataplaneError {
        match self {
            Self::Io => DataplaneError::Io(std::io::Error::other("injected I/O failure")),
            Self::Other(s) => DataplaneError::Other(s.clone()),
            Self::Unanswered(s) => DataplaneError::Unanswered(s.clone()),
            Self::LostReply { .. } => DataplaneError::Unconfirmed("injected lost reply".into()),
            Self::KernelTooOld => DataplaneError::KernelTooOld {
                feature: "injected feature".to_string(),
            },
            Self::LinkNotFound => DataplaneError::LinkNotFound {
                name: "injected device".to_string(),
            },
            Self::PermissionDenied => DataplaneError::PermissionDenied("injected EPERM".into()),
        }
    }
}

impl InMemoryDataplane {
    /// Construct a fake with empty kernel state and no probes set.
    /// All instances default to `NotReady` until
    /// [`InMemoryHandle::set_probe`] records an explicit result.
    #[must_use]
    pub fn new() -> Self {
        let (events_tx, events_rx) = mpsc::channel(64);
        // 1024-slot upward observation buffer matches the bound the
        // originator advertises (see `src/evpn_originator.rs`); tests
        // can fill it to exercise overflow handling.
        let (local_mac_tx, local_mac_rx) = mpsc::channel(1024);
        Self {
            #[cfg(all(test, target_os = "linux"))]
            member_peer: None,
            #[cfg(test)]
            reject_l3_inventory: false,
            #[cfg(all(test, target_os = "linux"))]
            lose_group_ack: false,
            #[cfg(all(test, target_os = "linux"))]
            failed_confirmation: None,
            state: Arc::new(Mutex::new(State {
                nexthop_ops: BTreeMap::new(),
                kernel: KernelSnapshot::new(),
                snapshot_dump_failures: 0,
                snapshot_dump_calls: 0,
                probe_dump_failures: 0,
                l3_nexthop_dump_failure: false,
                route_observation_failures: 0,
                ip_vrf_routes: IpVrfRouteDump::default(),
                route_observation_reads: 0,
                route_lookup_answer: (RoutePresence::Unproven, Duration::ZERO),
                found_routes: BTreeSet::new(),
                route_lookups: Vec::new(),
                snapshot_gate: None,
                l3_dump_gate: None,
                probes: InstanceProbes::new(),
                host_bindings: HashMap::new(),
                probe_target_resolved: BTreeMap::new(),
                failures: VecDeque::new(),
                apply_count: 0,
                bum_port_flags: std::collections::BTreeMap::new(),
                ac_port_states: std::collections::BTreeMap::new(),
                l3_routes: BTreeMap::new(),
                l3_neighbors: BTreeMap::new(),
                l3_vxlan_fdb: BTreeMap::new(),
                ip_vrf_statuses: HashMap::new(),
                ip_vrf_probe_unknown: false,
                l3vxlan_ifindexes: BTreeMap::new(),
                l3_devices: BTreeSet::new(),
                l3_adoption_dump_failures: 0,
                l3_adoption_dump_calls: 0,
                install_l3_fdb_nhg_row_calls: 0,
                add_nexthop_group_calls: 0,
                l3_fdb_lookup_calls: 0,
                l3_fdb_lookup_failures: 0,
                l3_row_lookup_answer: None,
                l3_row_lookup_hanging: Vec::new(),
                snapshot_delay: std::time::Duration::ZERO,
                l3_route_cover: None,
                l3_row_lookups: Vec::new(),
                l3_fdb_lookup_failing_mac: None,
                l3_fdb_nhg_row_rejections: 0,
                remove_l3_fdb_nhg_row_failures: 0,
                add_nexthop_group_failures: 0,
                #[cfg(all(test, target_os = "linux"))]
                lose_next_nexthop_ack: false,
                omit_l3_fdb_in_next_dump: BTreeSet::new(),
                omit_l3_routes_in_next_census: BTreeSet::new(),
                omit_remote_self_in_next_dump: BTreeSet::new(),
                omit_remote_self_persistent: BTreeSet::new(),
                omit_remote_fdb_in_next_dump: BTreeSet::new(),
                next_dump_edits: DumpEdits(VecDeque::new()),
                next_l3_dump_edits: DumpEdits(VecDeque::new()),
                remote_fdb_lookup_calls: 0,
                remote_fdb_lookup_failures: 0,
                remote_fdb_lookup_missing_vnis: BTreeSet::new(),
                remote_fdb_lookup_failing_mac: None,
                remote_fdb_lookup_errno: None,
                remote_fdb_lookup_delay: None,
                owned_nexthops_dump_calls: 0,
                owned_nexthops_dump_delay: None,
                fdb_nexthop_references_calls: 0,
                fdb_nexthop_references_failures: VecDeque::new(),
                fdb_nexthop_references_delay: None,
                del_nexthop_failures: Vec::new(),
                self_lost_replies: VecDeque::new(),
                self_unanswered_mac: None,
                silent_removals: None,
                silent_waits: Vec::new(),
                l3_op_log: Vec::new(),
            })),
            events_rx,
            events_tx,
            local_mac_rx: Some(local_mac_rx),
            local_mac_tx,
        }
    }

    /// Same shape as [`Self::new`] but with the kernel-event stream
    /// pre-closed: `next_event()` resolves to `None` on the first
    /// poll. Used by the reconcile-actor regression test that
    /// validates the "closed event stream" guard — without the
    /// guard, a biased `tokio::select!` arm whose future resolves
    /// to `None` immediately starves the periodic / retry / intent
    /// arms behind it.
    #[must_use]
    pub fn with_closed_event_stream() -> Self {
        let mut dp = Self::new();
        // Reassign `events_rx` to a fresh channel whose sender has
        // already been dropped — `recv()` then returns `None` on
        // the very next poll. The old `events_tx` (and any handle
        // clones) stays valid but talks to nobody, which is fine
        // for this regression test.
        let (closed_tx, closed_rx) = mpsc::channel::<KernelEvent>(1);
        drop(closed_tx);
        dp.events_rx = closed_rx;
        dp
    }

    /// Cloneable test handle for in-process state inspection /
    /// mutation. Tests typically grab a handle before the actor
    /// starts, then use it to pre-load kernel entries, set probes,
    /// inject failures, and assert apply counts.
    #[must_use]
    pub fn handle(&self) -> InMemoryHandle {
        InMemoryHandle {
            state: Arc::clone(&self.state),
            events_tx: self.events_tx.clone(),
            local_mac_tx: self.local_mac_tx.clone(),
        }
    }
}

impl Default for InMemoryDataplane {
    fn default() -> Self {
        Self::new()
    }
}

impl Dataplane for InMemoryDataplane {
    fn probe(
        &mut self,
        instances: &EvpnInstanceTable,
    ) -> impl Future<Output = Result<InstanceProbes, crate::ProbeError>> + Send {
        let mut state = self.state.lock().expect("poisoned");
        let failed = state.probe_dump_failures > 0;
        state.probe_dump_failures = state.probe_dump_failures.saturating_sub(1);
        let mut probes = InstanceProbes::new();
        let overrides = state.probe_target_resolved.clone();
        // A failed probe leaves the previous inventory published, as on Linux.
        if !failed {
            state.host_bindings.clear();
        }
        for inst in instances.iter() {
            if !failed && let Some(bridge) = &inst.bridge {
                state.host_bindings.insert(
                    inst.id,
                    Arc::new(HostBinding {
                        bridge: bridge.clone(),
                        vlan: inst.bridge_vlan,
                    }),
                );
            }
            if let Some(probe) = state.probes.get(inst.id) {
                probes.insert(inst.id, probe.clone());
                if let Some(mac) = state.probes.bridge_mac(inst.id) {
                    probes.set_bridge_mac(inst.id, mac);
                }
            }
            probes.set_target_resolved(inst.id, overrides.get(&inst.id).copied().unwrap_or(true));
        }
        drop(state);
        async move {
            if failed {
                Err(crate::ProbeError::LinkInventory(DataplaneError::Io(
                    std::io::Error::other("injected probe dump failure"),
                )))
            } else {
                Ok(probes)
            }
        }
    }

    fn dump_snapshot(
        &mut self,
    ) -> impl Future<Output = Result<KernelSnapshot, DataplaneError>> + Send {
        let mut state = self.state.lock().expect("poisoned");
        state.snapshot_dump_calls += 1;
        let failed = state.snapshot_dump_failures > 0;
        state.snapshot_dump_failures = state.snapshot_dump_failures.saturating_sub(1);
        let mut snap = state.kernel.clone();
        let omit_self = std::mem::take(&mut state.omit_remote_self_in_next_dump);
        for (vni, vlan, mac) in omit_self
            .into_iter()
            .chain(state.omit_remote_self_persistent.iter().copied())
        {
            if let Some(mut row) = snap.find_fdb_in_vlan(vni, mac, vlan).cloned() {
                row.dst = None;
                row.nh_id = None;
                row.flags.self_flag = false;
                row.flags.self_repair = false;
                snap.insert_fdb(vni, row);
            }
        }
        let omit_all = std::mem::take(&mut state.omit_remote_fdb_in_next_dump);
        for (vni, vlan, mac) in omit_all {
            snap.remove_fdb_in_vlan(vni, mac, vlan);
        }
        if let Some(edit) = state.next_dump_edits.0.pop_front() {
            edit(&mut snap);
        }
        let gate = state.snapshot_gate.take();
        let delay = state.snapshot_delay;
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if let Some((started, resume)) = gate {
                let _ = started.send(());
                let _ = resume.await;
            }
            if failed {
                Err(DataplaneError::Io(std::io::Error::other(
                    "injected snapshot dump failure",
                )))
            } else {
                Ok(snap)
            }
        }
    }

    fn apply(
        &mut self,
        op: &DataplaneOp,
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send {
        let silent = match op {
            DataplaneOp::RemoveFloodFdb { vni, .. } => self.silent_removal(*vni),
            _ => None,
        };
        let result = match (&silent, op) {
            (Some(_), _) => Ok(()),
            #[cfg(all(test, target_os = "linux"))]
            (
                None,
                DataplaneOp::AddL3Neighbor {
                    l3vxlan_ifindex,
                    next_hop,
                    router_mac,
                    ..
                },
            ) if self.failed_confirmation.is_some() => {
                self.handle()
                    .pre_load_l3_neighbor(*l3vxlan_ifindex, *next_hop, *router_mac, false);
                Err(self.failed_confirmation.take().unwrap())
            }
            (None, _) => self.apply_inner(op),
        };
        async move {
            if let Some(wait) = silent {
                return Err(wait.await);
            }
            result
        }
    }

    async fn apply_remote_fdb(
        &mut self,
        op: &DataplaneOp,
    ) -> Result<crate::FdbApplyOutcome, DataplaneError> {
        self.apply(op).await?;
        if let &DataplaneOp::RemoveRemoteFdb { vni, mac, vlan, .. } = op
            && self
                .state
                .lock()
                .expect("poisoned")
                .kernel
                .find_fdb_in_vlan(vni, mac, vlan)
                .is_some()
        {
            return Ok(crate::FdbApplyOutcome::Preserved);
        }
        Ok(crate::FdbApplyOutcome::Applied)
    }

    fn reap_remote_fdb(
        &mut self,
        vni: EvpnInstanceId,
        vlan: Option<u16>,
        mac: MacAddress,
        dst: Option<IpAddr>,
        current: impl FnOnce() -> bool + Send,
    ) -> impl Future<Output = Result<crate::ReapOutcome, DataplaneError>> + Send {
        // Real Linux `reap_remote_fdb` revalidates with a keyed `GuardRead`
        // lookup, not a full table dump, so full-dump skip injections do not
        // corrupt the revalidation read.
        let silent = self.silent_removal(vni);
        let live = self
            .state
            .lock()
            .expect("poisoned")
            .kernel
            .find_fdb_in_vlan(vni, mac, vlan)
            .cloned();
        let result = if silent.is_some() {
            Ok(crate::ReapOutcome::Deferred)
        } else if !live.is_some_and(|row| row.matches_adopted(dst)) {
            Ok(crate::ReapOutcome::Replaced)
        } else if !current() {
            Ok(crate::ReapOutcome::Deferred)
        } else {
            self.apply_inner(&DataplaneOp::RemoveRemoteFdb {
                vni,
                mac,
                vlan,
                dst,
                nh_id: None,
            })
            .map(|()| crate::ReapOutcome::Removed)
        };
        async move {
            if let Some(wait) = silent {
                return Err(wait.await);
            }
            result
        }
    }

    fn probe_ip_vrfs(
        &mut self,
        ip_vrfs: &IpVrfTable,
    ) -> impl Future<Output = Result<HashMap<IpVrfId, IpVrfStatus>, DataplaneError>> + Send {
        // Only return verdicts for VRFs still present in intent.
        let state = self.state.lock().expect("poisoned");
        let out = if state.ip_vrf_probe_unknown {
            Err(DataplaneError::Io(std::io::Error::other(
                "injected IP-VRF link inventory failure",
            )))
        } else {
            Ok(ip_vrfs
                .iter()
                .filter_map(|vrf| {
                    state
                        .ip_vrf_statuses
                        .get(&vrf.id)
                        .map(|status| (vrf.id, status.clone()))
                })
                .collect())
        };
        drop(state);
        async move { out }
    }

    fn dump_ip_vrf_routes(
        &mut self,
        _ip_vrfs: &IpVrfTable,
    ) -> impl Future<Output = Result<rustbgpd_evpn::IpVrfRouteDump, DataplaneError>> + Send {
        let mut state = self.state.lock().expect("poisoned");
        state.route_observation_reads += 1;
        std::future::ready(if state.route_observation_failures > 0 {
            state.route_observation_failures -= 1;
            Err(DataplaneError::Io(std::io::Error::other(
                "injected route observation failure",
            )))
        } else {
            Ok(state.ip_vrf_routes.clone())
        })
    }

    async fn lookup_ip_vrf_route(
        &mut self,
        _vrf_ifindex: u32,
        _l3vxlan_ifindex: u32,
        _table_id: u32,
        prefix: EvpnIpPrefixValue,
    ) -> RoutePresence {
        let (presence, delay) = {
            let mut state = self.state.lock().expect("poisoned");
            state.route_lookups.push(prefix);
            let (presence, delay) = state.route_lookup_answer;
            if state.found_routes.contains(&prefix) {
                (RoutePresence::Present, delay)
            } else {
                (presence, delay)
            }
        };
        // Even a zero sleep takes a timer tick.
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        presence
    }

    fn dump_l3_adoption_candidates(
        &mut self,
        ip_vrfs: &IpVrfTable,
        prior_tables: &BTreeMap<u32, IpVrfId>,
    ) -> impl Future<Output = Option<L3AdoptionDump>> + Send {
        let gate = self.state.lock().expect("poisoned").l3_dump_gate.take();
        let result = self.dump_l3_adoption_candidates_inner(ip_vrfs, prior_tables);
        async move {
            if let Some((started, resume)) = gate {
                let _ = started.send(());
                let _ = resume.await;
            }
            result
        }
    }

    fn lookup_remote_fdb(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
    ) -> impl Future<Output = Result<Option<KernelFdbEntry>, DataplaneError>> + Send {
        self.confirm_remote_fdb(vni, mac, vlan, false)
    }

    fn confirm_remote_fdb(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        surrendered: bool,
    ) -> impl Future<Output = Result<Option<KernelFdbEntry>, DataplaneError>> + Send {
        let silent = self.silent_removal(vni);
        let mut state = self.state.lock().expect("poisoned");
        state.remote_fdb_lookup_calls += 1;
        let delay = state.remote_fdb_lookup_delay;
        let result = if state.remote_fdb_lookup_missing_vnis.contains(&vni) {
            Err(DataplaneError::LinkNotFound {
                name: format!("VXLAN target for VNI {vni}"),
            })
        } else if let Some(errno) = state.remote_fdb_lookup_errno {
            Err(DataplaneError::Io(std::io::Error::from_raw_os_error(errno)))
        } else if state.remote_fdb_lookup_failing_mac == Some(mac) {
            Err(DataplaneError::Io(std::io::Error::other(
                "injected per-MAC remote FDB keyed lookup failure",
            )))
        } else if state.remote_fdb_lookup_failures > 0 {
            state.remote_fdb_lookup_failures -= 1;
            Err(DataplaneError::Io(std::io::Error::other(
                "injected remote FDB keyed lookup failure",
            )))
        } else if surrendered && state.kernel.local_fdb.contains_key(&(vni, vlan, mac)) {
            Err(DataplaneError::InvalidArgument(
                "bridge key occupied".into(),
            ))
        } else {
            Ok(match state.kernel.flood(vni) {
                Some(entry) if mac == crate::snapshot::ZERO_MAC => Some(KernelFdbEntry {
                    mac,
                    vlan,
                    dst: entry.dsts.first().copied(),
                    nh_id: None,
                    protocol: None,
                    flags: KernelFdbFlags {
                        extern_learn: entry.owned,
                        permanent: true,
                        self_flag: true,
                        ..KernelFdbFlags::default()
                    },
                }),
                _ => state.kernel.find_fdb_in_vlan(vni, mac, vlan).cloned(),
            })
        };
        async move {
            if let Some(wait) = silent {
                return Err(wait.await);
            }
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            result
        }
    }

    fn add_missing_ip_route(
        &mut self,
        op: &DataplaneOp,
    ) -> impl Future<Output = Result<bool, DataplaneError>> + Send {
        let exists = match op {
            DataplaneOp::AddRemoteIpRoute {
                table_id, prefix, ..
            }
            | DataplaneOp::AddRemoteIpRouteEcmp {
                table_id, prefix, ..
            } => self
                .state
                .lock()
                .expect("poisoned")
                .l3_routes
                .contains_key(&(*table_id, *prefix)),
            _ => false,
        };
        std::future::ready(if exists {
            Ok(false)
        } else {
            self.apply_inner(op).map(|()| true)
        })
    }

    fn lookup_l3_row(
        &mut self,
        vrf_id: IpVrfId,
        row: L3RowKey,
        live: &mut L3AdoptionDump,
    ) -> impl Future<Output = Result<bool, DataplaneError>> + Send {
        let mut state = self.state.lock().expect("poisoned");
        let hangs = state.l3_row_lookup_hanging.contains(&row);
        if hangs {
            state.l3_row_lookups.push(row);
        }
        drop(state);
        let result = if hangs {
            Err(DataplaneError::Other(
                "injected late L3 row lookup".to_owned(),
            ))
        } else {
            self.lookup_l3_row_inner(vrf_id, row, live)
        };
        async move {
            if hangs {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            result
        }
    }

    fn lookup_l3_vxlan_fdb(
        &mut self,
        _vrf_id: IpVrfId,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
    ) -> impl Future<Output = Result<crate::dataplane::L3VxlanFdbLookup, DataplaneError>> + Send
    {
        let mut state = self.state.lock().expect("poisoned");
        state.l3_fdb_lookup_calls += 1;
        let result = if let Some((mac, errno)) = state.l3_fdb_lookup_failing_mac
            && mac == router_mac
        {
            Err(DataplaneError::Io(errno.map_or_else(
                || std::io::Error::other("injected per-MAC L3VXLAN FDB keyed lookup failure"),
                std::io::Error::from_raw_os_error,
            )))
        } else if state.l3_fdb_lookup_failures > 0 {
            state.l3_fdb_lookup_failures -= 1;
            Err(DataplaneError::Io(std::io::Error::other(
                "injected L3VXLAN FDB keyed lookup failure",
            )))
        } else {
            match state.l3_vxlan_fdb.get(&(l3vxlan_ifindex, router_mac)) {
                None => Ok(crate::dataplane::L3VxlanFdbLookup::Absent),
                Some(row) if !row.marked => Ok(crate::dataplane::L3VxlanFdbLookup::Foreign),
                Some(row) => match row.target {
                    InMemoryL3VxlanFdbTarget::SingleDst { dst } => {
                        Ok(crate::dataplane::L3VxlanFdbLookup::Owned(
                            AdoptedL3VxlanFdbTarget::SingleDst { dst: Some(dst) },
                        ))
                    }
                    InMemoryL3VxlanFdbTarget::Nhg { nh_id } => {
                        if crate::nh_id_alloc::NhIdAllocator::is_l3_nhg(nh_id) {
                            Ok(crate::dataplane::L3VxlanFdbLookup::Owned(
                                AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id },
                            ))
                        } else {
                            Ok(crate::dataplane::L3VxlanFdbLookup::Foreign)
                        }
                    }
                },
            }
        };
        async move { result }
    }

    fn next_event(&mut self) -> impl Future<Output = Option<KernelEvent>> + Send {
        // The receiver lifetime is tied to &mut self for the duration
        // of the await. tokio::sync::mpsc::Receiver::recv takes &mut
        // self so this is exactly the borrow shape we want.
        self.events_rx.recv()
    }

    fn take_local_mac_rx(&mut self) -> Option<mpsc::Receiver<LocalMacEvent>> {
        self.local_mac_rx.take()
    }

    fn apply_remote_self(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        expected: Option<SelfTarget>,
        desired: Option<SelfTarget>,
    ) -> impl Future<Output = Result<(), DataplaneError>> + Send {
        let result = self.apply_remote_self_inner(vni, mac, vlan, expected, desired);
        async move { result }
    }
}

impl InMemoryDataplane {
    /// The wait for a removal on `vni` that gets no answer, if it is silent.
    fn silent_removal(
        &self,
        vni: EvpnInstanceId,
    ) -> Option<impl Future<Output = DataplaneError> + Send + use<>> {
        let mut state = self.state.lock().expect("poisoned");
        let (_, lost) = state.silent_removals.filter(|silent| silent.0 == vni)?;
        state.silent_waits.push(tokio::time::Instant::now());
        Some(async move {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            if lost {
                DataplaneError::Unconfirmed("injected lost removal".into())
            } else {
                DataplaneError::Unanswered("injected silent device".into())
            }
        })
    }

    /// Synchronous half of [`Dataplane::apply_remote_self`].
    ///
    /// Uses the shared [`plan_self_leg`] guard, then models the split
    /// legs inside the merged snapshot entry: a write touches only
    /// the target and the self markers, a withdrawal clears exactly those.
    fn apply_remote_self_inner(
        &self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        expected: Option<SelfTarget>,
        desired: Option<SelfTarget>,
    ) -> Result<(), DataplaneError> {
        let mut state = self.state.lock().expect("poisoned");
        state.apply_count += 1;
        if let Some(error) = take_universal_failure(&mut state) {
            return Err(error);
        }
        if state.self_unanswered_mac == Some(mac) {
            return Err(DataplaneError::Unanswered(format!(
                "injected unanswered SELF check for {mac}"
            )));
        }
        if state.remote_fdb_lookup_missing_vnis.contains(&vni) {
            return Err(DataplaneError::LinkNotFound {
                name: format!("VXLAN target for VNI {vni}"),
            });
        }
        let observed = state.kernel.find_fdb_in_vlan(vni, mac, vlan).cloned();
        let action = plan_self_leg(vni, mac, observed.as_ref(), expected, desired)?;
        if matches!(action, SelfLegAction::Create(_)) {
            let rows = state.kernel.iter_fdb();
            let rows = rows.filter(|&(key, _)| key == (vni, mac));
            if bridge_row_blocks_self(rows.map(|(_, row)| row), vlan) {
                return Err(DataplaneError::LocalMacConflict { vni, mac });
            }
        }
        let lost_reply = if matches!(action, SelfLegAction::Done) {
            None
        } else {
            state.self_lost_replies.pop_front()
        };
        let Some(mut row) = observed else {
            return Ok(());
        };
        let lost = || DataplaneError::Unconfirmed("injected lost SELF-leg reply".into());
        if lost_reply == Some(false) {
            return Err(lost());
        }
        match action {
            SelfLegAction::Done => {}
            SelfLegAction::Create(target) | SelfLegAction::Replace(target) => {
                (row.dst, row.nh_id) = match target {
                    SelfTarget::Vtep(dst) => (Some(dst), None),
                    SelfTarget::Group(nh_id) => {
                        require_nexthop(&state, nh_id)?;
                        (None, Some(nh_id))
                    }
                };
                row.flags.self_flag = true;
                row.flags.self_repair = true;
                state.kernel.insert_fdb(vni, row);
            }
            SelfLegAction::Delete(_) => {
                (row.dst, row.nh_id) = (None, None);
                row.flags.self_flag = false;
                row.flags.self_repair = false;
                state.kernel.insert_fdb(vni, row);
            }
        }
        if lost_reply == Some(true) {
            return Err(lost());
        }
        Ok(())
    }

    /// Synchronous half of `apply` — does the fail-injection lookup
    /// and the kernel-state mutation under the same lock so the test
    /// can't observe a partially-applied op.
    fn apply_inner(&self, op: &DataplaneOp) -> Result<(), DataplaneError> {
        let mut state = self.state.lock().expect("poisoned");
        state.apply_count += 1;

        // Look for a matching failure injection. Pop on match.
        if let Some(idx) = state.failures.iter().position(|f| match &f.target {
            None => true,
            Some(target) => target == op,
        }) {
            let failure = state.failures.remove(idx).unwrap();
            if matches!(failure.error, ErrorTemplate::LostReply { applied: true }) {
                Self::apply_to_kernel(&mut state, op)?;
            }
            return Err(failure.error.realize());
        }
        Self::apply_to_kernel(&mut state, op)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per operation shape keeps the in-memory dispatch mirror readable"
    )]
    fn apply_to_kernel(state: &mut State, op: &DataplaneOp) -> Result<(), DataplaneError> {
        match op {
            DataplaneOp::AddPeerSyncFdb {
                vni,
                mac,
                vlan,
                ifindex,
            } => {
                let key = (*vni, *vlan, *mac);
                if state
                    .kernel
                    .local_fdb
                    .get(&key)
                    .is_some_and(|(port, row)| *port == *ifindex && row.is_extern_learned())
                {
                    return Ok(());
                }
                let affected =
                    |&(row_vni, row_vlan, row_mac): &(EvpnInstanceId, Option<u16>, MacAddress)| {
                        row_vni == *vni && row_mac == *mac && (vlan.is_none() || row_vlan == *vlan)
                    };
                if state.kernel.local_fdb.keys().any(affected)
                    || state
                        .kernel
                        .iter_fdb()
                        .any(|((v, m), row)| affected(&(v, row.vlan, m)))
                {
                    return Err(DataplaneError::LocalMacConflict {
                        vni: *vni,
                        mac: *mac,
                    });
                }
                let mut vlans = vec![*vlan];
                if vlan.is_none()
                    && let Some(members) = state
                        .kernel
                        .links
                        .values()
                        .find(|bridge| bridge.ce_port_ifindexes.contains(ifindex))
                        .and_then(|bridge| peer_sync_vlan_members(bridge, *ifindex))
                {
                    vlans.extend(members.into_iter().map(Some));
                }
                for member in vlans {
                    state.kernel.local_fdb.insert(
                        (*vni, member, *mac),
                        (
                            *ifindex,
                            KernelFdbEntry {
                                mac: *mac,
                                vlan: member,
                                dst: None,
                                nh_id: None,
                                protocol: None,
                                flags: KernelFdbFlags {
                                    extern_learn: true,
                                    master: true,
                                    ..Default::default()
                                },
                            },
                        ),
                    );
                }
            }
            DataplaneOp::RemovePeerSyncFdb {
                vni,
                mac,
                vlan,
                ifindex,
            } => {
                let key = (*vni, *vlan, *mac);
                if state
                    .kernel
                    .local_fdb
                    .get(&key)
                    .is_some_and(|(port, row)| *port == *ifindex && row.is_extern_learned())
                {
                    if vlan.is_none()
                        && state
                            .kernel
                            .local_fdb
                            .iter()
                            .any(|(&(v, _, m), (port, row))| {
                                v == *vni
                                    && m == *mac
                                    && *port == *ifindex
                                    && !row.is_extern_learned()
                            })
                    {
                        return Err(DataplaneError::LocalMacConflict {
                            vni: *vni,
                            mac: *mac,
                        });
                    }
                    let members = state
                        .kernel
                        .links
                        .values()
                        .find(|bridge| bridge.ce_port_ifindexes.contains(ifindex))
                        .and_then(|bridge| peer_sync_vlan_members(bridge, *ifindex));
                    state
                        .kernel
                        .local_fdb
                        .retain(|&(v, row_vlan, m), (port, _)| {
                            !(v == *vni
                                && m == *mac
                                && *port == *ifindex
                                && (row_vlan == *vlan
                                    || (vlan.is_none()
                                        && row_vlan.is_some_and(|member| {
                                            members
                                                .as_ref()
                                                .is_some_and(|members| members.contains(&member))
                                        }))))
                        });
                }
            }
            DataplaneOp::AddRemoteFdb {
                vni,
                mac,
                vlan,
                dst,
            }
            | DataplaneOp::UpdateRemoteFdb {
                vni,
                mac,
                vlan,
                dst,
            } => {
                state.kernel.insert_fdb(
                    *vni,
                    KernelFdbEntry {
                        mac: *mac,
                        vlan: *vlan,
                        dst: Some(*dst),
                        nh_id: None,
                        protocol: None,
                        flags: KernelFdbFlags {
                            extern_learn: true,
                            master: true,
                            ..Default::default()
                        },
                    },
                );
            }
            DataplaneOp::RemoveRemoteFdb {
                vni,
                mac,
                vlan,
                dst,
                nh_id,
            } => {
                if state
                    .kernel
                    .find_fdb_in_vlan(*vni, *mac, *vlan)
                    .is_some_and(|row| row.matches_removal(*dst, *nh_id))
                {
                    state.kernel.remove_fdb_in_vlan(*vni, *mac, *vlan);
                }
            }
            DataplaneOp::AddFloodFdb { vni, dst } => {
                // Mirrors the VXLAN driver: an append onto an existing
                // entry keeps that entry's ownership marker.
                let owned = state.kernel.flood(*vni).is_none_or(|entry| entry.owned);
                state.kernel.insert_flood_row(*vni, *dst, owned);
            }
            DataplaneOp::RemoveFloodFdb { vni, dst } => {
                state.kernel.remove_flood_row(*vni, *dst);
            }
            DataplaneOp::SetBumPortFlags { ifindex, flags } => {
                state.bum_port_flags.insert(*ifindex, *flags);
                let observed = crate::bum_filter::ObservedBumPortFlags::from_flags(*flags);
                for port in state.kernel.bridge_ports.values_mut() {
                    if port.ifindex == *ifindex {
                        port.flood_flags = observed;
                    }
                }
            }
            DataplaneOp::SetAcPortState { ifindex, blocked } => {
                state.ac_port_states.insert(*ifindex, *blocked);
                // Mirror into the fake kernel's bridge-port inventory
                // so the level-triggered observed-state diff sees the
                // apply on the next dump, like the real kernel.
                let new_state = if *blocked {
                    crate::ac_gate::BR_STATE_DISABLED
                } else {
                    crate::ac_gate::BR_STATE_FORWARDING
                };
                for port in state.kernel.bridge_ports.values_mut() {
                    if port.ifindex == *ifindex {
                        port.state = Some(new_state);
                    }
                }
            }
            DataplaneOp::CreateManagedBridge {
                name,
                vlan_filtering,
                ownership_stamp,
            } => match state.kernel.links.get_mut(name) {
                Some(link)
                    if managed_bridge_exact(link, name, *vlan_filtering, ownership_stamp) =>
                {
                    link.up = true;
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed bridge {name} changed during apply"
                    )));
                }
                None => {
                    if state.kernel.link_name_exists(name) {
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed bridge {name} cannot be created: desired name is occupied by a non-bridge link"
                        )));
                    }
                    let next_ifindex = state
                        .kernel
                        .links
                        .values()
                        .map(|link| link.ifindex)
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1);
                    state.kernel.insert_link(KernelLinkInfo {
                        ifindex: next_ifindex,
                        up: true,
                        bridge_name: name.clone(),
                        vlan_filtering: *vlan_filtering,
                        altnames: vec![ownership_stamp.clone()],
                        ..KernelLinkInfo::default()
                    });
                }
            },
            DataplaneOp::RemoveManagedBridge {
                name,
                ownership_stamp,
            } => match state.kernel.links.get(name) {
                Some(link) if managed_bridge_has_exact_stamp(link, name, ownership_stamp) => {
                    let ifindex = link.ifindex;
                    if let Some(child) = state
                        .kernel
                        .master_slaves
                        .get(name)
                        .and_then(|slaves| slaves.first())
                        .or_else(|| {
                            state
                                .kernel
                                .vxlans
                                .values()
                                .find(|v| {
                                    v.master.as_ref() == Some(name)
                                        || v.bridge.as_ref() == Some(name)
                                })
                                .map(|v| &v.name)
                        })
                        .or_else(|| {
                            state
                                .kernel
                                .vlan_uppers
                                .values()
                                .find(|v| {
                                    v.lower_ifindex == Some(ifindex)
                                        || v.bridge.as_ref() == Some(name)
                                })
                                .map(|v| &v.name)
                        })
                    {
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed bridge {name} still in use by {child}"
                        )));
                    }
                    state.kernel.remove_link(name);
                    destroy_netdev(state, ifindex);
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed bridge {name} changed before remove"
                    )));
                }
                None => {}
            },
            DataplaneOp::CreateManagedVxlan {
                name,
                spec,
                ownership_stamp,
            } => match state.kernel.vxlans.get_mut(name) {
                Some(link) if managed_vxlan_exact(link, name, spec, ownership_stamp) => {
                    link.up = true;
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed VXLAN {name} changed during apply"
                    )));
                }
                None => {
                    if state.kernel.link_name_exists(name) {
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed VXLAN {name} cannot be created: desired name is occupied by a non-VXLAN link"
                        )));
                    }
                    if !state.kernel.links.contains_key(&spec.bridge) {
                        if state.kernel.link_name_exists(&spec.bridge) {
                            return Err(crate::error::DataplaneError::InvalidArgument(format!(
                                "managed VXLAN {name} cannot be created: desired bridge name {} is occupied by a non-bridge link",
                                spec.bridge
                            )));
                        }
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed VXLAN {name} cannot be created: desired bridge {} is absent",
                            spec.bridge
                        )));
                    }
                    let next_ifindex = state
                        .kernel
                        .links
                        .values()
                        .map(|link| link.ifindex)
                        .chain(state.kernel.vxlans.values().map(|link| link.ifindex))
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1);
                    state.kernel.insert_vxlan(KernelVxlanLinkInfo {
                        ifindex: next_ifindex,
                        name: name.clone(),
                        altnames: vec![ownership_stamp.clone()],
                        up: true,
                        vni: Some(spec.vni),
                        local_ip: Some(spec.local_ip),
                        dstport: Some(spec.dstport),
                        learning_disabled: Some(true),
                        collect_metadata: false,
                        vnifilter: false,
                        bridge: Some(spec.bridge.clone()),
                        master: Some(spec.bridge.clone()),
                        mac: None,
                    });
                }
            },
            DataplaneOp::RemoveManagedVxlan {
                name,
                ownership_stamp,
            } => match state.kernel.vxlans.get(name) {
                Some(link) if managed_vxlan_has_exact_stamp(link, name, ownership_stamp) => {
                    let ifindex = link.ifindex;
                    let vni = link.vni.and_then(|vni| EvpnInstanceId::new(vni).ok());
                    state.kernel.remove_vxlan(name);
                    destroy_netdev(state, ifindex);
                    if let Some(vni) = vni {
                        // Its rows go with it, and later calls miss the device.
                        let rows: Vec<_> = state
                            .kernel
                            .iter_fdb()
                            .filter(|((row_vni, _), _)| *row_vni == vni)
                            .map(|((_, mac), row)| (mac, row.vlan))
                            .collect();
                        for (mac, vlan) in rows {
                            state.kernel.remove_fdb_in_vlan(vni, mac, vlan);
                        }
                        state.remote_fdb_lookup_missing_vnis.insert(vni);
                    }
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed VXLAN {name} changed before remove"
                    )));
                }
                None => {}
            },
            DataplaneOp::CreateManagedSvdVxlan {
                name,
                spec,
                ownership_stamp,
            } => {
                let existing = state.kernel.vxlans.get(name).map(|link| {
                    (
                        link.ifindex,
                        managed_svd_vxlan_exact(link, name, spec, ownership_stamp),
                    )
                });
                match existing {
                    // LAN-290: convergent re-apply on our own
                    // exactly-stamped link — (re-)ensure the bridge
                    // VLAN/tunnel bindings, mirroring the linux impl's
                    // `ensure_svd_vlan_bindings` completion steps.
                    Some((ifindex, true)) => {
                        svd_populate_bridge_bindings(&mut state.kernel, spec, ifindex, name);
                        if let Some(link) = state.kernel.vxlans.get_mut(name) {
                            link.up = true;
                        }
                    }
                    Some((_, false)) => {
                        return Err(crate::error::DataplaneError::InvalidArgument(format!(
                            "managed SVD VXLAN {name} changed during apply"
                        )));
                    }
                    None => {
                        if state.kernel.link_name_exists(name) {
                            return Err(crate::error::DataplaneError::Other(format!(
                                "managed SVD VXLAN {name} cannot be created: desired name is occupied by a non-VXLAN link"
                            )));
                        }
                        if !state.kernel.links.contains_key(&spec.bridge) {
                            if state.kernel.link_name_exists(&spec.bridge) {
                                return Err(crate::error::DataplaneError::InvalidArgument(
                                    format!(
                                        "managed SVD VXLAN {name} cannot be created: desired bridge name {} is occupied by a non-bridge link",
                                        spec.bridge
                                    ),
                                ));
                            }
                            return Err(crate::error::DataplaneError::Other(format!(
                                "managed SVD VXLAN {name} cannot be created: desired bridge {} is absent",
                                spec.bridge
                            )));
                        }
                        let next_ifindex = state
                            .kernel
                            .links
                            .values()
                            .map(|link| link.ifindex)
                            .chain(state.kernel.vxlans.values().map(|link| link.ifindex))
                            .max()
                            .unwrap_or(0)
                            .saturating_add(1);
                        state.kernel.insert_vxlan(KernelVxlanLinkInfo {
                            ifindex: next_ifindex,
                            name: name.clone(),
                            altnames: vec![ownership_stamp.clone()],
                            up: true,
                            vni: None,
                            local_ip: spec.local_ip,
                            dstport: Some(spec.dstport),
                            learning_disabled: Some(true),
                            collect_metadata: true,
                            vnifilter: true,
                            bridge: Some(spec.bridge.clone()),
                            master: Some(spec.bridge.clone()),
                            mac: None,
                        });
                        svd_populate_bridge_bindings(&mut state.kernel, spec, next_ifindex, name);
                    }
                }
            }
            DataplaneOp::RemoveManagedSvdVxlan {
                name,
                ownership_stamp,
            } => match state.kernel.vxlans.get(name) {
                Some(link) if managed_svd_vxlan_has_exact_stamp(link, name, ownership_stamp) => {
                    let ifindex = link.ifindex;
                    let bridge = link.bridge.clone();
                    state.kernel.remove_vxlan(name);
                    if let Some(bridge) = bridge
                        && let Some(bridge) = state.kernel.links.get_mut(&bridge)
                    {
                        bridge.port_vlan_inventory.retain(|row| {
                            !(row.ifindex == ifindex || row.name.as_deref() == Some(name))
                        });
                    }
                    destroy_netdev(state, ifindex);
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed SVD VXLAN {name} changed before remove"
                    )));
                }
                None => {}
            },
            DataplaneOp::CreateManagedVrf {
                name,
                spec,
                ownership_stamp,
            } => match state.kernel.vrfs.get_mut(name) {
                Some(link) if managed_vrf_exact(link, name, spec, ownership_stamp) => {
                    link.up = true;
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed VRF {name} changed during apply"
                    )));
                }
                None => {
                    if state.kernel.link_name_exists(name) {
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed VRF {name} cannot be created: desired name is occupied by a non-VRF link"
                        )));
                    }
                    let next_ifindex = state
                        .kernel
                        .links
                        .values()
                        .map(|link| link.ifindex)
                        .chain(state.kernel.vxlans.values().map(|link| link.ifindex))
                        .chain(state.kernel.vrfs.values().map(|link| link.ifindex))
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1);
                    state.kernel.insert_vrf(KernelVrfLinkInfo {
                        ifindex: next_ifindex,
                        name: name.clone(),
                        altnames: vec![ownership_stamp.clone()],
                        up: true,
                        table_id: Some(spec.table_id),
                    });
                }
            },
            DataplaneOp::RemoveManagedVrf {
                name,
                ownership_stamp,
            } => match state.kernel.vrfs.get(name) {
                Some(link) if managed_vrf_has_exact_stamp(link, name, ownership_stamp) => {
                    // Mirror the prod `remove_vrf` refusal: never delete a
                    // VRF while a slave link is still enslaved to it. In the
                    // fake's kernel model an enslaved L3VXLAN records the VRF
                    // name in its `master` back-reference.
                    let mut slaves: Vec<&str> = state
                        .kernel
                        .vxlans
                        .values()
                        .filter(|vxlan| vxlan.master.as_deref() == Some(name.as_str()))
                        .map(|vxlan| vxlan.name.as_str())
                        .collect();
                    if let Some(extra) = state.kernel.master_slaves.get(name) {
                        slaves.extend(extra.iter().map(String::as_str));
                    }
                    if !slaves.is_empty() {
                        slaves.sort_unstable();
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed VRF {name} cannot be removed while slave link(s) remain attached: {slaves:?}"
                        )));
                    }
                    let ifindex = link.ifindex;
                    state.kernel.remove_vrf(name);
                    destroy_netdev(state, ifindex);
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed VRF {name} changed before remove"
                    )));
                }
                None => {}
            },
            DataplaneOp::CreateManagedL3Vxlan {
                name,
                spec,
                ownership_stamp,
            } => match state.kernel.vxlans.get_mut(name) {
                Some(link) if managed_l3vxlan_exact(link, name, spec, ownership_stamp) => {
                    link.up = true;
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed L3VXLAN {name} changed during apply"
                    )));
                }
                None => {
                    if state.kernel.link_name_exists(name) {
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed L3VXLAN {name} cannot be created: desired name is occupied by a non-VXLAN link"
                        )));
                    }
                    if !state.kernel.vrfs.contains_key(&spec.vrf) {
                        if state.kernel.link_name_exists(&spec.vrf) {
                            return Err(crate::error::DataplaneError::InvalidArgument(format!(
                                "managed L3VXLAN {name} cannot be created: desired VRF name {} is occupied by a non-VRF link",
                                spec.vrf
                            )));
                        }
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed L3VXLAN {name} cannot be created: desired VRF {} is absent",
                            spec.vrf
                        )));
                    }
                    let next_ifindex = state
                        .kernel
                        .links
                        .values()
                        .map(|link| link.ifindex)
                        .chain(state.kernel.vxlans.values().map(|link| link.ifindex))
                        .chain(state.kernel.vrfs.values().map(|link| link.ifindex))
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1);
                    state.kernel.insert_vxlan(KernelVxlanLinkInfo {
                        ifindex: next_ifindex,
                        name: name.clone(),
                        altnames: vec![ownership_stamp.clone()],
                        up: true,
                        vni: Some(spec.vni),
                        local_ip: Some(spec.local_ip),
                        dstport: Some(spec.dstport),
                        learning_disabled: Some(true),
                        collect_metadata: false,
                        vnifilter: false,
                        bridge: None,
                        master: Some(spec.vrf.clone()),
                        mac: Some(spec.router_mac),
                    });
                }
            },
            DataplaneOp::RemoveManagedL3Vxlan {
                name,
                ownership_stamp,
            } => match state.kernel.vxlans.get(name) {
                Some(link) if managed_vxlan_has_exact_stamp(link, name, ownership_stamp) => {
                    let ifindex = link.ifindex;
                    state.kernel.remove_vxlan(name);
                    destroy_netdev(state, ifindex);
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed L3VXLAN {name} changed before remove"
                    )));
                }
                None => {}
            },
            DataplaneOp::CreateManagedVlanUpper {
                name,
                spec,
                ownership_stamp,
            } => match state.kernel.vlan_uppers.get_mut(name) {
                Some(link) if managed_vlan_upper_exact(link, name, spec, ownership_stamp) => {
                    if !link.up {
                        link.up = true;
                    }
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed VLAN upper {name} changed during apply"
                    )));
                }
                None => {
                    if state.kernel.link_name_exists(name) {
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed VLAN upper {name} cannot be created: desired name is occupied by a non-VLAN-upper link"
                        )));
                    }
                    let bridge_ifindex = if let Some(bridge) = state.kernel.links.get(&spec.bridge)
                    {
                        bridge.ifindex
                    } else {
                        if state.kernel.link_name_exists(&spec.bridge) {
                            return Err(crate::error::DataplaneError::InvalidArgument(format!(
                                "managed VLAN upper {name} cannot be created: desired bridge name {} is occupied by a non-bridge link",
                                spec.bridge
                            )));
                        }
                        return Err(crate::error::DataplaneError::Other(format!(
                            "managed VLAN upper {name} cannot be created: desired bridge {} is absent",
                            spec.bridge
                        )));
                    };
                    let next_ifindex = state
                        .kernel
                        .links
                        .values()
                        .map(|link| link.ifindex)
                        .chain(state.kernel.vxlans.values().map(|link| link.ifindex))
                        .chain(state.kernel.vrfs.values().map(|link| link.ifindex))
                        .chain(state.kernel.vlan_uppers.values().map(|link| link.ifindex))
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1);
                    state.kernel.insert_vlan_upper(KernelVlanUpperLinkInfo {
                        ifindex: next_ifindex,
                        name: name.clone(),
                        altnames: vec![ownership_stamp.clone()],
                        up: true,
                        bridge: Some(spec.bridge.clone()),
                        lower_ifindex: Some(bridge_ifindex),
                        vlan: Some(spec.vlan),
                    });
                }
            },
            DataplaneOp::RemoveManagedVlanUpper {
                name,
                ownership_stamp,
            } => match state.kernel.vlan_uppers.get(name) {
                Some(link) if managed_vlan_upper_has_exact_stamp(link, name, ownership_stamp) => {
                    let ifindex = link.ifindex;
                    state.kernel.remove_vlan_upper(name);
                    destroy_netdev(state, ifindex);
                }
                Some(_) => {
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "managed VLAN upper {name} changed before remove"
                    )));
                }
                None => {}
            },
            // Gate 9 slice 6c L3 ops mutate the fake's L3 kernel maps
            // with the same replace-on-add / idempotent-remove
            // semantics the real netlink path has (`.replace()` on
            // adds; ENOENT-as-ACK on removes). Rows written here are
            // always `marked: true` — the real apply path always
            // writes the ADR-0079 ownership markers. Successful ops
            // are also appended to `l3_op_log` so ordering-sensitive
            // tests (the ADR-0079 reap order) can assert sequencing.
            DataplaneOp::AddRemoteIpRoute {
                prefix,
                table_id,
                l3vxlan_ifindex,
                next_hop,
                ..
            } => {
                state.l3_routes.insert(
                    (*table_id, *prefix),
                    InMemoryL3Route {
                        metric: own_route_metric(*prefix),
                        tos: 0,
                        l3vxlan_ifindex: *l3vxlan_ifindex,
                        next_hop: *next_hop,
                        targets: InMemoryL3RouteTargets::Single {
                            next_hop: *next_hop,
                        },
                        marked: true,
                    },
                );
                state.l3_op_log.push(op.clone());
            }
            DataplaneOp::AddRemoteIpRouteEcmp {
                prefix,
                table_id,
                l3vxlan_ifindex,
                next_hops,
                ..
            } => {
                let targets = InMemoryL3RouteTargets::Ecmp {
                    next_hops: next_hops.clone(),
                };
                state.l3_routes.insert(
                    (*table_id, *prefix),
                    InMemoryL3Route {
                        metric: own_route_metric(*prefix),
                        tos: 0,
                        l3vxlan_ifindex: *l3vxlan_ifindex,
                        next_hop: targets.representative_next_hop(),
                        targets,
                        marked: true,
                    },
                );
                state.l3_op_log.push(op.clone());
            }
            DataplaneOp::RemoveRemoteIpRoute {
                prefix, table_id, ..
            }
            | DataplaneOp::RemoveRemoteIpRouteEcmp {
                prefix, table_id, ..
            } => {
                state.l3_routes.remove(&(*table_id, *prefix));
                state.l3_op_log.push(op.clone());
            }
            DataplaneOp::AddL3Neighbor {
                l3vxlan_ifindex,
                next_hop,
                router_mac,
                ..
            } => {
                state.l3_neighbors.insert(
                    (*l3vxlan_ifindex, *next_hop),
                    InMemoryL3Neighbor {
                        router_mac: *router_mac,
                        marked: true,
                    },
                );
                state.l3_op_log.push(op.clone());
            }
            DataplaneOp::RemoveL3Neighbor {
                l3vxlan_ifindex,
                next_hop,
                ..
            } => {
                state.l3_neighbors.remove(&(*l3vxlan_ifindex, *next_hop));
                state.l3_op_log.push(op.clone());
            }
            DataplaneOp::AddL3VxlanFdb {
                l3vxlan_ifindex,
                router_mac,
                dst,
                ..
            } => {
                // Mirror Linux vxlan_fdb_add: NLM_F_REPLACE with NDA_DST over
                // an existing NDA_NH_ID entry returns 0 without converting
                // the row to a scalar destination.
                if !matches!(
                    state.l3_vxlan_fdb.get(&(*l3vxlan_ifindex, *router_mac)),
                    Some(InMemoryL3VxlanFdb {
                        target: InMemoryL3VxlanFdbTarget::Nhg { .. },
                        ..
                    })
                ) {
                    state.l3_vxlan_fdb.insert(
                        (*l3vxlan_ifindex, *router_mac),
                        InMemoryL3VxlanFdb {
                            target: InMemoryL3VxlanFdbTarget::SingleDst { dst: *dst },
                            marked: true,
                        },
                    );
                }
                state.l3_op_log.push(op.clone());
            }
            DataplaneOp::RemoveL3VxlanFdb {
                l3vxlan_ifindex,
                router_mac,
                ..
            } => {
                state.l3_vxlan_fdb.remove(&(*l3vxlan_ifindex, *router_mac));
                state.l3_op_log.push(op.clone());
            }
            // ADR-0059 slice 3 FDB-NHG ops never reach `Dataplane::apply` —
            // the reconcile actor routes them through `NexthopOps` /
            // its own coordinator (because they require allocator +
            // refcount state the `Dataplane` impl doesn't own). If
            // one slips through here it's a bug in the routing; use
            // `InvalidArgument` (classified `Permanent`) so the actor
            // suppresses rather than backoff-retrying forever.
            DataplaneOp::InstallFdbNhg { .. }
            | DataplaneOp::UpdateFdbNhgMembers { .. }
            | DataplaneOp::RemoveFdbNhg { .. }
            | DataplaneOp::InstallL3FdbNhg { .. }
            | DataplaneOp::RemoveL3FdbNhg { .. } => {
                return Err(crate::error::DataplaneError::InvalidArgument(
                    "FDB-NHG ops must be applied via the reconcile-actor coordinator, \
                     not Dataplane::apply"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// Synchronous half of `dump_l3_adoption_candidates` — collects
    /// the *currently* marked rows visible through the configured
    /// VRFs (a live view: rows added or removed by `apply` since
    /// startup are reflected, which the ADR-0079 reap re-check
    /// depends on). Mirrors the real impl's scoping: routes match by
    /// configured `table_id`; neighbor / FDB rows match by managed
    /// L3VXLAN ifindex (staged via `set_l3vxlan_ifindex`); verified
    /// cleanup scopes come from the staged link inventory through the
    /// same [`crate::l3_adoption::cleanup_scope`] predicate the kernel
    /// census uses. Only a pair whose device names the inventory does
    /// not know at all falls back to a `Ready` verdict; a partial or
    /// wrong-kind staging is never completed from the verdict.
    fn lookup_l3_row_inner(
        &self,
        vrf_id: IpVrfId,
        row: L3RowKey,
        live: &mut L3AdoptionDump,
    ) -> Result<bool, DataplaneError> {
        let mut state = self.state.lock().expect("poisoned");
        state.l3_row_lookups.push(row);
        if let L3RowKey::Route((table, _)) = row
            && !live.vrf_ifindexes.contains_key(&table)
        {
            return Ok(false);
        }
        if let Some(answer) = state.l3_row_lookup_answer {
            return answer
                .map_err(|errno| DataplaneError::Io(std::io::Error::from_raw_os_error(errno)));
        }
        match row {
            L3RowKey::Route(_) if state.l3_route_cover == Some(L3RouteCover::Foreign) => {
                live.foreign_in_lookup.insert(row);
                return Ok(false);
            }
            L3RowKey::Route((table_id, prefix)) => {
                if let Some(found) = state.l3_routes.get(&(table_id, prefix)) {
                    if found.marked {
                        live.routes
                            .insert((vrf_id, prefix), adopted_route(table_id, found));
                    } else {
                        // It can hide one of ours with a worse metric.
                        live.foreign_in_lookup.insert(row);
                        return Ok(false);
                    }
                } else if state.l3_route_cover.is_some() {
                    return Ok(false);
                }
            }
            L3RowKey::Neighbor(key) => {
                if let Some(&found) = state.l3_neighbors.get(&key) {
                    collect_l3_neighbor(key, found, vrf_id, live);
                }
            }
            L3RowKey::Fdb(key) => {
                if let Some(found) = state.l3_vxlan_fdb.get(&key) {
                    collect_l3_vxlan_fdb(key, found, vrf_id, live);
                }
            }
        }
        Ok(true)
    }

    fn dump_l3_adoption_candidates_inner(
        &self,
        ip_vrfs: &IpVrfTable,
        prior_tables: &BTreeMap<u32, IpVrfId>,
    ) -> Option<L3AdoptionDump> {
        if ip_vrfs.is_empty() && prior_tables.is_empty() {
            return Some(L3AdoptionDump::default());
        }
        let mut state = self.state.lock().expect("poisoned");
        state.l3_adoption_dump_calls += 1;
        if state.l3_adoption_dump_failures > 0 {
            state.l3_adoption_dump_failures -= 1;
            return None;
        }
        let managed = census_device_owners(&state, ip_vrfs);

        let mut out = L3AdoptionDump::default();
        for vrf in ip_vrfs.iter() {
            if let Some(snapshot) = census_ip_vrf_snapshot(&state, vrf, &managed)
                && let Some(identity) = crate::l3_adoption::cleanup_scope(vrf, &snapshot)
            {
                out.verified_scopes.insert(vrf.id, identity);
                out.vrf_ifindexes
                    .insert(identity.0, snapshot.vrf.expect("verified binding").ifindex);
            }
        }
        // An observed VRF binding wins over a status-only fixture's verdict.
        out.admit_prior_tables(
            prior_tables,
            |table| ip_vrfs.get_by_table_id(table).is_some(),
            |table| {
                crate::l3_adoption::prior_table_bound(
                    table,
                    state
                        .kernel
                        .vrfs
                        .values()
                        .filter_map(|link| link.table_id)
                        .chain(
                            state
                                .ip_vrf_statuses
                                .iter()
                                .filter(|(id, _)| {
                                    !ip_vrfs
                                        .get_by_id(**id)
                                        .is_some_and(|vrf| ip_vrf_pair_observed(&state.kernel, vrf))
                                })
                                .filter_map(|(_, status)| match status {
                                    IpVrfStatus::Ready { table_id, .. } => Some(*table_id),
                                    IpVrfStatus::NotReady { .. } => None,
                                }),
                        ),
                )
            },
        );
        // Losing a VRF binding is not a device deletion.
        let mut links = state.l3_devices.clone();
        links.extend(state.kernel.links.values().map(|link| link.ifindex));
        links.extend(state.kernel.vxlans.values().map(|link| link.ifindex));
        links.extend(state.kernel.vrfs.values().map(|link| link.ifindex));
        links.extend(state.kernel.vlan_uppers.values().map(|link| link.ifindex));
        links.extend(state.kernel.bridge_ports.values().map(|port| port.ifindex));
        out.complete_link_ifindexes = Some(links);
        collect_l3_routes(&state, ip_vrfs, &mut out);
        let omitted_routes = std::mem::take(&mut state.omit_l3_routes_in_next_census);
        if !omitted_routes.is_empty() {
            let tables: BTreeMap<_, _> = ip_vrfs.iter().map(|vrf| (vrf.id, vrf.table_id)).collect();
            let omitted = |vrf: &IpVrfId, prefix: &EvpnIpPrefixValue| {
                tables
                    .get(vrf)
                    .is_some_and(|table| omitted_routes.contains(&(*table, *prefix)))
            };
            out.routes.retain(|(vrf, prefix), _| !omitted(vrf, prefix));
            out.foreign_routes
                .retain(|(vrf, prefix)| !omitted(vrf, prefix));
            out.prior_table_routes
                .retain(|key, _| !omitted_routes.contains(key));
        }
        for (&(ifindex, next_hop), row) in &state.l3_neighbors {
            let Some(vrf_id) = managed.get(&ifindex).copied() else {
                continue;
            };
            collect_l3_neighbor((ifindex, next_hop), *row, vrf_id, &mut out);
        }
        let omitted = std::mem::take(&mut state.omit_l3_fdb_in_next_dump);
        for (&(ifindex, router_mac), row) in &state.l3_vxlan_fdb {
            if omitted.contains(&(ifindex, router_mac)) {
                continue;
            }
            let Some(vrf_id) = managed.get(&ifindex).copied() else {
                continue;
            };
            collect_l3_vxlan_fdb((ifindex, router_mac), row, vrf_id, &mut out);
        }
        if let Some(edit) = state.next_l3_dump_edits.0.pop_front() {
            edit(&mut out);
        }
        Some(out)
    }
}

/// Resolve observed VXLANs by name. A staged ifindex stands in only when the
/// fixture supplies neither device; an observed device wins on collision.
fn census_device_owners(state: &State, vrfs: &IpVrfTable) -> BTreeMap<u32, IpVrfId> {
    let staged = state
        .l3vxlan_ifindexes
        .iter()
        .filter_map(|(&id, &ifindex)| {
            let vrf = vrfs.get_by_id(id)?;
            (!ip_vrf_pair_observed(&state.kernel, vrf)).then_some((ifindex, id))
        });
    let observed = vrfs.iter().filter_map(|vrf| {
        let link = state.kernel.vxlans.get(&vrf.l3vxlan_device)?;
        Some((link.ifindex, vrf.id))
    });
    let mut owners = BTreeMap::new();
    owners.extend(staged);
    owners.extend(observed);
    owners
}

/// True when the fake's link inventory knows either configured device
/// name, as any link kind. Such a pair is observed or mis-staged, so a
/// `Ready` verdict must never stand in for a missing side.
fn ip_vrf_pair_observed(kernel: &KernelSnapshot, vrf: &IpVrf) -> bool {
    kernel.link_name_exists(&vrf.vrf_device) || kernel.link_name_exists(&vrf.l3vxlan_device)
}

/// Once the inventory knows either name, never fill a missing side from a
/// synthetic verdict. Status-only fixtures stage their device binding separately.
fn census_ip_vrf_snapshot(
    state: &State,
    vrf: &IpVrf,
    managed: &BTreeMap<u32, IpVrfId>,
) -> Option<IpVrfKernelSnapshot> {
    if ip_vrf_pair_observed(&state.kernel, vrf) {
        return Some(observed_ip_vrf_snapshot(state, vrf));
    }
    let IpVrfStatus::Ready {
        vrf_ifindex,
        l3vxlan_ifindex,
        table_id,
        local_vtep_ip,
        router_mac,
    } = *state.ip_vrf_statuses.get(&vrf.id)?
    else {
        return None;
    };
    (managed.get(&l3vxlan_ifindex) == Some(&vrf.id)).then_some(IpVrfKernelSnapshot {
        vrf: Some(VrfObservation {
            ifindex: vrf_ifindex,
            up: true,
            table_id,
        }),
        l3vxlan: Some(L3VxlanObservation {
            ifindex: l3vxlan_ifindex,
            up: true,
            vni: vrf.id.as_u32(),
            local_vtep_ip: Some(local_vtep_ip),
            master_ifindex: Some(vrf_ifindex),
            mac: Some(router_mac),
        }),
    })
}

/// Kernel observation for one configured IP-VRF, composed from the
/// fake's staged link inventory the way the Linux census composes
/// [`IpVrfKernelSnapshot`] from its link dump.
///
/// A missing device or non-VRF master cannot prove the VRF binding.
fn observed_ip_vrf_snapshot(state: &State, vrf: &IpVrf) -> IpVrfKernelSnapshot {
    let vrf_obs = state
        .kernel
        .vrfs
        .get(&vrf.vrf_device)
        .map(|link| VrfObservation {
            ifindex: link.ifindex,
            up: link.up,
            table_id: link.table_id.unwrap_or(0),
        });
    let l3vxlan = state
        .kernel
        .vxlans
        .get(&vrf.l3vxlan_device)
        .map(|link| L3VxlanObservation {
            ifindex: link.ifindex,
            up: link.up,
            vni: link.vni.unwrap_or(0),
            local_vtep_ip: link.local_ip,
            master_ifindex: link
                .master
                .as_deref()
                .and_then(|name| state.kernel.vrfs.get(name))
                .map(|master| master.ifindex),
            mac: link.mac,
        });
    IpVrfKernelSnapshot {
        vrf: vrf_obs,
        l3vxlan,
    }
}

/// Model the kernel destroying the netdev at `ifindex`: every route,
/// neighbor and FDB row attached to the link is flushed with it, and
/// any staged L3VXLAN resolution naming it is dropped.
///
/// Clearing a resolution binding alone must not call this: a device
/// that still exists keeps its rows.
fn destroy_netdev(state: &mut State, ifindex: u32) {
    state.l3_devices.remove(&ifindex);
    state
        .l3vxlan_ifindexes
        .retain(|_, staged| *staged != ifindex);
    state
        .l3_routes
        .retain(|_, row| row.l3vxlan_ifindex != ifindex);
    state.l3_neighbors.retain(|&(dev, _), _| dev != ifindex);
    state.l3_vxlan_fdb.retain(|&(dev, _), _| dev != ifindex);
}

fn adopted_route(table_id: u32, row: &InMemoryL3Route) -> AdoptedL3Route {
    AdoptedL3Route {
        metric: row.metric,
        tos: row.tos,
        table_id,
        l3vxlan_ifindex: row.l3vxlan_ifindex,
        next_hop: row.next_hop,
        next_hops: match &row.targets {
            InMemoryL3RouteTargets::Single { next_hop } => vec![*next_hop],
            InMemoryL3RouteTargets::Ecmp { next_hops } => next_hops.clone(),
        },
    }
}

fn collect_l3_neighbor(
    key: (u32, IpAddr),
    row: InMemoryL3Neighbor,
    vrf_id: IpVrfId,
    out: &mut L3AdoptionDump,
) {
    if !row.marked {
        out.foreign_neighbors.insert(key, Some(row.router_mac));
        out.unstamped_neighbors.insert(key, Some(row.router_mac));
        return;
    }
    out.neighbors.insert(
        key,
        AdoptedL3Neighbor {
            vrf_id,
            router_mac: Some(row.router_mac),
        },
    );
}

fn collect_l3_vxlan_fdb(
    key: (u32, MacAddress),
    row: &InMemoryL3VxlanFdb,
    vrf_id: IpVrfId,
    out: &mut L3AdoptionDump,
) {
    let target = match row.target {
        InMemoryL3VxlanFdbTarget::SingleDst { dst } => {
            AdoptedL3VxlanFdbTarget::SingleDst { dst: Some(dst) }
        }
        InMemoryL3VxlanFdbTarget::Nhg { nh_id } => AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id },
    };
    let foreign_group = matches!(target, AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id }
        if !crate::nh_id_alloc::NhIdAllocator::is_l3_nhg(nh_id));
    if !row.marked || foreign_group {
        out.foreign_fdb.insert(key);
        return;
    }
    out.l3vxlan_fdb
        .insert(key, AdoptedL3VxlanFdb { vrf_id, target });
}

fn collect_l3_routes(state: &State, ip_vrfs: &IpVrfTable, out: &mut L3AdoptionDump) {
    for (&(table_id, prefix), row) in &state.l3_routes {
        let observed = || adopted_route(table_id, row);
        if let Some(vrf) = ip_vrfs.get_by_table_id(table_id) {
            if row.marked {
                out.routes.insert((vrf.id, prefix), observed());
            } else {
                out.check_foreign_slot(table_id, prefix, row.metric, row.tos);
                out.foreign_routes.insert((vrf.id, prefix));
            }
        } else if out.verified_prior_tables.contains_key(&table_id) {
            let prior = if row.marked {
                PriorTableRoute::Exact(observed())
            } else {
                out.check_foreign_slot(table_id, prefix, row.metric, row.tos);
                PriorTableRoute::Foreign
            };
            out.prior_table_routes.insert((table_id, prefix), prior);
        }
    }
}

// Linux answers EINVAL to a group or an FDB row naming an absent nexthop ID.
fn require_nexthop(state: &State, id: u32) -> Result<(), DataplaneError> {
    if !state.nexthop_ops.contains_key(&id) {
        return Err(DataplaneError::InvalidArgument(format!(
            "nexthop {id:#x} does not exist"
        )));
    }
    Ok(())
}

/// Pop the next "universal" (`target: None`) injected failure from
/// the queue, if any. `NexthopOps` methods (called via
/// `apply_nhg_op`) do not carry a `DataplaneOp` to match against,
/// so they can only consume failures the test left targetless.
/// Returns the realized error; caller short-circuits.
fn take_universal_failure(state: &mut State) -> Option<DataplaneError> {
    let idx = state.failures.iter().position(|f| f.target.is_none())?;
    let f = state.failures.remove(idx).unwrap();
    Some(f.error.realize())
}

/// Whether a nexthop-group FDB row write reaches the kernel, and the
/// reply its caller sees. Those trait methods carry no op, so `is_target`
/// compares the key with the injected reply or rejection.
fn take_row_reply(
    state: &mut State,
    is_target: impl Fn(&DataplaneOp) -> bool,
) -> (bool, Result<(), DataplaneError>) {
    let targeted = |f: &InjectedFailure| f.target.as_ref().is_some_and(&is_target);
    let lost = state.failures.iter().position(targeted);
    let Some(failure) = lost.and_then(|idx| state.failures.remove(idx)) else {
        return (true, Ok(()));
    };
    let applied = matches!(failure.error, ErrorTemplate::LostReply { applied: true });
    (applied, Err(failure.error.realize()))
}

#[allow(unknown_lints, reason = "Clippy 1.97 predates this lint")]
#[expect(
    clippy::unused_async_trait_impl,
    reason = "async trait methods must defer state mutation until the returned future is polled"
)]
impl NexthopOps for InMemoryDataplane {
    async fn add_nexthop_member(
        &mut self,
        id: u32,
        gateway: std::net::IpAddr,
    ) -> Result<(), DataplaneError> {
        #[cfg(all(test, target_os = "linux"))]
        if let Some(peer) = self.member_peer.take() {
            return crate::NexthopSocket::test_peer(peer)
                .add_fdb_member(id, gateway)
                .await
                .map_err(crate::linux::map_nexthop_add_error);
        }
        let mut state = self.state.lock().expect("poisoned");
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        state.nexthop_ops.insert(
            id,
            KernelNexthop {
                id,
                kind: KernelNexthopKind::Member { gateway },
            },
        );
        #[cfg(all(test, target_os = "linux"))]
        if std::mem::take(&mut state.lose_next_nexthop_ack) {
            return Err(DataplaneError::Io(std::io::Error::from_raw_os_error(
                libc::ENOBUFS,
            )));
        }
        Ok(())
    }

    async fn add_nexthop_group(
        &mut self,
        id: u32,
        member_ids: &[u32],
    ) -> Result<(), DataplaneError> {
        let mut state = self.state.lock().expect("poisoned");
        state.add_nexthop_group_calls += 1;
        if state.add_nexthop_group_failures > 0 {
            state.add_nexthop_group_failures -= 1;
            return Err(DataplaneError::Io(std::io::Error::other(
                "injected add_nexthop_group failure",
            )));
        }
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        for member in member_ids {
            require_nexthop(&state, *member)?;
        }
        state.nexthop_ops.insert(
            id,
            KernelNexthop {
                id,
                kind: KernelNexthopKind::Group {
                    member_ids: member_ids.to_vec(),
                },
            },
        );
        #[cfg(all(test, target_os = "linux"))]
        if std::mem::take(&mut state.lose_next_nexthop_ack) {
            return Err(DataplaneError::Io(std::io::Error::from_raw_os_error(
                libc::ENOBUFS,
            )));
        }
        #[cfg(all(test, target_os = "linux"))]
        if std::mem::take(&mut self.lose_group_ack) {
            return Err(DataplaneError::UnconfirmedNexthop(
                "missing group ACK".into(),
            ));
        }
        Ok(())
    }

    async fn del_nexthop(&mut self, id: u32) -> Result<(), DataplaneError> {
        let mut state = self.state.lock().expect("poisoned");
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        if let Some(idx) = state
            .del_nexthop_failures
            .iter()
            .position(|(f, _)| *f == id)
        {
            let (_, template) = state.del_nexthop_failures.remove(idx);
            return Err(template.realize());
        }
        // Idempotent: dropping a non-existent entry is fine, matching
        // the slice-2 `NexthopSocket::del` ENOENT-as-ACK contract.
        state.nexthop_ops.remove(&id);
        Ok(())
    }

    async fn install_fdb_nhg_row(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        nh_id: u32,
    ) -> Result<(), DataplaneError> {
        let mut state = self.state.lock().expect("poisoned");
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        let (lands, reply) = take_row_reply(&mut state, |op| {
            matches!(op, DataplaneOp::InstallFdbNhg { vni: v, mac: m, vlan: l, .. }
                if (*v, *m, *l) == (vni, mac, vlan))
        });
        if !lands {
            return reply;
        }
        require_nexthop(&state, nh_id)?;
        // Mirror into `state.kernel` so a subsequent `dump_snapshot`
        // reflects the row — without this, the slice 3b drift check
        // in `compute_diff` Pass 1b would see no row, treat it as
        // drift, and re-emit `InstallFdbNhg` every reconcile pass.
        state.kernel.insert_fdb(
            vni,
            KernelFdbEntry {
                mac,
                vlan,
                dst: None,
                nh_id: Some(nh_id),
                protocol: None,
                flags: KernelFdbFlags {
                    extern_learn: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        reply
    }

    async fn remove_fdb_nhg_row(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        nh_id: Option<u32>,
    ) -> Result<crate::FdbApplyOutcome, DataplaneError> {
        if let Some(wait) = self.silent_removal(vni) {
            return Err(wait.await);
        }
        let mut state = self.state.lock().expect("poisoned");
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        let (lands, reply) = take_row_reply(&mut state, |op| {
            matches!(op, DataplaneOp::RemoveFdbNhg { vni: v, mac: m, vlan: l, .. }
                if (*v, *m, *l) == (vni, mac, vlan))
        });
        if !lands {
            return reply.map(|()| crate::FdbApplyOutcome::Applied);
        }
        if state.remote_fdb_lookup_missing_vnis.contains(&vni) {
            return Err(DataplaneError::LinkNotFound {
                name: format!("VXLAN target for VNI {vni}"),
            });
        }
        if state
            .kernel
            .find_fdb_in_vlan(vni, mac, vlan)
            .is_some_and(|row| row.differs_from_nexthop(nh_id))
        {
            return reply.map(|()| crate::FdbApplyOutcome::Preserved);
        }
        // Idempotent — slice 3b coordinator may issue this on
        // already-removed rows during stale cleanup.
        state.kernel.remove_fdb_in_vlan(vni, mac, vlan);
        reply.map(|()| crate::FdbApplyOutcome::Applied)
    }

    async fn install_l3_fdb_nhg_row(
        &mut self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
        nh_id: u32,
    ) -> Result<(), DataplaneError> {
        let mut state = self.state.lock().expect("poisoned");
        state.install_l3_fdb_nhg_row_calls += 1;
        if state.l3_fdb_nhg_row_rejections > 0 {
            state.l3_fdb_nhg_row_rejections -= 1;
            return Err(DataplaneError::InvalidArgument(
                "injected L3 FDB nexthop-group row rejection".to_owned(),
            ));
        }
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        require_nexthop(&state, nh_id)?;
        // Mirror Linux vxlan_fdb_add: NLM_F_REPLACE with NDA_NH_ID over an
        // existing scalar destination row is rejected until the scalar row is
        // deleted first.
        if matches!(
            state.l3_vxlan_fdb.get(&(l3vxlan_ifindex, router_mac)),
            Some(InMemoryL3VxlanFdb {
                target: InMemoryL3VxlanFdbTarget::SingleDst { .. },
                ..
            })
        ) {
            return Err(DataplaneError::InvalidArgument(
                "vxlan FDB replace cannot convert a dst entry into a nexthop-group entry"
                    .to_owned(),
            ));
        }
        let (lands, reply) = take_row_reply(&mut state, |op| {
            matches!(op, DataplaneOp::InstallL3FdbNhg { l3vxlan_ifindex: i, router_mac: m, .. }
                if (*i, *m) == (l3vxlan_ifindex, router_mac))
        });
        if !lands {
            return reply;
        }
        state.l3_vxlan_fdb.insert(
            (l3vxlan_ifindex, router_mac),
            InMemoryL3VxlanFdb {
                target: InMemoryL3VxlanFdbTarget::Nhg { nh_id },
                marked: true,
            },
        );
        reply
    }

    async fn remove_l3_fdb_nhg_row(
        &mut self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
    ) -> Result<(), DataplaneError> {
        let mut state = self.state.lock().expect("poisoned");
        if state.remove_l3_fdb_nhg_row_failures > 0 {
            state.remove_l3_fdb_nhg_row_failures -= 1;
            return Err(DataplaneError::Io(std::io::Error::other(
                "injected remove_l3_fdb_nhg_row failure",
            )));
        }
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        let (lands, reply) = take_row_reply(&mut state, |op| {
            matches!(op, DataplaneOp::RemoveL3FdbNhg { l3vxlan_ifindex: i, router_mac: m, .. }
                if (*i, *m) == (l3vxlan_ifindex, router_mac))
        });
        if lands {
            state.l3_vxlan_fdb.remove(&(l3vxlan_ifindex, router_mac));
        }
        reply
    }

    async fn dump_owned_nexthops(&mut self) -> Result<Vec<KernelNexthop>, DataplaneError> {
        let delay = {
            let mut state = self.state.lock().expect("poisoned");
            state.owned_nexthops_dump_calls += 1;
            state.owned_nexthops_dump_delay
        };
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let mut state = self.state.lock().expect("poisoned");
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        // Mirror the LinuxDataplane filter: return only rustbgpd-tagged
        // entries. Tests can stage foreign-tagged entries to verify
        // adoption filtering.
        Ok(state
            .nexthop_ops
            .values()
            .filter(|n| NhIdAllocator::is_ours(n.id))
            .cloned()
            .collect())
    }

    async fn dump_owned_l3_nexthops(&mut self) -> Result<Vec<KernelNexthop>, DataplaneError> {
        #[cfg(test)]
        if std::mem::take(&mut self.reject_l3_inventory) {
            return Err(DataplaneError::InvalidArgument(
                "L3 inventory rejected".into(),
            ));
        }
        let mut state = self.state.lock().expect("poisoned");
        if std::mem::take(&mut state.l3_nexthop_dump_failure) {
            return Err(DataplaneError::Io(std::io::Error::other(
                "injected L3 nexthop dump failure",
            )));
        }
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        Ok(state
            .nexthop_ops
            .values()
            .filter(|n| NhIdAllocator::is_l3_ours(n.id))
            .cloned()
            .collect())
    }

    async fn fdb_nexthop_references(&mut self) -> Result<FdbNexthopReferences, DataplaneError> {
        let delay = self
            .state
            .lock()
            .expect("poisoned")
            .fdb_nexthop_references_delay;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        let mut state = self.state.lock().expect("poisoned");
        state.fdb_nexthop_references_calls += 1;
        if let Some(e) = state.fdb_nexthop_references_failures.pop_front() {
            return Err(e);
        }
        if let Some(e) = take_universal_failure(&mut state) {
            return Err(e);
        }
        // Mirror the raw kernel dump: every AF_BRIDGE row that names
        // an NHID, whatever tag range or owner it belongs to
        // (including L3VXLAN self rows), plus every group currently
        // in the kernel.
        let fdb_ids: BTreeSet<u32> = state
            .kernel
            .iter_fdb()
            .filter_map(|(_, entry)| entry.nh_id)
            .chain(
                state
                    .kernel
                    .local_fdb
                    .values()
                    .filter_map(|(_, entry)| entry.nh_id),
            )
            .chain(
                state
                    .l3_vxlan_fdb
                    .values()
                    .filter_map(|row| match &row.target {
                        InMemoryL3VxlanFdbTarget::Nhg { nh_id } => Some(*nh_id),
                        InMemoryL3VxlanFdbTarget::SingleDst { .. } => None,
                    }),
            )
            .collect();
        let groups: BTreeMap<u32, Vec<u32>> = state
            .nexthop_ops
            .values()
            .filter_map(|nh| match &nh.kind {
                KernelNexthopKind::Group { member_ids } => Some((nh.id, member_ids.clone())),
                KernelNexthopKind::Member { .. } | KernelNexthopKind::ShapeConflict => None,
            })
            .collect();
        Ok(FdbNexthopReferences { fdb_ids, groups })
    }
}

/// Test-side handle for inspecting / mutating fake state.
#[derive(Debug, Clone)]
pub struct InMemoryHandle {
    state: Arc<Mutex<State>>,
    events_tx: mpsc::Sender<KernelEvent>,
    local_mac_tx: mpsc::Sender<LocalMacEvent>,
}

// Every method panics only on Mutex lock-poisoning, which is
// unrecoverable in this test fake. Documenting `# Panics` on each
// would be noise; suppress at the impl level.
#[allow(
    clippy::missing_panics_doc,
    reason = "the test-only in-memory handle mirrors the trait's panicking index contract"
)]
impl InMemoryHandle {
    /// Pre-load a foreign FDB entry the actor must preserve.
    pub fn pre_load_fdb(&self, vni: EvpnInstanceId, entry: KernelFdbEntry) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .insert_fdb(vni, entry);
    }

    /// Simulate an external FDB entry disappearing outside the actor.
    pub fn force_remove_fdb(&self, vni: EvpnInstanceId, vlan: Option<u16>, mac: MacAddress) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .remove_fdb_in_vlan(vni, mac, vlan);
    }

    /// Pre-load a local bridge master row, including external ownership markers.
    pub fn pre_load_local_fdb(&self, vni: EvpnInstanceId, ifindex: u32, entry: KernelFdbEntry) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .local_fdb
            .insert((vni, entry.vlan, entry.mac), (ifindex, entry));
    }

    /// Simulate a local bridge row disappearing outside the actor.
    pub fn force_remove_local_fdb(&self, vni: EvpnInstanceId, vlan: Option<u16>, mac: MacAddress) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .local_fdb
            .remove(&(vni, vlan, mac));
    }

    /// Pre-load one zero-MAC flood row; `owned` is its `extern_learn`
    /// marker (the entry stays owned only while every row carries it).
    pub fn pre_load_flood_row(&self, vni: EvpnInstanceId, dst: IpAddr, owned: bool) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .insert_flood_row(vni, dst, owned);
    }

    /// Destinations of the kernel zero-MAC flood entry for `vni`.
    #[must_use]
    pub fn kernel_flood_dsts(&self, vni: EvpnInstanceId) -> BTreeSet<IpAddr> {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .flood(vni)
            .map(|entry| entry.dsts.clone())
            .unwrap_or_default()
    }

    /// Replace the fake link inventory wholesale.
    pub fn set_links(&self, links: BTreeMap<String, KernelLinkInfo>) {
        let kernel = &mut self.state.lock().expect("poisoned").kernel;
        // As in a kernel read, a bridge that is not shown has no VLAN rows.
        kernel.bum_vlans.retain(|name, _| links.contains_key(name));
        kernel.set_links(links);
    }

    /// Supply slaves of kinds not modelled as VXLAN links.
    pub fn set_master_slaves(&self, master: &str, slaves: &[&str]) {
        let mut state = self.state.lock().expect("poisoned");
        let by_master = std::sync::Arc::make_mut(&mut state.kernel.master_slaves);
        if slaves.is_empty() {
            by_master.remove(master);
        } else {
            by_master.insert(
                master.to_owned(),
                slaves.iter().map(|s| (*s).to_owned()).collect(),
            );
        }
    }

    /// Replace the fake raw link-name inventory wholesale.
    pub fn set_link_names(&self, names: BTreeSet<String>) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .set_link_names(names);
    }

    /// Replace the fake VXLAN inventory wholesale.
    pub fn set_vxlans(&self, vxlans: BTreeMap<String, KernelVxlanLinkInfo>) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .set_vxlans(vxlans);
    }

    /// Replace the fake VRF inventory wholesale.
    pub fn set_vrfs(&self, vrfs: BTreeMap<String, KernelVrfLinkInfo>) {
        self.state.lock().expect("poisoned").kernel.set_vrfs(vrfs);
    }

    /// Set the probe outcome for one instance.
    pub fn set_probe(&self, vni: EvpnInstanceId, probe: InstanceProbe) {
        self.state
            .lock()
            .expect("poisoned")
            .probes
            .insert(vni, probe);
    }

    #[cfg(test)]
    pub(crate) fn set_vlan_bum_fixture(
        &self,
        bridge: &str,
        vlans: crate::snapshot::BumVlans,
        mac: MacAddress,
    ) {
        let mut state = self.state.lock().expect("poisoned");
        for &vni in vlans.targets.keys() {
            state
                .probes
                .set_bridge_mac(EvpnInstanceId::new(vni).unwrap(), mac);
        }
        state.kernel.bum_vlans.insert(bridge.to_owned(), vlans);
    }

    /// Set whether the instance probe resolves a bridge-attached VXLAN target.
    pub fn set_probe_target_resolved(&self, vni: EvpnInstanceId, resolved: bool) {
        self.state
            .lock()
            .expect("poisoned")
            .probe_target_resolved
            .insert(vni, resolved);
    }

    /// Pause one snapshot after it captures the kernel view. The caller waits
    /// for entry, then releases it after publishing the concurrent change.
    #[must_use]
    pub fn gate_next_snapshot(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, started) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        self.state.lock().expect("poisoned").snapshot_gate = Some((entered, resume));
        (started, release)
    }

    /// Pause one L3 adoption census after it captures the kernel view.
    #[must_use]
    pub fn gate_next_l3_dump(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered, started) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        self.state.lock().expect("poisoned").l3_dump_gate = Some((entered, resume));
        (started, release)
    }

    /// Fail the L3 adoption read after the L2 nexthop dump succeeded.
    pub fn inject_l3_nexthop_dump_failure(&self) {
        self.state.lock().expect("poisoned").l3_nexthop_dump_failure = true;
    }

    /// Set what every later route read returns.
    pub fn set_ip_vrf_routes(&self, routes: IpVrfRouteDump) {
        self.state.lock().expect("poisoned").ip_vrf_routes = routes;
    }

    /// Set the answer to every later route lookup and how long it takes.
    pub fn set_route_lookup_answer(&self, presence: RoutePresence, delay: Duration) {
        self.state.lock().expect("poisoned").route_lookup_answer = (presence, delay);
    }

    /// Let every later lookup find `prefix`.
    pub fn set_found_route(&self, prefix: EvpnIpPrefixValue) {
        self.state
            .lock()
            .expect("poisoned")
            .found_routes
            .insert(prefix);
    }

    /// Prefixes looked up so far, in order.
    #[must_use]
    pub fn route_lookups(&self) -> Vec<EvpnIpPrefixValue> {
        self.state.lock().expect("poisoned").route_lookups.clone()
    }

    /// Route reads so far, failed ones included.
    #[must_use]
    pub fn route_observation_reads(&self) -> usize {
        self.state.lock().expect("poisoned").route_observation_reads
    }

    /// Fail one route observation without changing the VRF readiness probe.
    pub fn inject_route_observation_failure(&self) {
        self.state
            .lock()
            .expect("poisoned")
            .route_observation_failures += 1;
    }

    /// Fail the next complete snapshot dump, before a plan is available.
    pub fn inject_snapshot_dump_failure(&self) {
        self.state.lock().expect("poisoned").snapshot_dump_failures += 1;
    }

    /// Fail the next topology probe with a typed
    /// [`crate::ProbeError::LinkInventory`], modeling an unreadable
    /// kernel link inventory.
    pub fn inject_probe_dump_failure(&self) {
        self.state.lock().expect("poisoned").probe_dump_failures += 1;
    }

    /// Inject a failure for the next matching apply call. `target =
    /// None` matches any op.
    pub fn inject_failure_io(&self, target: Option<DataplaneOp>) {
        self.state
            .lock()
            .expect("poisoned")
            .failures
            .push_back(InjectedFailure {
                target,
                error: ErrorTemplate::Io,
            });
    }

    /// Inject an `Other` failure with a fixed message.
    pub fn inject_failure_other(&self, target: Option<DataplaneOp>, msg: &str) {
        self.state
            .lock()
            .expect("poisoned")
            .failures
            .push_back(InjectedFailure {
                target,
                error: ErrorTemplate::Other(msg.to_owned()),
            });
    }

    /// Inject an `Unanswered` pre-write check timeout/closed-stream failure.
    pub fn inject_failure_unanswered(&self, target: Option<DataplaneOp>, msg: &str) {
        self.state
            .lock()
            .expect("poisoned")
            .failures
            .push_back(InjectedFailure {
                target,
                error: ErrorTemplate::Unanswered(msg.to_owned()),
            });
    }

    /// Lose the reply to the next matching mutation, with or without changing the kernel.
    pub fn inject_lost_reply(&self, op: DataplaneOp, applied: bool) {
        self.state
            .lock()
            .expect("poisoned")
            .failures
            .push_back(InjectedFailure {
                target: Some(op),
                error: ErrorTemplate::LostReply { applied },
            });
    }

    /// Lose the reply to the next guarded SELF-leg write, with or
    /// without changing the kernel. Consumed only by a write that
    /// actually changes the leg (`Done` leaves it queued).
    pub fn inject_self_lost_reply(&self, applied: bool) {
        self.state
            .lock()
            .expect("poisoned")
            .self_lost_replies
            .push_back(applied);
    }

    /// Make every tracked SELF check for `mac` return `DataplaneError::Unanswered`.
    pub fn set_self_unanswered_mac(&self, mac: Option<MacAddress>) {
        self.state.lock().expect("poisoned").self_unanswered_mac = mac;
    }

    /// Let each removal of a leftover FDB row and each single-row lookup on
    /// this VNI wait 30 s and fail without an answer: to the write if the flag
    /// is set, to the check before it otherwise. Nothing reaches the kernel.
    pub fn set_silent_removals(&self, silent: Option<(EvpnInstanceId, bool)>) {
        self.state.lock().expect("poisoned").silent_removals = silent;
    }

    /// When each of those waits began.
    #[must_use]
    pub fn silent_waits(&self) -> Vec<tokio::time::Instant> {
        self.state.lock().expect("poisoned").silent_waits.clone()
    }

    /// Inject a `KernelTooOld` failure (permanent, unretryable).
    pub fn inject_failure_kernel_too_old(&self, target: Option<DataplaneOp>) {
        self.state
            .lock()
            .expect("poisoned")
            .failures
            .push_back(InjectedFailure {
                target,
                error: ErrorTemplate::KernelTooOld,
            });
    }

    /// Let the next matching apply call find no device.
    pub fn inject_failure_link_not_found(&self, target: DataplaneOp) {
        self.state
            .lock()
            .expect("poisoned")
            .failures
            .push_back(InjectedFailure {
                target: Some(target),
                error: ErrorTemplate::LinkNotFound,
            });
    }

    /// Inject a `PermissionDenied` failure (permanent, unretryable).
    pub fn inject_failure_permission_denied(&self, target: Option<DataplaneOp>) {
        self.state
            .lock()
            .expect("poisoned")
            .failures
            .push_back(InjectedFailure {
                target,
                error: ErrorTemplate::PermissionDenied,
            });
    }

    /// Forget the injected failures that no write has met yet.
    pub fn clear_injected_failures(&self) {
        self.state.lock().expect("poisoned").failures.clear();
    }

    /// Push a kernel event to wake the actor's select! loop.
    pub async fn push_event(&self, event: KernelEvent) {
        // Sending to a closed channel just means the actor already
        // tore down; tests treat that as harmless.
        let _ = self.events_tx.send(event).await;
    }

    fn local_mac_event(&self, observation: LocalMacObservation) -> LocalMacEvent {
        let state = self.state.lock().expect("poisoned");
        let binding = state.host_bindings.get(&observation.vni()).cloned();
        LocalMacEvent {
            binding,
            observation,
        }
    }

    /// Inject an upward `LocalMacEvent` for the daemon-side
    /// originator to consume.
    ///
    /// Tests typically:
    /// 1. Call `Dataplane::take_local_mac_rx` to hand the receiver to
    ///    the originator under test;
    /// 2. Call this method to push synthetic Learn / Aged events.
    pub async fn inject_local_mac_observation(&self, obs: LocalMacObservation) {
        let _ = self.local_mac_tx.send(self.local_mac_event(obs)).await;
    }

    /// Synchronous, non-async variant — `try_send` returns
    /// `Err(TrySendError::Full)` if the buffer is full. Used by the
    /// overflow-handling tests.
    ///
    /// # Errors
    /// Forwards the underlying [`mpsc::error::TrySendError`].
    pub fn try_inject_local_mac_observation(
        &self,
        obs: LocalMacObservation,
    ) -> Result<(), mpsc::error::TrySendError<LocalMacObservation>> {
        self.local_mac_tx
            .try_send(self.local_mac_event(obs))
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(event) => {
                    mpsc::error::TrySendError::Full(event.observation)
                }
                mpsc::error::TrySendError::Closed(event) => {
                    mpsc::error::TrySendError::Closed(event.observation)
                }
            })
    }

    /// Total apply attempts recorded so far.
    #[must_use]
    pub fn apply_count(&self) -> usize {
        self.state.lock().expect("poisoned").apply_count
    }

    /// Snapshot the kernel state for assertion.
    #[must_use]
    pub fn kernel_snapshot(&self) -> KernelSnapshot {
        self.state.lock().expect("poisoned").kernel.clone()
    }

    /// `true` if the kernel snapshot contains an FDB entry for
    /// `(vni, mac)`.
    #[must_use]
    pub fn kernel_has_fdb(&self, vni: EvpnInstanceId, mac: MacAddress) -> bool {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .find_fdb(vni, mac)
            .is_some()
    }

    /// Snapshot the recorded `SetBumPortFlags` state by ifindex.
    /// Tests use this to assert the reconciler issued the expected
    /// per-port flag triplet.
    #[must_use]
    pub fn bum_port_flags(
        &self,
    ) -> std::collections::BTreeMap<u32, crate::bum_filter::BumPortFlags> {
        self.state.lock().expect("poisoned").bum_port_flags.clone()
    }

    /// Snapshot the recorded `SetAcPortState` calls by ifindex
    /// (`true` = blocked). Tests use this to assert the reconciler
    /// gated the expected AC ports.
    #[must_use]
    pub fn ac_port_states(&self) -> std::collections::BTreeMap<u32, bool> {
        self.state.lock().expect("poisoned").ac_port_states.clone()
    }

    /// Stage (or overwrite) one named bridge port in the fake
    /// kernel's link inventory — the AC-gate resolver's resolution
    /// surface. `state` is the raw `BR_STATE_*` scalar. Overwriting
    /// an existing entry simulates kernel-driven drift (e.g. the
    /// carrier check re-enabling a disabled port).
    pub fn set_bridge_port(&self, name: &str, ifindex: u32, state: Option<u8>) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .insert_bridge_port(name, ifindex, state);
    }

    /// Stage (or overwrite) one named bridge port in the fake kernel's link
    /// inventory with explicit observed BUM flood flags.
    pub fn set_bridge_port_with_flags(
        &self,
        name: &str,
        ifindex: u32,
        state: Option<u8>,
        flood_flags: crate::bum_filter::ObservedBumPortFlags,
    ) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .insert_bridge_port_with_flags(name, ifindex, state, flood_flags);
    }

    /// Move a staged bridge port to the bridge with this ifindex.
    pub fn set_bridge_port_bridge(&self, name: &str, bridge: u32) {
        let mut state = self.state.lock().expect("poisoned");
        if let Some(port) = state.kernel.bridge_ports.get_mut(name) {
            port.bridge = bridge;
        }
    }

    /// Remove one named bridge port from the fake kernel's link
    /// inventory, as when the link is deleted.
    pub fn remove_bridge_port(&self, name: &str) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .bridge_ports
            .remove(name);
    }

    /// Mark subsequent snapshots as coming from an interrupted/partial kernel
    /// link dump (`NLM_F_DUMP_INTR`).
    pub fn set_link_dump_incomplete(&self, incomplete: bool) {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .link_dump_incomplete = incomplete;
    }

    /// Pre-load a kernel-side nexthop op so the actor's startup
    /// adoption pass (`dump_owned_nexthops`) sees it — used for
    /// "daemon restarts with prior NHIDs left over" tests.
    pub fn pre_load_nexthop_op(&self, nh: KernelNexthop) {
        self.state
            .lock()
            .expect("poisoned")
            .nexthop_ops
            .insert(nh.id, nh);
    }

    /// Out-of-band kernel-side delete of a nexthop op — drops the
    /// fake's tracking without going through the dataplane API. Used
    /// by ADR-0059 slice 3.5 PR 2 drift-recovery tests to simulate
    /// an operator or competing daemon issuing `ip nexthop del`
    /// behind rustbgpd's back. Returns the removed [`KernelNexthop`]
    /// for assertions.
    #[must_use]
    pub fn force_remove_nexthop_op(&self, id: u32) -> Option<KernelNexthop> {
        self.state.lock().expect("poisoned").nexthop_ops.remove(&id)
    }

    /// Fail the next `del_nexthop(id)` with a transient I/O error.
    /// Queue the same ID again to fail successive calls. Unlike the
    /// targetless FIFO injections, this cannot be consumed by an
    /// unrelated operation earlier in the same pass.
    pub fn inject_del_nexthop_failure_io(&self, id: u32) {
        self.state
            .lock()
            .expect("poisoned")
            .del_nexthop_failures
            .push((id, ErrorTemplate::Io));
    }

    /// Fail the next `del_nexthop(id)` with a permanent error
    /// (`FailureClass::Permanent`).
    pub fn inject_del_nexthop_failure_permanent(&self, id: u32) {
        self.state
            .lock()
            .expect("poisoned")
            .del_nexthop_failures
            .push((id, ErrorTemplate::KernelTooOld));
    }

    /// Fail the next `fdb_nexthop_references` census with `error`.
    pub fn inject_fdb_nexthop_references_failure(&self, error: DataplaneError) {
        self.state
            .lock()
            .expect("poisoned")
            .fdb_nexthop_references_failures
            .push_back(error);
    }

    /// Make every `dump_owned_nexthops` call wait `delay` before it
    /// returns. Under `tokio::time::pause()`, lets tests simulate a drift
    /// check that takes wall time (including slower than `periodic_dump`).
    pub fn delay_owned_nexthops_dump(&self, delay: Option<std::time::Duration>) {
        self.state
            .lock()
            .expect("poisoned")
            .owned_nexthops_dump_delay = delay;
    }

    /// Number of `dump_owned_nexthops` calls served since construction.
    #[must_use]
    pub fn owned_nexthops_dump_calls(&self) -> u64 {
        self.state
            .lock()
            .expect("poisoned")
            .owned_nexthops_dump_calls
    }

    /// Make every `fdb_nexthop_references` census wait `delay` before it
    /// answers, as a kernel dump that runs into its time limit does.
    pub fn delay_fdb_nexthop_references(&self, delay: std::time::Duration) {
        self.state
            .lock()
            .expect("poisoned")
            .fdb_nexthop_references_delay = Some(delay);
    }

    /// Count of `fdb_nexthop_references` census calls issued so far.
    #[must_use]
    pub fn fdb_nexthop_references_calls(&self) -> u64 {
        self.state
            .lock()
            .expect("poisoned")
            .fdb_nexthop_references_calls
    }

    /// Out-of-band kernel-side group-member-set mutation. Replaces
    /// the kernel's tracked member list for the group at `id`
    /// without going through the dataplane API. Returns the prior
    /// member list when `id` is a group; `None` when `id` is absent
    /// or a per-VTEP member. Used by drift-recovery tests to
    /// simulate "operator changed the group out of band".
    #[must_use]
    pub fn force_set_group_members(&self, id: u32, members: Vec<u32>) -> Option<Vec<u32>> {
        let mut state = self.state.lock().expect("poisoned");
        let nh = state.nexthop_ops.get_mut(&id)?;
        match &mut nh.kind {
            crate::dataplane::KernelNexthopKind::Group { member_ids } => {
                let prev = member_ids.clone();
                *member_ids = members;
                Some(prev)
            }
            crate::dataplane::KernelNexthopKind::Member { .. }
            | crate::dataplane::KernelNexthopKind::ShapeConflict => None,
        }
    }

    /// Snapshot the current nexthop-op map for assertion — every ID
    /// the actor has installed (or test pre-loaded) and not yet
    /// deleted.
    #[must_use]
    pub fn nexthop_ops(&self) -> BTreeMap<u32, KernelNexthop> {
        self.state.lock().expect("poisoned").nexthop_ops.clone()
    }

    /// Read the `nh_id` field of an FDB row at `(vni, mac)`, if the
    /// row exists. Tests use this to verify an `InstallFdbNhg`
    /// landed and points at the right group.
    #[must_use]
    pub fn kernel_fdb_nh_id(&self, vni: EvpnInstanceId, mac: MacAddress) -> Option<u32> {
        self.state
            .lock()
            .expect("poisoned")
            .kernel
            .find_fdb(vni, mac)
            .and_then(|e| e.nh_id)
    }

    /// Stage the readiness verdict `probe_ip_vrfs` returns for one
    /// IP-VRF (the fake has no kernel topology to derive it from).
    pub fn set_ip_vrf_status(&self, vrf_id: IpVrfId, status: IpVrfStatus) {
        self.state
            .lock()
            .expect("poisoned")
            .ip_vrf_statuses
            .insert(vrf_id, status);
    }

    /// Model a failed IP-VRF link inventory: `probe_ip_vrfs` returns
    /// an error instead of the staged verdicts.
    pub fn set_ip_vrf_probe_unknown(&self, unknown: bool) {
        self.state.lock().expect("poisoned").ip_vrf_probe_unknown = unknown;
    }

    /// Record that an IP-VRF's L3VXLAN device "exists" at `ifindex`,
    /// making the device part of the census's complete link inventory
    /// and its neighbor / FDB rows visible to
    /// `dump_l3_adoption_candidates`. Separate from
    /// [`Self::set_ip_vrf_status`] on purpose: a resolvable device
    /// with a `NotReady` VRF is a legitimate kernel shape the ADR-0079
    /// tests need to stage.
    pub fn set_l3vxlan_ifindex(&self, vrf_id: IpVrfId, ifindex: u32) {
        let mut state = self.state.lock().expect("poisoned");
        state.l3_devices.insert(ifindex);
        state.l3vxlan_ifindexes.insert(vrf_id, ifindex);
    }

    /// Drop the VRF's L3VXLAN resolution binding without claiming the
    /// device is gone: an ifindex still represented by any kernel link
    /// in the fake's inventory stays live. Use
    /// [`Self::destroy_l3vxlan_link`] when the device really was
    /// destroyed.
    pub fn clear_l3vxlan_ifindex(&self, vrf_id: IpVrfId) {
        self.state
            .lock()
            .expect("poisoned")
            .l3vxlan_ifindexes
            .remove(&vrf_id);
    }

    /// Model the kernel destroying the netdev at `ifindex`: it leaves
    /// the link inventory and the kernel flushes every route, neighbor
    /// and FDB row attached to it. The census then proves the device
    /// absent instead of leaving receipts inconclusive.
    pub fn destroy_l3vxlan_link(&self, ifindex: u32) {
        destroy_netdev(&mut self.state.lock().expect("poisoned"), ifindex);
    }

    /// Pre-load a kernel route row — `marked: true` for the ADR-0079
    /// crash-leftover shape (`proto bgp` + onlink), `false` for a
    /// foreign row the sweep must never touch.
    pub fn pre_load_l3_route(
        &self,
        table_id: u32,
        prefix: EvpnIpPrefixValue,
        l3vxlan_ifindex: u32,
        next_hop: IpAddr,
        marked: bool,
    ) {
        self.pre_load_l3_route_with_metric(
            table_id,
            prefix,
            l3vxlan_ifindex,
            next_hop,
            marked,
            own_route_metric(prefix),
            0,
        );
    }

    /// Pre-load a route with an explicit kernel metric and TOS.
    #[expect(
        clippy::too_many_arguments,
        reason = "test staging names every kernel row field explicitly"
    )]
    pub fn pre_load_l3_route_with_metric(
        &self,
        table_id: u32,
        prefix: EvpnIpPrefixValue,
        l3vxlan_ifindex: u32,
        next_hop: IpAddr,
        marked: bool,
        metric: u32,
        tos: u8,
    ) {
        self.state.lock().expect("poisoned").l3_routes.insert(
            (table_id, prefix),
            InMemoryL3Route {
                metric,
                tos,
                l3vxlan_ifindex,
                next_hop,
                targets: InMemoryL3RouteTargets::Single { next_hop },
                marked,
            },
        );
    }

    /// Pre-load an ECMP kernel route row — the all-active
    /// counterpart to [`Self::pre_load_l3_route`].
    pub fn pre_load_l3_route_ecmp(
        &self,
        table_id: u32,
        prefix: EvpnIpPrefixValue,
        l3vxlan_ifindex: u32,
        next_hops: Vec<IpAddr>,
        marked: bool,
    ) {
        assert!(
            !next_hops.is_empty(),
            "test ECMP preload requires at least one next-hop"
        );
        self.state.lock().expect("poisoned").l3_routes.insert(
            (table_id, prefix),
            InMemoryL3Route {
                metric: own_route_metric(prefix),
                tos: 0,
                l3vxlan_ifindex,
                next_hop: next_hops[0],
                targets: InMemoryL3RouteTargets::Ecmp { next_hops },
                marked,
            },
        );
    }

    /// Pre-load an L3 neighbor row — `marked` distinguishes our
    /// `NUD_PERMANENT` + `extern_learn` shape from a foreign entry.
    pub fn pre_load_l3_neighbor(
        &self,
        l3vxlan_ifindex: u32,
        next_hop: IpAddr,
        router_mac: MacAddress,
        marked: bool,
    ) {
        self.state.lock().expect("poisoned").l3_neighbors.insert(
            (l3vxlan_ifindex, next_hop),
            InMemoryL3Neighbor { router_mac, marked },
        );
    }

    /// Pre-load an L3VXLAN FDB row — `marked` distinguishes our
    /// permanent `extern_learn` shape from a foreign entry.
    pub fn pre_load_l3_vxlan_fdb(
        &self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
        dst: impl Into<L3FdbDst>,
        marked: bool,
    ) {
        self.state.lock().expect("poisoned").l3_vxlan_fdb.insert(
            (l3vxlan_ifindex, router_mac),
            InMemoryL3VxlanFdb {
                target: InMemoryL3VxlanFdbTarget::SingleDst { dst: dst.into() },
                marked,
            },
        );
    }

    /// Pre-load an L3VXLAN FDB row pointing at an FDB nexthop group.
    pub fn pre_load_l3_vxlan_fdb_nhg(
        &self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
        nh_id: u32,
        marked: bool,
    ) {
        self.state.lock().expect("poisoned").l3_vxlan_fdb.insert(
            (l3vxlan_ifindex, router_mac),
            InMemoryL3VxlanFdb {
                target: InMemoryL3VxlanFdbTarget::Nhg { nh_id },
                marked,
            },
        );
    }

    /// `true` if the kernel has a route row at `(table_id, prefix)`.
    #[must_use]
    pub fn kernel_has_l3_route(&self, table_id: u32, prefix: EvpnIpPrefixValue) -> bool {
        self.state
            .lock()
            .expect("poisoned")
            .l3_routes
            .contains_key(&(table_id, prefix))
    }

    /// `true` if the kernel has an L3 neighbor row at
    /// `(l3vxlan_ifindex, next_hop)`.
    #[must_use]
    pub fn kernel_has_l3_neighbor(&self, l3vxlan_ifindex: u32, next_hop: IpAddr) -> bool {
        self.state
            .lock()
            .expect("poisoned")
            .l3_neighbors
            .contains_key(&(l3vxlan_ifindex, next_hop))
    }

    /// Delete an L3VXLAN FDB row directly from the simulated kernel
    /// behind the actor's back (simulating an out-of-band `bridge fdb del`).
    #[must_use]
    pub fn force_remove_l3_vxlan_fdb(
        &self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
    ) -> Option<InMemoryL3VxlanFdb> {
        self.state
            .lock()
            .expect("poisoned")
            .l3_vxlan_fdb
            .remove(&(l3vxlan_ifindex, router_mac))
    }

    /// `true` if the kernel has an L3VXLAN FDB row at
    /// `(l3vxlan_ifindex, router_mac)`.
    #[must_use]
    pub fn kernel_has_l3_vxlan_fdb(&self, l3vxlan_ifindex: u32, router_mac: MacAddress) -> bool {
        self.state
            .lock()
            .expect("poisoned")
            .l3_vxlan_fdb
            .contains_key(&(l3vxlan_ifindex, router_mac))
    }

    /// Read the `nh_id` field of an L3VXLAN FDB row at
    /// `(l3vxlan_ifindex, router_mac)`, if the row exists and is an
    /// FDB-NHG row.
    #[must_use]
    pub fn kernel_l3_vxlan_fdb_nh_id(
        &self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
    ) -> Option<u32> {
        self.state
            .lock()
            .expect("poisoned")
            .l3_vxlan_fdb
            .get(&(l3vxlan_ifindex, router_mac))
            .and_then(|row| match row.target {
                InMemoryL3VxlanFdbTarget::Nhg { nh_id } => Some(nh_id),
                InMemoryL3VxlanFdbTarget::SingleDst { .. } => None,
            })
    }

    /// Snapshot the kernel L3 route map. Double-crash tests copy
    /// these rows into a second fake to simulate kernel state
    /// surviving the process.
    #[must_use]
    pub fn l3_routes(&self) -> BTreeMap<(u32, EvpnIpPrefixValue), InMemoryL3Route> {
        self.state.lock().expect("poisoned").l3_routes.clone()
    }

    /// Snapshot the kernel L3 neighbor map.
    #[must_use]
    pub fn l3_neighbors(&self) -> BTreeMap<(u32, IpAddr), InMemoryL3Neighbor> {
        self.state.lock().expect("poisoned").l3_neighbors.clone()
    }

    /// Snapshot the kernel L3VXLAN FDB map.
    #[must_use]
    pub fn l3_vxlan_fdb(&self) -> BTreeMap<(u32, MacAddress), InMemoryL3VxlanFdb> {
        self.state.lock().expect("poisoned").l3_vxlan_fdb.clone()
    }

    /// Number of nonempty L3 census requests, including failed attempts.
    #[must_use]
    pub fn l3_adoption_dump_calls(&self) -> u64 {
        self.state.lock().expect("poisoned").l3_adoption_dump_calls
    }

    /// Number of `add_nexthop_group` calls observed on this fake.
    #[must_use]
    pub fn add_nexthop_group_calls(&self) -> u64 {
        self.state.lock().expect("poisoned").add_nexthop_group_calls
    }

    /// Number of `install_l3_fdb_nhg_row` calls observed on this fake.
    #[must_use]
    pub fn install_l3_fdb_nhg_row_calls(&self) -> u64 {
        self.state
            .lock()
            .expect("poisoned")
            .install_l3_fdb_nhg_row_calls
    }

    /// Total `dump_snapshot` calls observed on this fake.
    #[must_use]
    pub fn snapshot_dump_calls(&self) -> u64 {
        self.state.lock().expect("poisoned").snapshot_dump_calls
    }

    /// Number of keyed `lookup_remote_fdb` calls observed on this fake.
    #[must_use]
    pub fn remote_fdb_lookup_calls(&self) -> u64 {
        self.state.lock().expect("poisoned").remote_fdb_lookup_calls
    }

    /// Queue one keyed `lookup_remote_fdb` failure.
    pub fn inject_remote_fdb_lookup_failure(&self) {
        self.state
            .lock()
            .expect("poisoned")
            .remote_fdb_lookup_failures += 1;
    }

    /// Set the exact number of pending keyed `lookup_remote_fdb` failures.
    pub fn set_remote_fdb_lookup_failures(&self, count: u32) {
        self.state
            .lock()
            .expect("poisoned")
            .remote_fdb_lookup_failures = count;
    }

    /// Toggle `LinkNotFound` on `lookup_remote_fdb` for `vni` (simulating a
    /// deleted VXLAN device).
    pub fn set_remote_fdb_lookup_missing_vni(&self, vni: EvpnInstanceId, missing: bool) {
        let mut state = self.state.lock().expect("poisoned");
        if missing {
            state.remote_fdb_lookup_missing_vnis.insert(vni);
        } else {
            state.remote_fdb_lookup_missing_vnis.remove(&vni);
        }
    }

    /// Force `lookup_remote_fdb` for `mac` to fail with a transient I/O error
    /// until cleared.
    pub fn set_remote_fdb_lookup_failing_mac(&self, mac: Option<MacAddress>) {
        self.state
            .lock()
            .expect("poisoned")
            .remote_fdb_lookup_failing_mac = mac;
    }

    /// Force every `lookup_remote_fdb` to fail with `errno` until cleared
    /// (simulating a kernel without single-row reads).
    pub fn set_remote_fdb_lookup_errno(&self, errno: Option<i32>) {
        self.state.lock().expect("poisoned").remote_fdb_lookup_errno = errno;
    }

    /// Delay every `lookup_remote_fdb` by `delay` (for time-cap and shutdown
    /// ordering tests).
    pub fn set_remote_fdb_lookup_delay(&self, delay: Option<std::time::Duration>) {
        self.state.lock().expect("poisoned").remote_fdb_lookup_delay = delay;
    }

    /// Strip the VXLAN `self` leg for `(vni, vlan, mac)` from every subsequent
    /// `dump_snapshot` until [`Self::clear_omit_remote_self_persistent`] is called.
    pub fn omit_remote_self_persistent(
        &self,
        vni: EvpnInstanceId,
        vlan: Option<u16>,
        mac: MacAddress,
    ) {
        self.state
            .lock()
            .expect("poisoned")
            .omit_remote_self_persistent
            .insert((vni, vlan, mac));
    }

    /// Clear all persistent VXLAN `self`-leg omissions.
    pub fn clear_omit_remote_self_persistent(&self) {
        self.state
            .lock()
            .expect("poisoned")
            .omit_remote_self_persistent
            .clear();
    }

    /// Number of keyed `lookup_l3_vxlan_fdb` calls observed on this fake.
    #[must_use]
    pub fn l3_fdb_lookup_calls(&self) -> u64 {
        self.state.lock().expect("poisoned").l3_fdb_lookup_calls
    }

    /// Strip the VXLAN `self` leg for `(vni, vlan, mac)` from the next
    /// `dump_snapshot` while leaving the live kernel row intact (models a
    /// Linux `AF_BRIDGE` full dump that returns the bridge-master row but
    /// omits the VXLAN `self` row during concurrent deletes).
    pub fn omit_remote_self_in_next_dump(
        &self,
        vni: EvpnInstanceId,
        vlan: Option<u16>,
        mac: MacAddress,
    ) {
        self.state
            .lock()
            .expect("poisoned")
            .omit_remote_self_in_next_dump
            .insert((vni, vlan, mac));
    }

    /// Omit `(vni, vlan, mac)` completely from the next `dump_snapshot`
    /// while leaving the live kernel row intact.
    pub fn omit_remote_fdb_in_next_dump(
        &self,
        vni: EvpnInstanceId,
        vlan: Option<u16>,
        mac: MacAddress,
    ) {
        self.state
            .lock()
            .expect("poisoned")
            .omit_remote_fdb_in_next_dump
            .insert((vni, vlan, mac));
    }

    /// Hide a route from the next adoption census while leaving the
    /// simulated kernel row in place, like a full read that skipped it.
    pub fn omit_l3_route_from_next_census(&self, table_id: u32, prefix: EvpnIpPrefixValue) {
        self.state
            .lock()
            .expect("poisoned")
            .omit_l3_routes_in_next_census
            .insert((table_id, prefix));
    }

    /// Omit `(l3vxlan_ifindex, router_mac)` from the next full L3 census dump
    /// while leaving the row intact in the simulated kernel (modelling a Linux
    /// `AF_BRIDGE` dump that silently skips a live row without `NLM_F_DUMP_INTR`).
    pub fn omit_l3_vxlan_fdb_in_next_dump(&self, l3vxlan_ifindex: u32, router_mac: MacAddress) {
        self.state
            .lock()
            .expect("poisoned")
            .omit_l3_fdb_in_next_dump
            .insert((l3vxlan_ifindex, router_mac));
    }

    /// Change what the next `dump_snapshot` reports, not the simulated
    /// kernel. A Linux dump can skip live rows without an error. Further
    /// calls queue edits for the dumps after it.
    pub fn edit_next_dump(&self, edit: impl FnOnce(&mut KernelSnapshot) + Send + 'static) {
        self.state
            .lock()
            .expect("poisoned")
            .next_dump_edits
            .0
            .push_back(Box::new(edit));
    }

    /// The same for the next `dump_l3_adoption_candidates`.
    pub fn edit_next_l3_dump(&self, edit: impl FnOnce(&mut L3AdoptionDump) + Send + 'static) {
        self.state
            .lock()
            .expect("poisoned")
            .next_l3_dump_edits
            .0
            .push_back(Box::new(edit));
    }

    /// Give every `lookup_l3_row` this answer, or an errno, until cleared.
    pub fn set_l3_row_lookup_answer(&self, answer: Option<Result<bool, i32>>) {
        self.state.lock().expect("poisoned").l3_row_lookup_answer = answer;
    }

    /// Drop every L3 route and neighbor, as the kernel does when the L3VXLAN
    /// device goes down.
    pub fn flush_l3_routes_and_neighbors(&self) {
        let mut state = self.state.lock().expect("poisoned");
        state.l3_routes.clear();
        state.l3_neighbors.clear();
    }

    /// Drop one L3 route.
    pub fn force_remove_l3_route(&self, table_id: u32, prefix: EvpnIpPrefixValue) {
        let mut state = self.state.lock().expect("poisoned");
        state.l3_routes.remove(&(table_id, prefix));
    }

    /// Drop one L3 neighbor.
    pub fn force_remove_l3_neighbor(&self, l3vxlan_ifindex: u32, next_hop: IpAddr) {
        let mut state = self.state.lock().expect("poisoned");
        state.l3_neighbors.remove(&(l3vxlan_ifindex, next_hop));
    }

    /// Give the VRF an `unreachable default` route: no lookup proves that
    /// another route is gone.
    pub fn set_l3_unreachable_default(&self) {
        self.state.lock().expect("poisoned").l3_route_cover =
            Some(L3RouteCover::UnreachableDefault);
    }

    /// Put another program's route with a better metric in front of each VRF
    /// route: lookups show only that one.
    pub fn set_l3_hidden_by_foreign(&self) {
        self.state.lock().expect("poisoned").l3_route_cover = Some(L3RouteCover::Foreign);
    }

    /// Let every `lookup_l3_row` for one of `rows` fail after one second.
    pub fn set_l3_row_lookup_hanging(&self, rows: impl IntoIterator<Item = L3RowKey>) {
        let rows = rows.into_iter().collect();
        self.state.lock().expect("poisoned").l3_row_lookup_hanging = rows;
    }

    /// Make every snapshot dump take `delay`, as in a pass that waits for an
    /// FDB check without an answer.
    pub fn set_snapshot_delay(&self, delay: std::time::Duration) {
        self.state.lock().expect("poisoned").snapshot_delay = delay;
    }

    /// Every `lookup_l3_row` so far.
    #[must_use]
    pub fn l3_row_lookups(&self) -> Vec<L3RowKey> {
        self.state.lock().expect("poisoned").l3_row_lookups.clone()
    }

    /// Queue one keyed `lookup_l3_vxlan_fdb` failure.
    pub fn inject_l3_fdb_lookup_failure(&self) {
        self.state.lock().expect("poisoned").l3_fdb_lookup_failures += 1;
    }

    /// Reject this many `install_l3_fdb_nhg_row` calls with EINVAL.
    pub fn reject_l3_fdb_nhg_rows(&self, count: usize) {
        self.state
            .lock()
            .expect("poisoned")
            .l3_fdb_nhg_row_rejections = count;
    }

    /// Force every keyed `lookup_l3_vxlan_fdb` for one MAC to fail until
    /// cleared: with a kernel errno, or with no kernel answer (`None`).
    pub fn set_l3_fdb_lookup_failing_mac(&self, mac: Option<(MacAddress, Option<i32>)>) {
        self.state
            .lock()
            .expect("poisoned")
            .l3_fdb_lookup_failing_mac = mac;
    }

    /// Queue one `remove_l3_fdb_nhg_row` failure.
    pub fn inject_remove_l3_fdb_nhg_row_failure(&self) {
        self.state
            .lock()
            .expect("poisoned")
            .remove_l3_fdb_nhg_row_failures += 1;
    }

    /// The next member or group add lands, then receiving its ACK fails.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn lose_next_nexthop_ack(&self) {
        self.state.lock().expect("poisoned").lose_next_nexthop_ack = true;
    }

    /// Queue one `add_nexthop_group` failure.
    pub fn inject_add_nexthop_group_failure(&self) {
        self.state
            .lock()
            .expect("poisoned")
            .add_nexthop_group_failures += 1;
    }

    /// Queue one `dump_l3_adoption_candidates` failure — the next
    /// call returns `None` and consumes it, like the apply-side FIFO
    /// injections.
    pub fn inject_l3_adoption_dump_failure(&self) {
        self.state
            .lock()
            .expect("poisoned")
            .l3_adoption_dump_failures += 1;
    }

    /// Successful L3 `apply` ops in arrival order — the assertion
    /// surface for ordering-sensitive tests (ADR-0079 reap order).
    #[must_use]
    pub fn l3_op_log(&self) -> Vec<DataplaneOp> {
        self.state.lock().expect("poisoned").l3_op_log.clone()
    }
}

/// Populate (or repair) the fake bridge's VLAN + port-VLAN/tunnel
/// inventory for an SVD VXLAN's bindings — the fake-kernel analogue of
/// the linux impl's `ensure_svd_vlan_bindings` completion steps. Called
/// on fresh create and on convergent re-apply against an exactly-ours
/// stamped link (LAN-290 stamped-but-incomplete retry).
fn svd_populate_bridge_bindings(
    kernel: &mut KernelSnapshot,
    spec: &rustbgpd_evpn::ManagedSvdVxlanNetdevSpec,
    vxlan_ifindex: u32,
    name: &str,
) {
    let Some(bridge) = kernel.links.get_mut(&spec.bridge) else {
        return;
    };
    for binding in &spec.bindings {
        if !bridge
            .vlans
            .iter()
            .any(|row| row.vid == binding.bridge_vlan)
        {
            bridge.vlans.push(KernelBridgeVlanInfo {
                vid: binding.bridge_vlan,
                flags: KernelBridgeVlanFlags::default(),
            });
        }
    }
    bridge
        .port_vlan_inventory
        .retain(|row| !(row.ifindex == vxlan_ifindex || row.name.as_deref() == Some(name)));
    bridge.port_vlan_inventory.push(KernelBridgePortVlanInfo {
        ifindex: vxlan_ifindex,
        name: Some(name.to_string()),
        is_vxlan: true,
        vlans: spec
            .bindings
            .iter()
            .map(|binding| KernelBridgeVlanInfo {
                vid: binding.bridge_vlan,
                flags: KernelBridgeVlanFlags::default(),
            })
            .collect(),
        vlan_tunnels: spec
            .bindings
            .iter()
            .map(|binding| KernelBridgeVlanTunnelInfo {
                tunnel_id: Some(binding.vni),
                vid: Some(binding.bridge_vlan),
                flags: KernelBridgeVlanFlags::default(),
            })
            .collect(),
    });
}

fn managed_bridge_exact(
    link: &KernelLinkInfo,
    name: &str,
    vlan_filtering: bool,
    ownership_stamp: &str,
) -> bool {
    link.vlan_filtering == vlan_filtering
        && managed_bridge_has_exact_stamp(link, name, ownership_stamp)
}

fn managed_bridge_has_exact_stamp(
    link: &KernelLinkInfo,
    name: &str,
    ownership_stamp: &str,
) -> bool {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name
}

fn managed_vxlan_exact(
    link: &KernelVxlanLinkInfo,
    name: &str,
    spec: &rustbgpd_evpn::ManagedVxlanNetdevSpec,
    ownership_stamp: &str,
) -> bool {
    managed_vxlan_has_exact_stamp(link, name, ownership_stamp)
        && link.vni == Some(spec.vni)
        && link.local_ip == Some(spec.local_ip)
        && link.dstport == Some(spec.dstport)
        && link.learning_disabled == Some(true)
        && !link.collect_metadata
        && !link.vnifilter
        && link.bridge.as_deref() == Some(spec.bridge.as_str())
}

fn managed_vxlan_has_exact_stamp(
    link: &KernelVxlanLinkInfo,
    name: &str,
    ownership_stamp: &str,
) -> bool {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name
}

fn managed_svd_vxlan_exact(
    link: &KernelVxlanLinkInfo,
    name: &str,
    spec: &rustbgpd_evpn::ManagedSvdVxlanNetdevSpec,
    ownership_stamp: &str,
) -> bool {
    managed_svd_vxlan_has_exact_stamp(link, name, ownership_stamp)
        && link.has_no_fixed_vni()
        && link.local_ip == spec.local_ip
        && link.dstport == Some(spec.dstport)
        && link.learning_disabled == Some(true)
        && link.collect_metadata
        && link.vnifilter
        && link.bridge.as_deref() == Some(spec.bridge.as_str())
}

fn managed_svd_vxlan_has_exact_stamp(
    link: &KernelVxlanLinkInfo,
    name: &str,
    ownership_stamp: &str,
) -> bool {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name
}

fn managed_vrf_exact(
    link: &KernelVrfLinkInfo,
    name: &str,
    spec: &rustbgpd_evpn::ManagedVrfNetdevSpec,
    ownership_stamp: &str,
) -> bool {
    managed_vrf_has_exact_stamp(link, name, ownership_stamp) && link.table_id == Some(spec.table_id)
}

fn managed_vrf_has_exact_stamp(
    link: &KernelVrfLinkInfo,
    name: &str,
    ownership_stamp: &str,
) -> bool {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name
}

fn managed_l3vxlan_exact(
    link: &KernelVxlanLinkInfo,
    name: &str,
    spec: &rustbgpd_evpn::ManagedL3VxlanNetdevSpec,
    ownership_stamp: &str,
) -> bool {
    managed_vxlan_has_exact_stamp(link, name, ownership_stamp)
        && link.vni == Some(spec.vni)
        && link.local_ip == Some(spec.local_ip)
        && link.dstport == Some(spec.dstport)
        && link.learning_disabled == Some(true)
        && !link.collect_metadata
        && !link.vnifilter
        && link.master.as_deref() == Some(spec.vrf.as_str())
        && link.mac == Some(spec.router_mac)
}

fn managed_vlan_upper_exact(
    link: &KernelVlanUpperLinkInfo,
    name: &str,
    spec: &rustbgpd_evpn::ManagedVlanUpperNetdevSpec,
    ownership_stamp: &str,
) -> bool {
    managed_vlan_upper_has_exact_stamp(link, name, ownership_stamp)
        && link.bridge.as_deref() == Some(spec.bridge.as_str())
        && link.vlan == Some(spec.vlan)
}

fn managed_vlan_upper_has_exact_stamp(
    link: &KernelVlanUpperLinkInfo,
    name: &str,
    ownership_stamp: &str,
) -> bool {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    stamps.len() == 1 && stamps[0].raw == ownership_stamp && stamps[0].name == name
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    fn vni(n: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(n).unwrap()
    }
    fn mac(b: u8) -> MacAddress {
        MacAddress::new([b; 6])
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn apply_round_trip_program_then_remove() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        let op_add = DataplaneOp::AddRemoteFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            dst: ip("10.0.0.2"),
        };
        dp.apply(&op_add).await.unwrap();
        assert!(h.kernel_has_fdb(vni(100), mac(1)));

        let op_rem = DataplaneOp::RemoveRemoteFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            dst: Some("10.0.0.2".parse().unwrap()),
            nh_id: None,
        };
        dp.apply(&op_rem).await.unwrap();
        assert!(!h.kernel_has_fdb(vni(100), mac(1)));
        assert_eq!(h.apply_count(), 2);
    }

    #[tokio::test]
    async fn injected_io_failure_surfaces_through_apply() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        let op = DataplaneOp::AddRemoteFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            dst: ip("10.0.0.2"),
        };
        h.inject_failure_io(Some(op.clone()));
        let err = dp.apply(&op).await.unwrap_err();
        assert!(matches!(err, DataplaneError::Io(_)));
        // Subsequent apply with the same op now succeeds (the
        // injection was popped).
        dp.apply(&op).await.unwrap();
    }

    #[tokio::test]
    async fn set_bum_port_flags_records_per_ifindex_state() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();

        dp.apply(&DataplaneOp::SetBumPortFlags {
            ifindex: 10,
            flags: crate::bum_filter::BumPortFlags::suppress_all(),
        })
        .await
        .unwrap();
        dp.apply(&DataplaneOp::SetBumPortFlags {
            ifindex: 11,
            flags: crate::bum_filter::BumPortFlags::allow_all(),
        })
        .await
        .unwrap();

        let recorded = h.bum_port_flags();
        assert_eq!(recorded.len(), 2);
        assert_eq!(
            recorded[&10],
            crate::bum_filter::BumPortFlags::suppress_all()
        );
        assert_eq!(recorded[&11], crate::bum_filter::BumPortFlags::allow_all());

        // Reapply with new flags overwrites — idempotent at the
        // ifindex granularity.
        dp.apply(&DataplaneOp::SetBumPortFlags {
            ifindex: 10,
            flags: crate::bum_filter::BumPortFlags::allow_all(),
        })
        .await
        .unwrap();
        let recorded = h.bum_port_flags();
        assert_eq!(recorded[&10], crate::bum_filter::BumPortFlags::allow_all());
        assert_eq!(recorded.len(), 2, "ifindex 11 still present");
    }

    #[tokio::test]
    async fn injected_failure_with_no_target_matches_any_op() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.inject_failure_other(None, "boom");
        let op = DataplaneOp::AddRemoteFdb {
            vni: vni(100),
            mac: mac(1),
            vlan: None,
            dst: ip("10.0.0.2"),
        };
        assert!(dp.apply(&op).await.is_err());
    }

    #[tokio::test]
    async fn nexthop_ops_remain_lazy_until_polled() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.inject_failure_io(None);

        let future = dp.add_nexthop_member(1, ip("192.0.2.1"));
        assert_eq!(h.state.lock().expect("poisoned").failures.len(), 1);
        assert!(matches!(future.await, Err(DataplaneError::Io(_))));
        assert!(h.nexthop_ops().is_empty());
    }

    #[tokio::test]
    async fn managed_vxlan_bridge_name_collision_is_permanent() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.set_link_names(BTreeSet::from(["br100".to_string()]));

        let err = dp
            .apply(&DataplaneOp::CreateManagedVxlan {
                name: "vxlan100".to_string(),
                spec: rustbgpd_evpn::ManagedVxlanNetdevSpec {
                    vni: 100,
                    local_ip: ip("10.0.0.1"),
                    dstport: 4789,
                    bridge: "br100".to_string(),
                },
                ownership_stamp: "rustbgpd:vxlan:leaf-1:vxlan100".to_string(),
            })
            .await
            .expect_err("bridge-name collision must fail permanently");

        assert_eq!(err.class(), crate::error::FailureClass::Permanent);
        assert!(
            err.to_string().contains("non-bridge link"),
            "unexpected error: {err}"
        );
        assert!(!h.kernel_snapshot().vxlans.contains_key("vxlan100"));
    }

    #[tokio::test]
    async fn managed_vrf_remove_refuses_while_slave_attached() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();

        dp.apply(&DataplaneOp::CreateManagedVrf {
            name: "vrf-blue".to_string(),
            spec: rustbgpd_evpn::ManagedVrfNetdevSpec { table_id: 5000 },
            ownership_stamp: "rustbgpd:vrf:leaf-1:vrf-blue".to_string(),
        })
        .await
        .expect("VRF create must succeed");
        dp.apply(&DataplaneOp::CreateManagedL3Vxlan {
            name: "l3vxlan5000".to_string(),
            spec: rustbgpd_evpn::ManagedL3VxlanNetdevSpec {
                vni: 5000,
                local_ip: ip("10.0.0.1"),
                dstport: 4789,
                vrf: "vrf-blue".to_string(),
                router_mac: mac(1),
            },
            ownership_stamp: "rustbgpd:l3vxlan:leaf-1:l3vxlan5000".to_string(),
        })
        .await
        .expect("L3VXLAN create must succeed");

        // The L3VXLAN is now enslaved to the VRF: removal must refuse
        // transiently and leave the VRF in place (matches prod
        // `remove_vrf`).
        let err = dp
            .apply(&DataplaneOp::RemoveManagedVrf {
                name: "vrf-blue".to_string(),
                ownership_stamp: "rustbgpd:vrf:leaf-1:vrf-blue".to_string(),
            })
            .await
            .expect_err("VRF remove must refuse while a slave is attached");
        assert_eq!(err.class(), crate::error::FailureClass::Transient);
        assert!(
            err.to_string().contains("slave link(s) remain attached"),
            "unexpected error: {err}"
        );
        assert!(h.kernel_snapshot().vrfs.contains_key("vrf-blue"));

        // Detach the slave; removal now succeeds.
        dp.apply(&DataplaneOp::RemoveManagedL3Vxlan {
            name: "l3vxlan5000".to_string(),
            ownership_stamp: "rustbgpd:l3vxlan:leaf-1:l3vxlan5000".to_string(),
        })
        .await
        .expect("L3VXLAN remove must succeed");
        dp.apply(&DataplaneOp::RemoveManagedVrf {
            name: "vrf-blue".to_string(),
            ownership_stamp: "rustbgpd:vrf:leaf-1:vrf-blue".to_string(),
        })
        .await
        .expect("VRF remove must succeed once no slaves remain");
        assert!(!h.kernel_snapshot().vrfs.contains_key("vrf-blue"));
    }

    #[tokio::test]
    async fn probe_returns_recorded_outcomes() {
        use rustbgpd_evpn::{EvpnInstance, RouteDistinguisher, RouteTarget};

        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.set_probe(vni(100), InstanceProbe::Ready);
        h.set_probe(vni(200), InstanceProbe::NotReady { reason: "x".into() });
        h.set_probe(vni(300), InstanceProbe::Ready);
        let mut instances = EvpnInstanceTable::new();
        for n in [100, 200] {
            instances
                .insert(
                    EvpnInstance::new(
                        vni(n),
                        RouteDistinguisher::new([0, 0, 0, 1, 0, 0, 0, u8::try_from(n).unwrap()]),
                        vec![RouteTarget::TwoOctetAs {
                            asn: 65001,
                            value: n,
                        }],
                        "10.0.0.1".parse().unwrap(),
                        Some("br100".to_string()),
                        false,
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        let probes = dp.probe(&instances).await.expect("probe");
        assert!(probes.is_ready(vni(100)));
        assert!(!probes.is_ready(vni(200)));
        assert!(
            probes.get(vni(300)).is_none() && !probes.target_resolved(vni(300)),
            "a removed instance's recorded probe must not be returned"
        );
    }

    #[tokio::test]
    async fn pushed_kernel_event_arrives_via_next_event() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.push_event(KernelEvent::KernelStateChanged).await;
        let evt = dp.next_event().await;
        assert_eq!(evt, Some(KernelEvent::KernelStateChanged));
    }

    #[tokio::test]
    async fn pre_loaded_fdb_visible_in_dump() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.pre_load_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(9),
                vlan: None,
                dst: None,
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags::default(),
            },
        );
        let snap = dp.dump_snapshot().await.unwrap();
        assert!(snap.find_fdb(vni(100), mac(9)).is_some());
    }

    #[tokio::test]
    async fn nexthop_dump_partitions_l2_and_l3_tags() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x3000_0001,
            kind: KernelNexthopKind::Member {
                gateway: ip("10.0.0.2"),
            },
        });
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x4000_0001,
            kind: KernelNexthopKind::Group {
                member_ids: vec![0x3000_0001],
            },
        });
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x5000_0001,
            kind: KernelNexthopKind::Member {
                gateway: ip("10.0.0.3"),
            },
        });
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x6000_0001,
            kind: KernelNexthopKind::Group {
                member_ids: vec![0x5000_0001],
            },
        });

        let l2: Vec<u32> = dp
            .dump_owned_nexthops()
            .await
            .unwrap()
            .into_iter()
            .map(|nh| nh.id)
            .collect();
        assert_eq!(l2, vec![0x3000_0001, 0x4000_0001]);

        let l3: Vec<u32> = dp
            .dump_owned_l3_nexthops()
            .await
            .unwrap()
            .into_iter()
            .map(|nh| nh.id)
            .collect();
        assert_eq!(l3, vec![0x5000_0001, 0x6000_0001]);
    }

    fn fdb_nh_row(mac_b: u8, nh_id: u32) -> KernelFdbEntry {
        KernelFdbEntry {
            mac: mac(mac_b),
            vlan: None,
            dst: None,
            nh_id: Some(nh_id),
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        }
    }

    #[tokio::test]
    async fn fdb_reference_census_returns_groups_without_fdb_rows() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x4000_0001,
            kind: KernelNexthopKind::Group {
                member_ids: vec![0x3000_0001],
            },
        });
        // A dst-only FDB row references a VTEP, not a nexthop.
        h.pre_load_fdb(
            vni(100),
            KernelFdbEntry {
                mac: mac(1),
                vlan: None,
                dst: Some(ip("10.0.0.2")),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags::default(),
            },
        );

        let refs = dp.fdb_nexthop_references().await.unwrap();
        assert!(refs.fdb_ids.is_empty());
        assert_eq!(
            refs.groups,
            BTreeMap::from([(0x4000_0001, vec![0x3000_0001])]),
            "the group half must be fetched even when no FDB row names a group"
        );
    }

    #[tokio::test]
    async fn fdb_reference_census_separates_direct_ids_from_all_groups() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.pre_load_fdb(vni(100), fdb_nh_row(1, 0x4000_0001));
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x4000_0001,
            kind: KernelNexthopKind::Group {
                member_ids: vec![0x3000_0001, 0x3000_0002],
            },
        });
        // The actor, not the dataplane, decides whether an
        // unreferenced group is collectible.
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x4000_0009,
            kind: KernelNexthopKind::Group {
                member_ids: vec![0x3000_0009],
            },
        });

        let refs = dp.fdb_nexthop_references().await.unwrap();
        assert_eq!(refs.fdb_ids, BTreeSet::from([0x4000_0001]));
        assert_eq!(
            refs.groups,
            BTreeMap::from([
                (0x4000_0001, vec![0x3000_0001, 0x3000_0002]),
                (0x4000_0009, vec![0x3000_0009]),
            ])
        );
    }

    #[tokio::test]
    async fn fdb_reference_census_keeps_foreign_ids_shared_members_and_l3_rows() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        // A foreign writer's group (outside every rustbgpd tag range)
        // is directly referenced; its tagged member is shared with a
        // second group reached through a local FDB row.
        h.pre_load_fdb(vni(100), fdb_nh_row(1, 0x00AB_CDEF));
        h.pre_load_local_fdb(vni(200), 7, fdb_nh_row(2, 0x4000_0002));
        // The kernel emits an L3VXLAN FDB row as an AF_BRIDGE self row
        // too, so its NHID is a direct reference.
        h.pre_load_l3_vxlan_fdb_nhg(9, mac(3), 0x6000_0001, true);
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x00AB_CDEF,
            kind: KernelNexthopKind::Group {
                member_ids: vec![0x3000_0007, 0x00AB_0001],
            },
        });
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x4000_0002,
            kind: KernelNexthopKind::Group {
                member_ids: vec![0x3000_0007],
            },
        });

        let refs = dp.fdb_nexthop_references().await.unwrap();
        assert_eq!(
            refs.fdb_ids,
            BTreeSet::from([0x00AB_CDEF, 0x4000_0002, 0x6000_0001])
        );
        assert_eq!(
            refs.groups,
            BTreeMap::from([
                (0x00AB_CDEF, vec![0x3000_0007, 0x00AB_0001]),
                (0x4000_0002, vec![0x3000_0007]),
            ])
        );
    }

    #[tokio::test]
    async fn fdb_reference_census_fails_closed_on_injected_dump_failure() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.pre_load_fdb(vni(100), fdb_nh_row(1, 0x4000_0001));
        h.pre_load_nexthop_op(KernelNexthop {
            id: 0x4000_0001,
            kind: KernelNexthopKind::Group {
                member_ids: vec![0x3000_0001],
            },
        });
        h.inject_failure_io(None);

        assert!(
            dp.fdb_nexthop_references().await.is_err(),
            "a failed census must not look like an empty reference set"
        );
        // The injection is one-shot; the retry returns the real picture.
        let refs = dp.fdb_nexthop_references().await.unwrap();
        assert_eq!(refs.fdb_ids, BTreeSet::from([0x4000_0001]));
        assert_eq!(
            refs.groups,
            BTreeMap::from([(0x4000_0001, vec![0x3000_0001])])
        );
    }

    #[tokio::test]
    async fn injected_events_keep_the_last_successful_probe_binding() {
        use rustbgpd_evpn::{BridgeVlan, EvpnInstance, RouteDistinguisher, RouteTarget};
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        let mut rx = dp.take_local_mac_rx().unwrap();
        let mut instances = EvpnInstanceTable::new();
        let instance = EvpnInstance::new(
            vni(100),
            RouteDistinguisher::ZERO,
            vec![RouteTarget::TwoOctetAs {
                asn: 65001,
                value: 100,
            }],
            ip("10.0.0.1"),
            Some("br100".into()),
            false,
        )
        .unwrap()
        .with_bridge_vlan(Some(BridgeVlan::new(30).unwrap()));
        instances.insert(instance.clone()).unwrap();
        dp.probe(&instances).await.unwrap();
        let event = || LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(1),
        };
        h.inject_local_mac_observation(event()).await;
        h.inject_probe_dump_failure();
        let empty = EvpnInstanceTable::new();
        assert!(dp.probe(&empty).await.is_err());
        h.try_inject_local_mac_observation(event()).unwrap();
        dp.probe(&empty).await.unwrap();
        h.try_inject_local_mac_observation(event()).unwrap();
        for _ in 0..2 {
            let queued = rx.try_recv().unwrap();
            assert!(HostBinding::matches(queued.binding.as_deref(), &instance));
        }
        assert_eq!(rx.try_recv().unwrap().binding, None);
    }

    #[tokio::test]
    async fn local_mac_observation_round_trip() {
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        let mut rx = dp
            .take_local_mac_rx()
            .expect("first take returns the receiver");
        // Subsequent take returns None (single-take semantic).
        assert!(dp.take_local_mac_rx().is_none());

        h.inject_local_mac_observation(LocalMacObservation::Learned {
            vni: vni(100),
            mac: mac(1),
            ifindex: 42,
        })
        .await;
        h.inject_local_mac_observation(LocalMacObservation::Aged {
            vni: vni(100),
            mac: mac(1),
        })
        .await;

        let learned = rx.recv().await.unwrap();
        assert!(matches!(
            learned.observation,
            LocalMacObservation::Learned { .. }
        ));
        let aged = rx.recv().await.unwrap();
        assert!(matches!(aged.observation, LocalMacObservation::Aged { .. }));
    }

    #[tokio::test]
    async fn local_mac_observation_buffer_overflow_surfaces_full() {
        // Channel capacity is 1024 — fill it without draining and the
        // next try_send must surface `Full`.
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        // Holding the rx alive without recv'ing keeps the buffer full.
        let _rx = dp.take_local_mac_rx().expect("rx");

        for i in 0..1024u32 {
            h.try_inject_local_mac_observation(LocalMacObservation::Learned {
                vni: vni(100),
                mac: MacAddress::new([(i & 0xff) as u8; 6]),
                ifindex: i,
            })
            .expect("buffer not yet full");
        }
        // Slot 1025 must error.
        let err = h
            .try_inject_local_mac_observation(LocalMacObservation::Learned {
                vni: vni(100),
                mac: mac(0xff),
                ifindex: 9999,
            })
            .expect_err("buffer should be full");
        assert!(matches!(err, mpsc::error::TrySendError::Full(_)));
    }

    // ------------------------------------------------------------------
    // L3 cleanup-scope parity: the fake must apply the same physical
    // rule as the Linux census (`l3_adoption::cleanup_scope`).
    // ------------------------------------------------------------------

    const PARITY_TABLE: u32 = 5000;
    const PARITY_ROUTER_MAC: MacAddress = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
    const PARITY_EDITED_MAC: MacAddress = MacAddress::new([0x02, 0, 0, 0, 0, 0x99]);

    fn parity_ip_vrf() -> (IpVrfTable, IpVrf) {
        let vrf = IpVrf::new(
            "tenant-blue".to_string(),
            IpVrfId::new(PARITY_TABLE).unwrap(),
            "65000:5000".parse().unwrap(),
            vec!["65000:5000".parse().unwrap()],
            ip("10.0.0.1"),
            PARITY_ROUTER_MAC,
            "vrf-blue".to_string(),
            "vni5000".to_string(),
            PARITY_TABLE,
        )
        .unwrap();
        let mut table = IpVrfTable::new();
        table.insert(vrf.clone()).unwrap();
        (table, vrf)
    }

    fn ready_verdict(table_id: u32) -> IpVrfStatus {
        IpVrfStatus::Ready {
            vrf_ifindex: 11,
            l3vxlan_ifindex: 12,
            table_id,
            local_vtep_ip: ip("10.0.0.1"),
            router_mac: PARITY_ROUTER_MAC,
        }
    }

    fn vrf_link(name: &str, ifindex: u32, table_id: u32) -> KernelVrfLinkInfo {
        KernelVrfLinkInfo {
            ifindex,
            name: name.to_string(),
            altnames: Vec::new(),
            up: true,
            table_id: Some(table_id),
        }
    }

    /// Observed L3VXLAN with *edited* forwarding values (MAC, local
    /// VTEP) — the shape an operator edit leaves behind.
    fn l3vxlan_link(ifindex: u32, master: &str) -> KernelVxlanLinkInfo {
        KernelVxlanLinkInfo {
            ifindex,
            name: "vni5000".to_string(),
            altnames: Vec::new(),
            up: true,
            vni: Some(PARITY_TABLE),
            local_ip: Some(ip("10.0.0.99")),
            dstport: Some(4789),
            learning_disabled: Some(true),
            collect_metadata: false,
            vnifilter: false,
            bridge: None,
            master: Some(master.to_string()),
            mac: Some(PARITY_EDITED_MAC),
        }
    }

    fn stage_links(
        h: &InMemoryHandle,
        vrf: Option<KernelVrfLinkInfo>,
        l3vxlan: Option<KernelVxlanLinkInfo>,
    ) {
        let mut state = h.state.lock().expect("poisoned");
        if let Some(vrf) = vrf {
            state.kernel.insert_vrf(vrf);
        }
        if let Some(l3vxlan) = l3vxlan {
            state.kernel.insert_vxlan(l3vxlan);
        }
    }

    async fn census(dp: &mut InMemoryDataplane, vrfs: &IpVrfTable) -> L3AdoptionDump {
        dp.dump_l3_adoption_candidates(vrfs, &BTreeMap::new())
            .await
            .expect("census")
    }

    #[tokio::test]
    async fn omitted_routes_are_scoped_by_table_and_prefix() {
        let (mut table, vrf) = parity_ip_vrf();
        let mut second = vrf.clone();
        second.name = "tenant-green".into();
        second.id = IpVrfId::new(5001).unwrap();
        second.table_id = 202;
        second.vrf_device = "vrf-green".into();
        second.l3vxlan_device = "vni5001".into();
        table.insert(second.clone()).unwrap();
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        h.set_ip_vrf_status(
            vrf.id,
            IpVrfStatus::Ready {
                vrf_ifindex: 11,
                l3vxlan_ifindex: 12,
                table_id: vrf.table_id,
                local_vtep_ip: ip("10.0.0.1"),
                router_mac: PARITY_ROUTER_MAC,
            },
        );
        h.set_ip_vrf_status(
            second.id,
            IpVrfStatus::Ready {
                vrf_ifindex: 21,
                l3vxlan_ifindex: 22,
                table_id: second.table_id,
                local_vtep_ip: ip("10.0.0.1"),
                router_mac: PARITY_ROUTER_MAC,
            },
        );
        let prefix = EvpnIpPrefixValue::V4(rustbgpd_evpn::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(198, 51, 100, 0),
            24,
        ));
        h.pre_load_l3_route(vrf.table_id, prefix, 12, ip("10.0.0.2"), true);
        h.pre_load_l3_route(second.table_id, prefix, 22, ip("10.0.0.3"), true);
        h.omit_l3_route_from_next_census(vrf.table_id, prefix);
        let dump = census(&mut dp, &table).await;
        assert!(!dump.routes.contains_key(&(vrf.id, prefix)));
        assert!(dump.routes.contains_key(&(second.id, prefix)));
    }

    /// Observed devices alone drive scope and row visibility, and the
    /// status-only staging keeps its old meaning.
    #[tokio::test]
    async fn l3_census_scope_uses_observed_devices_then_status_only_staging() {
        let (table, vrf) = parity_ip_vrf();

        // Full observed pair, no `set_l3vxlan_ifindex`, no Ready
        // verdict. The forwarding edit makes the verdict `NotReady`;
        // cleanup ignores forwarding values.
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        stage_links(
            &h,
            Some(vrf_link("vrf-blue", 11, PARITY_TABLE)),
            Some(l3vxlan_link(12, "vrf-blue")),
        );
        h.set_ip_vrf_status(
            vrf.id,
            IpVrfStatus::NotReady {
                reasons: vec![rustbgpd_evpn::ip_vrf::IpVrfNotReady::RouterMacMismatch {
                    observed: Some(PARITY_EDITED_MAC),
                    configured: PARITY_ROUTER_MAC,
                }],
            },
        );
        h.pre_load_l3_neighbor(12, ip("10.0.0.2"), PARITY_ROUTER_MAC, true);
        h.pre_load_l3_neighbor(12, ip("10.0.0.3"), PARITY_EDITED_MAC, false);
        h.pre_load_l3_vxlan_fdb(12, PARITY_ROUTER_MAC, ip("10.0.0.2"), true);
        h.pre_load_l3_vxlan_fdb(12, mac(2), ip("10.0.0.2"), false);
        let dump = census(&mut dp, &table).await;
        assert_eq!(
            dump.verified_scopes.get(&vrf.id),
            Some(&(PARITY_TABLE, 12)),
            "a forwarding-value edit with a NotReady verdict still proves scope"
        );
        assert!(
            dump.neighbors.contains_key(&(12, ip("10.0.0.2")))
                && dump.l3vxlan_fdb.contains_key(&(12, PARITY_ROUTER_MAC)),
            "the observed device name must make its marked rows visible"
        );
        assert_eq!(
            dump.foreign_neighbors.keys().copied().collect::<Vec<_>>(),
            [(12, ip("10.0.0.3"))]
        );
        assert_eq!(dump.foreign_fdb, BTreeSet::from([(12, mac(2))]));

        // Status-only fixtures stage the resolution and verdict alone.
        let not_ready = IpVrfStatus::NotReady {
            reasons: vec![rustbgpd_evpn::ip_vrf::IpVrfNotReady::VrfDeviceDown],
        };
        for (verdict, expected) in [
            (ready_verdict(PARITY_TABLE), Some((PARITY_TABLE, 12))),
            (not_ready, None),
        ] {
            let mut dp = InMemoryDataplane::new();
            let h = dp.handle();
            h.set_ip_vrf_status(vrf.id, verdict);
            h.set_l3vxlan_ifindex(vrf.id, 12);
            assert_eq!(
                census(&mut dp, &table)
                    .await
                    .verified_scopes
                    .get(&vrf.id)
                    .copied(),
                expected
            );
        }
    }

    /// A partial pair, a foreign master or a wrong-kind link must not
    /// be completed from a staged `Ready` verdict to authorize deletes.
    #[tokio::test]
    async fn l3_census_never_mixes_observed_and_synthetic_evidence() {
        let (table, vrf) = parity_ip_vrf();

        // Half pair, then the missing name staged as the wrong kind.
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        stage_links(&h, Some(vrf_link("vrf-blue", 11, PARITY_TABLE)), None);
        h.set_ip_vrf_status(vrf.id, ready_verdict(PARITY_TABLE));
        for wrong_kind in [false, true] {
            if wrong_kind {
                let bridge = KernelLinkInfo {
                    ifindex: 12,
                    bridge_name: "vni5000".to_string(),
                    ..Default::default()
                };
                h.state.lock().expect("poisoned").kernel.insert_link(bridge);
            }
            assert!(
                census(&mut dp, &table).await.verified_scopes.is_empty(),
                "partial or wrong-kind pair (wrong_kind={wrong_kind})"
            );
        }

        // Full pair, but the L3VXLAN is enslaved to another device.
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        stage_links(
            &h,
            Some(vrf_link("vrf-blue", 11, PARITY_TABLE)),
            Some(l3vxlan_link(12, "vrf-red")),
        );
        h.state
            .lock()
            .expect("poisoned")
            .kernel
            .insert_vrf(vrf_link("vrf-red", 13, 7000));
        h.set_ip_vrf_status(vrf.id, ready_verdict(PARITY_TABLE));
        assert!(census(&mut dp, &table).await.verified_scopes.is_empty());
    }

    /// Prior tables stay blocked by an observed foreign VRF device's
    /// table and by a status-only other VRF, even when an unrelated VRF
    /// is staged in the inventory.
    #[tokio::test]
    async fn l3_census_prior_tables_respect_unverified_foreign_bindings() {
        let (table, vrf) = parity_ip_vrf();
        let mut dp = InMemoryDataplane::new();
        let h = dp.handle();
        stage_links(
            &h,
            Some(vrf_link("vrf-blue", 11, PARITY_TABLE)),
            Some(l3vxlan_link(12, "vrf-blue")),
        );
        h.state
            .lock()
            .expect("poisoned")
            .kernel
            .insert_vrf(vrf_link("vrf-x", 21, 7000));
        h.set_ip_vrf_status(vrf.id, ready_verdict(201)); // superseded by the observed pair
        h.set_ip_vrf_status(IpVrfId::new(101).unwrap(), ready_verdict(6000));

        let prior = BTreeMap::from([(201, vrf.id), (6000, vrf.id), (7000, vrf.id)]);
        let dump = dp
            .dump_l3_adoption_candidates(&table, &prior)
            .await
            .expect("census");
        assert_eq!(
            dump.verified_prior_tables,
            BTreeMap::from([(201, vrf.id)]),
            "observed foreign bindings and status-only verdicts both block admission"
        );
    }
}
