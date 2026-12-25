//! [`ReconcileActor`] — the level-triggered reconciliation loop.
//!
//! The actor owns one [`crate::Dataplane`] implementation by value and
//! drives reconcile passes whenever any of these inputs fire:
//!
//! - new [`rustbgpd_evpn::DataplaneIntent`] arrives on the watch channel,
//! - a [`crate::KernelEvent`] arrives via [`crate::Dataplane::next_event`],
//! - the periodic full-dump timer fires (60 s default per ADR-0054 §6),
//! - the per-op retry timer fires for one or more failed-op keys,
//! - shutdown is requested via the cancellation token.
//!
//! Each fire schedules the same reconcile pass:
//!
//! ```text
//!   intent + probe + dump -> compute_diff -> apply ops, record outcomes
//! ```
//!
//! The pass is idempotent: re-running it without input changes is a
//! no-op. ADR-0054 §6 requires this property so we can safely react
//! to noisy notifications without amplifying their cost.
//!
//! ## Generic over the dataplane
//!
//! The actor is generic over `D: Dataplane` so the same code drives
//! both the [`crate::InMemoryDataplane`] fake and the `LinuxDataplane`
//! real impl. The trait's native `async fn` means no `dyn Dataplane`
//! boxing.
//!
//! ## Reference
//!
//! - ADR-0054 §6 (reconcile-on-event plus periodic full resync)
//! - ADR-0054 §7 (shutdown leaves host topology intact)
//! - ADR-0054 §8 (failures surface as status, not domain mutation)

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustbgpd_evpn::{
    AppliedOp, DataplaneIntent, DataplaneOpKind, DataplaneReport, EvpnInstanceTable, FailedOp,
    FdbNexthopDataplaneStatus, FdbNexthopGroupStatus, FdbNexthopMemberStatus, FdbNhgDriftCounters,
    ForeignStateCounters, InstanceDataplaneStatus, InstanceState, L3AdoptionCounters,
    ManagedBridgeNetdev, ManagedL3VxlanNetdev, ManagedNetdevClass, ManagedNetdevState,
    ManagedNetdevStatus, ManagedNetdevTable, ManagedSvdVxlanNetdev, ManagedVlanUpperNetdev,
    ManagedVrfNetdev, ManagedVxlanNetdev, RemoteMacTable, SingleActiveCounters,
    parse_ownership_stamp,
};
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior, sleep_until};
use tokio_util::sync::CancellationToken;

mod l3_census;
mod l3_write;
use l3_census::{
    L3Confirm, ReceiptKey, ReceiptSource, RestoredL3, resolves_standing_route, withdrawn_l3_rows,
};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;

use rustbgpd_evpn::ip_vrf::{IpVrf, IpVrfStatus, IpVrfTable, LocalIpRouteObservation};
use rustbgpd_evpn::{EvpnInstanceId, EvpnIpPrefixValue, IpVrfId, MacAddress};

use crate::backoff::RetrySchedule;
use crate::dataplane::{Dataplane, DataplaneOp, KernelEvent, RoutePresence, SelfTarget};
use crate::diff::{Plan, compute_diff, peer_sync_target};
use crate::enforcement::{SegmentService, build_bum_enforcement_status, hidden_blocked_ports};
use crate::error::{DataplaneError, FailureClass, ProbeError};
use crate::l3_adoption::{AdoptedL3VxlanFdbTarget, L3RowKey, own_route_metric};
use crate::l3_diff::L3ResolutionReceipt;
use crate::snapshot::{
    ForeignFdbEntries, InstanceProbe, InstanceProbes, KernelFdbEntry, KernelLinkInfo,
    KernelSnapshot, KernelVlanUpperLinkInfo, KernelVrfLinkInfo, KernelVxlanLinkInfo, OwnedEntry,
    OwnedEntryKind, OwnedSet, ZERO_MAC, peer_sync_vlan_members, svd_vlan_bindings_present,
};
use crate::worker_progress::{WorkerProgress, WorkerProgressState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum L3OpKey {
    Route {
        table_id: u32,
        prefix: EvpnIpPrefixValue,
    },
    Neighbor {
        l3vxlan_ifindex: u32,
        next_hop: IpAddr,
    },
    Fdb {
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
    },
    Group {
        /// Physical route receipt table whose reference the op
        /// carries. Two tables can hold receipts for one prefix.
        table_id: u32,
        group_key: crate::group_state::L3NhgKey,
        prefix: EvpnIpPrefixValue,
    },
}

/// ADR-0079 adopted VRF-route receipt, keyed by its physical slot
/// `(table_id, prefix)`. The table lives only on the key; the value
/// retains the VRF whose write programmed the row and the observed
/// forwarding shape from the census that first saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AdoptedL3RouteReceipt {
    /// IP-VRF whose write programmed the row.
    vrf_id: IpVrfId,
    /// Observed output device (the IP-VRF's L3VXLAN ifindex).
    l3vxlan_ifindex: u32,
    /// Representative gateway — the first deterministic member.
    next_hop: IpAddr,
    /// Full observed gateway set.
    next_hops: Vec<IpAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ManagedNetdevOpKey {
    kind: u8,
    len: u8,
    name: [u8; rustbgpd_evpn::MAX_IFNAME_LEN],
}

#[derive(Debug)]
struct ManagedFailure {
    op: DataplaneOp,
    blocker: Option<crate::snapshot::LinkIdentity>,
}

impl std::borrow::Borrow<DataplaneOp> for ManagedFailure {
    fn borrow(&self) -> &DataplaneOp {
        &self.op
    }
}

fn managed_parent_blocker<'a>(
    op: &DataplaneOp,
    snapshot: &'a KernelSnapshot,
) -> Option<&'a crate::snapshot::LinkIdentity> {
    let bridge = match op {
        DataplaneOp::CreateManagedVxlan { spec, .. } => &spec.bridge,
        DataplaneOp::CreateManagedSvdVxlan { spec, .. } => &spec.bridge,
        DataplaneOp::CreateManagedVlanUpper { spec, .. } => &spec.bridge,
        DataplaneOp::CreateManagedL3Vxlan { spec, .. } => {
            return snapshot
                .link_names
                .get(&spec.vrf)
                .filter(|_| !snapshot.vrfs.contains_key(&spec.vrf));
        }
        _ => return None,
    };
    snapshot
        .link_names
        .get(bridge)
        .filter(|_| !snapshot.links.contains_key(bridge))
}

/// The same independent key spaces used by L2 retry and permanent suppression.
/// FDB operations also carry a phase: conversions can contain both a remove
/// and an add for one `(VNI, MAC)` in the same complete plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FdbFailureKind {
    AddPeerSync,
    RemovePeerSync,
    AddRemote,
    UpdateRemote,
    RemoveRemote,
    InstallNhg,
    RemoveNhg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CurrentFailureKey {
    Fdb(EvpnInstanceId, MacAddress, Option<u16>, FdbFailureKind),
    Flood(EvpnInstanceId, IpAddr),
    Bum(u32),
    AcGate(u32),
    Nhg(crate::group_state::AliasGroupKey),
    Managed(ManagedNetdevOpKey),
}

#[derive(Debug)]
struct CurrentFailure {
    op: DataplaneOp,
    class: FailureClass,
    error: Option<String>,
    sequence: u64,
}

#[derive(Default)]
struct InstanceFailureSummary<'a> {
    count: u64,
    latest_permanent: Option<(u64, &'a str)>,
}

fn current_failure_key(op: &DataplaneOp) -> CurrentFailureKey {
    match op {
        DataplaneOp::AddFloodFdb { vni, dst } | DataplaneOp::RemoveFloodFdb { vni, dst } => {
            CurrentFailureKey::Flood(*vni, *dst)
        }
        DataplaneOp::SetBumPortFlags { ifindex, .. } => CurrentFailureKey::Bum(*ifindex),
        DataplaneOp::SetAcPortState { ifindex, .. } => CurrentFailureKey::AcGate(*ifindex),
        DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => CurrentFailureKey::Nhg(*group_key),
        DataplaneOp::CreateManagedBridge { .. }
        | DataplaneOp::RemoveManagedBridge { .. }
        | DataplaneOp::CreateManagedVxlan { .. }
        | DataplaneOp::RemoveManagedVxlan { .. }
        | DataplaneOp::CreateManagedSvdVxlan { .. }
        | DataplaneOp::RemoveManagedSvdVxlan { .. }
        | DataplaneOp::CreateManagedVrf { .. }
        | DataplaneOp::RemoveManagedVrf { .. }
        | DataplaneOp::CreateManagedL3Vxlan { .. }
        | DataplaneOp::RemoveManagedL3Vxlan { .. }
        | DataplaneOp::CreateManagedVlanUpper { .. }
        | DataplaneOp::RemoveManagedVlanUpper { .. } => {
            CurrentFailureKey::Managed(managed_op_key(op).expect("managed op has a key"))
        }
        DataplaneOp::AddPeerSyncFdb { vni, mac, vlan, .. } => {
            CurrentFailureKey::Fdb(*vni, *mac, *vlan, FdbFailureKind::AddPeerSync)
        }
        DataplaneOp::RemovePeerSyncFdb { vni, mac, vlan, .. } => {
            CurrentFailureKey::Fdb(*vni, *mac, *vlan, FdbFailureKind::RemovePeerSync)
        }
        DataplaneOp::AddRemoteFdb { vni, mac, vlan, .. } => {
            CurrentFailureKey::Fdb(*vni, *mac, *vlan, FdbFailureKind::AddRemote)
        }
        DataplaneOp::UpdateRemoteFdb { vni, mac, vlan, .. } => {
            CurrentFailureKey::Fdb(*vni, *mac, *vlan, FdbFailureKind::UpdateRemote)
        }
        DataplaneOp::RemoveRemoteFdb { vni, mac, vlan, .. } => {
            CurrentFailureKey::Fdb(*vni, *mac, *vlan, FdbFailureKind::RemoveRemote)
        }
        DataplaneOp::InstallFdbNhg { vni, mac, vlan, .. } => {
            CurrentFailureKey::Fdb(*vni, *mac, *vlan, FdbFailureKind::InstallNhg)
        }
        DataplaneOp::RemoveFdbNhg { vni, mac, vlan, .. } => {
            CurrentFailureKey::Fdb(*vni, *mac, *vlan, FdbFailureKind::RemoveNhg)
        }
        DataplaneOp::AddRemoteIpRoute { .. }
        | DataplaneOp::RemoveRemoteIpRoute { .. }
        | DataplaneOp::AddRemoteIpRouteEcmp { .. }
        | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
        | DataplaneOp::AddL3Neighbor { .. }
        | DataplaneOp::RemoveL3Neighbor { .. }
        | DataplaneOp::AddL3VxlanFdb { .. }
        | DataplaneOp::RemoveL3VxlanFdb { .. }
        | DataplaneOp::InstallL3FdbNhg { .. }
        | DataplaneOp::RemoveL3FdbNhg { .. } => unreachable!("L3 operation in L2 apply plan"),
    }
}

fn current_failure_scope(key: CurrentFailureKey) -> Option<EvpnInstanceId> {
    match key {
        CurrentFailureKey::Fdb(vni, _, _, _) | CurrentFailureKey::Flood(vni, _) => Some(vni),
        CurrentFailureKey::Nhg(key) => Some(key.vni),
        CurrentFailureKey::Bum(_)
        | CurrentFailureKey::AcGate(_)
        | CurrentFailureKey::Managed(_) => None,
    }
}

fn current_failure_kind(key: CurrentFailureKey) -> &'static str {
    match key {
        CurrentFailureKey::Fdb(_, _, _, _) => "fdb",
        CurrentFailureKey::Flood(_, _) => "flood",
        CurrentFailureKey::Bum(_) => "bum_port",
        CurrentFailureKey::AcGate(_) => "ac_gate",
        CurrentFailureKey::Nhg(_) => "fdb_nhg",
        CurrentFailureKey::Managed(_) => "managed_netdev",
    }
}

fn current_failure_class(class: FailureClass) -> &'static str {
    match class {
        FailureClass::Transient | FailureClass::Conflict => "transient",
        FailureClass::Permanent => "permanent",
    }
}

fn retain_current_failures_for_plan(
    failures: &mut BTreeMap<CurrentFailureKey, CurrentFailure>,
    plan: &Plan,
    bum_rewrite: &RetrySchedule<u32>,
    snapshot: &KernelSnapshot,
) {
    let planned: BTreeMap<_, _> = plan
        .ops
        .iter()
        .map(|op| (current_failure_key(op), op))
        .collect();
    failures.retain(|key, failure| {
        // A failed rewrite of a flooding port has no op while it waits.
        if matches!(key, CurrentFailureKey::Bum(ifindex) if bum_rewrite.next_due_for(*ifindex).is_some())
        {
            return true;
        }
        match planned.get(key) {
            Some(op) => *op == &failure.op,
            // An incomplete link list can hide the port or device.
            None => match key {
                CurrentFailureKey::Bum(port) => {
                    snapshot.link_dump_incomplete || snapshot.hold_bum_port(*port)
                }
                CurrentFailureKey::AcGate(_) | CurrentFailureKey::Managed(_) => {
                    snapshot.link_dump_incomplete
                }
                _ => false,
            },
        }
    });
}

fn bounded_apply_error(error: &str) -> String {
    const MAX_BYTES: usize = 256;
    let end = error.floor_char_boundary(error.len().min(MAX_BYTES));
    error[..end].chars().filter(|c| !c.is_control()).collect()
}

/// Move FDB work that failed before behind the rest, so that a device or MAC
/// whose check never gets an answer cannot stop every pass ahead of it. VNIs
/// without a failure run first, then the VNI whose last failure is oldest; the
/// same order applies inside a VNI. `retry` gives an item's VNI and its retry
/// deadline, or `None` for work that is never moved.
fn sort_failed_last<T>(
    items: &mut [T],
    retry: impl Fn(&T) -> Option<(EvpnInstanceId, Option<u64>)>,
) {
    let mut last_failure: BTreeMap<EvpnInstanceId, Option<u64>> = BTreeMap::new();
    for (vni, due) in items.iter().filter_map(&retry) {
        let last = last_failure.entry(vni).or_default();
        *last = (*last).max(due);
    }
    items.sort_by_key(|item| {
        retry(item).map_or((None, None), |(vni, due)| (last_failure[&vni], due))
    });
}

/// Every mutation that writes an FDB row or flood destination. An
/// unknown outcome is held for the next snapshot to settle and withholds
/// the rest of that pass's FDB plan.
fn is_fdb_write(op: &DataplaneOp) -> bool {
    matches!(
        op,
        DataplaneOp::AddRemoteFdb { .. }
            | DataplaneOp::UpdateRemoteFdb { .. }
            | DataplaneOp::RemoveRemoteFdb { .. }
            | DataplaneOp::AddPeerSyncFdb { .. }
            | DataplaneOp::RemovePeerSyncFdb { .. }
            | DataplaneOp::AddFloodFdb { .. }
            | DataplaneOp::RemoveFloodFdb { .. }
            | DataplaneOp::InstallFdbNhg { .. }
            | DataplaneOp::RemoveFdbNhg { .. }
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FdbSettlement {
    /// The attempt's own target is in the kernel.
    Applied,
    /// The pre-attempt row still stands.
    Retry,
    /// Another writer's row, shape, or `nh_id` holds the key.
    Replaced,
}

/// `true` when `row` is the marked row with exactly this shape.
fn row_is_ours(row: &KernelFdbEntry, nh_id: Option<u32>, dst: Option<IpAddr>) -> bool {
    row.is_extern_learned() && row.nh_id == nh_id && row.dst == dst
}

/// `true` when `row` is our marked row pointing at this group's nexthop.
fn row_names_group(
    row: &KernelFdbEntry,
    group_key: crate::group_state::AliasGroupKey,
    state: &ActorState,
) -> bool {
    state
        .groups
        .group(&group_key)
        .is_some_and(|group| row_is_ours(row, Some(group.id), None))
}

/// `true` for our marked remote row with no bridge-master leg — the
/// VXLAN self row landed but the two-leg write is incomplete.
fn row_is_self_only(row: &KernelFdbEntry) -> bool {
    row.is_extern_learned() && row.nh_id.is_none() && !row.flags.master
}

/// Compare this attempt with the fresh row and the value owned before the write.
#[expect(
    clippy::too_many_lines,
    reason = "one match keeps every FDB write shape's settlement rule together"
)]
fn fdb_attempt_outcome(
    op: &DataplaneOp,
    snapshot: &KernelSnapshot,
    state: &ActorState,
) -> FdbSettlement {
    use FdbSettlement::{Applied, Replaced, Retry};
    let prior = |vni: EvpnInstanceId, mac: MacAddress, vlan: Option<u16>| {
        state
            .owned
            .get(vni, mac)
            .filter(|entry| entry.vlan == vlan)
            .and_then(OwnedEntry::last_applied_dst)
    };
    // A marked row still carrying `prior` is the one the attempt
    // targeted; anything else that occupies the key replaced it.
    match op {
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
        } => match snapshot.find_fdb_in_vlan(*vni, *mac, *vlan) {
            None => Retry,
            Some(row) if row.is_repaired_self() => Replaced,
            // The write programs the VXLAN self leg and the bridge
            // master leg; a marked self row without the master leg is
            // incomplete and does not forward.
            Some(row) if row_is_ours(row, None, Some(*dst)) && row.flags.master => Applied,
            Some(row) if row_is_ours(row, None, Some(*dst)) => Retry,
            Some(row)
                if prior(*vni, *mac, *vlan)
                    .is_some_and(|dst| row_is_ours(row, None, Some(dst))) =>
            {
                Retry
            }
            // A tracked key whose VXLAN SELF leg is missing now shows
            // only unproven bridge masters. That is the scoped SELF
            // repair's state, not another writer's row: keep the
            // receipt so the next pass repairs or withdraws just our
            // leg instead of replacing the masters.
            Some(row) if unproven_master_only(row) && prior(*vni, *mac, *vlan).is_some() => Retry,
            Some(_) => Replaced,
        },
        DataplaneOp::RemoveRemoteFdb { vni, mac, vlan, .. } => {
            let prior = prior(*vni, *mac, *vlan)
                .map(Some)
                .or_else(|| state.adopted_fdb.get(&(*vni, *vlan, *mac)).copied());
            match snapshot.find_fdb_in_vlan(*vni, *mac, *vlan) {
                None => Applied,
                Some(row) if prior.is_some_and(|dst| row.matches_adopted(dst)) => Retry,
                Some(_) => Replaced,
            }
        }
        DataplaneOp::InstallFdbNhg {
            vni,
            mac,
            vlan,
            group_key,
            ..
        } => match snapshot.find_fdb_in_vlan(*vni, *mac, *vlan) {
            // A dump can miss a live row. Own the key until a write or
            // delete with a confirmed reply proves its state. A plain claim
            // stays plain: its delete goes by MAC and removes either shape.
            None if prior(*vni, *mac, *vlan).is_some()
                || state.adopted_fdb.contains_key(&(*vni, *vlan, *mac)) =>
            {
                Retry
            }
            None => Applied,
            Some(row)
                if row_names_group(row, *group_key, state)
                    && (row.is_repaired_self()
                        || !state.repaired_self.contains(&(*vni, *vlan, *mac))) =>
            {
                Applied
            }
            // The plain row a conversion replaces still stands.
            Some(row)
                if prior(*vni, *mac, *vlan)
                    .map(Some)
                    .or_else(|| state.adopted_fdb.get(&(*vni, *vlan, *mac)).copied())
                    .is_some_and(|dst| row.matches_adopted(dst)) =>
            {
                Retry
            }
            Some(_) => Replaced,
        },
        DataplaneOp::RemoveFdbNhg {
            vni,
            mac,
            vlan,
            group_key,
        } => match snapshot.find_fdb_in_vlan(*vni, *mac, *vlan) {
            // The diff repeats the delete even without a row; only its
            // reply releases the group.
            None => Retry,
            Some(row) if unproven_master_only(row) => Retry,
            Some(row) if row_names_group(row, *group_key, state) => Retry,
            Some(_) => Replaced,
        },
        DataplaneOp::AddPeerSyncFdb {
            vni,
            mac,
            vlan,
            ifindex,
        } => match snapshot.local_fdb.get(&(*vni, *vlan, *mac)) {
            Some((port, row)) if port == ifindex && row_is_ours(row, None, None) => Applied,
            Some(_) => Replaced,
            // The read can have skipped the row. With a record, the diff
            // writes it again or removes it.
            None => Applied,
        },
        DataplaneOp::RemovePeerSyncFdb {
            vni,
            mac,
            vlan,
            ifindex,
        } => match snapshot.local_fdb.get(&(*vni, *vlan, *mac)) {
            // Repeating the delete is safe, whether or not the read skipped
            // the row.
            None => Retry,
            Some((port, row)) if port == ifindex && row_is_ours(row, None, None) => Retry,
            Some(_) => Replaced,
        },
        // The same for flood rows.
        DataplaneOp::AddFloodFdb { vni, .. } => match snapshot.flood(*vni) {
            Some(entry) if !entry.owned => Replaced,
            _ => Applied,
        },
        DataplaneOp::RemoveFloodFdb { vni, .. } => match snapshot.flood(*vni) {
            Some(entry) if !entry.owned => Replaced,
            _ => Retry,
        },
        _ => Retry,
    }
}

/// Combined snapshot row that keeps only unproven `extern_learn`
/// bridge-master legs: no VXLAN SELF destination, no nexthop ID, and
/// no positive ownership stamp on either leg. Mainline kernels never
/// round-trip `NDA_PROTOCOL` for FDB rows, so a master-only row after
/// our SELF leg disappears matches this shape exactly. A tracked or
/// wanted key may use it to add the SELF leg; the masters themselves are
/// never written, adopted, stamped or deleted.
fn unproven_master_only(entry: &crate::snapshot::KernelFdbEntry) -> bool {
    entry.flags.master
        && !entry.flags.self_flag
        && entry.is_extern_learned()
        && !entry.is_owned_remote()
        && entry.dst.is_none()
        && entry.nh_id.is_none()
        && !entry.is_repaired_self()
}

/// `(VNI, MAC)` key set used by the scoped tracked-SELF ledger.
type FdbKeySet = BTreeSet<(EvpnInstanceId, MacAddress)>;
/// `(VNI, VLAN, MAC)` key used by keyed remote-FDB confirmation and adopted reap.
type FdbVlanKey = (EvpnInstanceId, Option<u16>, MacAddress);
/// The real row and the planner's view of it (see `self_only_rows`).
type SelfOnlyRows = BTreeMap<FdbVlanKey, (KernelFdbEntry, Option<KernelFdbEntry>)>;

/// Key of an instance's flood entry.
const fn flood_key(vni: EvpnInstanceId) -> FdbVlanKey {
    (vni, None, ZERO_MAC)
}

/// Maximum keyed `RTM_GETNEIGH` confirmation lookups issued per normal
/// reconcile pass when a full `AF_BRIDGE` dump returns partial or suspect
/// entries for owned/adopted remote MACs. Remaining keys wait for one
/// soon follow-up pass without growing backoff.
const MAX_REMOTE_FDB_CONFIRM_LOOKUPS_PER_PASS: usize = 1_000;
/// Maximum wall time spent on keyed remote-FDB confirmation lookups in one
/// normal reconcile pass so slow kernels cannot stall reconciliation.
const MAX_REMOTE_FDB_CONFIRM_DURATION_PER_PASS: Duration = Duration::from_secs(1);

/// What the keyed lookups of one pass have used of its limits.
#[derive(Debug, Default)]
struct LookupBudget {
    lookups: usize,
    spent: Duration,
}

impl LookupBudget {
    fn exhausted(&self) -> bool {
        self.lookups >= MAX_REMOTE_FDB_CONFIRM_LOOKUPS_PER_PASS
            || self.spent >= MAX_REMOTE_FDB_CONFIRM_DURATION_PER_PASS
    }

    async fn spend<T>(&mut self, lookup: impl Future<Output = T>) -> T {
        let started = Instant::now();
        let answer = lookup.await;
        self.lookups += 1;
        self.spent += started.elapsed();
        answer
    }
}

/// Initial backoff after a real kernel/socket lookup error during remote-FDB
/// confirmation (doubles up to [`REMOTE_FDB_CONFIRM_BACKOFF_MAX`]).
const REMOTE_FDB_CONFIRM_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// Ceiling for remote-FDB confirmation error backoff.
const REMOTE_FDB_CONFIRM_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// True when the full-dump `row` for an owned remote MAC would cause this pass
/// to drop ownership or report a foreign takeover, so a keyed lookup must
/// confirm kernel truth first.
fn needs_remote_fdb_confirm(
    owned: &OwnedEntry,
    self_only: bool,
    row: Option<&crate::snapshot::KernelFdbEntry>,
) -> bool {
    match row {
        None => self_only,
        Some(r) if r.is_owned_remote() => false,
        Some(r) if self_only => {
            let receipt_dst = match owned.kind {
                OwnedEntryKind::SingleDst { dst, .. } => Some(dst),
                OwnedEntryKind::FdbNhg { .. } => None,
            };
            !(r.is_repaired_self() && r.dst == receipt_dst)
        }
        Some(_) => true,
    }
}

/// Whether this MAC is wanted at exactly this VLAN.
fn wants_remote_fdb(
    desired: &RemoteMacTable,
    instances: &EvpnInstanceTable,
    vni: EvpnInstanceId,
    vlan: Option<u16>,
    mac: MacAddress,
) -> bool {
    desired.get(vni, mac).is_some()
        && instances.get(vni).is_some_and(|instance| {
            instance.bridge_vlan.map(rustbgpd_evpn::BridgeVlan::as_u16) == vlan
        })
}

/// Key of the row that a remote-FDB plan op writes or deletes, if any.
fn remote_fdb_key(op: &DataplaneOp) -> Option<FdbVlanKey> {
    match op {
        DataplaneOp::AddRemoteFdb { vni, mac, vlan, .. }
        | DataplaneOp::UpdateRemoteFdb { vni, mac, vlan, .. }
        | DataplaneOp::RemoveRemoteFdb { vni, mac, vlan, .. }
        | DataplaneOp::InstallFdbNhg { vni, mac, vlan, .. }
        | DataplaneOp::RemoveFdbNhg { vni, mac, vlan, .. } => Some((*vni, *vlan, *mac)),
        _ => None,
    }
}

#[cfg(test)]
mod current_failure_tests {
    use super::{
        CurrentFailure, FailureClass, bounded_apply_error, current_failure_class,
        current_failure_key, retain_current_failures_for_plan,
    };
    use crate::backoff::RetrySchedule;
    use crate::dataplane::DataplaneOp;
    use crate::diff::Plan;
    use rustbgpd_evpn::{EthernetSegmentIdentifier, EthernetTagId, EvpnInstanceId, MacAddress};
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    #[test]
    fn conversion_plan_keeps_distinct_same_mac_remove_and_add_failures() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([1; 6]);
        let remove = DataplaneOp::RemoveFdbNhg {
            vni,
            mac,
            vlan: None,
            group_key: crate::group_state::AliasGroupKey::new(
                vni,
                EthernetSegmentIdentifier::new([1; 10]),
                EthernetTagId(0),
            ),
        };
        let add = DataplaneOp::AddRemoteFdb {
            vni,
            mac,
            vlan: None,
            dst: "192.0.2.1".parse::<IpAddr>().unwrap(),
        };
        let mut failures = BTreeMap::from([
            (
                current_failure_key(&remove),
                CurrentFailure {
                    op: remove.clone(),
                    class: FailureClass::Permanent,
                    error: Some("remove rejected".into()),
                    sequence: 1,
                },
            ),
            (
                current_failure_key(&add),
                CurrentFailure {
                    op: add.clone(),
                    class: FailureClass::Transient,
                    error: None,
                    sequence: 2,
                },
            ),
        ]);
        let mut plan = Plan {
            ops: vec![remove, add],
            ..Default::default()
        };
        retain_current_failures_for_plan(
            &mut failures,
            &plan,
            &RetrySchedule::new(),
            &crate::KernelSnapshot::new(),
        );
        assert_eq!(failures.len(), 2);
        plan.ops.remove(0);
        retain_current_failures_for_plan(
            &mut failures,
            &plan,
            &RetrySchedule::new(),
            &crate::KernelSnapshot::new(),
        );
        assert_eq!(failures.len(), 1);
        assert!(failures.contains_key(&current_failure_key(&plan.ops[0])));
    }

    #[test]
    fn vlan_bundle_sibling_removes_have_distinct_current_keys() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([1; 6]);
        let first = DataplaneOp::RemovePeerSyncFdb {
            vni,
            mac,
            vlan: Some(10),
            ifindex: 5,
        };
        let second = DataplaneOp::RemovePeerSyncFdb {
            vni,
            mac,
            vlan: Some(20),
            ifindex: 5,
        };
        assert_ne!(current_failure_key(&first), current_failure_key(&second));
    }

    #[test]
    fn permanent_error_projection_is_utf8_safe_and_strips_controls() {
        let input = format!("{}é\nsecret", "x".repeat(255));
        let bounded = bounded_apply_error(&input);
        assert_eq!(bounded.len(), 255);
        assert!(!bounded.contains('é'));
        assert!(!bounded.contains('\n'));
        assert_eq!(bounded_apply_error("a\tb\r\nc"), "abc");
        assert_eq!(current_failure_class(FailureClass::Conflict), "transient");
    }
}

impl ManagedNetdevOpKey {
    fn new(kind: u8, name: &str) -> Self {
        let mut out = Self {
            kind,
            len: u8::try_from(name.len().min(rustbgpd_evpn::MAX_IFNAME_LEN)).unwrap_or(0),
            name: [0; rustbgpd_evpn::MAX_IFNAME_LEN],
        };
        for (idx, byte) in name
            .as_bytes()
            .iter()
            .copied()
            .take(rustbgpd_evpn::MAX_IFNAME_LEN)
            .enumerate()
        {
            out.name[idx] = byte;
        }
        out
    }
}

struct ReconcileReportPayload {
    instance_status: Vec<InstanceDataplaneStatus>,
    applied: Vec<AppliedOp>,
    failed: Vec<FailedOp>,
    bum_enforcement: Vec<rustbgpd_evpn::BumEnforcementStatus>,
    ip_vrf_status: Vec<rustbgpd_evpn::IpVrfDataplaneStatus>,
    ip_vrf_routes: Option<rustbgpd_evpn::ip_vrf::IpVrfRouteDump>,
    managed_netdevs: Vec<ManagedNetdevStatus>,
}

/// Tunable cadence for the reconcile loop. Production values come from
/// ADR-0054 §6; tests construct `Self::for_tests()` for a tighter
/// rhythm under `tokio::time::pause()`.
#[derive(Debug, Clone, Copy)]
pub struct ReconcileActorConfig {
    /// Periodic full-dump cadence. ADR default 60 s.
    pub periodic_dump: Duration,
    /// Coalescing window after a watch / event wake — additional
    /// signals received inside this window are folded into the same
    /// reconcile pass. Defaults to 50 ms; tests can set 0 for
    /// determinism.
    pub coalesce_window: Duration,
    /// Bounded shutdown drain timeout. ADR default 5 s.
    pub drain_timeout: Duration,
    /// Initial dump skipped — used by tests that want to drive dumps
    /// purely through events.
    pub skip_initial_dump: bool,
    /// Apply `SetBumPortFlags` ops to the kernel (Gate 8b). When
    /// `false` (default), the actor still computes the resolved
    /// `BumPortFlagPlan` and surfaces it via `DataplaneReport.
    /// bum_enforcement` for operator visibility, but never emits the
    /// kernel-mutation ops — same observe-only posture Gate 8 ships.
    /// Operators flip this to `true` once the privileged-runner soak
    /// validates enforcement on their kernel.
    pub apply_bum_enforcement: bool,
    /// ADR-0079: how long adopted-but-unclaimed single-dst FDB rows
    /// keep forwarding before the reap. Matches FRR zebra's
    /// graceful-restart route-sweep deferral default (`-K`, 500 s) —
    /// long enough for BGP to re-establish and re-announce a
    /// still-desired MAC, whose re-install re-claims the row and
    /// exempts it. Tests inject a short / zero value.
    pub fdb_adoption_reap_deferral: Duration,
    /// ADR-0079: how long adopted-but-unclaimed L3 rows (VRF routes,
    /// L3 neighbors, L3VXLAN FDB) keep forwarding before the reap.
    /// Same 500 s FRR-parity rationale as the FDB deferral — long
    /// enough for BGP to re-establish and re-announce a still-desired
    /// Type 5, whose replace-semantics re-install re-claims the rows
    /// and exempts them. Tests inject a short / zero value.
    pub l3_adoption_reap_deferral: Duration,
}

impl ReconcileActorConfig {
    /// Production defaults (ADR-0054 §6/§7).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            periodic_dump: Duration::from_mins(1),
            coalesce_window: Duration::from_millis(50),
            drain_timeout: Duration::from_secs(5),
            skip_initial_dump: false,
            apply_bum_enforcement: false,
            fdb_adoption_reap_deferral: Duration::from_secs(500),
            l3_adoption_reap_deferral: Duration::from_secs(500),
        }
    }

    /// Test-friendly defaults — everything compressed so paused-time
    /// tests don't need to advance virtual time by minutes.
    #[must_use]
    pub const fn for_tests() -> Self {
        Self {
            periodic_dump: Duration::from_mins(1), // explicit advance in tests
            coalesce_window: Duration::from_millis(0),
            drain_timeout: Duration::from_secs(5),
            skip_initial_dump: false,
            apply_bum_enforcement: false,
            // Production-length deferral by default; reap tests
            // override with zero to make the reap fire immediately.
            fdb_adoption_reap_deferral: Duration::from_secs(500),
            l3_adoption_reap_deferral: Duration::from_secs(500),
        }
    }
}

impl Default for ReconcileActorConfig {
    fn default() -> Self {
        Self::production()
    }
}

/// The actor.
///
/// Constructed once at daemon startup; the daemon spawns
/// [`ReconcileActor::run`] on a dedicated tokio task. The actor exits
/// cleanly when the cancellation token fires, draining owned remote
/// FDB entries within `drain_timeout`.
pub struct ReconcileActor<D: Dataplane> {
    dataplane: D,
    intent_rx: watch::Receiver<Arc<DataplaneIntent>>,
    report_tx: mpsc::Sender<DataplaneReport>,
    shutdown: CancellationToken,
    config: ReconcileActorConfig,
    state: ActorState,
}

/// One FDB-family write whose kernel acknowledgement was lost. The
/// next snapshot settles it by this exact shape; current intent never
/// decides it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingFdbAttempt {
    /// One planned FDB/NHG operation.
    Op(DataplaneOp),
    /// One guarded SELF-only write: the exact destination the receipt
    /// expected and the one it wanted afterwards.
    SelfLeg {
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        expected: Option<IpAddr>,
        want: Option<IpAddr>,
        receipt: SelfReceiptAction,
    },
}

/// Receipt effect of a successful SELF-only write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelfReceiptAction {
    /// Record a single-dst receipt at the attempted destination and
    /// mark it repaired.
    Own,
    /// Keep the existing receipt and mark it repaired.
    Keep,
    /// Withdraw the receipt and drop the repair marker.
    Drop,
}

/// Outcome of revalidating one owned L3 withdrawal against a complete
/// census.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum L3Withdrawal {
    /// The exact owned row is present under the original identity.
    Exact,
    /// The row is proven gone; retire the bookkeeping without a write.
    Absent,
    /// Another writer's row now occupies the key, or the value changed;
    /// relinquish ownership without deleting.
    Foreign,
    /// The census could not prove the row or the original VRF/device
    /// identity. Keep ownership and issue no write.
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum InventoryRead {
    Topology,
    VrfReadiness,
    RouteObservations,
    Snapshot,
    L2Nexthops,
    L3Nexthops,
    L3Write,
    /// Not a failed read: the last one left routes out whose state is
    /// still open, so another one must follow.
    SkippedRoutes,
    /// Likewise: the last lists did not settle what a port on a VLAN-aware
    /// bridge must do with BUM frames.
    BumPorts,
}

/// A route is withdrawn when this many complete reads in a row leave it
/// out, even if no lookup confirms that it is gone.
const MAX_MISSED_READS: u8 = 3;
/// Passes in a row whose incomplete link list hides a port that must be
/// blocked before the daemon warns, and the least time between two warnings.
const HIDDEN_PORT_PASSES: u32 = 3;
const HIDDEN_PORT_WARN_INTERVAL: Duration = Duration::from_mins(10);
/// Rounds without progress after which the rows of an instance that leaves its
/// VLAN stay, and the pause before each further round.
const REBOUND_ATTEMPTS: u32 = 3;
const REBOUND_RETRY_PAUSE: Duration = Duration::from_millis(200);
/// How long one instance may take before the others have their turn, and how
/// long all of them may go on without progress.
const REBOUND_TURN: Duration = Duration::from_secs(2);
const REBOUND_TIME_LIMIT: Duration = Duration::from_secs(5);
/// Refused writes in a row after which a port counts as unable to suppress BUM
/// flooding. The kernel also refuses a port that has just left its bridge. For
/// that to use up three attempts, the port must leave within a few milliseconds
/// of each write, and be back in the next link list each time.
const BUM_SUPPRESS_ATTEMPTS: u32 = 3;

/// Ports that must be blocked while an incomplete link list hides a link that
/// the daemon needs for that.
#[derive(Debug, Default)]
struct HiddenPorts {
    /// The number of passes in a row, for each port.
    passes: BTreeMap<String, u32>,
    /// Whether the daemon warned since the last complete list.
    warned: bool,
    /// The last warning, kept after a complete list to limit the rate.
    warned_at: Option<Instant>,
}
/// Missing routes one pass may ask the kernel about.
const MAX_ROUTE_LOOKUPS: usize = 10_000;
/// A pass asks about no further route after this much time. The last one
/// asked about can take another second.
const ROUTE_LOOKUP_BUDGET: Duration = Duration::from_secs(1);

/// Why a retired tagged nexthop ID is still waiting in `pending_deletes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingDeleteState {
    /// Newly retired; checked on the next drain pass immediately.
    Fresh,
    /// Census showed no reference, but `del_nexthop` returned a transient or
    /// conflict error; retried on subsequent drain passes.
    DeleteFailed,
    /// Census confirmed a live FDB or nexthop-group reference; skipped on
    /// ordinary drains and re-checked on the `periodic_dump` drift cadence.
    HeldByReference,
}

/// Result of one [`ReconcileActor::collect_unreferenced_nexthops`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CollectOutcome {
    all_deleted: bool,
    census_ran: bool,
    census_failed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortDrainOutcome {
    Clean,
    Incomplete,
}

/// Last VXLAN target for one bridge/VLAN binding. Leaving the bridge or
/// losing a tunnel mapping does not delete the device's SELF entries.
#[derive(Debug)]
struct BoundVxlan {
    ifindex: u32,
    fixed: bool,
    gone: bool,
}

/// Internal mutable state — separated so [`ReconcileActor::reconcile_once`]
/// borrows it disjointly from `dataplane`.
#[derive(Debug)]
struct ActorState {
    current_apply_failures: BTreeMap<CurrentFailureKey, CurrentFailure>,
    current_failure_sequence: u64,
    progress: WorkerProgress,
    owned: OwnedSet,
    /// The one FDB write whose kernel outcome is unknown
    /// ([`DataplaneError::Unconfirmed`]), settled by the next snapshot.
    pending_fdb_attempt: Option<PendingFdbAttempt>,
    l3_census: l3_census::L3CensusIndex,
    /// Retry schedule for FDB ops, keyed by `(VNI, MAC)`.
    retry: RetrySchedule<(EvpnInstanceId, MacAddress)>,
    /// A failed read can precede every op, including on cold start.
    inventory_retry: RetrySchedule<InventoryRead>,
    /// Flood-row ops keyed by `(VNI, dst)`: one VNI's zero-MAC entry
    /// holds many destinations, so they cannot share the `(VNI, MAC)`
    /// schedule without one remote's backoff gating another's.
    flood_retry: RetrySchedule<(EvpnInstanceId, IpAddr)>,
    flood_permanent_failures: BTreeMap<(EvpnInstanceId, IpAddr), DataplaneOp>,
    /// VNIs with a flood or remote-MAC failure that reported
    /// [`DataplaneError::LinkNotFound`] because their VXLAN target was
    /// absent. The first later probe that resolves the target clears
    /// the VNI's remembered failures so the same operation is attempted
    /// again. The VNI stays here while its instance is absent (there is
    /// no probe to resolve the target) until no remembered flood or MAC
    /// failure for it remains.
    waiting_for_vxlan_target: BTreeSet<EvpnInstanceId>,
    /// VNIs already warned as foreign-blocked flood lists.
    warned_foreign_flood: BTreeSet<EvpnInstanceId>,
    /// ADR-0079: `extern_learn` zero-MAC flood destinations adopted from
    /// the first snapshot on managed VNIs; reaped with `adopted_fdb`
    /// unless a desired IMET re-claims them first.
    adopted_flood: BTreeSet<(EvpnInstanceId, IpAddr)>,
    adopted_peer_sync: BTreeMap<(EvpnInstanceId, Option<u16>, MacAddress), u32>,
    /// Per-op-fingerprint suppression for permanent FDB failures.
    /// Keyed by `(VNI, MAC)`; the value is the exact [`DataplaneOp`]
    /// that hit the permanent failure (e.g.,
    /// `AddRemoteFdb { dst: X }`).
    ///
    /// The actor consults this in apply: if the *current* op for
    /// `(VNI, MAC)` equals the recorded op, suppress the apply.
    /// When the operator changes the route — different remote VTEP
    /// after MAC mobility, different op kind because the entry
    /// transitioned add→update→remove — the equality fails and the
    /// op is re-attempted. This is per-key, fingerprint-based: an
    /// unrelated `RemoteMacTable` change for *other* keys does not
    /// clear suppression on the failed key, which is what
    /// generation-wide clearing would do.
    permanent_failures: BTreeMap<(EvpnInstanceId, MacAddress), DataplaneOp>,
    /// Retry schedule for Gate 8b BUM port-flag ops, keyed by
    /// CE-port ifindex. Independent from the FDB schedule so the
    /// two op shapes never collide on the key space.
    bum_retry: RetrySchedule<u32>,
    /// Per-ifindex permanent-failure suppression for BUM port-flag
    /// ops. Same fingerprint-equality semantics as the FDB map: a
    /// new flag triplet for the same ifindex clears the suppression.
    bum_permanent_failures: BTreeMap<u32, DataplaneOp>,
    /// BUM ports whose last `SetBumPortFlags` returned `Unconfirmed`
    /// (timeout or closed reply stream). Port identity lives in
    /// `last_bum_ports` (retained for both `last_bum_plan` and
    /// `bum_unconfirmed`). Observed flood flags settle or retry the ports in
    /// this set. Confirmed suppression and refused trunks also get
    /// observed-state repair (`bum_rewrite`).
    bum_unconfirmed: BTreeSet<u32>,
    /// Last complete VLAN enforcement verdicts, separate from the topology
    /// probes that authorize known-unicast writes and cleanup.
    vlan_bum_failures: BTreeMap<EvpnInstanceId, String>,
    warned_extra_vlans: BTreeSet<(u32, u16)>,
    /// Pace repeated drift repairs independently of `bum_retry` until a
    /// complete dump shows the expected flags or the plan changes.
    bum_rewrite: RetrySchedule<u32>,
    /// Rewrites planned in a row for each port in `bum_rewrite`. Its own count
    /// also grows when a dump proves nothing.
    bum_rewrite_counts: BTreeMap<u32, u32>,
    /// How often in a row the kernel refused suppression on a port that a
    /// complete link list shows in its bridge (see [`BUM_SUPPRESS_ATTEMPTS`]).
    /// Only ports that such a list shows and that must suppress are here. Only
    /// a write that took effect resets it: its acknowledgment, or the list
    /// that settles its lost reply. Flags that another program set do not.
    bum_refusals: BTreeMap<u32, u32>,
    hidden_ports: HiddenPorts,
    /// Retry schedule for single-active AC-gate `SetAcPortState`
    /// ops, keyed by AC-port ifindex. Independent from the BUM
    /// schedule even though both are ifindex-keyed — the two op
    /// shapes target the same port namespace but must not share
    /// backoff state.
    ac_gate_retry: RetrySchedule<u32>,
    /// Per-ifindex permanent-failure suppression for AC-gate ops.
    /// Same fingerprint-equality semantics as the BUM map: a new
    /// desired state for the same ifindex clears the suppression.
    ac_gate_permanent_failures: BTreeMap<u32, DataplaneOp>,
    /// When refused port, FDB and L3 writes were last let through once more.
    last_refusal_retry: Option<Instant>,
    /// AC ports whose last `SetAcPortState` returned `Unconfirmed`. Port
    /// identity lives in `last_ac_gate_managed`, which keeps them as blocked.
    ac_gate_unconfirmed: BTreeSet<u32>,
    /// Whether the most recent `drain()` confirmed every BUM and AC-gate
    /// bridge-port restore (never `Clean` while any port remained unknown or
    /// failed to restore).
    last_drain_ports: PortDrainOutcome,
    /// AC ports under gate management as of the last reconcile pass
    /// (ifindex → name, bridge and desired blocked). Used ONLY to
    /// restore ports that *leave* management to `BR_STATE_FORWARDING` (ES/binding
    /// removed, redundancy mode flipped, shutdown) — never for
    /// change detection, which diffs desired against the *observed*
    /// port state each pass because the kernel rewrites bridge-port
    /// state on carrier transitions (see `crate::ac_gate`).
    last_ac_gate_managed: BTreeMap<u32, crate::ac_gate::AcGateManagedPort>,
    /// Bound AC interface names we've already warned about for
    /// failing to resolve to a bridge port. Same new-entry-only
    /// discipline as `warned_ipv6_fallback`: warn when a name enters
    /// the unresolved set, prune when it resolves so a later
    /// re-entry warns afresh.
    warned_unresolved_ac_gates: BTreeSet<String>,
    /// Bound AC interface names we've already warned about because
    /// the observed bridge-port state is STP-owned. Pruned when the
    /// port returns to a rustbgpd-owned state so a later conflict
    /// warns afresh.
    warned_stp_ac_gates: BTreeSet<String>,
    /// Retry schedule for ADR-0059 slice 3b `UpdateFdbNhgMembers`
    /// ops, keyed by [`crate::group_state::AliasGroupKey`]. Group-level ops have no
    /// natural `(VNI, MAC)` identity, so they need their own key
    /// space — without it, every group update within the same VNI
    /// would collide on a placeholder all-zeros MAC.
    nhg_retry: RetrySchedule<crate::group_state::AliasGroupKey>,
    /// Per-group permanent-failure suppression for
    /// `UpdateFdbNhgMembers`. Same fingerprint-equality semantics as
    /// the FDB / BUM maps: a different member set on the same
    /// `AliasGroupKey` clears the suppression. So does each drift check.
    nhg_permanent_failures: BTreeMap<crate::group_state::AliasGroupKey, DataplaneOp>,
    /// Set when a drift check cleared refused nexthop-group ops: the next
    /// pass, which runs them again, is due now.
    nhg_refusals_due: Option<Instant>,
    /// Retry schedule for ADR-0091 managed-netdev bridge ops, keyed
    /// by `(op-kind, bridge-name)`. Separate from FDB placeholder
    /// keys so two bridge lifecycle failures cannot suppress each
    /// other or collide with non-FDB report placeholders.
    managed_retry: RetrySchedule<ManagedNetdevOpKey>,
    /// Retry schedule for Gate 9 L3 (IP-VRF) ops, keyed by
    /// [`L3OpKey`]. Mirrors the L2 schedules (100 ms → 5 s + jitter,
    /// cleared on success): without it a transiently failing L3 op
    /// (e.g. `EBUSY`) re-applied on every reconcile wake with zero
    /// backoff, hammering netlink and blocking the ADR-0079 reap on
    /// each pass.
    l3_retry: RetrySchedule<L3OpKey>,
    /// Managed creates also depend on the identity of a wrong-kind parent.
    managed_permanent_failures: BTreeMap<ManagedNetdevOpKey, ManagedFailure>,
    /// Locally unreferenced nexthops awaiting kernel reference checks and deletion.
    /// Keep their allocator slots reserved until a delete is acknowledged.
    pending_deletes: BTreeMap<u32, PendingDeleteState>,
    /// Timestamp of the last completed census that left at least one
    /// `HeldByReference` pending delete; gates re-checks to `periodic_dump`.
    last_held_delete_check: Option<Instant>,
    /// `(VNI, MAC)` keys we've already warned about for the
    /// ADR-0059 IPv6-alias fallback. The diff pass emits the set of
    /// keys *currently* in fallback on every reconcile; the actor
    /// only logs the warn for keys that newly entered fallback this
    /// pass. Keys that drop out of fallback (entry went v4-only, or
    /// was withdrawn) are also pruned so a future re-entry produces
    /// a fresh warn.
    warned_ipv6_fallback: BTreeSet<(EvpnInstanceId, MacAddress)>,
    /// LAN-283: `(VNI, MAC)` keys currently withheld because a
    /// foreign kernel FDB row occupies the exact key. Same warn-once
    /// discipline as `warned_ipv6_fallback` — warn (and count) when a
    /// key enters the blocked set, prune when it leaves so a later
    /// re-block warns fresh.
    warned_foreign_fdb: BTreeSet<(EvpnInstanceId, MacAddress)>,
    /// LAN-283: L3 op keys currently withheld because a foreign
    /// kernel row occupies the exact key (route / neighbor / L3VXLAN
    /// FDB). Same warn-once discipline as `warned_foreign_fdb`.
    warned_foreign_l3: BTreeSet<L3OpKey>,
    /// Errors already logged for repairs of lost rows. Cleared once no row is
    /// lost.
    l3_repair_errors: BTreeSet<(IpVrfId, String)>,
    /// When each lost neighbor was last tried. One pass looks up only some, so
    /// the most recent ones go last.
    l3_neighbors_tried: BTreeMap<L3RowKey, u64>,
    /// L3VXLAN Router-MAC FDB keys that already logged a drift-repair warning
    /// and must stay at `debug!` until one full census observes the expected
    /// kernel row intact.
    warned_l3_fdb_drift: BTreeSet<(u32, MacAddress)>,
    /// Router MAC rows whose repair the kernel refused, for the report. Their
    /// retry runs on backoff.
    refused_l3_fdb_repairs: BTreeMap<(u32, MacAddress), IpVrfId>,
    /// LAN-290: NHIDs inside rustbgpd's reserved ranges whose kernel
    /// object is shape-conflicting (written by a co-resident netlink
    /// agent in violation of the single-writer contract). Each ID is
    /// quarantined: reserved in the allocator so it can never be
    /// handed out (and thus never `NLM_F_REPLACE`-clobbered),
    /// excluded from adoption and every reap/delete path, and warned
    /// + counted once on first sight.
    foreign_nhids: BTreeSet<u32>,
    /// LAN-283 foreign-state deltas (replaces blocked, deletes
    /// skipped, ownership relinquished) accumulated since the last
    /// [`DataplaneReport`]. Same drain-into-Prometheus contract as
    /// `fdb_nhg_drift_since_report`.
    foreign_since_report: ForeignStateCounters,
    /// Managed-netdev rows we've already warned about for the current
    /// fail-closed condition. Pruned when the row becomes safe or
    /// disappears, so a later re-entry warns again.
    warned_managed_netdevs: BTreeSet<(ManagedNetdevClass, String, &'static str)>,
    /// Last `intent_generation` we successfully reconciled against.
    /// Reports echo this so the daemon can correlate.
    last_intent_generation: u64,
    /// Monotonic reconcile-pass counter for telemetry / debugging.
    reconcile_generation: u64,
    /// Anchor for retry-schedule millisecond timestamps. The schedule
    /// is purely about *relative* delays, so the anchor doesn't have
    /// to be wall-clock — `Instant` since `start` works.
    epoch: Instant,
    /// Last `BumPortFlagPlan` snapshot we believe is in the kernel,
    /// keyed by ifindex. Updated **per-port on apply success** so a
    /// failed port keeps its prior value and the next reconcile pass
    /// re-emits the op via `diff_flag_plans`. With
    /// `apply_bum_enforcement = false` the map tracks the
    /// last-resolved plan as the observe-only baseline so repeated
    /// reports do not emit would-have-applied diffs. Enabling kernel
    /// mutation is restart-required; a fresh actor starts with an
    /// empty baseline.
    last_bum_plan: BTreeMap<u32, crate::bum_filter::BumPortFlags>,
    /// Name and bridge ifindex each `last_bum_plan` ifindex had when it
    /// entered the plan (`None` when the snapshot named no bridge port for
    /// it). Linux resets the flags of a port that joins a bridge, so the ones
    /// that this actor wrote end with the port's stay in that bridge. See
    /// [`Self::forget_moved_ports`].
    last_bum_ports: BTreeMap<u32, Option<(String, u32)>>,
    /// Flood flags of each port as last shown by a link list or set by this
    /// actor since then. An incomplete list can lack them.
    bum_known_flags: BTreeMap<u32, crate::bum_filter::ObservedBumPortFlags>,
    /// IP-VRF routes as last reported. The next read is compared with them.
    last_ip_vrf_routes: HashMap<IpVrfId, Vec<LocalIpRouteObservation>>,
    /// Complete reads in a row that left a route out without an answer from
    /// the kernel that settles it.
    missed_reads: BTreeMap<(IpVrfId, EvpnIpPrefixValue), u8>,
    /// Last route looked up. The next pass starts after it.
    last_route_lookup: Option<(IpVrfId, EvpnIpPrefixValue)>,
    /// Last `IpVrfStatus` we observed for each configured IP-VRF, used
    /// to detect transitions (`Ready` ↔ `NotReady`, or a change in the
    /// failing-predicate set) so the per-pass `probe_ip_vrfs` call
    /// only logs when state actually changes. An IP-VRF that drops out
    /// of the intent (operator removed the `[[evpn_ip_vrfs]]` entry)
    /// is removed from this map on the next pass.
    last_ip_vrf_status: BTreeMap<IpVrfId, IpVrfStatus>,
    /// Last intent table against which cached probe verdicts were validated.
    last_ip_vrf_definitions: Option<Arc<IpVrfTable>>,
    /// Last accepted per-instance probe verdicts. A probe error carries
    /// no verdict at all, so the skipped pass reports these instead of
    /// synthesizing `NotReady` and flapping readiness (or the SVI MAC).
    /// Shared by `Arc` so a successful pass pays one reference-count
    /// bump, not a per-row clone of the map.
    last_probes: Arc<InstanceProbes>,
    /// Instance definitions `last_probes` was derived from. Verdicts are
    /// reused only for definitions that are byte-for-byte unchanged,
    /// like the IP-VRF cache above.
    last_probed_instances: Arc<EvpnInstanceTable>,
    /// Instances whose bridges and VLANs the dataplane now uses to attribute
    /// FDB rows: those of the last probe that succeeded.
    bound_instances: Arc<EvpnInstanceTable>,
    bound_vxlans: BTreeMap<EvpnInstanceId, BoundVxlan>,
    /// L3 owned set: installed routes, refcounted neighbor entries,
    /// refcounted L3VXLAN FDB entries (Gate 9 slice 6c). Updated
    /// only on successful kernel apply; a failed op leaves the
    /// in-memory state unchanged so the next reconcile pass retries.
    l3_owned: crate::l3_diff::L3OwnedState,
    /// L3 install-policy drop counts from the most recent diff pass.
    /// Reported as bounded per-VRF Prometheus labels by the daemon.
    last_l3_drop_counts: std::collections::BTreeMap<(String, String), u64>,
    /// Per-op-fingerprint suppression for permanent L3 writer
    /// failures. Same shape-equality contract as FDB suppression:
    /// retry when the desired op changes, suppress when the exact
    /// permanent-failed op recurs.
    l3_permanent_failures: BTreeMap<L3OpKey, DataplaneOp>,
    /// Refused ops that the next pass may run: a periodic check cleared them,
    /// or they repair a lost route or neighbor, which no pass suppresses.
    /// A group op among them still blocks adoption cleanup, and a repeated
    /// refusal logs at debug. A key leaves when its op succeeds, is refused
    /// again or leaves the plan. Any install of the same group row counts as
    /// the same op.
    l3_refusals_cleared: BTreeMap<L3OpKey, DataplaneOp>,
    /// ADR-0059 slice 3b: NHID allocator + per-group refcount state
    /// for FDB nexthop groups. Constructed empty; populated during
    /// the first reconcile pass by the startup-adoption helper, then
    /// by `record_success` as `InstallFdbNhg` / `UpdateFdbNhgMembers`
    /// / `RemoveFdbNhg` ops land.
    nh_id_alloc: crate::nh_id_alloc::NhIdAllocator,
    /// FDB nexthop group + per-VTEP NH refcount map (ADR-0059 slice 3b).
    /// Coordinator updates this on every apply; `compute_diff` reads it
    /// to decide whether a `UpdateFdbNhgMembers` is needed.
    groups: crate::group_state::GroupOwnedMap,
    /// L3VXLAN FDB nexthop group + per-VTEP NH refcount map for
    /// all-active ESI overlay-index Type 5 receive. Kept separate
    /// from `groups` so L2 adoption/drift/release logic cannot see
    /// L3 NHID tag ranges.
    l3_groups: crate::group_state::L3FdbNhgOwnedMap,
    /// IDs the startup-adoption pass reserved from the kernel dump but
    /// has not yet matched against a `GroupOwnedMap` entry. After the
    /// first successful reconcile, the cleanup phase walks this set
    /// and deletes anything still here (true stale state from a prior
    /// crashed daemon). Drained as the coordinator records groups.
    adopted_unreferenced: BTreeMap<u32, crate::dataplane::KernelNexthop>,
    /// `true` once the first reconcile pass has completed adoption +
    /// stale cleanup. Gates the one-shot adoption/cleanup phase so
    /// subsequent passes skip the dump + sweep.
    adoption_done: bool,
    /// ADR-0079 slice 2: `extern_learn` FDB rows adopted from the kernel
    /// snapshots until the cleanup deadline — crash leftovers
    /// whose ownership record (the in-memory [`OwnedSet`]) died with
    /// the previous process. Scoped to VNIs in the intent's instance
    /// table — marker rows on unmanaged VNIs (a co-resident EVPN
    /// controller's) are never adopted. They keep forwarding until
    /// either a desired MAC re-claims them through the diff (claim
    /// lands in `owned`) or the reap deadline passes. Keep the
    /// observed VTEP: a marked replacement at a different destination
    /// is not the row we adopted; `None` is a bridge-master-only
    /// leftover (the VXLAN self leg never landed).
    adopted_fdb: BTreeMap<(EvpnInstanceId, Option<u16>, MacAddress), Option<IpAddr>>,
    /// Tracked MACs whose VXLAN SELF leg alone was written on behalf
    /// of unproven `extern_learn` bridge-master legs. This is the one
    /// owner of repaired-self provenance: the kernel rows are written
    /// with `NUD_NOARP` only (no `NUD_PERMANENT`), so the snapshot vetoes
    /// them from combined ownership, adoption and reaping. The set only
    /// decides which tracked keys this actor may repair, update or
    /// withdraw through [`Dataplane::apply_remote_self`]; ordinary owned
    /// keys carry no extra per-row state. It is always a subset of the
    /// [`OwnedSet`]'s receipts — a marker without a receipt is removed,
    /// never left as a tombstone. The one exception is a group install
    /// whose reply was lost: its marker waits with the pending attempt.
    repaired_self: BTreeSet<(EvpnInstanceId, Option<u16>, MacAddress)>,
    /// A replacement can carry our markers. Neither another pass, a new
    /// advertisement, nor periodic drift cleanup makes it ours. Forget only
    /// when both keyed reads are negative, the device is gone, or the VNI leaves
    /// the instance table. A missing target is not evidence: a fixed-VNI VXLAN
    /// detached from its bridge keeps its SELF leg.
    surrendered_pairs: BTreeSet<FdbVlanKey>,
    /// Tracked SELF legs whose withdrawal conflict was already warned
    /// about. Cleared on a successful write or when the receipt is gone,
    /// so a later conflict warns again.
    warned_self_conflict: BTreeSet<(EvpnInstanceId, Option<u16>, MacAddress)>,
    /// When adopted-but-unclaimed single-dst rows become reapable.
    /// `None` until the first adoption; never moved within a process
    /// lifetime. Every pass before this time adopts, because one read can
    /// leave out live rows. Marker rows that appear later are claimed only
    /// if desired, never queued for reaping (sweeps must not depend on
    /// prior-process state). A second crash inside the deferral window
    /// re-adopts harmlessly in the next process (ADR-0079 rule 4).
    fdb_adoption_reap_after: Option<Instant>,
    /// When the cleanup of leftover FDB rows last had to stop at this VNI.
    leftover_stopped: BTreeMap<EvpnInstanceId, Instant>,
    /// ADR-0079 L3 sweep: crash-leftover VRF routes adopted from the
    /// successful `dump_l3_adoption_candidates` calls until the cleanup
    /// deadline — marker rows (`proto bgp` + onlink in a configured
    /// `table_id`) whose ownership record ([`crate::l3_diff::
    /// L3OwnedState`]) died with the previous process. The key is the
    /// physical route slot `(table_id, prefix)`, so two tables that
    /// once held the same prefix keep separate receipts. Keys drop out
    /// when a desired prefix's replace-semantics re-install claims the
    /// row at the same table, or when the deferred reap removes it.
    adopted_l3_routes: BTreeMap<(u32, EvpnIpPrefixValue), AdoptedL3RouteReceipt>,
    /// ADR-0079 L3 sweep: adopted crash-leftover L3 neighbor rows,
    /// `(l3vxlan_ifindex, next_hop) → receipt`. The receipt keeps the
    /// writing VRF and the observed router MAC (`None` when the census
    /// could not read it). Same claim / reap lifecycle as
    /// `adopted_l3_routes`.
    adopted_l3_neighbors: BTreeMap<(u32, IpAddr), L3ResolutionReceipt<Option<MacAddress>>>,
    /// ADR-0079 L3 sweep: adopted crash-leftover L3VXLAN FDB rows.
    /// The receipt keeps the source VRF and the observed kernel
    /// target (`NDA_DST` or `NDA_NH_ID`) so reaping tears down the
    /// matching kernel shape.
    adopted_l3_fdb: BTreeMap<(u32, MacAddress), L3ResolutionReceipt<AdoptedL3VxlanFdbTarget>>,
    /// L3 NHIDs the startup/drift adoption pass reserved from the
    /// kernel dump but has not matched to an adopted L3VXLAN FDB-NHG
    /// row. Drained after convergence, using L3 release semantics.
    adopted_l3_unreferenced: BTreeMap<u32, crate::dataplane::KernelNexthop>,
    /// Rows this process gave up while it still adopts. What stands at such
    /// a key now is not the previous daemon's.
    l3_released: BTreeSet<L3RowKey>,
    pending_l3: Option<Box<l3_write::PendingWrite>>,
    /// When adopted-but-unclaimed L3 rows become reapable. `None`
    /// until the first adoption; never moved within a process lifetime.
    /// Every pass before this time adopts. Same rationale as
    /// `fdb_adoption_reap_after` above (marker rows appearing after it are
    /// claimed only if desired, never queued for reaping; a second crash
    /// inside the window re-adopts harmlessly in the next process).
    l3_adoption_reap_after: Option<Instant>,
    /// Group-backed Router MACs need both a row census and a nexthop
    /// inventory. Their window can start later, never earlier.
    l3_nhg_reap_after: Option<Instant>,
    /// L3 adoption / reap deltas accumulated since the last
    /// [`DataplaneReport`]. Drained into the report alongside
    /// `fdb_nhg_drift_since_report` so the daemon increments
    /// Prometheus counters without coupling this crate to telemetry.
    l3_adoption_since_report: L3AdoptionCounters,
    /// Last time the steady-state drift-recovery pass ran. ADR-0059
    /// slice 3.5 PR 2: every `periodic_dump` interval (≥ 60 s by
    /// default) after `adoption_done`, the actor re-dumps tagged
    /// kernel NHIDs and heals four shapes of drift:
    ///
    /// 1. **Missing per-VTEP members** — re-add via
    ///    `add_nexthop_member` at the same kernel ID we already
    ///    tracked in `groups`.
    /// 2. **Missing or member-set-drifted groups** — re-add via
    ///    `add_nexthop_group` (which is `NLM_F_CREATE | REPLACE`).
    /// 3. **Stale tagged FDB rows from a prior daemon instance**
    ///    (the PR 1 cold-start gap) — emit `remove_fdb_nhg_row`
    ///    when a kernel FDB row points at a tagged NHID we don't
    ///    track and never recorded under `owned`.
    /// 4. **Stale tagged NHIDs in kernel with no local tracking** —
    ///    fold into `adopted_unreferenced` so the existing
    ///    `cleanup_unreferenced_adoptions` pass (now eligible to
    ///    re-run on every reconcile via the same `adoption_done`
    ///    gate path) processes them with the retention-set logic.
    last_drift_check: Option<Instant>,
    /// Permanent shut-down latch for the slice 3.5 drift-recovery
    /// cycle. Flipped to `true` when `dump_owned_nexthops` returns a
    /// permanent failure (`KernelTooOld`, `PermissionDenied`,
    /// `InvalidArgument`) — the same error classes the one-shot
    /// startup-adoption block uses to decide whether to give up.
    /// Once latched, the drift gate skips entirely so the actor
    /// stops re-attempting the dump (and emitting a warn) on every
    /// reconcile trigger. Transient/conflict failures leave this
    /// false; the next reconcile pass retries.
    ///
    /// No setting controls this. Only the daemon sets it, until it
    /// restarts, and only when the kernel refuses to list nexthops at all.
    /// Refused L2 and L3 nexthop-group writes are retried after a check, so
    /// from then on they wait until their shape changes, they are withdrawn
    /// or the daemon restarts. Reports carry it as `drift_recovery_disabled`.
    drift_disabled: bool,
    /// Drift / orphan-cleanup deltas accumulated since the last
    /// [`DataplaneReport`]. Drained into the report so the daemon can
    /// increment Prometheus counters without coupling this crate to
    /// the telemetry crate.
    fdb_nhg_drift_since_report: FdbNhgDriftCounters,
    /// ADR-0083 single-active failover deltas (backup swaps + ordered
    /// teardowns) accumulated since the last [`DataplaneReport`].
    /// Same drain-into-Prometheus contract as
    /// `fdb_nhg_drift_since_report`.
    single_active_since_report: SingleActiveCounters,
    /// Tracks whether [`Dataplane::next_event`] is still expected to
    /// yield events. `true` at startup; flipped to `false` the first
    /// time `next_event()` resolves to `None`. While `false` the
    /// outer `tokio::select!` disables its `next_event` arm via an
    /// `if` guard — without the gate, a future that always resolves
    /// to `None` (the natural shape for a closed `mpsc::Receiver`)
    /// would spin the biased select branch and starve the
    /// periodic / retry / shutdown work that follows it.
    event_stream_open: bool,
    /// Keyed lookups of the current pass. The L3 step starts again from zero:
    /// L2 lookups that use up every pass must not hold it up.
    lookup_budget: LookupBudget,
    /// Open lookups of skipped L3 rows. Indexed by [`ReceiptSource`].
    l3_confirm: [L3Confirm; 2],
    /// Follow-up timer for keyed remote-FDB confirmation (either cap/time
    /// continuation after `coalesce_window`, or exponential error backoff).
    confirm_remote_fdb_followup: Option<Instant>,
    /// Active exponential backoff for real kernel/socket lookup errors in
    /// `confirm_skipped_remote_fdb` (`None` outside error backoff).
    confirm_remote_fdb_backoff: Option<Duration>,
    /// Resume position `(last_failed, key)` when a pass stops at the
    /// per-pass lookup count or time cap, so the next pass finishes the round
    /// and stops instead of hot-looping over the first 1,000 keys. Stored
    /// with the intent generation the round started with.
    confirm_remote_fdb_cursor: Option<(u64, (Option<Instant>, FdbVlanKey))>,
    /// Keys whose keyed remote-FDB lookup hit a real error, with the time of
    /// the last error. They run after untried keys, longest wait first, so
    /// one key that always fails cannot starve another.
    confirm_remote_fdb_failed: BTreeMap<FdbVlanKey, Instant>,
}

impl ActorState {
    fn observe_vxlan_ports(&mut self, snapshot: &KernelSnapshot) {
        // Index the full inventory only if a previously bound target is
        // missing. Many VNIs can lose the same port in one pass.
        let mut present = None;
        for instance in self.bound_instances.iter() {
            let id = instance.id;
            let Some(name) = instance.bridge.as_ref() else {
                continue;
            };
            let link = snapshot.links.get(name);
            let target = snapshot
                .bum_vlans
                .get(name)
                .and_then(|vlans| vlans.targets.get(&id.as_u32()))
                .map(|&(_, port)| port)
                .or_else(|| {
                    let port = link?.vxlan.as_ref()?;
                    (port.vni == id.as_u32()).then_some(port.ifindex)
                });
            if let Some(ifindex) = target {
                let fixed = link.is_some_and(|link| {
                    !link.svd_vxlan_ports.iter().any(|it| it.ifindex == ifindex)
                });
                self.bound_vxlans.insert(
                    id,
                    BoundVxlan {
                        ifindex,
                        fixed,
                        gone: false,
                    },
                );
            } else if !snapshot.link_dump_incomplete
                && let Some(device) = self.bound_vxlans.get_mut(&id)
            {
                let ports = present.get_or_insert_with(|| {
                    snapshot
                        .vxlans
                        .values()
                        .map(|it| it.ifindex)
                        .collect::<HashSet<_>>()
                });
                device.gone = !ports.contains(&device.ifindex);
            }
        }
    }

    fn vxlan_device_is_gone(&self, vni: EvpnInstanceId) -> bool {
        self.bound_vxlans
            .get(&vni)
            .is_some_and(|device| device.gone)
    }

    fn surrender_pair(&mut self, key: FdbVlanKey) {
        self.adopted_fdb.remove(&key);
        self.surrendered_pairs.insert(key);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one line per field of the actor's empty state"
    )]
    fn new() -> Self {
        Self {
            progress: WorkerProgress::default(),
            owned: OwnedSet::new(),
            pending_fdb_attempt: None,
            l3_census: l3_census::L3CensusIndex::default(),
            retry: RetrySchedule::new(),
            inventory_retry: RetrySchedule::new(),
            flood_retry: RetrySchedule::new(),
            flood_permanent_failures: BTreeMap::new(),
            waiting_for_vxlan_target: BTreeSet::new(),
            current_apply_failures: BTreeMap::new(),
            current_failure_sequence: 0,
            warned_foreign_flood: BTreeSet::new(),
            adopted_flood: BTreeSet::new(),
            adopted_peer_sync: BTreeMap::new(),
            permanent_failures: BTreeMap::new(),
            bum_retry: RetrySchedule::new(),
            bum_permanent_failures: BTreeMap::new(),
            bum_unconfirmed: BTreeSet::new(),
            vlan_bum_failures: BTreeMap::new(),
            warned_extra_vlans: BTreeSet::new(),
            bum_rewrite: RetrySchedule::new(),
            bum_rewrite_counts: BTreeMap::new(),
            bum_refusals: BTreeMap::new(),
            hidden_ports: HiddenPorts::default(),
            ac_gate_retry: RetrySchedule::new(),
            ac_gate_permanent_failures: BTreeMap::new(),
            last_refusal_retry: None,
            ac_gate_unconfirmed: BTreeSet::new(),
            last_drain_ports: PortDrainOutcome::Clean,
            last_ac_gate_managed: BTreeMap::new(),
            warned_unresolved_ac_gates: BTreeSet::new(),
            warned_stp_ac_gates: BTreeSet::new(),
            nhg_retry: RetrySchedule::new(),
            nhg_permanent_failures: BTreeMap::new(),
            nhg_refusals_due: None,
            managed_retry: RetrySchedule::new(),
            managed_permanent_failures: BTreeMap::new(),
            l3_retry: RetrySchedule::new(),
            pending_deletes: BTreeMap::new(),
            last_held_delete_check: None,
            warned_ipv6_fallback: BTreeSet::new(),
            warned_foreign_fdb: BTreeSet::new(),
            warned_foreign_l3: BTreeSet::new(),
            l3_repair_errors: BTreeSet::new(),
            l3_neighbors_tried: BTreeMap::new(),
            warned_l3_fdb_drift: BTreeSet::new(),
            refused_l3_fdb_repairs: BTreeMap::new(),
            foreign_nhids: BTreeSet::new(),
            foreign_since_report: ForeignStateCounters::default(),
            warned_managed_netdevs: BTreeSet::new(),
            last_intent_generation: 0,
            reconcile_generation: 0,
            epoch: Instant::now(),
            last_bum_plan: BTreeMap::new(),
            last_bum_ports: BTreeMap::new(),
            bum_known_flags: BTreeMap::new(),
            last_ip_vrf_routes: HashMap::new(),
            missed_reads: BTreeMap::new(),
            last_route_lookup: None,
            last_ip_vrf_status: BTreeMap::new(),
            last_ip_vrf_definitions: None,
            last_probes: Arc::new(InstanceProbes::new()),
            last_probed_instances: Arc::new(EvpnInstanceTable::new()),
            bound_instances: Arc::new(EvpnInstanceTable::new()),
            bound_vxlans: BTreeMap::new(),
            l3_owned: crate::l3_diff::L3OwnedState::default(),
            last_l3_drop_counts: std::collections::BTreeMap::new(),
            l3_permanent_failures: BTreeMap::new(),
            l3_refusals_cleared: BTreeMap::new(),
            event_stream_open: true,
            lookup_budget: LookupBudget::default(),
            l3_confirm: <[L3Confirm; 2]>::default(),
            confirm_remote_fdb_followup: None,
            confirm_remote_fdb_backoff: None,
            confirm_remote_fdb_cursor: None,
            confirm_remote_fdb_failed: BTreeMap::new(),
            nh_id_alloc: crate::nh_id_alloc::NhIdAllocator::new(),
            groups: crate::group_state::GroupOwnedMap::new(),
            l3_groups: crate::group_state::L3FdbNhgOwnedMap::new(),
            adopted_unreferenced: BTreeMap::new(),
            adoption_done: false,
            adopted_fdb: BTreeMap::new(),
            repaired_self: BTreeSet::new(),
            surrendered_pairs: BTreeSet::new(),
            warned_self_conflict: BTreeSet::new(),
            fdb_adoption_reap_after: None,
            leftover_stopped: BTreeMap::new(),
            adopted_l3_routes: BTreeMap::new(),
            adopted_l3_neighbors: BTreeMap::new(),
            adopted_l3_fdb: BTreeMap::new(),
            adopted_l3_unreferenced: BTreeMap::new(),
            l3_released: BTreeSet::new(),
            pending_l3: None,
            l3_adoption_reap_after: None,
            l3_nhg_reap_after: None,
            l3_adoption_since_report: L3AdoptionCounters::default(),
            last_drift_check: None,
            drift_disabled: false,
            fdb_nhg_drift_since_report: FdbNhgDriftCounters::default(),
            single_active_since_report: SingleActiveCounters::default(),
        }
    }

    /// Whether `ifindex` is still the port, and in the bridge, that it was
    /// recorded as.
    fn same_bum_port(&self, ifindex: u32, snapshot: &KernelSnapshot) -> bool {
        match self.last_bum_ports.get(&ifindex) {
            None => true,
            Some(None) => !snapshot
                .bridge_ports
                .values()
                .any(|port| port.ifindex == ifindex),
            Some(Some((name, bridge))) => snapshot.shows_port(ifindex, name, *bridge),
        }
    }

    /// Forget every port that a complete link list no longer shows as recorded:
    /// it is gone, another link has its ifindex, or it moved to another bridge.
    /// Its flags and state are not this actor's any more and must not be
    /// restored. If it is planned again, it starts afresh, without the old
    /// backoff or refusals.
    fn forget_moved_ports(&mut self, snapshot: &KernelSnapshot) {
        let ports = self.last_bum_ports.keys().copied();
        let moved: Vec<u32> = ports
            .filter(|&ifindex| !self.same_bum_port(ifindex, snapshot))
            .collect();
        for ifindex in moved {
            self.last_bum_plan.remove(&ifindex);
            self.last_bum_ports.remove(&ifindex);
            self.bum_unconfirmed.remove(&ifindex);
            self.bum_retry.record_success(ifindex);
            self.bum_refusals.remove(&ifindex);
            self.bum_permanent_failures.remove(&ifindex);
            self.current_apply_failures
                .remove(&CurrentFailureKey::Bum(ifindex));
        }
        let ports = self.last_ac_gate_managed.iter();
        let moved: Vec<u32> = ports
            .filter(|&(&i, port)| !snapshot.shows_port(i, &port.interface, port.bridge))
            .map(|(&ifindex, _)| ifindex)
            .collect();
        for ifindex in moved {
            self.last_ac_gate_managed.remove(&ifindex);
            self.ac_gate_unconfirmed.remove(&ifindex);
            self.ac_gate_retry.record_success(ifindex);
            self.ac_gate_permanent_failures.remove(&ifindex);
            self.current_apply_failures
                .remove(&CurrentFailureKey::AcGate(ifindex));
        }
    }

    fn now_ms(&self) -> u64 {
        // Duration::as_millis returns u128; the actor epoch is set
        // at startup so the elapsed window stays well inside u64
        // even at multi-decade uptimes (u64 ms ≈ 584 million years).
        u64::try_from(
            Instant::now()
                .saturating_duration_since(self.epoch)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }
}

impl<D: Dataplane + crate::dataplane::NexthopOps> ReconcileActor<D> {
    /// Build a new actor.
    pub fn new(
        config: ReconcileActorConfig,
        dataplane: D,
        intent_rx: watch::Receiver<Arc<DataplaneIntent>>,
        report_tx: mpsc::Sender<DataplaneReport>,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            dataplane,
            intent_rx,
            report_tx,
            shutdown,
            config,
            state: ActorState::new(),
        }
    }

    #[cfg(test)]
    pub(crate) async fn reconcile_once_for_test(&mut self) {
        self.reconcile_once(false).await;
    }

    #[cfg(test)]
    pub(crate) async fn drain_for_test(&mut self) {
        self.drain().await;
    }

    #[cfg(test)]
    pub(crate) fn last_drain_ports_clean(&self) -> bool {
        self.state.last_drain_ports == PortDrainOutcome::Clean
    }

    #[cfg(test)]
    pub(crate) fn bum_unconfirmed_ifindexes(&self) -> Vec<u32> {
        self.state.bum_unconfirmed.iter().copied().collect()
    }

    #[cfg(test)]
    pub(crate) fn ac_gate_unconfirmed_ifindexes(&self) -> Vec<u32> {
        self.state.ac_gate_unconfirmed.iter().copied().collect()
    }

    /// Run the actor loop until shutdown.
    ///
    /// The future returned does not need to be `Send` itself; the
    /// daemon spawns it onto a tokio task with `tokio::spawn`, so the
    /// `D: Dataplane + Send` bound on the impl is what allows that.
    pub async fn run(mut self) {
        let mut periodic = tokio::time::interval(self.config.periodic_dump);
        // The first tick fires immediately; we use `Skip` so the
        // initial-dump path (run_once below) handles it instead of
        // double-reconciling.
        periodic.set_missed_tick_behavior(MissedTickBehavior::Skip);
        // Consume the immediate tick so subsequent ticks fire after
        // `periodic_dump` of *real* time.
        periodic.tick().await;

        // Initial reconcile pass. The watch channel always has a
        // current value (the producer sets it on construction, even
        // if it's `DataplaneIntent::empty()`), so borrow() is safe
        // before any `changed()` await.
        if !self.config.skip_initial_dump {
            self.reconcile_once(false).await;
        }

        loop {
            // The earliest inventory or per-op retry wakes the actor.
            let next_fdb = self.state.retry.earliest_due();
            let next_flood = self.state.flood_retry.earliest_due();
            let next_bum = self.state.bum_retry.earliest_due();
            let next_bum_rewrite = self.state.bum_rewrite.earliest_due();
            let next_ac_gate = self.state.ac_gate_retry.earliest_due();
            let next_nhg = self.state.nhg_retry.earliest_due();
            let next_managed = self.state.managed_retry.earliest_due();
            let next_l3 = self.state.l3_retry.earliest_due();
            let retry_due = [
                self.state.inventory_retry.earliest_due(),
                next_fdb,
                next_flood,
                next_bum,
                next_bum_rewrite,
                next_ac_gate,
                next_nhg,
                next_managed,
                next_l3,
            ]
            .into_iter()
            .flatten()
            .min()
            .map(|due_ms| self.state.epoch + Duration::from_millis(due_ms));

            let held_delete_due = self
                .state
                .last_held_delete_check
                .filter(|_| {
                    self.state
                        .pending_deletes
                        .values()
                        .any(|state| *state == PendingDeleteState::HeldByReference)
                })
                .map(|last| last + self.config.periodic_dump);
            let retry_due = retry_due
                .into_iter()
                .chain(held_delete_due)
                .chain(self.state.nhg_refusals_due)
                .chain(self.state.confirm_remote_fdb_followup)
                .chain(self.state.l3_confirm.iter().filter_map(|it| it.followup))
                .min();

            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => {
                    self.drain().await;
                    return;
                }
                changed = self.intent_rx.changed() => {
                    if changed.is_err() {
                        // Watch sender closed — the daemon is going
                        // away. Drain on shutdown signal; if we don't
                        // get one, exit anyway.
                        self.shutdown.cancel();
                        continue;
                    }
                    self.coalesce_and_reconcile().await;
                }
                evt = self.dataplane.next_event(), if self.state.event_stream_open => {
                    match evt {
                        Some(KernelEvent::KernelStateChanged) => {
                            self.coalesce_and_reconcile().await;
                        }
                        Some(KernelEvent::LocalMacObservation(_)) => {
                            // Routed via `take_local_mac_rx` directly
                            // to the daemon's local-MAC originator
                            // task; the reconcile actor doesn't act on
                            // it. If an alternate `Dataplane` impl
                            // ever surfaces a `LocalMacObservation`
                            // here (the trait permits it), silently
                            // drop — re-running `coalesce_and_reconcile`
                            // wouldn't help, and waking would conflict
                            // with the originator task's own watch
                            // channel.
                        }
                        None => {
                            // Implementation closed its event stream
                            // (`LinuxDataplane`'s notify task exited
                            // and dropped the `kernel_event_tx`, or a
                            // test impl reached end-of-stream). Flip
                            // the guard so the next iteration's
                            // `tokio::select!` disables this arm —
                            // without that gate, `next_event()` keeps
                            // resolving to `None` immediately on every
                            // poll (the closed-channel `recv()`
                            // shape), and because the select is
                            // `biased` and this arm sits before the
                            // periodic / retry / shutdown arms, the
                            // actor would spin and starve the rest
                            // of the work.
                            self.state.event_stream_open = false;
                            tracing::warn!(
                                "kernel-event stream closed; reconcile actor will rely on periodic dump + retry only"
                            );
                        }
                    }
                    // `LocalMacObservation` flows on the dedicated
                    // channel surfaced by [`Dataplane::take_local_mac_rx`]
                    // — it bypasses this actor entirely. Keeping the
                    // two upward flows split avoids coupling the
                    // reconcile actor's lifetime to the originator's
                    // channel layout (ADR-0054 §1).
                }
                _ = periodic.tick() => {
                    self.reconcile_once(true).await;
                }
                () = wait_until(retry_due) => {
                    self.reconcile_once(false).await;
                }
            }
        }
    }

    /// Observe actual reconciler progress without retaining its publisher.
    #[must_use]
    pub fn subscribe_progress(&self) -> watch::Receiver<WorkerProgressState> {
        self.state.progress.subscribe()
    }

    /// Wait the coalesce window, then reconcile. Drains any stacked
    /// intent updates inside the window so we apply just the latest.
    async fn coalesce_and_reconcile(&mut self) {
        if !self.config.coalesce_window.is_zero() {
            tokio::time::sleep(self.config.coalesce_window).await;
            // Mark watch as seen; subsequent intents inside the window
            // get folded into the upcoming pass automatically because
            // the actor reads `intent_rx.borrow()` at reconcile time.
            // Drain `try_recv()` on the kernel-event channel via a
            // few quick polls — but since we don't own that channel
            // (the dataplane impl does), we rely on the level-
            // triggered reconcile to handle it.
            let _ = self.intent_rx.has_changed();
        }
        self.reconcile_once(false).await;
    }

    /// Observable pass for a probe that produced no verdicts.
    ///
    /// The kernel topology could not be read, so nothing may be planned,
    /// withdrawn, reaped or programmed: an unreadable inventory is not
    /// evidence that every instance disappeared. The level-triggered
    /// report still goes out (progress advances, intent generation is
    /// echoed) carrying the last accepted verdicts for unchanged
    /// instance definitions. The daemon's readiness and SVI-MAC
    /// consumers therefore see steady state, not a flap.
    async fn skip_pass_after_probe_failure(
        &mut self,
        intent: &rustbgpd_evpn::DataplaneIntent,
        error: &ProbeError,
    ) {
        self.retry_inventory(InventoryRead::Topology, error);
        // No apply can spend a due retry this pass; push past-due
        // deadlines to their next backoff window so the retry timer
        // does not resolve immediately and busy-loop unreadable passes.
        self.defer_due_retries();

        // An edited or removed IP-VRF definition must not republish its
        // predecessor's verdict even on a skipped pass.
        self.invalidate_changed_ip_vrf_status(&intent.ip_vrfs);
        if !Arc::ptr_eq(&intent.instances, &self.state.last_probed_instances) {
            forget_changed_probes(
                Arc::make_mut(&mut self.state.last_probes),
                &self.state.last_probed_instances,
                &intent.instances,
            );
            self.state.last_probed_instances = Arc::clone(&intent.instances);
        }
        let status = build_instance_status(&intent.instances, &self.state.last_probes);
        let ip_vrf_status = build_ip_vrf_status(&intent.ip_vrfs, &self.state.last_ip_vrf_status);
        let bum_enforcement =
            build_bum_enforcement_status(&intent.bum_enforcement, &KernelSnapshot::new());
        let managed_netdevs = build_managed_netdev_status(&intent.managed_netdevs, None);
        self.emit_report(ReconcileReportPayload {
            instance_status: status,
            applied: vec![],
            failed: vec![],
            bum_enforcement,
            ip_vrf_status,
            // `None` preserves the daemon's last L3 route observation
            // rather than publishing an empty dump (ADR-0054 §6).
            ip_vrf_routes: None,
            managed_netdevs,
        })
        .await;
    }

    /// An unrelated wake can recover early but must not postpone a retry.
    fn retry_inventory(&mut self, read: InventoryRead, error: &impl std::fmt::Display) {
        let now = self.state.now_ms();
        if self.state.inventory_retry.next_due_for(read).is_none() {
            tracing::warn!(?read, %error, "EVPN inventory read failed; retrying with backoff");
            self.state.inventory_retry.record_failure(read, now);
        }
    }

    fn inventory_ready(&mut self, read: InventoryRead) {
        if self.state.inventory_retry.next_due_for(read).is_some() {
            self.state.inventory_retry.record_success(read);
            tracing::info!(?read, "EVPN inventory read recovered");
        }
    }

    fn inventory_missing(&self, read: InventoryRead) -> bool {
        self.state.inventory_retry.next_due_for(read).is_some()
    }

    fn observed<T>(&mut self, read: InventoryRead, result: Result<T, DataplaneError>) -> Option<T> {
        match result {
            Ok(value) => {
                self.inventory_ready(read);
                Some(value)
            }
            Err(error) => {
                self.retry_inventory(read, &error);
                None
            }
        }
    }

    /// Push every retry schedule's past-due deadline to its next
    /// backoff window. Called by passes that return before apply: a
    /// due key left untouched would pin the actor's retry timer in the
    /// past and re-run the same unreadable pass in a hot loop.
    fn defer_due_retries(&mut self) {
        let now_ms = self.state.now_ms();
        self.state.retry.defer_due(now_ms);
        self.state.flood_retry.defer_due(now_ms);
        self.state.bum_retry.defer_due(now_ms);
        self.state.bum_rewrite.defer_due(now_ms);
        self.state.ac_gate_retry.defer_due(now_ms);
        self.state.nhg_retry.defer_due(now_ms);
        self.state.managed_retry.defer_due(now_ms);
        self.state.l3_retry.defer_due(now_ms);
        if self
            .state
            .confirm_remote_fdb_followup
            .is_some_and(|due| due <= Instant::now())
        {
            let delay = self
                .state
                .confirm_remote_fdb_backoff
                .unwrap_or(REMOTE_FDB_CONFIRM_BACKOFF_INITIAL);
            self.state.confirm_remote_fdb_followup = Some(Instant::now() + delay);
        }
    }

    /// Put back routes that a complete read left out but that may still
    /// exist.
    ///
    /// A route dump can skip live routes when routes before them are deleted
    /// while it runs (IPv6: anywhere in the table; IPv4: at a message
    /// boundary, when an address has several rows), and the kernel does not
    /// report it. So the kernel is asked about each missing route. If the
    /// answer settles nothing, the route stays until [`MAX_MISSED_READS`]
    /// reads in a row have left it out. A lookup without an answer counts
    /// too: otherwise a deleted route could stay advertised forever. A route
    /// that this pass never asked about does not.
    async fn restore_skipped_routes(
        &mut self,
        routes: &mut HashMap<IpVrfId, Vec<LocalIpRouteObservation>>,
    ) {
        let state = &mut self.state;
        if *routes == state.last_ip_vrf_routes {
            state.missed_reads.clear();
            state
                .inventory_retry
                .record_success(InventoryRead::SkippedRoutes);
            return;
        }

        let started = Instant::now();
        // One prefix can have several rows, for example with several metrics.
        let mut missing: BTreeMap<_, Vec<LocalIpRouteObservation>> = BTreeMap::new();
        for (vrf_id, rows) in routes.iter() {
            let Some(last) = state.last_ip_vrf_routes.get(vrf_id) else {
                continue;
            };
            let read: HashSet<_> = rows.iter().map(|row| row.prefix).collect();
            for row in last.iter().filter(|row| !read.contains(&row.prefix)) {
                missing.entry((*vrf_id, row.prefix)).or_default().push(*row);
            }
        }
        state
            .missed_reads
            .retain(|key, _| missing.contains_key(key));

        let after = state.last_route_lookup;
        let next = missing.range((
            after.map_or(Bound::Unbounded, Bound::Excluded),
            Bound::Unbounded,
        ));
        let wrapped = missing.iter().take_while(|(key, _)| Some(**key) <= after);
        let mut open = false;
        let mut reread = false;
        let mut progress = false;
        for (asked, (key, rows)) in next.chain(wrapped).enumerate() {
            let (vrf_id, prefix) = *key;
            // The originator withdraws every route of a VRF that is not
            // ready, so there is nothing to keep.
            let Some(&IpVrfStatus::Ready {
                vrf_ifindex,
                l3vxlan_ifindex,
                table_id,
                ..
            }) = state.last_ip_vrf_status.get(&vrf_id)
            else {
                continue;
            };
            if asked >= MAX_ROUTE_LOOKUPS || started.elapsed() >= ROUTE_LOOKUP_BUDGET {
                open = true;
            } else {
                state.last_route_lookup = Some(*key);
                let presence = self
                    .dataplane
                    .lookup_ip_vrf_route(vrf_ifindex, l3vxlan_ifindex, table_id, prefix)
                    .await;
                progress |= presence != RoutePresence::Present;
                let missed = state.missed_reads.remove(key).unwrap_or(0) + 1;
                match presence {
                    RoutePresence::Present => reread = true,
                    RoutePresence::Unproven if missed < MAX_MISSED_READS => {
                        state.missed_reads.insert(*key, missed);
                        open = true;
                    }
                    RoutePresence::Gone | RoutePresence::Unproven => continue,
                }
            }
            routes.entry(vrf_id).or_default().extend(rows);
        }
        state.last_ip_vrf_routes.clone_from(routes);

        // Read again soon while a route is open, unless the lookups used up
        // their time. A route that the lookup found keeps its old gateway
        // until a read shows it, so it needs another read too. Such a route
        // is never withdrawn, and nothing else would end the reads: back off
        // when the lookups only found routes.
        let settled = !open && !reread;
        if settled || (open && progress && started.elapsed() < ROUTE_LOOKUP_BUDGET) {
            state
                .inventory_retry
                .record_success(InventoryRead::SkippedRoutes);
        }
        if !settled {
            let now = state.now_ms();
            state
                .inventory_retry
                .record_failure(InventoryRead::SkippedRoutes, now);
        }
    }

    /// Remove our FDB rows of each instance that `instances` moves to another
    /// bridge or VLAN, or no longer has.
    ///
    /// The probe replaces the VLAN bindings by which the dataplane attributes
    /// these rows, so they must go before it. A row that the kernel doesn't let
    /// go keeps its record. `false` means that the pass must end before the
    /// probe: the daemon stops and the shutdown drain must still find the rows,
    /// or one of the instances is wanted back and keeps the rows that are left.
    async fn withdraw_rebound_fdb(&mut self, intent: &DataplaneIntent) -> bool {
        let instances = &intent.instances;
        let bound = Arc::clone(&self.state.bound_instances);
        if Arc::ptr_eq(instances, &bound) {
            return true;
        }
        let devices = &self.state.bound_vxlans;
        let rebound: BTreeMap<EvpnInstanceId, bool> = bound
            .iter()
            .filter_map(|old| {
                let new = instances.get(old.id);
                let stays = new.is_some_and(|new| new.bridge == old.bridge);
                if stays && new?.bridge_vlan == old.bridge_vlan {
                    return None;
                }
                // Rows without a VLAN need no binding. The flood rows have
                // none, but on a shared port the VLAN leads to them.
                old.bridge_vlan.or(new.and_then(|new| new.bridge_vlan))?;
                let fixed = devices.get(&old.id).is_some_and(|device| device.fixed);
                Some((old.id, !stays || !fixed))
            })
            .collect();
        if rebound.is_empty() {
            return true;
        }
        let shutdown = self.shutdown.clone();
        let mut newer = self.intent_rx.clone();
        let leaving: Vec<_> = rebound.keys().filter_map(|&vni| bound.get(vni)).collect();
        let restored = newer.wait_for(|next| {
            leaving.iter().any(|old| {
                next.instances.get(old.id).is_some_and(|new| {
                    (&new.bridge, new.bridge_vlan) == (&old.bridge, old.bridge_vlan)
                })
            })
        });
        tokio::select! {
            biased;
            () = shutdown.cancelled() => false,
            Ok(_) = restored => false,
            () = self.withdraw_instances(rebound, &intent.remote_macs) => true,
        }
    }

    /// Remove our FDB rows of the instances `todo`, with their flood rows where
    /// the value says so. The instances take turns, so that one that gets no
    /// answer can't hold up the others. A turn that ends in the middle of a
    /// call is like a lost reply: the record stays.
    async fn withdraw_instances(
        &mut self,
        mut todo: BTreeMap<EvpnInstanceId, bool>,
        desired: &RemoteMacTable,
    ) {
        let records =
            |owned: &OwnedSet| owned.len() + owned.peer_sync.len() + owned.iter_flood().count();
        let mut progress = Instant::now();
        let mut attempts = 0;
        'rounds: while attempts < REBOUND_ATTEMPTS {
            if attempts > 0 {
                tokio::time::sleep(REBOUND_RETRY_PAUSE).await;
            }
            attempts += 1;
            for (vni, flood) in todo.clone() {
                let rest = REBOUND_TIME_LIMIT.saturating_sub(progress.elapsed());
                if rest.is_zero() {
                    break 'rounds;
                }
                let before = records(&self.state.owned);
                let turn = self.withdraw_instance(vni, flood, desired);
                let done = tokio::time::timeout(rest.min(REBOUND_TURN), turn).await;
                if done == Ok(true) {
                    todo.remove(&vni);
                }
                if records(&self.state.owned) < before {
                    progress = Instant::now();
                    attempts = 0;
                }
            }
            if todo.is_empty() {
                return;
            }
        }
        tracing::warn!(
            vnis = ?todo.keys(),
            "FDB entries of a removed or moved EVPN instance could not be removed from their \
             old VLAN; they may still forward (see the EVPN troubleshooting guide)"
        );
    }

    /// Settle a write to `vni` that got no reply, so that a row it left has a
    /// record. An empty snapshot stands for the dump: flood and peer-sync
    /// writes then keep or get a record, and the other rows are read by key.
    async fn settle_rebound_attempt(
        &mut self,
        vni: EvpnInstanceId,
        desired: &RemoteMacTable,
    ) -> Result<(), DataplaneError> {
        let pending = match &self.state.pending_fdb_attempt {
            Some(PendingFdbAttempt::SelfLeg { vni, .. }) => *vni,
            Some(PendingFdbAttempt::Op(op)) => fdb_op_vni(op),
            None => return Ok(()),
        };
        if pending != vni {
            return Ok(());
        }
        let mut found = KernelSnapshot::new();
        if let Some((_, vlan, mac)) = self.skipped_pending_fdb_key(&found) {
            match self.dataplane.lookup_remote_fdb(vni, mac, vlan).await {
                Ok(Some(row)) => found.insert_fdb(vni, row),
                Ok(None) => {}
                Err(DataplaneError::LinkNotFound { .. })
                    if self.state.vxlan_device_is_gone(vni) => {}
                Err(error) => return Err(error),
            }
        }
        self.settle_pending_fdb_attempt(&found, desired);
        Ok(())
    }

    /// Returns whether all entries are gone. The first call without an answer
    /// ends the attempt.
    async fn withdraw_instance(
        &mut self,
        vni: EvpnInstanceId,
        flood: bool,
        desired: &RemoteMacTable,
    ) -> bool {
        let settled = self.settle_rebound_attempt(vni, desired).await;
        if let Err(error) = &settled {
            tracing::debug!(%error, ?vni, "lookup of an unconfirmed write before a move failed");
            if error.stops_fdb_pass() {
                return false;
            }
        }
        if self.drain_repaired_self(|it| it == vni, true).await {
            return false;
        }
        let repaired = &self.state.repaired_self;
        let mut done = settled.is_ok() && !repaired.iter().any(|key| key.0 == vni);
        // A detached device still has its rows, even for a fixed VNI.
        let gone_with_device = self.state.vxlan_device_is_gone(vni);
        let rows = self.state.owned.iter();
        let rows: Vec<_> = rows
            .filter(|&(&(it, mac), row)| it == vni && !repaired.contains(&(it, row.vlan, mac)))
            .map(|(&(_, mac), row)| (mac, row.vlan, row.kind.clone()))
            .collect();
        let mut stopped = false;
        for (mac, vlan, kind) in rows {
            self.state.progress.checkpoint();
            let row = match self.dataplane.lookup_remote_fdb(vni, mac, vlan).await {
                Ok(Some(row)) if row.is_owned_remote() => row,
                // Another program's row, or only the half that can still be
                // matched because the VLAN left the port. A later pass needs
                // the record to tell.
                Ok(Some(_)) => {
                    done = false;
                    continue;
                }
                Ok(None) => continue,
                Err(DataplaneError::LinkNotFound { .. }) => {
                    done &= gone_with_device;
                    continue;
                }
                Err(error) => {
                    tracing::debug!(%error, ?vni, %mac, ?vlan, "FDB lookup before a move failed");
                    if error.stops_fdb_pass() {
                        return false;
                    }
                    done = false;
                    continue;
                }
            };
            self.drain_owned_fdb_entry(vni, mac, vlan, kind.clone(), Some(&row), &mut stopped)
                .await;
            if stopped {
                return false;
            }
            if self.state.owned.contains(vni, mac) {
                done = false;
                continue;
            }
            self.state.retry.record_success((vni, mac));
            // Also if the row was not ours any more.
            if let OwnedEntryKind::FdbNhg { group_key } = kind {
                release_fdb_nhg_group_refs(&mut self.state, vni, mac, group_key);
            }
        }
        let rows = self.state.owned.peer_sync.iter();
        let rows: Vec<_> = rows
            .filter(|((it, _, _), _)| *it == vni)
            .map(|(&key, &port)| (key, port))
            .collect();
        for (key @ (_, vlan, mac), ifindex) in rows {
            self.state.progress.checkpoint();
            let op = DataplaneOp::RemovePeerSyncFdb {
                vni,
                mac,
                vlan,
                ifindex,
            };
            if let Err(error) = self.dataplane.apply(&op).await {
                tracing::debug!(%error, ?op, "peer-sync FDB removal before a move failed");
                if error.stops_fdb_pass() {
                    return false;
                }
                done = false;
            } else {
                self.state.owned.peer_sync.remove(&key);
            }
        }
        if !flood || self.state.owned.iter_flood_vni(vni).next().is_none() {
            return done;
        }
        match self.dataplane.lookup_remote_fdb(vni, ZERO_MAC, None).await {
            Ok(row) => {
                let mut found = KernelSnapshot::new();
                if let Some(row) = &row {
                    found.insert_flood_answer(vni, row);
                }
                self.drain_flood_vni(&found, vni).await;
                done && self.state.owned.iter_flood_vni(vni).next().is_none()
            }
            Err(DataplaneError::LinkNotFound { .. }) => done && gone_with_device,
            Err(error) => {
                tracing::debug!(%error, ?vni, "flood lookup before a move failed");
                false
            }
        }
    }

    /// One reconcile pass: probe → dump → diff → apply → emit report.
    async fn reconcile_once(&mut self, from_periodic_tick: bool) {
        let pass_start_ms = self.state.now_ms();
        self.state.lookup_budget = LookupBudget::default();
        self.state.nhg_refusals_due = None;
        for confirm in &mut self.state.l3_confirm {
            confirm.followup = confirm.followup.filter(|due| *due > Instant::now());
        }
        self.reconcile_pass(from_periodic_tick).await;
        self.state.warn_held_l3();
        // A blocked read can prevent later reads from running at all.
        // Advance every still-due key on every exit, including stale intent.
        self.state.inventory_retry.defer_due(self.state.now_ms());
        // A due L3 retry skipped by a guard (foreign block, lookup failure,
        // unverified scope, or non-ready VRF) would otherwise stay past-due
        // and re-wake the actor immediately in a hot loop. Use `pass_start_ms`
        // so a retry that only became due while a slow pass was running is
        // never pushed back before it had a chance to run.
        self.state.l3_retry.defer_due(pass_start_ms);
        // The run loop wakes at the held-delete deadline. A pass that ends
        // without a counted check (unreadable inventory, failed check next to
        // an immediate retry) would leave it overdue, and the actor would
        // loop without pause. Move it forward like the retry timers.
        if self
            .state
            .last_held_delete_check
            .is_some_and(|t| t.elapsed() >= self.config.periodic_dump)
        {
            self.state.last_held_delete_check = Some(Instant::now());
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one reconciliation pass preserves the plan's ordered safety checks"
    )]
    async fn reconcile_pass(&mut self, from_periodic_tick: bool) {
        let pass_started = Instant::now();
        self.state.progress.checkpoint();
        self.state.reconcile_generation = self.state.reconcile_generation.saturating_add(1);

        // Snapshot the current intent (via `borrow_and_update` so the
        // next `changed()` fires only on subsequent publishes).
        // Permanent-failure suppression is per-op-fingerprint and
        // cleared lazily in apply_plan when the op shape for a
        // suppressed key changes — there's no generation-wide clear
        // here because that would let unrelated RemoteMacTable
        // churn re-arm permanent failures on other keys.
        let intent: Arc<DataplaneIntent> = self.intent_rx.borrow_and_update().clone();
        self.state.last_intent_generation = intent.generation;
        if !Arc::ptr_eq(&intent.instances, &self.state.last_probed_instances) {
            let previous = &self.state.last_probed_instances;
            self.state
                .vlan_bum_failures
                .retain(|&vni, _| previous.get(vni) == intent.instances.get(vni));
        }

        if !self.withdraw_rebound_fdb(&intent).await {
            return;
        }

        // A probe error is the absence of evidence about every
        // instance, not a `NotReady` verdict: record the accepted
        // verdicts and last probed definitions, then skip the pass
        // before anything can plan a write or withdraw an owned row.
        let probes = match self.dataplane.probe(&intent.instances).await {
            Ok(probes) => {
                self.inventory_ready(InventoryRead::Topology);
                let state = &mut self.state;
                forget_resolved_vxlan_target_failures(
                    &mut state.waiting_for_vxlan_target,
                    &mut state.flood_permanent_failures,
                    &mut state.permanent_failures,
                    &probes,
                );
                let probes = Arc::new(probes);
                state.last_probes = Arc::clone(&probes);
                state.last_probed_instances = Arc::clone(&intent.instances);
                if !Arc::ptr_eq(&state.bound_instances, &intent.instances) {
                    state.bound_vxlans.retain(|&id, _| {
                        let Some(old) = state.bound_instances.get(id) else {
                            return false;
                        };
                        intent.instances.get(id).is_some_and(|new| {
                            new.bridge == old.bridge && new.bridge_vlan == old.bridge_vlan
                        })
                    });
                    state.bound_instances = Arc::clone(&intent.instances);
                }
                probes
            }
            Err(e) => {
                self.skip_pass_after_probe_failure(&intent, &e).await;
                return;
            }
        };
        self.state.progress.checkpoint();

        // Gate 9 IP-VRF readiness pass. `probe_ip_vrfs` short-circuits
        // when the intent's `IpVrfTable` is empty (Gate 9 opt-in via
        // `[[evpn_ip_vrfs]]`), so L2-only and RR-only deployments
        // never pay the netlink dump cost. Transitions are logged at
        // info / warn; steady-state is silent.
        //
        // `None` means the link inventory failed or was incomplete,
        // not that every configured device disappeared. Keep the two
        // apart: only a complete inventory may drive L3 planning or
        // withdrawal, and only it advances `last_ip_vrf_status`.
        // A cached verdict is only valid for the definition that
        // produced it. Drop same-ID edits and removals before the
        // probe: a failed inventory must never republish the previous
        // definition's Ready under the new one. Unchanged definitions
        // (the common case) take the Arc fast path and keep their row.
        self.invalidate_changed_ip_vrf_status(&intent.ip_vrfs);
        let statuses = self.dataplane.probe_ip_vrfs(&intent.ip_vrfs).await;
        let ip_vrf_status_map = self.observed(InventoryRead::VrfReadiness, statuses);
        self.state.progress.checkpoint();
        if let Some(statuses) = &ip_vrf_status_map {
            Self::log_ip_vrf_transitions(&mut self.state.last_ip_vrf_status, statuses);
        }
        // Report observed verdicts only. A failed inventory leaves the
        // last observed rows in place; a never-observed VRF stays
        // absent so downstream renders readiness-unknown instead of an
        // invented missing device.
        let ip_vrf_status = build_ip_vrf_status(&intent.ip_vrfs, &self.state.last_ip_vrf_status);

        // Gate 9 slice 6a: dump kernel routes per IP-VRF's `table_id`
        // and emit per-VRF observations on the report. Short-circuits
        // when the intent's `IpVrfTable` is empty (Gate 9 opt-in via
        // `[[evpn_ip_vrfs]]`), so L2-only and RR-only deployments
        // never pay the netlink dump cost.
        let routes = self.dataplane.dump_ip_vrf_routes(&intent.ip_vrfs).await;
        let mut ip_vrf_routes = self.observed(InventoryRead::RouteObservations, routes);
        if let Some(routes) = &mut ip_vrf_routes {
            self.restore_skipped_routes(&mut routes.observations).await;
        }
        self.state.progress.checkpoint();

        // The dump can leave out the row of an unconfirmed write. Reading that
        // one key is part of the dump: if it fails, the write stays pending.
        let dumped = match self.dataplane.dump_snapshot().await {
            Ok(mut s) => {
                // Confirmation needs this dump's evidence of device deletion.
                self.state.observe_vxlan_ports(&s);
                self.confirm_pending_fdb_attempt(&mut s).await.map(|()| s)
            }
            Err(e) => Err(e),
        };
        let mut snapshot = match dumped {
            Ok(s) => {
                self.inventory_ready(InventoryRead::Snapshot);
                s
            }
            Err(e) => {
                // Dump failed — emit a report with no applied/failed
                // ops but instance_status echoing what we know, then
                // bail out and let the next event/timer trigger a
                // retry. No apply can spend a due retry this pass, so
                // push past-due deadlines out first: leaving them in
                // the past would make the retry timer resolve
                // immediately and busy-loop a persistent dump failure.
                self.retry_inventory(InventoryRead::Snapshot, &e);
                self.defer_due_retries();
                let status = build_instance_status(&intent.instances, &probes);
                let bum_enforcement =
                    build_bum_enforcement_status(&intent.bum_enforcement, &KernelSnapshot::new());
                let managed_netdevs = build_managed_netdev_status(&intent.managed_netdevs, None);
                self.emit_report(ReconcileReportPayload {
                    instance_status: status,
                    applied: vec![],
                    failed: vec![],
                    bum_enforcement,
                    ip_vrf_status,
                    ip_vrf_routes,
                    managed_netdevs,
                })
                .await;
                return;
            }
        };
        self.state.progress.checkpoint();

        if self.state.pending_fdb_attempt.is_some() {
            // This complete dump settles the previous write even if intent
            // keeps changing. Only planning new writes needs fresh probes.
            self.settle_pending_fdb_attempt(&snapshot, intent.remote_macs.as_ref());
            // Collect the group the settlement released before this pass
            // can hold cleanup again with another lost reply.
            let _ = self.drain_pending_deletes().await;
            if self.intent_rx.borrow().generation != intent.generation {
                return;
            }
        }

        // ADR-0079 slice 2: adoption sweep over each kernel FDB snapshot
        // until the cleanup deadline. `extern_learn` is OUR ownership marker
        // by convention on VNIs we manage (the kernel never sets it
        // on its own learned entries — ADR-0079's marker table), so a
        // single-dst marker row on a managed VNI absent from the
        // OwnedSet is a crash leftover: adopt it so it keeps
        // forwarding, and queue it for the deferred reap unless a
        // desired MAC re-claims it through the diff first. The
        // snapshot is host-wide — `dump_links` indexes every
        // bridge-enslaved VXLAN, managed or not — and a co-resident
        // EVPN controller (e.g., FRR during a per-VNI migration)
        // stamps the same `extern_learn` marker on VNIs it owns, so
        // rows whose VNI is not in `intent.instances` are not ours to
        // manage: never adopted, never reaped. NHG-tagged rows
        // (`nh_id` set) belong to the ADR-0059 sweep below.
        //
        // Gated on a non-empty instance table (the marker is only
        // ours relative to managed VNIs) — an empty-intent first pass
        // must not set the deadline; config arriving later runs the
        // first sweep on the pass that sees it. Mirrors the
        // L3 sweep's `!intent.ip_vrfs.is_empty()` gate below.
        if !intent.instances.is_empty() {
            let now = Instant::now();
            let first = self.state.fdb_adoption_reap_after.is_none();
            let deadline = *self
                .state
                .fdb_adoption_reap_after
                .get_or_insert(now + self.config.fdb_adoption_reap_deferral);
            if first {
                self.state.owned.released = Some(crate::snapshot::ReleasedKeys::default());
            }
            if first || now < deadline {
                self.adopt_fdb_rows(&snapshot, &intent.instances);
            } else {
                self.state.owned.released = None;
            }
        }

        // Reserve each tag before allocating in that layer. A rejected dump
        // leaves the other layer and scalar forwarding available.
        if !self.state.adoption_done {
            for read in [InventoryRead::L2Nexthops, InventoryRead::L3Nexthops] {
                let l2 = read == InventoryRead::L2Nexthops;
                let result = if l2 {
                    self.dataplane.dump_owned_nexthops().await
                } else {
                    self.dataplane.dump_owned_l3_nexthops().await
                };
                let adopted = match result {
                    Ok(rows) => rows,
                    Err(e) => {
                        self.retry_inventory(read, &e);
                        if e.class() == FailureClass::Permanent {
                            continue;
                        }
                        // No apply this pass; keep due retries from
                        // pinning the retry timer in the past.
                        self.defer_due_retries();
                        let status = build_instance_status(&intent.instances, &probes);
                        // `dump_snapshot` already succeeded — use the real
                        // snapshot so BUM enforcement reflects actual link
                        // state, not "no links exist".
                        let bum_enforcement =
                            build_bum_enforcement_status(&intent.bum_enforcement, &snapshot);
                        let managed_netdevs =
                            build_managed_netdev_status(&intent.managed_netdevs, Some(&snapshot));
                        self.emit_report(ReconcileReportPayload {
                            instance_status: status,
                            applied: vec![],
                            failed: vec![],
                            bum_enforcement,
                            ip_vrf_status,
                            ip_vrf_routes,
                            managed_netdevs,
                        })
                        .await;
                        return;
                    }
                };
                self.inventory_ready(read);
                for nh in adopted {
                    if self.quarantine_if_foreign_shape(&nh) {
                        continue;
                    }
                    match self.state.nh_id_alloc.reserve_new(nh.id) {
                        Ok(false) => {}
                        Ok(true) if l2 => {
                            self.state.adopted_unreferenced.insert(nh.id, nh);
                        }
                        Ok(true) => {
                            self.state.adopted_l3_unreferenced.insert(nh.id, nh);
                        }
                        Err(error) => {
                            tracing::warn!(%error, id = nh.id, "adoption: reserve failed");
                        }
                    }
                }
            }
        }

        // Confirm owned and eligible adopted remote MACs whose snapshot row
        // would cause this pass to drop ownership or report a foreign takeover
        // (e.g. a full `AF_BRIDGE` dump that silently skipped the VXLAN `self`
        // leg while returning the bridge-master leg). Confirmed live rows are
        // spliced back into `snapshot` once before any ownership, diff, or
        // reap decision.
        let unconfirmed = self
            .confirm_skipped_remote_fdb(
                &mut snapshot,
                intent.remote_macs.as_ref(),
                intent.instances.as_ref(),
                &probes,
            )
            .await;
        // Owned keys and wanted ones; an adopted row that is not wanted has
        // no part in the plan.
        let unconfirmed_keys: FdbKeySet = unconfirmed
            .iter()
            .filter(|&&(vni, vlan, mac)| {
                self.state
                    .owned
                    .get(vni, mac)
                    .is_some_and(|owned| owned.vlan == vlan)
                    || wants_remote_fdb(&intent.remote_macs, &intent.instances, vni, vlan, mac)
            })
            .map(|&(vni, _, mac)| (vni, mac))
            .collect();

        // Scoped tracked-SELF repair runs before the normal failing
        // pass: a tracked scalar MAC whose VXLAN SELF leg vanished
        // leaves only unproven `extern_learn` masters behind, which the
        // full-pair path must not rewrite. The guarded SELF-only write
        // restores/updates/withdraws just our leg. The returned keys
        // are excluded from later foreign-takeover counting, and a
        // receipt relinquished here keeps its key out of pair planning
        // so a replacement is never promoted.
        let (mut scoped_self, mut suppressed_self, self_legs) = self
            .reconcile_tracked_self_legs(
                intent.remote_macs.as_ref(),
                intent.instances.as_ref(),
                &mut snapshot,
                &probes,
                &unconfirmed_keys,
            )
            .await;
        scoped_self.extend(unconfirmed_keys.iter().copied());
        suppressed_self.extend(unconfirmed_keys.iter().copied());
        let self_only = self.self_only_rows(
            intent.remote_macs.as_ref(),
            intent.instances.as_ref(),
            &snapshot,
            &probes,
        );
        scoped_self.extend(self_only.keys().map(|&(vni, _, mac)| (vni, mac)));

        // LAN-283 rule 2 (relinquish on foreign replacement): a key
        // we own whose live kernel row is no longer extern_learned
        // was replaced by another writer. Stop claiming it BEFORE the
        // diff runs — the withdraw pass must not delete the foreign
        // row, and the install pass must not "repair" ours back over
        // it (the diff's own foreign gates then fail closed for the
        // key while the foreign row persists).
        self.relinquish_foreign_l2(&snapshot, &scoped_self);

        // A locally learned takeover relinquishes peer-sync ownership before
        // any withdrawal can target it. Adopted rows share the startup grace.
        let ports: BTreeSet<u32> = snapshot
            .bridge_ports
            .values()
            .map(|port| port.ifindex)
            .collect();
        // A read can skip a live row, so only another row at the key or a port
        // that a complete list lacks ends our claim. Every removal checks the
        // row again.
        let still_ours = |key: &_, port: u32| match snapshot.local_fdb.get(key) {
            Some((current, row)) => *current == port && row.is_extern_learned(),
            None => snapshot.link_dump_incomplete || ports.contains(&port),
        };
        self.state.owned.retain_peer_sync(still_ours);
        if self
            .state
            .fdb_adoption_reap_after
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            let mut memberships = BTreeMap::new();
            for (key, port) in std::mem::take(&mut self.state.adopted_peer_sync) {
                if still_ours(&key, port) {
                    let (vni, vlan, mac) = key;
                    if intent.remote_macs.peer_sync_fdb().contains_key(&(vni, mac))
                        && intent.instances.get(vni).is_some_and(|instance| {
                            instance
                                .bridge_vlan
                                .is_none_or(|configured| Some(configured.as_u16()) == vlan)
                        })
                        && peer_sync_target(
                            &intent.remote_macs,
                            &snapshot,
                            &probes,
                            &intent.instances,
                            vni,
                            mac,
                        )
                        .is_none()
                    {
                        self.state.adopted_peer_sync.insert(key, port);
                        continue;
                    }
                    // None sorts first. Unscoped bridge operations cover all
                    // usable port VLAN members, not only the PVID. Co-own only
                    // marked siblings revalidated against that same port's
                    // unambiguous membership inventory.
                    let covered_sibling = intent.instances.get(vni).is_some_and(|instance| {
                        let Some(vlan) = vlan else {
                            return false;
                        };
                        if instance.bridge_vlan.is_some() {
                            return false;
                        }
                        let Some(bridge) = instance
                            .bridge
                            .as_ref()
                            .and_then(|name| snapshot.links.get(name))
                        else {
                            return false;
                        };
                        memberships
                            .entry((vni, port))
                            .or_insert_with(|| peer_sync_vlan_members(bridge, port))
                            .as_ref()
                            .is_some_and(|members| members.contains(&vlan))
                    });
                    if covered_sibling
                        && self.state.owned.peer_sync.get(&(vni, None, mac)) == Some(&port)
                    {
                        continue;
                    }
                    self.state.owned.peer_sync.insert(key, port);
                }
            }
        }

        // Only the planner gets this view of the SELF-only rows.
        for (&(vni, vlan, mac), (_, view)) in &self_only {
            match view {
                Some(row) => snapshot.insert_fdb(vni, row.clone()),
                None => {
                    snapshot.remove_fdb_in_vlan(vni, mac, vlan);
                }
            }
        }
        let mut plan = compute_diff(
            intent.remote_macs.as_ref(),
            &snapshot,
            &self.state.owned,
            &probes,
            &self.state.groups,
            intent.instances.as_ref(),
        );
        for (&(vni, _, _), (row, _)) in &self_only {
            snapshot.insert_fdb(vni, row.clone());
        }
        // A tracked MAC whose unproven masters sit under a repaired (or
        // yet-to-be-repaired) SELF leg is not a foreign takeover: the
        // scoped pass above owns that state. Keep it out of the
        // fail-closed counter/warn transition so the operator only sees
        // real foreign replacements. A relinquished receipt also
        // suppresses pair planning for its key: a replacement must not
        // be promoted back to full-pair ownership.
        plan.foreign_blocked_keys
            .retain(|(vni, mac)| !scoped_self.contains(&(*vni, *mac)));
        plan.ops.retain(|op| match op {
            DataplaneOp::RemoveFloodFdb { vni, .. } => !unconfirmed.contains(&flood_key(*vni)),
            _ => remote_fdb_key(op).is_none_or(|key @ (vni, _, mac)| {
                !suppressed_self.contains(&(vni, mac))
                    && !self.state.surrendered_pairs.contains(&key)
            }),
        });
        self.prune_stale_fdb_permanent_failures(intent.remote_macs.as_ref());

        // LAN-283 rule 1 observability: warn once per key entering
        // the foreign-blocked set (same transition discipline as the
        // IPv6-fallback warn below) and bump the counter; keys that
        // left the set are pruned so a later re-block warns fresh.
        for key in plan
            .foreign_blocked_keys
            .difference(&self.state.warned_foreign_fdb)
        {
            self.state.foreign_since_report.replaces_blocked += 1;
            tracing::warn!(
                vni = ?key.0,
                mac = %key.1,
                "foreign kernel FDB row at this (vni, mac); operation withheld until the \
                 foreign row goes away (fail-closed)"
            );
        }
        self.state
            .warned_foreign_fdb
            .clone_from(&plan.foreign_blocked_keys);
        for vni in plan
            .foreign_blocked_flood_vnis
            .difference(&self.state.warned_foreign_flood)
        {
            self.state.foreign_since_report.replaces_blocked += 1;
            tracing::warn!(
                ?vni,
                "foreign zero-MAC flood entry on this VNI's VXLAN port (no extern_learn); \
                 flood-list programming withheld until every foreign zero-MAC row for the \
                 VNI is removed (fail-closed)"
            );
        }
        self.state
            .warned_foreign_flood
            .clone_from(&plan.foreign_blocked_flood_vnis);

        // ADR-0059 mixed-family alias fallback warn: log only for
        // `(VNI, MAC)` keys that newly entered the fallback this pass.
        // The diff produces the *currently in fallback* set; we warn
        // for new entries and prune keys that left the set so a future
        // re-entry produces a fresh warn.
        for key in plan
            .ipv6_alias_fallback_keys
            .difference(&self.state.warned_ipv6_fallback)
        {
            tracing::warn!(
                vni = ?key.0,
                mac = %key.1,
                "ADR-0059 mixed address-family alias members cannot share one FDB nexthop group; \
                 falling back to single-dst FDB row at primary VTEP",
            );
        }
        self.state
            .warned_ipv6_fallback
            .clone_from(&plan.ipv6_alias_fallback_keys);

        // Resolve the BUM-enforcement and AC-gate plans against this pass's
        // fresh snapshot, and settle any unconfirmed port writes from earlier
        // passes BEFORE planning new ops. Confirmed BUM ports trust
        // `last_bum_plan`, apart from `bum_ports_to_rewrite` below.
        let crate::enforcement::BumResolution {
            rows: mut bum_enforcement,
            refused,
            flooding,
            undecided,
            extra_vlans,
        } = crate::enforcement::resolve_bum_enforcement(&intent.bum_enforcement, &snapshot);
        // The row of a deleted or moved instance can stay for a moment. On a
        // VLAN-aware bridge without a configured VLAN it must not cut the
        // other VLANs. A configured instance without a `bridge_vlan` stays
        // suppressed: remote VTEPs still flood to it.
        for row in &mut bum_enforcement {
            let instance = intent.instances.get(row.vni);
            if instance.is_none_or(|i| i.bridge.as_ref() != Some(&row.bridge))
                && !snapshot.bum_vlans.contains_key(&row.bridge)
                && (snapshot.links.get(&row.bridge)).is_some_and(|link| link.vlan_filtering)
            {
                row.ce_port_ifindexes.clear();
                row.readiness = rustbgpd_evpn::BumEnforcementReadiness::NotReady {
                    reason: format!("bridge {} has no instance for VNI {}", row.bridge, row.vni),
                };
            }
        }
        if self.config.apply_bum_enforcement && !snapshot.link_dump_incomplete {
            for &(ifindex, vlan) in extra_vlans.difference(&self.state.warned_extra_vlans) {
                tracing::warn!(
                    ifindex,
                    vlan,
                    "port-wide BUM suppression also stops floods on a VLAN without an EVPN instance"
                );
            }
            self.state
                .warned_extra_vlans
                .retain(|&(port, _)| snapshot.hold_bum_port(port));
            self.state.warned_extra_vlans.extend(extra_vlans);
        }
        let new_bum_plan = crate::bum_filter::compute_flag_plan(&bum_enforcement, &snapshot);
        let ac_resolution =
            crate::ac_gate::resolve_ac_gate_plan(&intent.bum_enforcement, &snapshot);
        self.settle_unconfirmed_ports(&snapshot, &new_bum_plan, &ac_resolution);
        if self.config.apply_bum_enforcement {
            self.warn_about_hidden_ports(
                hidden_blocked_ports(&intent.bum_enforcement, &snapshot, &undecided),
                snapshot.link_dump_incomplete,
            );
        }

        let port_names: BTreeMap<u32, &str> = snapshot
            .bridge_ports
            .iter()
            .map(|(name, port)| (port.ifindex, name.as_str()))
            .collect();
        self.prune_missing_bridge_port_permanent_failures(&snapshot, &port_names);
        self.forget_refusals_of_other_port_states(&new_bum_plan, &ac_resolution.managed, &snapshot);

        let prior_bum_plan: Vec<crate::bum_filter::BumPortFlagPlan> = self
            .state
            .last_bum_plan
            .iter()
            .map(|(&ifindex, &flags)| crate::bum_filter::BumPortFlagPlan { ifindex, flags })
            .collect();
        let mut bum_changes = crate::bum_filter::diff_flag_plans(&prior_bum_plan, &new_bum_plan);
        // Any BUM port still unconfirmed after settlement (e.g. a kernel that
        // omitted one or more flood flags) must be written again on the normal
        // retry schedule until a confirmed ACK clears it.
        if !snapshot.link_dump_incomplete {
            for &ifindex in &self.state.bum_unconfirmed {
                if !bum_changes.iter().any(|c| c.ifindex == ifindex) {
                    let desired = new_bum_plan
                        .iter()
                        .find(|p| p.ifindex == ifindex)
                        .map_or_else(crate::bum_filter::BumPortFlags::allow_all, |p| p.flags);
                    bum_changes.push(crate::bum_filter::BumPortFlagPlan {
                        ifindex,
                        flags: desired,
                    });
                }
            }
        }
        let bum_rewrites = self.bum_ports_to_rewrite(
            &snapshot,
            &port_names,
            &new_bum_plan,
            &bum_changes,
            &refused,
        );
        bum_changes.extend(
            bum_rewrites
                .iter()
                .map(|(&ifindex, &flags)| crate::bum_filter::BumPortFlagPlan { ifindex, flags }),
        );
        // An incomplete dump does not show whether an ifindex that left the plan
        // or has a pending write still names the port it was managed as.
        bum_changes.retain(|change| {
            let ifindex = change.ifindex;
            let planned = new_bum_plan.iter().any(|plan| plan.ifindex == ifindex);
            !snapshot.hold_bum_port(ifindex)
                && (!snapshot.link_dump_incomplete
                    || planned
                        && !self.state.bum_unconfirmed.contains(&ifindex)
                        && self.state.same_bum_port(ifindex, &snapshot))
        });
        let port_id = |ifindex| {
            let &name = port_names.get(&ifindex)?;
            Some((name.to_string(), snapshot.bridge_ports[name].bridge))
        };
        if snapshot.link_dump_incomplete {
            // An incomplete dump must never replace or remove an already
            // recorded port, but a newly planned port observed in the
            // dump is still recorded so an immediate shutdown
            // drain recognizes and restores it.
            for plan in &new_bum_plan {
                if let Some(port) = port_id(plan.ifindex)
                    && self
                        .state
                        .last_bum_ports
                        .get(&plan.ifindex)
                        .is_none_or(Option::is_none)
                {
                    self.state.last_bum_ports.insert(plan.ifindex, Some(port));
                }
            }
        } else {
            for plan in &new_bum_plan {
                self.state
                    .last_bum_ports
                    .insert(plan.ifindex, port_id(plan.ifindex));
            }
        }
        if self.config.apply_bum_enforcement {
            // Append the BUM ops to the same plan so the existing
            // apply_plan loop dispatches them through Dataplane::apply
            // alongside FDB ops — same retry-state framework (with a
            // separate, ifindex-keyed retry map), same report
            // accounting.
            for change in &bum_changes {
                plan.ops.push(DataplaneOp::SetBumPortFlags {
                    ifindex: change.ifindex,
                    flags: change.flags,
                });
            }
        }

        // Single-active AC gate (whole-port blocking, the RFC 7432
        // §14.1.1 complement to the BUM flood flags above). Resolved
        // against the *observed* `IFLA_BRPORT_STATE` from this pass's
        // snapshot — never against a remembered plan — because the
        // kernel rewrites port state on carrier transitions
        // (`br_port_carrier_check` re-enables a DISABLED port when
        // carrier returns); diffing observed state heals that drift
        // on every pass. `last_ac_gate_managed` exists only to
        // restore ports that *leave* gate management to forwarding,
        // so a removed ES/binding never orphans a disabled port.
        // Gated behind the same `apply_bum_enforcement` knob as the
        // flood flags — both are Gate 8b DF dataplane enforcement.
        for name in &ac_resolution.unresolved {
            // An incomplete dump can leave out a port that is still there.
            if !snapshot.link_dump_incomplete
                && self.state.warned_unresolved_ac_gates.insert(name.clone())
            {
                tracing::warn!(
                    interface = name.as_str(),
                    "single-active AC gate: bound interface is not a bridge port; \
                     whole-port blocking NOT enforced for this segment (BUM flood \
                     flags still apply)"
                );
            }
        }
        for name in &ac_resolution.stp_conflicts {
            if self.state.warned_stp_ac_gates.insert(name.clone()) {
                tracing::warn!(
                    interface = name.as_str(),
                    "single-active AC gate: bound interface is in an STP-owned \
                     bridge-port state; whole-port blocking NOT enforced by rustbgpd \
                     until STP releases the port state"
                );
            }
        }
        self.state
            .warned_unresolved_ac_gates
            .retain(|name| ac_resolution.unresolved.contains(name));
        self.state
            .warned_stp_ac_gates
            .retain(|name| ac_resolution.stp_conflicts.contains(name));
        let ac_restore = if snapshot.link_dump_incomplete {
            Vec::new()
        } else {
            crate::ac_gate::restore_ops(
                &self.state.last_ac_gate_managed,
                &ac_resolution.managed,
                &snapshot,
            )
        };
        if self.config.apply_bum_enforcement {
            for change in ac_resolution.ops.iter().chain(ac_restore.iter()) {
                if snapshot.link_dump_incomplete
                    && self.state.ac_gate_unconfirmed.contains(&change.ifindex)
                {
                    continue;
                }
                plan.ops.push(DataplaneOp::SetAcPortState {
                    ifindex: change.ifindex,
                    blocked: change.blocked,
                });
            }
        }

        plan.ops.extend(compute_managed_netdev_ops(
            &intent.managed_netdevs,
            &snapshot,
        ));
        self.prune_stale_managed_permanent_failures(&plan, &snapshot);

        let attempted_managed_netdev_op = plan.ops.iter().any(|op| {
            matches!(
                op,
                DataplaneOp::CreateManagedBridge { .. }
                    | DataplaneOp::RemoveManagedBridge { .. }
                    | DataplaneOp::CreateManagedVxlan { .. }
                    | DataplaneOp::RemoveManagedVxlan { .. }
                    | DataplaneOp::CreateManagedSvdVxlan { .. }
                    | DataplaneOp::RemoveManagedSvdVxlan { .. }
                    | DataplaneOp::CreateManagedVrf { .. }
                    | DataplaneOp::RemoveManagedVrf { .. }
                    | DataplaneOp::CreateManagedL3Vxlan { .. }
                    | DataplaneOp::RemoveManagedL3Vxlan { .. }
                    | DataplaneOp::CreateManagedVlanUpper { .. }
                    | DataplaneOp::RemoveManagedVlanUpper { .. }
            )
        });
        // The kernel may take now what it refused for good before: a port that
        // left and rejoined its bridge between two link lists looks the same,
        // and so does a VLAN, address or IPv6 setting that came back. So a
        // refused port, FDB or L3 write runs once more every `periodic_dump`,
        // planned from the current intent. It gets no timer of its own: that
        // would wake a full pass per write.
        if !snapshot.link_dump_incomplete
            && drift_check_due(
                self.state.last_refusal_retry,
                pass_started,
                self.config.periodic_dump,
                from_periodic_tick,
            )
        {
            self.state.last_refusal_retry = Some(pass_started);
            self.state.bum_permanent_failures.clear();
            self.state.ac_gate_permanent_failures.clear();
            self.state.flood_permanent_failures.clear();
            // The drift check first restores the nexthops that a refused group
            // write names, and then lets that write through itself.
            let drift_retries_groups = !self.state.drift_disabled;
            self.state.permanent_failures.retain(|_, op| {
                drift_retries_groups && matches!(op, DataplaneOp::InstallFdbNhg { .. })
            });
            if !drift_retries_groups {
                self.state.nhg_permanent_failures.clear();
            }
            self.retry_refused_l3_ops(|op| {
                !(drift_retries_groups && matches!(op, DataplaneOp::InstallL3FdbNhg { .. }))
            });
        }
        let (applied, failed) = self
            .apply_plan(
                &plan,
                intent.remote_macs.as_ref(),
                &snapshot,
                &self_only,
                &self_legs,
            )
            .await;
        // Runs after apply so a group torn down this pass (intent
        // withdrawal → RemoveFdbNhg) is already gone from owned state
        // and its stale suppression record is pruned in the same pass.
        self.prune_stale_nhg_permanent_failures(intent.remote_macs.as_ref());
        let managed_status_snapshot = if attempted_managed_netdev_op {
            match self.dataplane.dump_snapshot().await {
                Ok(snapshot) => snapshot,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "managed-netdev post-apply snapshot failed; reporting pre-apply status"
                    );
                    snapshot.clone()
                }
            }
        } else {
            snapshot.clone()
        };

        // Batch nexthop retirement after this pass's L2 FDB writes.
        let l2_drain = self.drain_pending_deletes().await;

        // ADR-0059 slice 3b: one-shot stale-NHID cleanup. Anything
        // still in `adopted_unreferenced` after the first reconcile's
        // apply phase is *potentially* stale state from a prior
        // daemon instance — but only "potentially" because:
        //   1. Permanently-suppressed FDB-NHG ops `continue` out of
        //      `apply_plan` and never land in `failed`, so once any
        //      InstallFdbNhg has been recorded permanent, the next
        //      pass sees `failed.is_empty()` even though the desired
        //      Install never executed. The MAC may still forward
        //      through a prior run's group, so deletion waits. The
        //      phase still ends: the drift check repairs what a
        //      refused write named, runs it again, and takes over
        //      this deletion.
        //   2. Even with no suppression, the kernel snapshot may
        //      still hold FDB rows referencing adopted NHIDs (e.g.,
        //      a MAC whose Install hasn't been emitted yet because
        //      its instance is NotReady). `cleanup_unreferenced_adoptions`
        //      reads `snapshot.iter_fdb()` to compute a retention
        //      set: any adopted ID a kernel FDB row points at, plus
        //      its group members.
        //
        // Marks `adoption_done` when no apply failed and every
        // staged stale-delete succeeded or was left to the drift
        // check. Otherwise next pass retries.
        // Track whether adoption flipped to `true` *this* pass — the
        // first drift cycle has to wait one full `periodic_dump`
        // interval after that, otherwise we'd issue a second
        // `dump_owned_nexthops()` netlink call on top of the startup
        // adoption dump in the same reconcile pass.
        let adoption_flipped_this_pass = !self.state.adoption_done
            && !self.inventory_missing(InventoryRead::L2Nexthops)
            && !self.inventory_missing(InventoryRead::L3Nexthops)
            && failed.is_empty()
            && self.cleanup_unreferenced_adoptions(&snapshot).await;
        if adoption_flipped_this_pass {
            self.state.adoption_done = true;
            // Seed `last_drift_check` so the gate (elapsed >=
            // periodic_dump) defers the first drift cycle by one
            // interval instead of firing immediately on top of the
            // startup dump. Anchor to `pass_started` (unless the pass
            // itself took at least one interval) so the first periodic
            // tick is not skipped by a few milliseconds.
            self.state.last_drift_check = Some(drift_check_anchor(
                pass_started,
                Instant::now(),
                self.config.periodic_dump,
            ));
        }

        // ADR-0059 slice 3.5 PR 2: steady-state drift recovery.
        // Re-dumps tagged NHIDs ≥ `periodic_dump` after the last check
        // and heals four shapes of drift between rustbgpd's tracked
        // state and the kernel:
        //   1. Missing per-VTEP members (out-of-band `ip nexthop del`).
        //   2. Missing or member-set-drifted groups.
        //   3. Stale tagged FDB rows from a prior daemon instance
        //      (closes the slice 3.5 PR 1 cold-start gap).
        //   4. Stale tagged NHIDs in kernel that we don't track —
        //      folded into `adopted_unreferenced` so the next pass's
        //      `cleanup_unreferenced_adoptions` runs the retention-set
        //      logic over them.
        //
        // Only runs after `adoption_done` to avoid colliding with
        // startup adoption + cleanup. Gated by an elapsed-time check
        // so unrelated reconcile triggers (intent change, kernel
        // event) don't push extra netlink dumps onto the actor.
        // `last_drift_check` advances only when the dump succeeds —
        // a transient `dump_owned_nexthops` failure must not
        // postpone the next attempt by a full interval. Both the due
        // decision and the saved time use `pass_started`: a pass held
        // before this stage must not count as late (a check at its
        // pass start 10 s, due at 60 s) and then save an earlier time
        // that makes the next pass due again. A check that takes time
        // also does not push the next periodic tick under `periodic_dump`
        // and skip it, while
        // clamping a check slower than `periodic_dump` to completion
        // time so it does not leave the timer overdue and fire again
        // immediately.
        let mut stale_rows = Vec::new();
        if self.state.adoption_done && !adoption_flipped_this_pass && !self.state.drift_disabled {
            let due = drift_check_due(
                self.state.last_drift_check,
                pass_started,
                self.config.periodic_dump,
                from_periodic_tick,
            );
            if due
                && self
                    .reconcile_drift(
                        &snapshot,
                        intent.remote_macs.as_ref(),
                        !intent.ip_vrfs.is_empty() && self.state.l3_nhg_reap_after.is_some(),
                        &mut stale_rows,
                    )
                    .await
            {
                self.state.last_drift_check = Some(drift_check_anchor(
                    pass_started,
                    Instant::now(),
                    self.config.periodic_dump,
                ));
            }
        }

        // ADR-0079 slice 2: drop claimed rows from the adopted set
        // and, once the deferral has elapsed and this pass converged
        // cleanly, reap adopted-but-unclaimed single-dst rows.
        self.remove_leftover_fdb(
            stale_rows,
            &snapshot,
            intent.remote_macs.as_ref(),
            intent.instances.as_ref(),
            &probes,
            !failed.is_empty(),
            &unconfirmed,
        )
        .await;

        if snapshot.link_dump_incomplete {
            // Retries that this pass did not plan must not spin the timer.
            let now_ms = self.state.now_ms();
            self.state.bum_retry.defer_due(now_ms);
            self.state.ac_gate_retry.defer_due(now_ms);
            self.state.managed_retry.defer_due(now_ms);
        }
        if snapshot.bum_vlans.values().any(|vlans| vlans.stale) {
            let now_ms = self.state.now_ms();
            self.state.bum_retry.defer_due(now_ms);
            self.state.bum_rewrite.defer_due(now_ms);
        }

        // Update the last-applied BUM plan **per port**:
        // - With `apply_bum_enforcement = false` no kernel mutation
        //   happens; record `new_bum_plan` directly as the
        //   observe-only baseline.
        // - With apply enabled, only update the entry for ports
        //   whose op succeeded. Failed ports keep their prior
        //   recorded state so the next reconcile pass re-runs the
        //   diff against the right baseline and re-emits the op.
        if self.config.apply_bum_enforcement {
            // Build the set of ifindexes whose op succeeded this pass.
            let succeeded: std::collections::BTreeSet<u32> = applied
                .iter()
                .filter_map(|a| match a.kind {
                    DataplaneOpKind::SetBumPortFlags { ifindex } => Some(ifindex),
                    _ => None,
                })
                .collect();
            for change in &bum_changes {
                if succeeded.contains(&change.ifindex) {
                    self.state.bum_unconfirmed.remove(&change.ifindex);
                    if change.flags == crate::bum_filter::BumPortFlags::allow_all()
                        && !new_bum_plan.iter().any(|p| p.ifindex == change.ifindex)
                    {
                        // The change was a "restore disappeared port
                        // to allow_all" path — drop the entry so the
                        // map mirrors the new desired plan exactly.
                        self.state.last_bum_plan.remove(&change.ifindex);
                    } else {
                        self.state
                            .last_bum_plan
                            .insert(change.ifindex, change.flags);
                    }
                }
                // else: failed or unconfirmed → leave last_bum_plan[ifindex]
                // as-is so the next pass re-evaluates against fresh evidence.
            }
            for ifindex in bum_rewrites.into_keys() {
                if self.state.bum_unconfirmed.contains(&ifindex)
                    || self.state.bum_permanent_failures.contains_key(&ifindex)
                {
                    // Settled from the next dump, or not repeated at all.
                    self.state.bum_rewrite.record_success(ifindex);
                } else {
                    // A later pass checks whether the port still floods.
                    self.state.bum_retry.record_success(ifindex);
                    let now_ms = self.state.now_ms();
                    self.state.bum_rewrite.record_failure(ifindex, now_ms);
                }
            }
        } else {
            // Observe-only mode: record the would-have-applied plan
            // verbatim so repeated reports remain stable. Runtime
            // apply-mode flips are restart-required; the next daemon
            // start builds a fresh actor with an empty applied-state
            // baseline.
            self.state.last_bum_plan = new_bum_plan.iter().map(|p| (p.ifindex, p.flags)).collect();
        }
        let last_bum_plan = &self.state.last_bum_plan;
        let bum_unconfirmed = &self.state.bum_unconfirmed;
        let bum_refusals = &self.state.bum_refusals;
        let bum_permanent_failures = &self.state.bum_permanent_failures;
        self.state.last_bum_ports.retain(|ifindex, _| {
            last_bum_plan.contains_key(ifindex)
                || bum_unconfirmed.contains(ifindex)
                || bum_refusals.contains_key(ifindex)
                || bum_permanent_failures.contains_key(ifindex)
        });

        // Advance the AC-gate management baseline. Change detection
        // is observed-state-based (above), so this map powers both the
        // removal-restore path and shutdown drain: any port whose
        // unblock/restore to forwarding did not demonstrably succeed
        // (whether departing via `ac_restore` or transitioning to
        // Forwarding while still managed), or whose write outcome is
        // unconfirmed, stays recorded as blocked until a confirmed ACK
        // or a fresh complete kernel read settles it.
        {
            let mut new_managed = ac_resolution.managed.clone();
            if self.config.apply_bum_enforcement {
                let succeeded_ac: std::collections::BTreeSet<u32> = applied
                    .iter()
                    .filter_map(|a| match a.kind {
                        DataplaneOpKind::SetAcPortState { ifindex, .. } => Some(ifindex),
                        _ => None,
                    })
                    .collect();
                for op in ac_resolution.ops.iter().chain(ac_restore.iter()) {
                    if succeeded_ac.contains(&op.ifindex) {
                        self.state.ac_gate_unconfirmed.remove(&op.ifindex);
                    } else if !op.blocked
                        && let Some(port) = self.state.last_ac_gate_managed.get(&op.ifindex)
                        && port.blocked
                    {
                        new_managed.insert(op.ifindex, port.clone());
                    }
                }
                for &ifindex in &self.state.ac_gate_unconfirmed {
                    if let Some(port) = self.state.last_ac_gate_managed.get(&ifindex) {
                        new_managed.insert(ifindex, port.clone());
                    }
                }
                if snapshot.link_dump_incomplete {
                    for (&ifindex, port) in &self.state.last_ac_gate_managed {
                        if port.blocked {
                            new_managed.entry(ifindex).or_insert_with(|| port.clone());
                        }
                    }
                }
            }
            self.state.last_ac_gate_managed = new_managed;
        }
        self.record_vlan_bum(
            &intent,
            &snapshot,
            &applied,
            (&flooding, &undecided, &refused),
            &mut bum_enforcement,
        );

        // Gate 9 slice 6c: drive the L3 install pipeline. Pure-
        // function diff computes the ops from
        // `intent.remote_ip_prefixes` vs the actor's `l3_owned`
        // refcounted set; we then apply them sequentially and
        // record successes back into the owned state. Failures
        // leave the owned state unchanged so the next reconcile
        // pass retries with the same shape.
        //
        // With a complete probe, skip the loop when both the VRF table and
        // the owned state are empty. If a reload removes every IP-VRF but
        // `l3_owned` is non-empty, the
        // diff still has work to do: it must drain every owned
        // route / neighbor / FDB row, otherwise the kernel keeps
        // forwarding through L3VXLAN devices whose IP-VRF
        // configuration is gone. The diff handles empty intent
        // naturally — `desired_*` sets evaluate empty and Phase D
        // removals fire for every kernel row.
        //
        // A failed probe cannot justify either a withdrawal or a write using
        // the last observed ifindex. Only a complete inventory can establish
        // that a device is genuinely missing.
        if ip_vrf_status_map.is_none() {
            // The skipped apply never spends a due retry, so defer it
            // to its next backoff window: leaving the past-due deadline
            // in place would make the actor's retry timer resolve
            // immediately and busy-loop passes that cannot program L3.
            // Future deadlines and ownership are untouched; a readable
            // inventory resumes the retry on its timer.
            self.state.l3_retry.defer_due(self.state.now_ms());
        } else if let Some(statuses) = &ip_vrf_status_map
            && self.state.needs_l3_census(&intent)
        {
            let ready_l3vxlan_ifindex: std::collections::BTreeMap<IpVrfId, u32> = statuses
                .iter()
                .filter_map(|(id, status)| match status {
                    rustbgpd_evpn::ip_vrf::IpVrfStatus::Ready {
                        l3vxlan_ifindex, ..
                    } => Some((*id, *l3vxlan_ifindex)),
                    rustbgpd_evpn::ip_vrf::IpVrfStatus::NotReady { .. } => None,
                })
                .collect();
            self.prune_stale_l3_permanent_failures(
                intent.remote_ip_prefixes.as_ref(),
                intent.ip_vrfs.as_ref(),
                &ready_l3vxlan_ifindex,
            );
            // ADR-0079 L3 sweep: until the cleanup deadline, each pass adopts
            // kernel rows carrying our L3 ownership markers — `proto bgp` +
            // onlink routes in configured `[[evpn_ip_vrfs]]` tables,
            // `NUD_PERMANENT` + `extern_learn` neighbors and
            // `extern_learn` FDB rows on managed L3VXLAN devices (the
            // ADR-0079 marker table; the kernel never writes these
            // marker shapes on its own). A marker row absent from
            // `l3_owned` is a crash leftover: adopt it so it keeps
            // forwarding, and queue it for the deferred reap unless a
            // desired Type 5 re-claims it first. Re-claim needs no
            // diff change — `compute_l3_diff` is purely desired-vs-
            // owned, so after a crash (empty `l3_owned`) it re-emits
            // Adds for everything desired, and every L3 add applies
            // with netlink replace semantics: the re-install over the
            // leftover row *is* the claim, landing in `l3_owned` via
            // `record_l3_success` and retiring its adopted receipt in
            // the same acknowledgement.
            //
            // Gated on a non-empty `ip_vrfs` table (the markers are
            // only recognizable relative to configured tables /
            // devices) — config arriving later runs the first sweep on the
            // pass that sees it. A failed first dump leaves the deadline
            // unset; never sweep a partial kernel view.
            // Current config scopes discovery and new writes. Receipts extend
            // the census to departed devices and prior tables.
            let scope = self.state.l3_census.tables(&intent.ip_vrfs);
            let mut l3_live = self
                .state
                .l3_census
                .observe(&mut self.dataplane, &scope, ReceiptSource::Written)
                .await;
            if self.state.pending_l3.is_some()
                && let Some(live) = &mut l3_live
            {
                if !self.settle_l3(live, &intent.ip_vrfs).await {
                    l3_live = None;
                }
                if self.intent_rx.borrow().generation != intent.generation {
                    return;
                }
            }
            let l3_guard_failed = l3_live.is_none();
            if l3_guard_failed && self.state.pending_l3.is_none() {
                tracing::warn!(
                    "L3 ownership/settlement census unavailable; skipping all L3 kernel \
                     mutations this pass (fail closed)"
                );
            }
            if let Some(live) = &l3_live {
                self.relinquish_foreign_l3(live);
                self.state
                    .note_missing_l3(live, &ready_l3vxlan_ifindex, &intent.ip_vrfs);
            }

            if !self.state.l3_nhg_adoption_open() {
                self.state.l3_released.clear();
            } else if !intent.ip_vrfs.is_empty() {
                let first = self.state.l3_adoption_reap_after.is_none();
                if let Some(dump) = &l3_live {
                    self.adopt_l3_rows(dump, &intent.ip_vrfs);
                } else if first && self.state.pending_l3.is_none() {
                    tracing::warn!(
                        "L3 adoption dump failed; sweep deferred to a later reconcile pass"
                    );
                }
                if first && !l3_guard_failed && !self.state.adopted_l3_unreferenced.is_empty() {
                    let _ = self.cleanup_unreferenced_l3_adoptions().await;
                }
            }

            let mut l3_plan = crate::l3_diff::compute_l3_diff(
                intent.remote_ip_prefixes.as_ref(),
                &self.state.l3_owned,
                &self.state.l3_groups,
                &ready_l3vxlan_ifindex,
                intent.ip_vrfs.as_ref(),
            );
            let tried = &mut self.state.l3_neighbors_tried;
            tried.retain(|row, _| l3_plan.restores.contains(row));
            if !tried.is_empty() {
                let is_neighbor =
                    |op: &DataplaneOp| matches!(op, DataplaneOp::AddL3Neighbor { .. });
                for ops in l3_plan
                    .ops
                    .chunk_by_mut(|a, b| is_neighbor(a) && is_neighbor(b))
                {
                    ops.sort_by_key(|op| tried.get(&L3RowKey::of_op(l3_op_key(op)?)));
                }
            }
            let mut occupied_fdb = None;
            for drop in &l3_plan.drops {
                tracing::debug!(?drop, "L3 install drop");
            }
            let refused_l3: BTreeSet<_> = l3_plan
                .drops
                .iter()
                .filter_map(crate::l3_diff::L3Drop::refused_prefix)
                .collect();
            self.state.last_l3_drop_counts =
                crate::l3_diff::drop_counts_by_vrf_reason(&l3_plan.drops, intent.ip_vrfs.as_ref());
            // Prune retry entries whose op left the plan (withdrawn or
            // superseded) — a stale entry's past-due deadline would
            // otherwise pin the actor's retry timer in the past and
            // busy-loop reconcile passes. Pruned against the full plan
            // (not the guard-gated slice) so a fail-closed pass keeps
            // its backoff state.
            let planned_l3_keys: BTreeSet<L3OpKey> =
                l3_plan.ops.iter().filter_map(l3_op_key).collect();
            // Retain backoff entries for planned ops AND for currently owned
            // L3VXLAN FDB rows (single-dst or active group) whose drift repair
            // failed transiently so retries follow backoff instead of running
            // on every reconcile pass. Build the active group key set once to
            // avoid O(rows * groups) scans.
            let active_l3_group_fdb_keys: BTreeSet<(u32, MacAddress)> = self
                .state
                .l3_groups
                .iter_groups()
                .filter(|(_, g)| !g.ref_routes.is_empty() && g.displaced.is_none())
                .map(|(gk, _)| (gk.l3vxlan_ifindex, gk.router_mac))
                .collect();
            let l3_owned_ref = &self.state.l3_owned;
            self.state.l3_retry.retain(|key| {
                if planned_l3_keys.contains(key) {
                    return true;
                }
                match *key {
                    L3OpKey::Fdb {
                        l3vxlan_ifindex,
                        router_mac,
                    } => {
                        let fdb_key = (l3vxlan_ifindex, router_mac);
                        l3_owned_ref.kernel_fdb.contains_key(&fdb_key)
                            || active_l3_group_fdb_keys.contains(&fdb_key)
                    }
                    _ => false,
                }
            });
            if !self.state.l3_refusals_cleared.is_empty() {
                let cleared = &mut self.state.l3_refusals_cleared;
                let planned: BTreeSet<L3OpKey> = l3_plan
                    .ops
                    .iter()
                    .filter_map(|op| {
                        let key = l3_op_key(op)?;
                        let same = cleared.get(&key)? == op
                            || matches!(op, DataplaneOp::InstallL3FdbNhg { .. });
                        same.then_some(key)
                    })
                    .collect();
                cleared.retain(|key, _| planned.contains(key));
            }
            let l3_now_ms = self.state.now_ms();
            // Apply-time fail-stop: an `AddRemoteIpRoute` whose
            // prerequisite `AddL3Neighbor` or `AddL3VxlanFdb` failed
            // earlier in this pass MUST NOT proceed — otherwise the
            // kernel ends up with a `proto bgp / onlink` route
            // pointing at an unresolved L3VXLAN path, and operators
            // see `installed_routes_count` incremented even though
            // forwarding is broken. The diff's phase ordering
            // (resolution adds in phase B, route adds in phase C)
            // guarantees that by the time we reach an
            // `AddRemoteIpRoute`, every prerequisite resolution add
            // in *this* plan has already been attempted, so the
            // failed-key sets are complete. Prerequisites already
            // present in `l3_owned` from a prior pass are not in
            // these sets — those routes are free to install.
            let mut failed_neighbor_keys: std::collections::HashSet<(u32, std::net::IpAddr)> =
                std::collections::HashSet::new();
            let mut failed_fdb_keys: std::collections::HashSet<(u32, MacAddress)> =
                std::collections::HashSet::new();
            let mut failed_l3_group_keys: std::collections::HashSet<crate::group_state::L3NhgKey> =
                std::collections::HashSet::new();
            let mut l3_fdb_lookup_cache = L3FdbLookupCache::default();
            // ADR-0079: did this L3 pass fully converge? Any apply
            // failure — including a skipped route whose prerequisite
            // resolution add failed, since that route never made it
            // to the kernel — blocks the reap below; reaping off a
            // non-converged pass is the known traffic-gap failure
            // mode (same gate as the slice-2 FDB reap).
            let mut l3_pass_had_failures = false;
            // LAN-283: L3 op keys blocked by a foreign row this pass,
            // for the warn-once transition sync below.
            let mut blocked_l3_now: BTreeSet<L3OpKey> = BTreeSet::new();
            let l3_ops_to_apply: &[crate::dataplane::DataplaneOp] = if l3_guard_failed {
                // Fail closed: an unknown ownership view must not be
                // mutated. Marking the pass failed also blocks the
                // ADR-0079 reap below. The skipped apply cannot spend a
                // due retry, so defer it to its next backoff window
                // rather than leaving the retry timer past due.
                l3_pass_had_failures = true;
                self.state.l3_retry.defer_due(l3_now_ms);
                &[]
            } else {
                &l3_plan.ops
            };
            if let Some(live) = &mut l3_live {
                self.state.lookup_budget = LookupBudget::default();
                let rows = withdrawn_l3_rows(l3_ops_to_apply);
                self.state.remember_l3_releases(&rows);
                self.confirm_skipped_l3(live, ReceiptSource::Written, rows)
                    .await;
            }
            // While a route stays, so do the rows that resolve its gateways.
            let mut held_rows = None;
            let mut restored: BTreeMap<IpVrfId, RestoredL3> = BTreeMap::new();
            let mut neighbor_lookups = LookupBudget::default();
            let mut first_route_lookups = LookupBudget::default();
            let mut neighbors_waiting = false;
            // Routes skipped this pass because a prerequisite is missing or
            // failed; the per-route skip logs are debug, this is the summary.
            let mut waiting_routes = 0_usize;
            let mut first_waiting_route = None;
            for op in l3_ops_to_apply {
                self.state.progress.checkpoint();
                let l3_key = l3_op_key(op);
                let restore = l3_key
                    .map(L3RowKey::of_op)
                    .filter(|row| l3_plan.restores.contains(row))
                    .zip(l3_op_vrf_id(op));
                if l3_live.as_ref().is_some_and(|live| {
                    let owned = &self.state.l3_owned;
                    resolves_standing_route(op, l3_ops_to_apply, owned, live, &mut held_rows)
                }) {
                    record_l3_prerequisite_failure(
                        op,
                        &mut failed_neighbor_keys,
                        &mut failed_fdb_keys,
                        &mut failed_l3_group_keys,
                    );
                    l3_pass_had_failures = true;
                    continue;
                }
                // An exact-row delete is authorized only by the complete
                // census under the original VRF/device identity. Absent
                // retires the bookkeeping, foreign relinquishes without a
                // write, and inconclusive keeps both ownership and row.
                // Every retry passes here.
                if let Some(live) = &l3_live
                    && let Some(withdrawal) = l3_withdrawal_revalidation(
                        op,
                        live,
                        &self.state.l3_owned,
                        &self.state.l3_census.departed,
                        intent.ip_vrfs.as_ref(),
                    )
                {
                    match withdrawal {
                        L3Withdrawal::Exact => {}
                        L3Withdrawal::Absent | L3Withdrawal::Foreign => {
                            if withdrawal == L3Withdrawal::Foreign {
                                self.state.foreign_since_report.deletes_skipped += 1;
                                tracing::warn!(
                                    ?op,
                                    "L3 row at this key is foreign or holds a different \
                                     value; delete withheld and ownership relinquished"
                                );
                            } else {
                                tracing::debug!(
                                    ?op,
                                    "L3 owned row is proven absent; retiring bookkeeping \
                                     without a kernel write"
                                );
                            }
                            crate::l3_diff::record_l3_success(&mut self.state.l3_owned, op);
                            if let Some(key) = l3_key.as_ref() {
                                self.state.l3_permanent_failures.remove(key);
                                self.state.l3_refusals_cleared.remove(key);
                                self.state.l3_retry.record_success(*key);
                            }
                            continue;
                        }
                        L3Withdrawal::Inconclusive => {
                            // A missing identity is not a failed write. Wait for
                            // the next topology event or periodic census; only
                            // reschedule an existing retry if it is already due.
                            tracing::debug!(?op, "L3 delete withheld: original row not verified");
                            if let Some(key) = l3_key.as_ref()
                                && self
                                    .state
                                    .l3_retry
                                    .next_due_for(*key)
                                    .is_some_and(|due| due <= l3_now_ms)
                            {
                                let _ = self.state.l3_retry.record_failure(*key, l3_now_ms);
                            }
                            l3_pass_had_failures = true;
                            continue;
                        }
                    }
                }
                // The NHG-row delete needs the same census identity as
                // its dependent route. An absent or replaced row still
                // runs the refcount teardown, but the kernel row is
                // never deleted, and an unproven identity withholds
                // both that teardown and the group GC.
                let mut spare_l3_nhg_row = false;
                if let Some(live) = &l3_live
                    && let DataplaneOp::RemoveL3FdbNhg {
                        router_mac,
                        l3vxlan_ifindex,
                        ..
                    } = op
                {
                    let nhg_withdrawal = l3_nhg_row_withdrawal(
                        op,
                        live,
                        &self.state.l3_owned,
                        &self.state.l3_groups,
                        &self.state.l3_census.departed,
                        intent.ip_vrfs.as_ref(),
                        &mut occupied_fdb,
                    );
                    let key = (*l3vxlan_ifindex, *router_mac);
                    match nhg_withdrawal {
                        Some(L3Withdrawal::Exact) | None => {}
                        Some(L3Withdrawal::Absent | L3Withdrawal::Foreign) => {
                            tracing::debug!(
                                ?op,
                                "L3 FDB-NHG row is absent or replaced; kernel row spared, \
                                 refcount teardown only"
                            );
                            spare_l3_nhg_row = true;
                        }
                        Some(L3Withdrawal::Inconclusive) => {
                            tracing::debug!(
                                ?op,
                                "L3 FDB-NHG delete withheld: original row or dependent \
                                 route not verified"
                            );
                            if let Some(key) = l3_key.as_ref()
                                && self
                                    .state
                                    .l3_retry
                                    .next_due_for(*key)
                                    .is_some_and(|due| due <= l3_now_ms)
                            {
                                let _ = self.state.l3_retry.record_failure(*key, l3_now_ms);
                            }
                            failed_fdb_keys.insert(key);
                            l3_pass_had_failures = true;
                            continue;
                        }
                    }
                }
                // LAN-283 foreign-state guard against the live
                // ownership dump fetched above.
                let mut spare_foreign_nhg_row = spare_l3_nhg_row;
                if let Some(live) = &l3_live {
                    match l3_foreign_disposition(op, live) {
                        Some(L3ForeignDisposition::BlockReplace) => {
                            // Rule 1: an exact-key foreign row means a
                            // netlink replace would silently adopt-and-
                            // overwrite another agent's state. Withheld;
                            // dependent route adds in this pass are
                            // fail-stopped through the prerequisite
                            // sets, and the reap is blocked.
                            if let Some(key) = l3_key {
                                if !self.state.warned_foreign_l3.contains(&key) {
                                    self.state.foreign_since_report.replaces_blocked += 1;
                                    tracing::warn!(
                                        ?op,
                                        "foreign kernel row at this L3 key; install withheld \
                                         until the foreign row goes away (fail-closed)"
                                    );
                                }
                                blocked_l3_now.insert(key);
                            }
                            record_l3_prerequisite_failure(
                                op,
                                &mut failed_neighbor_keys,
                                &mut failed_fdb_keys,
                                &mut failed_l3_group_keys,
                            );
                            l3_pass_had_failures = true;
                            continue;
                        }
                        Some(L3ForeignDisposition::SkipDelete) => {
                            // Rule 3: the row under this key is now a
                            // foreign writer's — it must survive our
                            // withdrawal / NotReady / shutdown. Record
                            // the op as logically complete so the owned
                            // state drops the key (rule 2 relinquish
                            // for the withdraw path).
                            self.state.foreign_since_report.deletes_skipped += 1;
                            tracing::warn!(
                                ?op,
                                "live row under this L3 key is foreign; delete skipped and \
                                 ownership relinquished"
                            );
                            crate::l3_diff::record_l3_success(&mut self.state.l3_owned, op);
                            continue;
                        }
                        Some(L3ForeignDisposition::SpareNhgRow) => {
                            // RemoveL3FdbNhg where the kernel row was
                            // foreign-replaced: run the group refcount
                            // teardown (the tagged NHID objects are
                            // still ours) but never delete the row.
                            self.state.foreign_since_report.deletes_skipped += 1;
                            tracing::warn!(
                                ?op,
                                "L3VXLAN FDB row under this key is foreign; row delete \
                                 skipped, group objects GC'd"
                            );
                            spare_foreign_nhg_row = true;
                        }
                        None => {}
                    }
                }
                if let Some(key) = l3_key.as_ref()
                    && check_permanent_suppression(
                        &mut self.state.l3_permanent_failures,
                        key,
                        op,
                        "L3",
                    )
                {
                    record_l3_prerequisite_failure(
                        op,
                        &mut failed_neighbor_keys,
                        &mut failed_fdb_keys,
                        &mut failed_l3_group_keys,
                    );
                    l3_pass_had_failures = true;
                    continue;
                }
                // Transient retry gating — mirror of the L2 apply path:
                // skip until the per-op exponential backoff (100 ms →
                // 5 s + jitter) elapses; the actor's outer `select!`
                // re-fires on the retry timer. A deferred op fail-stops
                // its dependents exactly like a failed apply, and the
                // non-converged pass keeps the ADR-0079 reap blocked.
                if let Some(key) = l3_key.as_ref()
                    && let Some(next_due_ms) = self.state.l3_retry.next_due_for(*key)
                    && next_due_ms > l3_now_ms
                {
                    let retry_in_ms =
                        u32::try_from(next_due_ms.saturating_sub(l3_now_ms)).unwrap_or(u32::MAX);
                    tracing::trace!(?op, retry_in_ms, "L3 op deferred (backoff not elapsed)");
                    record_l3_prerequisite_failure(
                        op,
                        &mut failed_neighbor_keys,
                        &mut failed_fdb_keys,
                        &mut failed_l3_group_keys,
                    );
                    l3_pass_had_failures = true;
                    continue;
                }
                if let Some((row @ L3RowKey::Neighbor(_), _)) = restore
                    && let Some(key) = l3_key
                {
                    if neighbor_lookups.exhausted() {
                        // The next pass comes soon if it can get further than
                        // this one. One timer is enough for all that wait.
                        if !std::mem::replace(&mut neighbors_waiting, true)
                            && (!self.state.l3_neighbors_tried.contains_key(&row)
                                || restored.values().any(|count| count.neighbors > 0))
                        {
                            self.state.l3_retry.record_failure(key, l3_now_ms);
                        }
                        record_l3_prerequisite_failure(
                            op,
                            &mut failed_neighbor_keys,
                            &mut failed_fdb_keys,
                            &mut failed_l3_group_keys,
                        );
                        l3_pass_had_failures = true;
                        continue;
                    }
                    self.state.l3_neighbors_tried.insert(row, l3_now_ms);
                }
                if let crate::dataplane::DataplaneOp::AddRemoteIpRoute {
                    prefix,
                    l3vxlan_ifindex,
                    next_hop,
                    router_mac,
                    ..
                } = op
                {
                    let neigh_failed =
                        failed_neighbor_keys.contains(&(*l3vxlan_ifindex, *next_hop));
                    let fdb_failed = failed_fdb_keys.contains(&(*l3vxlan_ifindex, *router_mac));
                    if neigh_failed || fdb_failed {
                        if restore.is_none() {
                            waiting_routes += 1;
                            first_waiting_route.get_or_insert_with(|| format!("{prefix:?}"));
                            tracing::debug!(
                                ?op,
                                neigh_failed,
                                fdb_failed,
                                "skipping AddRemoteIpRoute — prerequisite L3 resolution add failed in this pass; next reconcile will retry"
                            );
                        }
                        l3_pass_had_failures = true;
                        continue;
                    }
                }
                if let crate::dataplane::DataplaneOp::AddRemoteIpRouteEcmp {
                    vrf_id,
                    table_id,
                    prefix,
                    l3vxlan_ifindex,
                    next_hops,
                    router_mac,
                    ..
                } = op
                {
                    let neigh_failed = next_hops.iter().any(|next_hop| {
                        failed_neighbor_keys.contains(&(*l3vxlan_ifindex, *next_hop))
                    });
                    let group_key =
                        crate::group_state::L3NhgKey::new(*vrf_id, *l3vxlan_ifindex, *router_mac);
                    let group_failed = failed_l3_group_keys.contains(&group_key);
                    let route = (*table_id, *prefix);
                    let group_missing = self.state.l3_groups.route_group(&route) != Some(group_key);
                    if neigh_failed || group_failed || group_missing {
                        if restore.is_none() {
                            waiting_routes += 1;
                            first_waiting_route.get_or_insert_with(|| format!("{prefix:?}"));
                            tracing::debug!(
                                ?op,
                                neigh_failed,
                                group_failed,
                                group_missing,
                                "skipping AddRemoteIpRouteEcmp — prerequisite L3 all-active resolution add failed in this pass; next reconcile will retry"
                            );
                        }
                        l3_pass_had_failures = true;
                        continue;
                    }
                }
                // A retained scalar receipt or earlier failure on the same
                // group key means this install cannot proceed in this pass.
                if let DataplaneOp::InstallL3FdbNhg {
                    group_key,
                    l3vxlan_ifindex,
                    router_mac,
                    ..
                } = op
                    && (self.inventory_missing(InventoryRead::L3Nexthops)
                        || failed_l3_group_keys.contains(group_key)
                        || self
                            .state
                            .l3_owned
                            .kernel_fdb
                            .contains_key(&(*l3vxlan_ifindex, *router_mac)))
                {
                    failed_l3_group_keys.insert(*group_key);
                    l3_pass_had_failures = true;
                    continue;
                }
                // Symmetrically, if a prerequisite `RemoveL3FdbNhg` failed or
                // was withheld in this pass, do not install a scalar FDB row
                // over the retained group row.
                if let DataplaneOp::AddL3VxlanFdb {
                    l3vxlan_ifindex,
                    router_mac,
                    ..
                } = op
                    && failed_fdb_keys.contains(&(*l3vxlan_ifindex, *router_mac))
                {
                    l3_pass_had_failures = true;
                    continue;
                }
                let res: Result<L3NhgApplyOutcome, crate::error::DataplaneError> = match op {
                    _ if let Some((row, vrf_id)) = restore => {
                        restore_l3_row(&mut self.dataplane, op, vrf_id, row, &mut neighbor_lookups)
                            .await
                    }
                    DataplaneOp::AddRemoteIpRoute { .. }
                    | DataplaneOp::AddRemoteIpRouteEcmp { .. } => {
                        match apply_first_l3_route(
                            &mut self.dataplane,
                            &self.state.l3_owned,
                            op,
                            l3_live
                                .as_ref()
                                .expect("L3 apply requires the ownership census"),
                            &mut first_route_lookups,
                        )
                        .await
                        {
                            Ok(Some(outcome)) => Ok(outcome),
                            Ok(None) => self
                                .dataplane
                                .apply(op)
                                .await
                                .map(|()| L3NhgApplyOutcome::Applied),
                            Err(error) => Err(error),
                        }
                    }
                    DataplaneOp::AddL3VxlanFdb {
                        vrf_id,
                        l3vxlan_ifindex,
                        router_mac,
                        dst,
                    } => match prepare_l3_fdb_write(
                        &mut self.dataplane,
                        &mut l3_fdb_lookup_cache,
                        *vrf_id,
                        *l3vxlan_ifindex,
                        *router_mac,
                        false,
                    )
                    .await
                    {
                        L3FdbWriteGuard::Ready { .. } => self.dataplane.apply(op).await.map(|()| {
                            l3_fdb_lookup_cache.record_written(
                                *l3vxlan_ifindex,
                                *router_mac,
                                AdoptedL3VxlanFdbTarget::SingleDst { dst: Some(*dst) },
                            );
                            L3NhgApplyOutcome::Applied
                        }),
                        L3FdbWriteGuard::Foreign => Ok(L3NhgApplyOutcome::ForeignBlocked),
                        L3FdbWriteGuard::LookupFailed(e) | L3FdbWriteGuard::RemoveFailed(e) => {
                            Err(e)
                        }
                    },
                    DataplaneOp::InstallL3FdbNhg { .. } | DataplaneOp::RemoveL3FdbNhg { .. } => {
                        apply_l3_nhg_op(
                            &mut self.dataplane,
                            &mut self.state,
                            &mut l3_fdb_lookup_cache,
                            op,
                            spare_foreign_nhg_row,
                        )
                        .await
                    }
                    _ => apply_l3_scalar(
                        &mut self.dataplane,
                        &self.state.l3_owned,
                        &mut l3_fdb_lookup_cache,
                        op,
                    )
                    .await
                    .map(|()| L3NhgApplyOutcome::Applied),
                };
                match res {
                    Ok(L3NhgApplyOutcome::ForeignBlocked) => {
                        if let Some(key) = l3_key {
                            if !self.state.warned_foreign_l3.contains(&key) {
                                self.state.foreign_since_report.replaces_blocked += 1;
                                tracing::warn!(
                                    ?op,
                                    "foreign kernel row at this L3 key; install withheld \
                                     until the foreign row goes away (fail-closed)"
                                );
                            }
                            blocked_l3_now.insert(key);
                        }
                        record_l3_prerequisite_failure(
                            op,
                            &mut failed_neighbor_keys,
                            &mut failed_fdb_keys,
                            &mut failed_l3_group_keys,
                        );
                        l3_pass_had_failures = true;
                    }
                    Ok(outcome) => {
                        crate::l3_diff::record_l3_success(&mut self.state.l3_owned, op);
                        let recovered = l3_key.as_ref().is_some_and(|key| {
                            self.state.l3_refusals_cleared.remove(key).is_some()
                                || self.state.l3_retry.next_due_for(*key).is_some()
                                || self.state.l3_permanent_failures.contains_key(key)
                        });
                        if recovered && restore.is_none() {
                            tracing::info!(?op, "L3 op recovered after its retry");
                        }
                        if let Some((row, vrf_id)) = restore {
                            let count = restored.entry(vrf_id).or_default();
                            match (outcome, row) {
                                (L3NhgApplyOutcome::AlreadyThere, _) => {}
                                (_, L3RowKey::Route(_)) => count.routes += 1,
                                _ => count.neighbors += 1,
                            }
                        }
                        if let Some(key) = l3_key.as_ref() {
                            self.state.l3_permanent_failures.remove(key);
                            self.state.l3_retry.record_success(*key);
                        }
                        // ADR-0079 claim: a successful add over an
                        // adopted key replaced the crash leftover
                        // (every L3 add is a netlink REPLACE) — the
                        // row is now tracked in `l3_owned` and must
                        // never be reaped.
                        match op {
                            crate::dataplane::DataplaneOp::AddRemoteIpRoute {
                                table_id,
                                prefix,
                                ..
                            }
                            | crate::dataplane::DataplaneOp::AddRemoteIpRouteEcmp {
                                table_id,
                                prefix,
                                ..
                            } => {
                                // Claim only the physical slot this add
                                // wrote. A receipt left in another
                                // table is a separate provable row and
                                // must stay reapable.
                                self.state.adopted_l3_routes.remove(&(*table_id, *prefix));
                            }
                            crate::dataplane::DataplaneOp::AddL3Neighbor {
                                l3vxlan_ifindex,
                                next_hop,
                                ..
                            } => {
                                self.state
                                    .adopted_l3_neighbors
                                    .remove(&(*l3vxlan_ifindex, *next_hop));
                            }
                            crate::dataplane::DataplaneOp::AddL3VxlanFdb {
                                l3vxlan_ifindex,
                                router_mac,
                                ..
                            } => {
                                // The new row replaced an adopted group
                                // row: nothing else releases that group.
                                if let Some(L3ResolutionReceipt {
                                    vrf_id,
                                    value: AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id },
                                }) = self
                                    .state
                                    .adopted_l3_fdb
                                    .remove(&(*l3vxlan_ifindex, *router_mac))
                                {
                                    self.release_adopted_l3_fdb_nhg(
                                        crate::group_state::L3NhgKey::new(
                                            vrf_id,
                                            *l3vxlan_ifindex,
                                            *router_mac,
                                        ),
                                        nh_id,
                                    );
                                }
                            }
                            crate::dataplane::DataplaneOp::InstallL3FdbNhg {
                                l3vxlan_ifindex,
                                router_mac,
                                ..
                            } => {
                                self.state
                                    .adopted_l3_fdb
                                    .remove(&(*l3vxlan_ifindex, *router_mac));
                            }
                            _ => {}
                        }
                    }
                    Err(e) => {
                        if self.state.hold_l3_op(op, &l3_fdb_lookup_cache, &e) {
                            l3_pass_had_failures = true;
                            break;
                        }
                        let class = e.class();
                        l3_pass_had_failures = true;
                        record_l3_prerequisite_failure(
                            op,
                            &mut failed_neighbor_keys,
                            &mut failed_fdb_keys,
                            &mut failed_l3_group_keys,
                        );
                        if let Some((_, vrf_id)) = restore {
                            let count = restored.entry(vrf_id).or_default();
                            count.failed += 1;
                            count.first_error.get_or_insert_with(|| e.to_string());
                        }
                        match class {
                            FailureClass::Transient | FailureClass::Conflict => {
                                let repeated = l3_key.is_some_and(|key| {
                                    self.state.l3_retry.next_due_for(key).is_some()
                                });
                                let retry_in_ms = l3_key.map(|key| {
                                    let next_due_ms =
                                        self.state.l3_retry.record_failure(key, l3_now_ms);
                                    u32::try_from(next_due_ms.saturating_sub(l3_now_ms))
                                        .unwrap_or(u32::MAX)
                                });
                                if restore.is_none() {
                                    if repeated {
                                        tracing::debug!(
                                            ?class,
                                            ?retry_in_ms,
                                            error = %e,
                                            ?op,
                                            "L3 op still failing; retrying on backoff"
                                        );
                                    } else {
                                        tracing::warn!(
                                            ?class,
                                            ?retry_in_ms,
                                            error = %e,
                                            ?op,
                                            "L3 op failed; preserving owned state, retrying on backoff"
                                        );
                                    }
                                }
                            }
                            FailureClass::Permanent => {
                                // A periodic check runs a refused op again,
                                // so its first failure was logged.
                                let repeated = l3_key.is_some_and(|key| {
                                    self.state.l3_refusals_cleared.remove(&key).is_some()
                                });
                                if let Some(key) = l3_key {
                                    // Drop from the transient schedule
                                    // so we don't double-tick; the
                                    // fingerprint suppression takes
                                    // over until the op shape changes
                                    // or the next periodic check.
                                    self.state.l3_retry.record_success(key);
                                    // A lost row was written before, so the
                                    // kernel can take it again, for example
                                    // once IPv6 is back on.
                                    let refused = if restore.is_none() {
                                        &mut self.state.l3_permanent_failures
                                    } else {
                                        &mut self.state.l3_refusals_cleared
                                    };
                                    refused.insert(key, op.clone());
                                }
                                if repeated {
                                    tracing::debug!(?op, error = %e, "L3 op is still refused");
                                } else if restore.is_none() {
                                    tracing::warn!(
                                        ?class,
                                        error = %e,
                                        ?op,
                                        "L3 op failed permanently; suppressed until the next \
                                         periodic check or until op shape changes"
                                    );
                                }
                            }
                        }
                    }
                }
            }

            if let Some(example) = first_waiting_route {
                tracing::warn!(
                    routes = waiting_routes,
                    example,
                    "routes wait for a missing or failed L3 nexthop; retrying"
                );
            }
            if l3_plan.restores.is_empty() {
                self.state.l3_repair_errors.clear();
            }
            for (vrf_id, count) in restored {
                let errors = &mut self.state.l3_repair_errors;
                let error = count.first_error.clone();
                let news = error.is_some_and(|error| errors.insert((vrf_id, error)));
                if count.routes + count.neighbors == 0 && !news {
                    continue;
                }
                tracing::warn!(
                    vrf_id = vrf_id.as_u32(),
                    routes = count.routes,
                    neighbors = count.neighbors,
                    failed = count.failed,
                    error = count.first_error,
                    "drift: installing IP-VRF routes and neighbors again that the kernel had lost"
                );
            }

            if self.state.pending_l3.is_none()
                && let Some(live) = &l3_live
            {
                self.reconcile_l3_fdb_drift(
                    live,
                    &ready_l3vxlan_ifindex,
                    l3_now_ms,
                    &mut l3_fdb_lookup_cache,
                    &mut blocked_l3_now,
                    &mut l3_pass_had_failures,
                    &planned_l3_keys,
                )
                .await;
            }

            // LAN-283 warn-once sync: keys that left the blocked set
            // are pruned so a later re-block warns fresh. Only when
            // the guard actually ran — a failed / unscoped pass must
            // not clear the record.
            if !l3_guard_failed && l3_live.is_some() {
                self.state.warned_foreign_l3 = blocked_l3_now;
            }

            // ADR-0079 L3 sweep: once the deferral has elapsed and
            // this L3 pass converged cleanly, reap adopted-but-
            // unclaimed rows. Claims were already retired from the
            // adopted sets by their successful apply above.
            self.reap_adopted_l3(
                intent.remote_ip_prefixes.as_ref(),
                &refused_l3,
                intent.ip_vrfs.as_ref(),
                &scope,
                &ready_l3vxlan_ifindex,
                l3_pass_had_failures,
            )
            .await;

            // L3 FDB-NHG GC runs after this pass's first drain, so
            // retry anything it just queued now, as the L2 GC gets.
            if !l2_drain.census_failed {
                let _ = self.drain_pending_deletes().await;
            }
        } else {
            self.state.last_l3_drop_counts.clear();
            self.state.l3_permanent_failures.clear();
            self.state.l3_refusals_cleared.clear();
            self.state.warned_foreign_l3.clear();
            self.state.l3_repair_errors.clear();
            self.state.l3_neighbors_tried.clear();
            self.state.warned_l3_fdb_drift.clear();
            self.state.refused_l3_fdb_repairs.clear();
            // No L3 intent — clear any leftover retry entries so a
            // removed VRF's stale deadlines cannot keep waking the
            // actor.
            self.state.l3_retry.retain(|_| false);
        }

        let status = build_instance_status(&intent.instances, &probes);
        let managed_netdevs =
            build_managed_netdev_status(&intent.managed_netdevs, Some(&managed_status_snapshot));
        self.emit_report(ReconcileReportPayload {
            instance_status: status,
            applied,
            failed,
            bum_enforcement,
            ip_vrf_status,
            ip_vrf_routes,
            managed_netdevs,
        })
        .await;
    }

    /// Apply each op in the plan, recording successes in `owned` and
    /// failures in the retry schedule. Returns `(applied, failed)` for
    /// inclusion in the report.
    ///
    /// Two gating layers run before each apply:
    ///
    /// 1. **Per-op-fingerprint permanent suppression.** If the
    ///    current op for `(VNI, MAC)` equals the op recorded in
    ///    `permanent_failures` for that key, skip — repeating a
    ///    permanent failure (`PermissionDenied` / `KernelTooOld` /
    ///    `InvalidArgument`) won't help. If the op shape *differs*
    ///    (e.g., the operator changed the remote VTEP after MAC
    ///    mobility, or transitioned add → remove), the suppression
    ///    is cleared inline and the op runs. The caller clears all but
    ///    the managed-device records once per periodic check, because
    ///    the kernel can take later what it refused before.
    /// 2. **Per-op transient backoff.** Ops whose `(VNI, MAC)` key
    ///    is in the retry schedule and not yet due are skipped; the
    ///    actor's outer `tokio::select!` re-fires on the retry timer
    ///    so a deferred op runs as soon as its backoff elapses.
    #[expect(
        clippy::too_many_lines,
        reason = "per-operation dispatch preserves the plan's ordering and error boundaries"
    )]
    async fn apply_plan(
        &mut self,
        plan: &Plan,
        desired: &RemoteMacTable,
        snapshot: &KernelSnapshot,
        self_only: &SelfOnlyRows,
        self_legs: &FdbKeySet,
    ) -> (Vec<AppliedOp>, Vec<FailedOp>) {
        let mut applied = Vec::with_capacity(plan.len());
        let mut failed = Vec::new();
        let now_ms = self.state.now_ms();
        // Every later FDB, port, or managed-device write in this pass is
        // withheld once a write outcome is unknown or a pre-write check
        // stopped getting answers (including an earlier SELF repair in this pass).
        let mut fdb_pass_stopped = self.state.pending_fdb_attempt.is_some();

        // A full plan is authoritative for L2 apply failures. A matching
        // entry survives permanent suppression and transient backoff; an
        // absent or reshaped operation is no longer a current failure.
        retain_current_failures_for_plan(
            &mut self.state.current_apply_failures,
            plan,
            &self.state.bum_rewrite,
            snapshot,
        );

        // Prune retry entries whose op left the plan (withdrawn or
        // superseded): a stale entry's past-due deadline would
        // otherwise pin the actor's retry timer in the past and
        // busy-loop reconcile passes. Same key-space dispatch as the
        // gating below.
        let mut planned_fdb: BTreeSet<(EvpnInstanceId, MacAddress)> = BTreeSet::new();
        let mut planned_bum: BTreeSet<u32> = BTreeSet::new();
        let mut planned_ac_gate: BTreeSet<u32> = BTreeSet::new();
        let mut planned_nhg: BTreeSet<crate::group_state::AliasGroupKey> = BTreeSet::new();
        let mut planned_managed: BTreeSet<ManagedNetdevOpKey> = BTreeSet::new();
        let mut planned_flood: BTreeSet<(EvpnInstanceId, IpAddr)> = BTreeSet::new();
        for op in &plan.ops {
            match op {
                DataplaneOp::AddFloodFdb { vni, dst }
                | DataplaneOp::RemoveFloodFdb { vni, dst } => {
                    planned_flood.insert((*vni, *dst));
                }
                DataplaneOp::SetBumPortFlags { ifindex, .. } => {
                    planned_bum.insert(*ifindex);
                }
                DataplaneOp::SetAcPortState { ifindex, .. } => {
                    planned_ac_gate.insert(*ifindex);
                }
                DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => {
                    planned_nhg.insert(*group_key);
                }
                DataplaneOp::CreateManagedBridge { .. }
                | DataplaneOp::RemoveManagedBridge { .. }
                | DataplaneOp::CreateManagedVxlan { .. }
                | DataplaneOp::RemoveManagedVxlan { .. }
                | DataplaneOp::CreateManagedSvdVxlan { .. }
                | DataplaneOp::RemoveManagedSvdVxlan { .. }
                | DataplaneOp::CreateManagedVrf { .. }
                | DataplaneOp::RemoveManagedVrf { .. }
                | DataplaneOp::CreateManagedL3Vxlan { .. }
                | DataplaneOp::RemoveManagedL3Vxlan { .. }
                | DataplaneOp::CreateManagedVlanUpper { .. }
                | DataplaneOp::RemoveManagedVlanUpper { .. } => {
                    planned_managed.insert(managed_op_key(op).expect("managed op has a key"));
                }
                _ => {
                    planned_fdb.insert((fdb_op_vni(op), fdb_op_mac(op)));
                }
            }
        }
        self.state
            .retry
            .retain(|key| planned_fdb.contains(key) || self_legs.contains(key));
        self.state
            .flood_retry
            .retain(|key| planned_flood.contains(key));
        self.state.nhg_retry.retain(|key| planned_nhg.contains(key));
        // An incomplete link list can hide a port or device that is still there.
        if !snapshot.link_dump_incomplete {
            self.state.bum_retry.retain(|key| {
                planned_bum.contains(key)
                    || self.state.bum_unconfirmed.contains(key)
                    || snapshot.hold_bum_port(*key)
            });
            self.state.ac_gate_retry.retain(|key| {
                planned_ac_gate.contains(key) || self.state.ac_gate_unconfirmed.contains(key)
            });
            self.state
                .managed_retry
                .retain(|key| planned_managed.contains(key));
        }

        // The sort is stable and all operations of one MAC share a retry
        // entry, so a Remove stays directly before its Add. Only the FDB part
        // at the start of the plan is sorted, group member updates included:
        // the removal of a managed device comes after it and must not
        // overtake the withdrawal of a row on that device.
        let l2_blocked = self.inventory_missing(InventoryRead::L2Nexthops);
        if l2_blocked {
            self.state.nhg_retry.defer_due(now_ms);
        }
        let mut ops: Vec<&DataplaneOp> = plan.ops.iter().collect();
        let is_fdb_work = |op: &&&DataplaneOp| {
            is_fdb_write(op) || matches!(op, DataplaneOp::UpdateFdbNhgMembers { .. })
        };
        let fdb_end = ops.iter().take_while(is_fdb_work).count();
        sort_failed_last(&mut ops[..fdb_end], |op| match op {
            DataplaneOp::AddFloodFdb { vni, dst } | DataplaneOp::RemoveFloodFdb { vni, dst } => {
                Some((*vni, self.state.flood_retry.next_due_for((*vni, *dst))))
            }
            op => is_fdb_write(op).then(|| {
                let key = (fdb_op_vni(op), fdb_op_mac(op));
                (key.0, self.state.retry.next_due_for(key))
            }),
        });
        for op in ops {
            self.state.progress.checkpoint();
            // A conversion's guarded Remove can surrender the key after
            // planning. Its already-planned Add must spare the same row.
            if !self.state.surrendered_pairs.is_empty()
                && remote_fdb_key(op).is_some_and(|key| self.state.surrendered_pairs.contains(&key))
            {
                continue;
            }
            if fdb_pass_stopped
                && (is_fdb_write(op)
                    || matches!(
                        op,
                        DataplaneOp::SetBumPortFlags { .. } | DataplaneOp::SetAcPortState { .. }
                    )
                    || managed_op_key(op).is_some())
            {
                tracing::debug!(
                    ?op,
                    "write withheld after an unanswered or unconfirmed FdbRequest call in this pass"
                );
                continue;
            }
            // Permanent-failure suppression — dispatched per op shape
            // across three key spaces: BUM (ifindex), FDB-NHG group
            // ops (`AliasGroupKey`), and per-MAC FDB ops (`(VNI, MAC)`).
            // No sentinel-key collision risk.
            let permanently_suppressed = match op {
                DataplaneOp::InstallFdbNhg { .. } | DataplaneOp::UpdateFdbNhgMembers { .. }
                    if l2_blocked =>
                {
                    true
                }
                DataplaneOp::AddFloodFdb { vni, dst }
                | DataplaneOp::RemoveFloodFdb { vni, dst } => check_permanent_suppression(
                    &mut self.state.flood_permanent_failures,
                    &(*vni, *dst),
                    op,
                    "flood FDB",
                ),
                DataplaneOp::SetBumPortFlags { ifindex, .. } => check_permanent_suppression(
                    &mut self.state.bum_permanent_failures,
                    ifindex,
                    op,
                    "BUM",
                ),
                DataplaneOp::SetAcPortState { ifindex, .. } => check_permanent_suppression(
                    &mut self.state.ac_gate_permanent_failures,
                    ifindex,
                    op,
                    "AC gate",
                ),
                DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => check_permanent_suppression(
                    &mut self.state.nhg_permanent_failures,
                    group_key,
                    op,
                    "FDB-NHG group",
                ),
                DataplaneOp::CreateManagedBridge { .. }
                | DataplaneOp::RemoveManagedBridge { .. }
                | DataplaneOp::CreateManagedVxlan { .. }
                | DataplaneOp::RemoveManagedVxlan { .. }
                | DataplaneOp::CreateManagedSvdVxlan { .. }
                | DataplaneOp::RemoveManagedSvdVxlan { .. }
                | DataplaneOp::CreateManagedVrf { .. }
                | DataplaneOp::RemoveManagedVrf { .. }
                | DataplaneOp::CreateManagedL3Vxlan { .. }
                | DataplaneOp::RemoveManagedL3Vxlan { .. }
                | DataplaneOp::CreateManagedVlanUpper { .. }
                | DataplaneOp::RemoveManagedVlanUpper { .. } => {
                    let key = managed_op_key(op).expect("managed op has a key");
                    check_permanent_suppression(
                        &mut self.state.managed_permanent_failures,
                        &key,
                        op,
                        "managed-netdev",
                    )
                }
                _ => check_permanent_suppression(
                    &mut self.state.permanent_failures,
                    &(fdb_op_vni(op), fdb_op_mac(op)),
                    op,
                    "FDB",
                ),
            };
            if permanently_suppressed {
                // Nothing runs this op, so nothing would clear an entry that
                // an earlier failed SELF repair of the same MAC left behind.
                let key = (fdb_op_vni(op), fdb_op_mac(op));
                if is_fdb_write(op) && !self_legs.contains(&key) {
                    self.state.retry.record_success(key);
                }
                continue;
            }

            // Transient retry gating — skip until the per-op
            // exponential-backoff deadline passes. Same three-way
            // dispatch as permanent suppression.
            let next_due_ms_opt = match op {
                DataplaneOp::AddFloodFdb { vni, dst }
                | DataplaneOp::RemoveFloodFdb { vni, dst } => {
                    self.state.flood_retry.next_due_for((*vni, *dst))
                }
                DataplaneOp::SetBumPortFlags { ifindex, .. } => {
                    self.state.bum_retry.next_due_for(*ifindex)
                }
                DataplaneOp::SetAcPortState { ifindex, .. } => {
                    self.state.ac_gate_retry.next_due_for(*ifindex)
                }
                DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => {
                    self.state.nhg_retry.next_due_for(*group_key)
                }
                DataplaneOp::CreateManagedBridge { .. }
                | DataplaneOp::RemoveManagedBridge { .. }
                | DataplaneOp::CreateManagedVxlan { .. }
                | DataplaneOp::RemoveManagedVxlan { .. }
                | DataplaneOp::CreateManagedSvdVxlan { .. }
                | DataplaneOp::RemoveManagedSvdVxlan { .. }
                | DataplaneOp::CreateManagedVrf { .. }
                | DataplaneOp::RemoveManagedVrf { .. }
                | DataplaneOp::CreateManagedL3Vxlan { .. }
                | DataplaneOp::RemoveManagedL3Vxlan { .. }
                | DataplaneOp::CreateManagedVlanUpper { .. }
                | DataplaneOp::RemoveManagedVlanUpper { .. } => {
                    let key = managed_op_key(op).expect("managed op has a key");
                    self.state.managed_retry.next_due_for(key)
                }
                _ => self
                    .state
                    .retry
                    .next_due_for((fdb_op_vni(op), fdb_op_mac(op))),
            };
            if let Some(next_due_ms) = next_due_ms_opt
                && next_due_ms > now_ms
            {
                let retry_in_ms =
                    u32::try_from(next_due_ms.saturating_sub(now_ms)).unwrap_or(u32::MAX);
                tracing::trace!(?op, retry_in_ms, "deferred (backoff not elapsed)");
                continue;
            }

            // ADR-0059 slice 3b: FDB-NHG ops require allocator +
            // refcount state owned by the actor. Route them through
            // the coordinator helper instead of `Dataplane::apply`,
            // which would reject them with `InvalidArgument`.
            let self_key = remote_fdb_key(op).filter(|key| self_only.contains_key(key));
            let res = match op {
                DataplaneOp::InstallFdbNhg { .. }
                | DataplaneOp::UpdateFdbNhgMembers { .. }
                | DataplaneOp::RemoveFdbNhg { .. } => {
                    apply_nhg_op(&mut self.dataplane, &mut self.state, op, self_key.is_some()).await
                }
                &DataplaneOp::AddRemoteFdb {
                    vni,
                    mac,
                    vlan,
                    dst,
                } if self_key.is_some() => {
                    self.dataplane
                        .apply_remote_self(vni, mac, vlan, None, Some(SelfTarget::Vtep(dst)))
                        .await
                }
                // A guarded delete can leave another writer's row in place:
                // neither a later pass nor a reannouncement may touch it.
                &DataplaneOp::RemoveRemoteFdb { vni, mac, vlan, .. } => {
                    self.dataplane.apply_remote_fdb(op).await.map(|outcome| {
                        if outcome == crate::FdbApplyOutcome::Preserved {
                            self.state.surrender_pair((vni, vlan, mac));
                        }
                    })
                }
                _ => self.dataplane.apply(op).await,
            };
            match res {
                Ok(()) => {
                    self.record_success(op, desired);
                    if let Some(key) = self_key
                        && !matches!(op, DataplaneOp::RemoveFdbNhg { .. })
                    {
                        self.state.repaired_self.insert(key);
                    }
                    self.state
                        .current_apply_failures
                        .remove(&current_failure_key(op));
                    applied.push(op_to_applied(op));
                }
                Err(err) => {
                    if matches!(&err, DataplaneError::Unconfirmed(_)) {
                        match op {
                            DataplaneOp::SetBumPortFlags { ifindex, .. } => {
                                let port = snapshot
                                    .bridge_ports
                                    .iter()
                                    .find(|(_, port)| port.ifindex == *ifindex)
                                    .map(|(name, port)| (name.clone(), port.bridge))
                                    .or_else(|| {
                                        self.state.last_bum_ports.get(ifindex).cloned().flatten()
                                    });
                                self.state.bum_unconfirmed.insert(*ifindex);
                                self.state.last_bum_ports.insert(*ifindex, port);
                            }
                            DataplaneOp::SetAcPortState { ifindex, .. } => {
                                let mut ports = snapshot.bridge_ports.iter();
                                if let Some((name, port)) =
                                    ports.find(|(_, port)| port.ifindex == *ifindex)
                                {
                                    self.state.ac_gate_unconfirmed.insert(*ifindex);
                                    self.state.last_ac_gate_managed.insert(
                                        *ifindex,
                                        crate::ac_gate::AcGateManagedPort {
                                            interface: name.clone(),
                                            bridge: port.bridge,
                                            blocked: true,
                                        },
                                    );
                                }
                            }
                            _ if is_fdb_write(op) => {
                                // Keep the exact attempted op for the next
                                // snapshot to settle.
                                self.state.pending_fdb_attempt = Some(match *op {
                                    DataplaneOp::AddRemoteFdb {
                                        vni,
                                        mac,
                                        vlan,
                                        dst,
                                    } if self_key.is_some() => PendingFdbAttempt::SelfLeg {
                                        vni,
                                        mac,
                                        vlan,
                                        expected: None,
                                        want: Some(dst),
                                        receipt: SelfReceiptAction::Own,
                                    },
                                    _ => {
                                        // To settle a group install, the actor must
                                        // know that only the SELF leg can be ours.
                                        self.state.repaired_self.extend(self_key);
                                        PendingFdbAttempt::Op(op.clone())
                                    }
                                });
                            }
                            _ => {}
                        }
                    }
                    if err.stops_fdb_pass() {
                        fdb_pass_stopped = true;
                    }
                    let class = match op {
                        DataplaneOp::SetBumPortFlags { ifindex, flags }
                            if *flags == crate::bum_filter::BumPortFlags::suppress_all()
                                && matches!(
                                    err,
                                    DataplaneError::KernelTooOld { .. }
                                        | DataplaneError::LinkNotFound { .. }
                                )
                                && self.port_may_have_left_its_bridge(
                                    *ifindex,
                                    snapshot.link_dump_incomplete,
                                ) =>
                        {
                            FailureClass::Transient
                        }
                        _ => err.class(),
                    };
                    self.state.current_failure_sequence =
                        self.state.current_failure_sequence.saturating_add(1);
                    let previous = self.state.current_apply_failures.insert(
                        current_failure_key(op),
                        CurrentFailure {
                            op: op.clone(),
                            class,
                            error: (class == FailureClass::Permanent)
                                .then(|| bounded_apply_error(&err.to_string())),
                            sequence: self.state.current_failure_sequence,
                        },
                    );
                    let fdb_key_for_failed = (fdb_op_vni(op), fdb_op_mac(op));
                    match class {
                        FailureClass::Transient | FailureClass::Conflict => {
                            // Sample the clock after the failed apply: a write
                            // that hit `WRITE_TIMEOUT` (2 s) would otherwise
                            // anchor backoff to the pre-wait timestamp and put
                            // `next_due_ms` immediately in the past.
                            let failure_now_ms = self.state.now_ms();
                            let next_due_ms = match op {
                                DataplaneOp::AddFloodFdb { vni, dst }
                                | DataplaneOp::RemoveFloodFdb { vni, dst } => self
                                    .state
                                    .flood_retry
                                    .record_failure((*vni, *dst), failure_now_ms),
                                DataplaneOp::SetBumPortFlags { ifindex, .. } => self
                                    .state
                                    .bum_retry
                                    .record_failure(*ifindex, failure_now_ms),
                                DataplaneOp::SetAcPortState { ifindex, .. } => self
                                    .state
                                    .ac_gate_retry
                                    .record_failure(*ifindex, failure_now_ms),
                                DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => self
                                    .state
                                    .nhg_retry
                                    .record_failure(*group_key, failure_now_ms),
                                DataplaneOp::CreateManagedBridge { .. }
                                | DataplaneOp::RemoveManagedBridge { .. }
                                | DataplaneOp::CreateManagedVxlan { .. }
                                | DataplaneOp::RemoveManagedVxlan { .. }
                                | DataplaneOp::CreateManagedSvdVxlan { .. }
                                | DataplaneOp::RemoveManagedSvdVxlan { .. }
                                | DataplaneOp::CreateManagedVrf { .. }
                                | DataplaneOp::RemoveManagedVrf { .. }
                                | DataplaneOp::CreateManagedL3Vxlan { .. }
                                | DataplaneOp::RemoveManagedL3Vxlan { .. }
                                | DataplaneOp::CreateManagedVlanUpper { .. }
                                | DataplaneOp::RemoveManagedVlanUpper { .. } => {
                                    let key = managed_op_key(op).expect("managed op has a key");
                                    self.state.managed_retry.record_failure(key, failure_now_ms)
                                }
                                _ => self
                                    .state
                                    .retry
                                    .record_failure(fdb_key_for_failed, failure_now_ms),
                            };
                            let retry_in_ms =
                                u32::try_from(next_due_ms.saturating_sub(failure_now_ms))
                                    .unwrap_or(u32::MAX);
                            failed.push(FailedOp {
                                vni: fdb_key_for_failed.0,
                                kind: op_to_kind(op),
                                error: err.to_string(),
                                retry_in_ms,
                            });
                            tracing::debug!(
                                ?class,
                                retry_in_ms,
                                ?op,
                                error = %err,
                                "dataplane op failed; will retry"
                            );
                        }
                        FailureClass::Permanent => {
                            if matches!(&err, DataplaneError::LinkNotFound { .. })
                                && op_waits_for_vxlan_target(op)
                            {
                                self.state.waiting_for_vxlan_target.insert(fdb_op_vni(op));
                            }
                            // Record the *exact op shape* under its
                            // op-shape-aware key. Subsequent passes
                            // suppress only when the shape matches; a
                            // mobility move (different dst) or
                            // op-kind change clears the suppression
                            // automatically. Drop from the transient
                            // retry schedule so we don't double-tick.
                            match op {
                                DataplaneOp::AddFloodFdb { vni, dst }
                                | DataplaneOp::RemoveFloodFdb { vni, dst } => {
                                    self.state.flood_retry.record_success((*vni, *dst));
                                    self.state
                                        .flood_permanent_failures
                                        .insert((*vni, *dst), op.clone());
                                }
                                DataplaneOp::SetBumPortFlags { ifindex, .. } => {
                                    self.state.bum_retry.record_success(*ifindex);
                                    self.state
                                        .bum_permanent_failures
                                        .insert(*ifindex, op.clone());
                                }
                                DataplaneOp::SetAcPortState { ifindex, .. } => {
                                    self.state.ac_gate_retry.record_success(*ifindex);
                                    self.state
                                        .ac_gate_permanent_failures
                                        .insert(*ifindex, op.clone());
                                }
                                DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => {
                                    self.state.nhg_retry.record_success(*group_key);
                                    self.state
                                        .nhg_permanent_failures
                                        .insert(*group_key, op.clone());
                                }
                                DataplaneOp::CreateManagedBridge { .. }
                                | DataplaneOp::RemoveManagedBridge { .. }
                                | DataplaneOp::CreateManagedVxlan { .. }
                                | DataplaneOp::RemoveManagedVxlan { .. }
                                | DataplaneOp::CreateManagedSvdVxlan { .. }
                                | DataplaneOp::RemoveManagedSvdVxlan { .. }
                                | DataplaneOp::CreateManagedVrf { .. }
                                | DataplaneOp::RemoveManagedVrf { .. }
                                | DataplaneOp::CreateManagedL3Vxlan { .. }
                                | DataplaneOp::RemoveManagedL3Vxlan { .. }
                                | DataplaneOp::CreateManagedVlanUpper { .. }
                                | DataplaneOp::RemoveManagedVlanUpper { .. } => {
                                    let key = managed_op_key(op).expect("managed op has a key");
                                    self.state.managed_retry.record_success(key);
                                    let blocker = match &err {
                                        DataplaneError::InvalidArgument(_) => {
                                            managed_parent_blocker(op, snapshot).cloned()
                                        }
                                        _ => None,
                                    };
                                    self.state.managed_permanent_failures.insert(
                                        key,
                                        ManagedFailure {
                                            op: op.clone(),
                                            blocker,
                                        },
                                    );
                                }
                                _ => {
                                    self.state.retry.record_success(fdb_key_for_failed);
                                    self.state
                                        .permanent_failures
                                        .insert(fdb_key_for_failed, op.clone());
                                }
                            }
                            // The slow retry of a refused write is not a new
                            // failure. A managed device has none: it runs again
                            // only after a change.
                            if managed_op_key(op).is_none()
                                && previous.is_some_and(|previous| {
                                    previous.class == FailureClass::Permanent && previous.op == *op
                                })
                            {
                                tracing::debug!(?op, error = %err, "write is still refused");
                                continue;
                            }
                            failed.push(FailedOp {
                                vni: fdb_key_for_failed.0,
                                kind: op_to_kind(op),
                                error: err.to_string(),
                                retry_in_ms: 0,
                            });
                            tracing::warn!(
                                ?op,
                                error = %err,
                                "dataplane op failed permanently; suppressed until op shape \
                                 changes, or until the next periodic check for all but \
                                 managed devices"
                            );
                        }
                    }
                }
            }
        }

        (applied, failed)
    }

    /// Drain retired nexthop IDs in `pending_deletes`.
    ///
    /// Newly retired IDs (`Fresh`) and transient delete failures
    /// (`DeleteFailed`) run a fresh kernel reference check immediately. IDs
    /// already confirmed as referenced (`HeldByReference`) are skipped on
    /// ordinary reconcile passes and checked again every `periodic_dump`
    /// interval (60 s by default), or piggybacked when a `Fresh`/`DeleteFailed`
    /// ID already runs a reference check in the same pass.
    async fn drain_pending_deletes(&mut self) -> CollectOutcome {
        if self.state.pending_deletes.is_empty() {
            self.state.last_held_delete_check = None;
            return CollectOutcome {
                all_deleted: true,
                census_ran: false,
                census_failed: false,
            };
        }
        let has_immediate = self.state.pending_deletes.iter().any(|(&id, state)| {
            *state != PendingDeleteState::HeldByReference
                && (self.state.pending_l3.is_none()
                    || !crate::nh_id_alloc::NhIdAllocator::is_l3_ours(id))
        });
        let held_due = self
            .state
            .last_held_delete_check
            .is_none_or(|t| t.elapsed() >= self.config.periodic_dump);
        if !has_immediate && !held_due {
            return CollectOutcome {
                all_deleted: false,
                census_ran: false,
                census_failed: false,
            };
        }
        let check_started = Instant::now();
        let candidates = self.state.pending_deletes.keys().copied().collect();
        let outcome = self.collect_unreferenced_nexthops(candidates, false).await;
        if outcome.census_ran || (!has_immediate && outcome.census_failed) {
            if self
                .state
                .pending_deletes
                .values()
                .any(|state| *state == PendingDeleteState::HeldByReference)
            {
                self.state.last_held_delete_check = Some(check_started);
            } else {
                self.state.last_held_delete_check = None;
            }
        }
        outcome
    }

    /// Local ownership decides which IDs we may retire, not whether the kernel
    /// still uses them. In particular, deleting a referenced group removes the
    /// VXLAN self rows that name it. Work from a complete namespace-wide dump,
    /// not the subset of bridge rows attributable to configured VNIs.
    ///
    /// Safety: no ID is ever deleted without a census from this same call
    /// proving no FDB row or surviving nexthop group references it.
    async fn collect_unreferenced_nexthops(
        &mut self,
        mut candidates: Vec<u32>,
        adoption: bool,
    ) -> CollectOutcome {
        // The unknown row may still reference a tagged NHID that a
        // refcount already released; settle before deleting any.
        if self.state.pending_fdb_attempt.is_some() {
            tracing::debug!("pending NHID deletes withheld until the FDB attempt settles");
            return CollectOutcome {
                all_deleted: false,
                census_ran: false,
                census_failed: false,
            };
        }
        let total = candidates.len();
        if self.state.pending_l3.is_some() {
            candidates.retain(|&id| !crate::nh_id_alloc::NhIdAllocator::is_l3_ours(id));
        }
        let mut ok = candidates.len() == total;
        if candidates.is_empty() {
            return CollectOutcome {
                all_deleted: ok,
                census_ran: false,
                census_failed: false,
            };
        }
        let mut refs = match self.dataplane.fdb_nexthop_references().await {
            Ok(refs) => refs,
            Err(error) => {
                self.state.fdb_nhg_drift_since_report.census_deferred += 1;
                tracing::warn!(%error, "nexthop GC deferred: incomplete kernel reference dump");
                return CollectOutcome {
                    all_deleted: false,
                    census_ran: false,
                    census_failed: true,
                };
            }
        };
        let (groups, members): (Vec<_>, Vec<_>) = candidates.into_iter().partition(|&id| {
            crate::nh_id_alloc::NhIdAllocator::is_nhg(id)
                || crate::nh_id_alloc::NhIdAllocator::is_l3_nhg(id)
        });
        for id in groups {
            self.state.progress.checkpoint();
            if refs.fdb_ids.contains(&id) {
                if !adoption && let Some(entry) = self.state.pending_deletes.get_mut(&id) {
                    *entry = PendingDeleteState::HeldByReference;
                }
            } else if self.delete_retired_nexthop(id, adoption).await {
                refs.groups.remove(&id);
            } else {
                ok = false;
            }
        }
        if !members.is_empty() {
            // Include foreign groups and groups whose delete was not confirmed.
            // As with FDB removal, netlink cannot exclude an independent writer
            // installing a reference between the final observation and delete.
            for ids in refs.groups.into_values() {
                refs.fdb_ids.extend(ids);
            }
            for id in members {
                self.state.progress.checkpoint();
                if refs.fdb_ids.contains(&id) {
                    if !adoption && let Some(entry) = self.state.pending_deletes.get_mut(&id) {
                        *entry = PendingDeleteState::HeldByReference;
                    }
                } else {
                    ok &= self.delete_retired_nexthop(id, adoption).await;
                }
            }
        }
        CollectOutcome {
            all_deleted: ok,
            census_ran: true,
            census_failed: false,
        }
    }

    async fn delete_retired_nexthop(&mut self, id: u32, adoption: bool) -> bool {
        match self.dataplane.del_nexthop(id).await {
            Ok(()) => {
                forget_deleted_nhid(&mut self.state, id);
                if adoption {
                    self.state.fdb_nhg_drift_since_report.orphans_cleaned += 1;
                }
                true
            }
            Err(error) => {
                if !adoption {
                    if error.class() == FailureClass::Permanent {
                        self.state.pending_deletes.remove(&id);
                    } else if let Some(entry) = self.state.pending_deletes.get_mut(&id) {
                        *entry = PendingDeleteState::DeleteFailed;
                    }
                }
                tracing::warn!(id, %error, "nexthop GC: delete failed; keeping ID reserved");
                false
            }
        }
    }

    /// LAN-290 reserved-NHID-range contract enforcement: if `nh` is a
    /// [`crate::dataplane::KernelNexthopKind::ShapeConflict`] (an in-range kernel object
    /// not shaped like anything rustbgpd writes — i.e. a co-resident
    /// netlink writer violated the single-writer contract on our
    /// documented ranges, see `docs/how-to/deployment.md`), fail closed for
    /// that ID and return `true` so the caller skips adoption:
    ///
    /// - reserve the allocator slot (best effort) so the ID can never
    ///   be handed out — an alloc at this ID would `NLM_F_REPLACE` the
    ///   foreign object;
    /// - drop the ID from both adopted maps so no reap/cleanup pass
    ///   can ever delete the object (covers an adopted well-shaped
    ///   object later replaced by a foreign writer between dumps);
    /// - warn + count once per ID (`evpn_foreign_nhid_range_conflicts_total`).
    ///
    /// Returns `false` (caller proceeds normally) for well-shaped
    /// entries.
    fn quarantine_if_foreign_shape(&mut self, nh: &crate::dataplane::KernelNexthop) -> bool {
        if !matches!(nh.kind, crate::dataplane::KernelNexthopKind::ShapeConflict) {
            return false;
        }
        // Best-effort reserve: `OutOfRange` means the bitmap portion
        // is outside what the allocator can ever hand out, so there
        // is no collision to prevent; the object is still excluded
        // from adoption below.
        let _ = self.state.nh_id_alloc.reserve(nh.id);
        self.state.pending_deletes.remove(&nh.id);
        self.state.adopted_unreferenced.remove(&nh.id);
        self.state.adopted_l3_unreferenced.remove(&nh.id);
        if self.state.foreign_nhids.insert(nh.id) {
            self.state.foreign_since_report.nhid_range_conflicts += 1;
            tracing::warn!(
                id = format_args!("{:#010x}", nh.id),
                "foreign nexthop object inside a rustbgpd-reserved NHID range \
                 (shape conflict — another netlink writer violated the reserved-range \
                 contract, see docs/how-to/deployment.md); failing closed: ID quarantined, \
                 object left untouched and excluded from adoption/cleanup"
            );
        }
        true
    }

    /// ADR-0059 slice 3b cleanup helper: walk `adopted_unreferenced`
    /// after the first reconcile's apply phase and delete any
    /// rustbgpd-tagged kernel nexthop that's *both* unclaimed by a
    /// MAC in `groups` *and* unreferenced by any FDB row in the
    /// kernel snapshot.
    ///
    /// Two-layer safety against deleting live state:
    ///
    /// 1. **Failure gate** — if any FDB-NHG op failed and has not been
    ///    applied since, block cleanup entirely. The suppression maps
    ///    hold a refused op until a drift check clears it;
    ///    `current_apply_failures` holds every failed op until it lands
    ///    or leaves the plan, so the retry after that check cannot open
    ///    the gate by failing or by being withheld.
    ///    Permanently-suppressed ops `continue` out of
    ///    `apply_plan` without joining `failed`, so the outer
    ///    `failed.is_empty()` gate alone can't detect this case.
    ///    The refused MAC may still forward through a prior run's
    ///    group: deleting that group also deletes the row, and a
    ///    kernel dump can leave the row out.
    ///
    /// 2. **Retention set** — even without a failure, scan
    ///    `snapshot.iter_fdb()` for FDB rows whose `nh_id` is in
    ///    `adopted_unreferenced`. Retain those IDs *and* recursively
    ///    the member IDs of retained groups (a kernel FDB row
    ///    pointing at a group implies all its member NHs are still
    ///    in use even though we don't track them in `groups` yet).
    ///
    /// Returns `true` when every staged delete succeeded, or when the
    /// failure gate left them to the next drift check, which calls
    /// this again. Startup adoption must not wait for that gate: only
    /// the drift check repairs and retries a refused write. On
    /// per-ID failure the allocator slot stays reserved and the
    /// entry stays in `adopted_unreferenced` so the next reconcile
    /// pass retries — releasing the slot on a transient netlink
    /// failure would let a future `alloc_vtep_nh` / `alloc_nhg`
    /// hand out an ID still live in the kernel, exactly the
    /// collision adoption is supposed to prevent.
    async fn cleanup_unreferenced_adoptions(&mut self, snapshot: &KernelSnapshot) -> bool {
        // (1) Failure gate.
        let failures = self.state.current_apply_failures.values();
        let any_fdb_nhg_failure = !self.state.nhg_permanent_failures.is_empty()
            || self
                .state
                .permanent_failures
                .values()
                .chain(failures.map(|failure| &failure.op))
                .any(|op| {
                    matches!(
                        op,
                        DataplaneOp::InstallFdbNhg { .. }
                            | DataplaneOp::UpdateFdbNhgMembers { .. }
                            | DataplaneOp::RemoveFdbNhg { .. }
                    )
                });
        if any_fdb_nhg_failure {
            tracing::warn!(
                adopted = self.state.adopted_unreferenced.len(),
                "adoption cleanup blocked: FDB-NHG op(s) failed and not applied since; \
                 adopted IDs retained while the op(s) are retried"
            );
            return true;
        }

        // (2) Retention set from kernel snapshot. Walk every FDB row;
        //     if its `nh_id` is one we adopted, retain it. For each
        //     retained group, recursively retain its members (a
        //     kernel row pointing at the group keeps every member NH
        //     in use even before we record the group locally).
        let mut retain: BTreeSet<u32> = BTreeSet::new();
        for (_, entry) in snapshot.iter_fdb() {
            let Some(nh_id) = entry.nh_id else { continue };
            if !self.state.adopted_unreferenced.contains_key(&nh_id) {
                continue;
            }
            retain.insert(nh_id);
            if let Some(adopted) = self.state.adopted_unreferenced.get(&nh_id)
                && let crate::dataplane::KernelNexthopKind::Group { member_ids } = &adopted.kind
            {
                for mid in member_ids {
                    retain.insert(*mid);
                }
            }
        }

        let candidates = self
            .state
            .adopted_unreferenced
            .keys()
            .copied()
            .filter(|id| !retain.contains(id))
            .collect();
        self.collect_unreferenced_nexthops(candidates, true)
            .await
            .all_deleted
    }

    fn retiring_l3_group(&self, id: u32) -> bool {
        let pending = &self.state.pending_deletes;
        pending.contains_key(&id)
            || matches!(self.state.adopted_l3_unreferenced.get(&id).map(|nh| &nh.kind),
            Some(crate::dataplane::KernelNexthopKind::Group { member_ids })
                if member_ids.iter().any(|member| pending.contains_key(member)))
    }

    /// Rebuild the in-memory L3 FDB-NHG ownership map for an adopted
    /// L3VXLAN FDB row that points at `NDA_NH_ID`.
    fn adopt_l3_fdb_nhg_group(&mut self, key: crate::group_state::L3NhgKey, nh_id: u32) {
        use crate::dataplane::KernelNexthopKind;

        if self.state.l3_groups.group(&key).is_some() {
            return;
        }
        if self
            .state
            .l3_groups
            .iter_groups()
            .any(|(existing_key, group)| *existing_key != key && group.id == nh_id)
        {
            tracing::warn!(
                ?key,
                nh_id,
                "L3 adoption: NHG ID already adopted under a different key; retaining for cleanup"
            );
            return;
        }
        let Some(group_nh) = self.state.adopted_l3_unreferenced.get(&nh_id).cloned() else {
            tracing::warn!(
                ?key,
                nh_id,
                "L3 adoption: FDB row references an NHG ID absent from dump_owned_l3_nexthops; retaining row for later reap"
            );
            return;
        };
        let KernelNexthopKind::Group { member_ids } = group_nh.kind else {
            tracing::warn!(
                ?key,
                nh_id,
                "L3 adoption: FDB row references an L3 NHID that is not a group; retaining for later reap"
            );
            return;
        };
        if member_ids.len() < 2 {
            tracing::warn!(
                ?key,
                nh_id,
                members = member_ids.len(),
                "L3 adoption: all-active FDB-NHG group has fewer than two members; retaining for later reap"
            );
            return;
        }

        let Some(members) = self.resolve_adopted_l3_nhg_members(key, nh_id, &member_ids) else {
            return;
        };

        for member_id in &member_ids {
            if let Some(crate::dataplane::KernelNexthop { kind, .. }) =
                self.state.adopted_l3_unreferenced.get(member_id)
                && let KernelNexthopKind::Member { gateway } = kind
            {
                self.state
                    .l3_groups
                    .record_member_install(*gateway, *member_id);
            }
        }
        self.state
            .l3_groups
            .record_group_install(key, nh_id, members);
        self.state.adopted_l3_unreferenced.remove(&nh_id);
        for member_id in member_ids {
            self.state.adopted_l3_unreferenced.remove(&member_id);
        }
    }

    fn resolve_adopted_l3_nhg_members(
        &self,
        key: crate::group_state::L3NhgKey,
        nh_id: u32,
        member_ids: &[u32],
    ) -> Option<BTreeSet<IpAddr>> {
        use crate::dataplane::KernelNexthopKind;

        let mut members = BTreeSet::new();
        for member_id in member_ids {
            if let Some((ip, _)) = self
                .state
                .l3_groups
                .iter_vtep_nhs()
                .find(|(_, nh)| nh.id == *member_id)
            {
                members.insert(*ip);
                continue;
            }
            let Some(member) = self.state.adopted_l3_unreferenced.get(member_id) else {
                tracing::warn!(
                    ?key,
                    nh_id,
                    member_id,
                    "L3 adoption: NHG member ID missing from dump; retaining group for later reap"
                );
                return None;
            };
            match &member.kind {
                KernelNexthopKind::Member { gateway } => {
                    members.insert(*gateway);
                }
                KernelNexthopKind::Group { .. } | KernelNexthopKind::ShapeConflict => {
                    tracing::warn!(
                        ?key,
                        nh_id,
                        member_id,
                        "L3 adoption: NHG member ID is not a member object; retaining group for later reap"
                    );
                    return None;
                }
            }
        }
        if members.len() != member_ids.len() {
            tracing::warn!(
                ?key,
                nh_id,
                members = members.len(),
                member_ids = member_ids.len(),
                "L3 adoption: NHG members collapse to duplicate gateways; retaining group for later reap"
            );
            return None;
        }
        Some(members)
    }

    /// Delete L3 NHIDs that were reserved from the kernel but never
    /// matched to an adopted L3VXLAN FDB-NHG row.
    async fn cleanup_unreferenced_l3_adoptions(&mut self) -> bool {
        // A cleared refusal still counts until its write has run: the router
        // MAC may forward through a prior run's group whose row a dump left
        // out.
        let refused = self.state.l3_permanent_failures.values();
        let mut refused = refused.chain(self.state.l3_refusals_cleared.values());
        if refused.any(|op| {
            matches!(
                op,
                DataplaneOp::InstallL3FdbNhg { .. } | DataplaneOp::RemoveL3FdbNhg { .. }
            )
        }) {
            tracing::warn!(
                adopted = self.state.adopted_l3_unreferenced.len(),
                "L3 adoption cleanup blocked: L3 FDB-NHG op(s) refused and not applied since; \
                 adopted IDs retained while each periodic check retries them"
            );
            return false;
        }

        let mut retain: BTreeSet<u32> = BTreeSet::new();
        for receipt in self.state.adopted_l3_fdb.values() {
            let AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id } = receipt.value else {
                continue;
            };
            if !self.state.adopted_l3_unreferenced.contains_key(&nh_id) {
                continue;
            }
            retain.insert(nh_id);
            if let Some(adopted) = self.state.adopted_l3_unreferenced.get(&nh_id)
                && let crate::dataplane::KernelNexthopKind::Group { member_ids } = &adopted.kind
            {
                for mid in member_ids {
                    retain.insert(*mid);
                }
            }
        }

        let candidates = self
            .state
            .adopted_l3_unreferenced
            .keys()
            .copied()
            .filter(|id| !retain.contains(id))
            .collect();
        self.collect_unreferenced_nexthops(candidates, true)
            .await
            .all_deleted
    }

    /// Release only the reconstructed group for this receipt. Raw NHIDs
    /// stay in the adoption sweep; referenced IDs stay in guarded GC.
    fn release_adopted_l3_fdb_nhg(&mut self, key: crate::group_state::L3NhgKey, nh_id: u32) {
        if self
            .state
            .l3_groups
            .group(&key)
            .is_some_and(|g| g.id == nh_id)
            && let Some((id, members)) = self.state.l3_groups.drop_unreferenced_group(&key)
        {
            cleanup_l3_ref_delta(
                &mut self.state,
                crate::group_state::L3RefDelta::GroupShouldDelete { id, members },
            );
        }
    }

    /// Reap one adopted L3VXLAN FDB row whose target is `NDA_NH_ID`.
    async fn reap_adopted_l3_fdb_nhg(
        &mut self,
        key: crate::group_state::L3NhgKey,
        cache: &mut L3FdbLookupCache,
        nh_id: u32,
    ) -> Result<crate::FdbApplyOutcome, DataplaneError> {
        if self
            .state
            .l3_groups
            .group(&key)
            .is_some_and(|g| !g.ref_routes.is_empty())
        {
            return Err(crate::error::DataplaneError::Other(format!(
                "refusing to reap referenced L3 FDB-NHG group {key:?}"
            )));
        }
        let outcome = remove_matching_l3_fdb(
            &mut self.dataplane,
            cache,
            key.vrf_id,
            key.l3vxlan_ifindex,
            key.router_mac,
            AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id },
        )
        .await?;

        self.release_adopted_l3_fdb_nhg(key, nh_id);
        Ok(outcome)
    }

    /// ADR-0059 slice 3.5 PR 2 — steady-state drift recovery.
    ///
    /// Walks the rustbgpd-tagged nexthop space (`VTEP_NH_TAG` /
    /// `NHG_TAG` ID ranges) and reconciles four shapes of drift
    /// between rustbgpd's `GroupOwnedMap` + `OwnedSet` and the
    /// kernel:
    ///
    /// 1. **Missing or mis-shaped per-VTEP members.** A tracked
    ///    member ID is absent from the kernel dump, has the wrong
    ///    gateway, or has been overwritten with a group object.
    ///    Re-add at the same kernel ID via `add_nexthop_member`
    ///    (`NLM_F_CREATE | NLM_F_REPLACE`). Slot stays reserved;
    ///    no allocator churn.
    /// 2. **Missing or member-set-drifted groups.** A tracked group
    ///    ID is either absent or has a different member set than
    ///    `GroupOwnedMap` expects. `add_nexthop_group` is
    ///    `NLM_F_CREATE | NLM_F_REPLACE`, so the same call serves
    ///    create-from-missing and replace-on-drift.
    /// 3. **Stale tagged FDB rows from a prior daemon.** A kernel
    ///    FDB row's `nh_id` is in our tag space but neither tracked
    ///    in `GroupOwnedMap` nor recorded in `OwnedSet`. Collected for
    ///    `remove_leftover_fdb` — but only when the `(VNI, MAC)` is
    ///    *also not in the current desired intent*: an apply
    ///    failure on a desired MAC must not cause the row to
    ///    disappear underneath the eventual install. Closes the
    ///    slice 3.5 PR 1 cold-start gap (restart-with-disable
    ///    leaves orphan rows).
    /// 4. **Untracked tagged NHIDs in the kernel.** Folded into
    ///    `adopted_unreferenced`, then `cleanup_unreferenced_adoptions`
    ///    runs **in-line** against the snapshot we already have.
    ///    The cleanup may retain the orphan this pass (the rows from
    ///    step (3) are still there and removed later); the next drift
    ///    cycle deletes it cleanly with a fresh snapshot. Keeping
    ///    `adoption_done` sticky avoids reopening the startup
    ///    adoption-dump path on the next reconcile pass, which
    ///    would issue an extra `dump_owned_nexthops` and warn for
    ///    every ID we just reserved here.
    ///
    /// All failures are non-fatal: logged + deferred. Allocator
    /// integrity is preserved end-to-end — we never release a slot
    /// before the kernel confirms the delete (the
    /// confirmed-delete invariant from slice 3b).
    ///
    /// Returns `true` when the dump succeeded (caller advances
    /// `last_drift_check`), `false` on dump failure or while an FDB
    /// write's outcome is unknown. On a **permanent** dump failure
    /// class (kernel too old, no `CAP_NET_ADMIN`, malformed message)
    /// we latch the `drift_disabled` flag so subsequent reconcile
    /// passes skip the drift gate entirely — mirrors the
    /// startup-adoption permanent-failure semantics. Transient /
    /// conflict failures leave drift enabled; the next reconcile
    /// pass retries.
    #[expect(
        clippy::too_many_lines,
        reason = "drift reconciliation keeps detection, repair, and retry ordering together"
    )]
    async fn reconcile_drift(
        &mut self,
        snapshot: &KernelSnapshot,
        desired: &RemoteMacTable,
        allow_l3_unreferenced_cleanup: bool,
        stale_rows: &mut Vec<(FdbVlanKey, u32)>,
    ) -> bool {
        use crate::dataplane::KernelNexthopKind;
        use crate::nh_id_alloc::NhIdAllocator;

        // An FDB write whose outcome is unknown leaves both this
        // pass's snapshot (dumped before `apply_plan`) and `owned`
        // behind the kernel: a row the attempt retargeted can still
        // look like a prior-daemon leftover, and an NHID it
        // referenced is missing from the adoption retention set.
        // Defer the cycle and latch nothing — returning `false`
        // leaves `last_drift_check` untouched, so the next trigger
        // (which settles the attempt before reaching here) sweeps.
        //
        // An unanswered pre-write check (`DataplaneError::Unanswered`), by
        // contrast, stops the pass's remaining planned writes without setting
        // `pending_fdb_attempt`, so drift and leftover cleanup still run: they
        // have their own stop and per-VNI rotation (`leftover_stopped`), and
        // one silent device must not block cleanup on the others.
        if self.state.pending_fdb_attempt.is_some() {
            tracing::debug!("drift: cycle deferred until the unconfirmed FDB write settles");
            return false;
        }

        // (0) Re-dump tagged NHIDs. Unlike startup, permanent failures (kernel too
        //     old, no `CAP_NET_ADMIN`, message-shape rejection)
        //     latch `drift_disabled` so subsequent reconcile passes
        //     stop attempting the dump entirely. Transient /
        //     conflict failures leave drift enabled — the next
        //     reconcile pass will retry.
        let actual = match self.dataplane.dump_owned_nexthops().await {
            Ok(v) => v,
            Err(e) => {
                match e.class() {
                    crate::error::FailureClass::Permanent => {
                        tracing::warn!(
                            error = %e,
                            "drift: dump_owned_nexthops permanently failed; \
                             disabling drift recovery for this daemon instance"
                        );
                        self.state.drift_disabled = true;
                        self.state.fdb_nhg_drift_since_report.drift_disabled += 1;
                    }
                    crate::error::FailureClass::Transient
                    | crate::error::FailureClass::Conflict => {
                        tracing::warn!(
                            error = %e,
                            "drift: dump_owned_nexthops failed transiently; \
                             deferring this drift cycle"
                        );
                    }
                }
                return false;
            }
        };
        let actual_by_id: BTreeMap<u32, crate::dataplane::KernelNexthop> =
            actual.into_iter().map(|nh| (nh.id, nh)).collect();
        let actual_l3 = match self.dataplane.dump_owned_l3_nexthops().await {
            Ok(v) => v,
            Err(e) => {
                match e.class() {
                    crate::error::FailureClass::Permanent => {
                        tracing::warn!(
                            error = %e,
                            "drift: dump_owned_l3_nexthops permanently failed; \
                             disabling drift recovery for this daemon instance"
                        );
                        self.state.drift_disabled = true;
                        self.state.fdb_nhg_drift_since_report.drift_disabled += 1;
                    }
                    crate::error::FailureClass::Transient
                    | crate::error::FailureClass::Conflict => {
                        tracing::warn!(
                            error = %e,
                            "drift: dump_owned_l3_nexthops failed transiently; \
                             deferring this drift cycle"
                        );
                    }
                }
                return false;
            }
        };
        let actual_l3_by_id: BTreeMap<u32, crate::dataplane::KernelNexthop> =
            actual_l3.into_iter().map(|nh| (nh.id, nh)).collect();

        // Snapshot tracked state so the &mut self loops below can call
        // dataplane methods without holding a borrow across .await.
        let tracked_vteps: Vec<(IpAddr, u32)> = self
            .state
            .groups
            .iter_vtep_nhs()
            .map(|(ip, nh)| (*ip, nh.id))
            .collect();
        let tracked_groups: Vec<(crate::group_state::AliasGroupKey, u32, BTreeSet<IpAddr>)> = self
            .state
            .groups
            .iter_groups()
            .map(|(k, g)| (*k, g.id, g.members.clone()))
            .collect();
        let tracked_ids: BTreeSet<u32> = tracked_vteps
            .iter()
            .map(|(_, id)| *id)
            .chain(tracked_groups.iter().map(|(_, id, _)| *id))
            .collect();

        // (1) Missing or mis-shaped per-VTEP members — re-add at
        //     the same ID via `add_nexthop_member` (which is
        //     `NLM_F_CREATE | NLM_F_REPLACE`, so it heals "wrong
        //     gateway / wrong kind at our ID" with the same call
        //     that creates a fresh one). "Healthy" requires:
        //       - kernel kind is `Member` (not `Group` — pathological
        //         re-use of our ID slot as a group object),
        //       - kernel gateway matches the tracked IP exactly.
        //     An external actor replacing `0x3000_xxxx` with a wrong
        //     gateway or a group object would otherwise look healthy
        //     to a `contains_key` check and never get repaired.
        for (ip, id) in &tracked_vteps {
            self.state.progress.checkpoint();
            let needs_action = match actual_by_id.get(id) {
                None => true,
                Some(nh) => match &nh.kind {
                    KernelNexthopKind::Member { gateway } => gateway != ip,
                    // A tracked ID is ours by construction; a group or
                    // shape-conflicting object squatting on it is
                    // drift to heal (LAN-290 quarantine applies only
                    // to untracked IDs).
                    KernelNexthopKind::Group { .. } | KernelNexthopKind::ShapeConflict => true,
                },
            };
            if !needs_action {
                continue;
            }
            match self.dataplane.add_nexthop_member(*id, *ip).await {
                Ok(()) => {
                    self.state.fdb_nhg_drift_since_report.members_repaired += 1;
                    tracing::info!(
                        id = *id,
                        gateway = %ip,
                        "drift: re-installed FDB nexthop member (missing or kind/gateway drift)"
                    );
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    id = *id,
                    gateway = %ip,
                    "drift: re-add member failed; deferring"
                ),
            }
        }

        // (2) Missing or member-set-drifted groups — re-add (REPLACE).
        for (key, g_id, members) in &tracked_groups {
            self.state.progress.checkpoint();
            // Resolve expected kernel-side member IDs through the
            // current `groups` map (post step 1 re-adds, in case the
            // group depended on a member we just re-installed).
            let expected_member_ids: Vec<u32> = members
                .iter()
                .filter_map(|ip| self.state.groups.vtep_nh(ip).map(|nh| nh.id))
                .collect();
            let needs_action = match actual_by_id.get(g_id) {
                None => true,
                Some(nh) => match &nh.kind {
                    KernelNexthopKind::Group { member_ids } => {
                        let kset: BTreeSet<u32> = member_ids.iter().copied().collect();
                        let eset: BTreeSet<u32> = expected_member_ids.iter().copied().collect();
                        kset != eset
                    }
                    KernelNexthopKind::Member { .. } | KernelNexthopKind::ShapeConflict => true,
                },
            };
            if !needs_action {
                continue;
            }
            match self
                .dataplane
                .add_nexthop_group(*g_id, &expected_member_ids)
                .await
            {
                Ok(()) => {
                    self.state.fdb_nhg_drift_since_report.groups_replaced += 1;
                    tracing::info!(
                        id = *g_id,
                        ?key,
                        members = expected_member_ids.len(),
                        "drift: re-added/replaced FDB nexthop group"
                    );
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    id = *g_id,
                    ?key,
                    "drift: re-add group failed; deferring"
                ),
            }
        }

        // (3) Stale tagged FDB rows from a prior daemon — collect
        //     for `remove_leftover_fdb` any FDB row whose `nh_id` is
        //     in our tag space but neither tracked nor owned **and
        //     not currently desired**. The `desired` guard is the
        //     safety net for a `(VNI, MAC)` whose install hasn't
        //     succeeded yet (apply failure, race window between
        //     intent arrival and the first reconcile, or a stuck
        //     permanent failure on an op we're still retrying):
        //     deleting the row would temporarily remove forwarding
        //     state for a MAC we intend to program. Skipping it
        //     here lets the next reconcile pass re-emit the install
        //     op naturally; if the row is *also* genuinely stale,
        //     the install path's REPLACE semantics will overwrite
        //     the `nh_id` cleanly.
        *stale_rows = snapshot
            .iter_fdb()
            .filter_map(|((vni, mac), entry)| {
                let nh_id = entry.nh_id?;
                if !entry.is_owned_remote() || !NhIdAllocator::is_ours(nh_id) {
                    return None;
                }
                if tracked_ids.contains(&nh_id) {
                    return None;
                }
                if self.state.owned.contains(vni, mac) {
                    return None;
                }
                if desired.get(vni, mac).is_some() {
                    return None;
                }
                // Releasing the last group reference leaves a surrendered
                // replacement's tagged row untracked, but it is not ours.
                if self
                    .state
                    .surrendered_pairs
                    .contains(&(vni, entry.vlan, mac))
                {
                    return None;
                }
                Some(((vni, entry.vlan, mac), nh_id))
            })
            .collect();

        // (4) Untracked tagged NHIDs — fold into adopted_unreferenced
        //     and run `cleanup_unreferenced_adoptions` IN-LINE below.
        //     We don't clear `adoption_done`: doing so would reopen
        //     the startup-adoption `dump_owned_nexthops` block on the
        //     next reconcile pass and warn for every ID we just
        //     reserved here. See the in-line cleanup call after this
        //     loop.
        let mut adopted_any = false;
        for (id, nh) in actual_by_id {
            if tracked_ids.contains(&id) {
                // Tracked IDs are ours by construction (allocated and
                // installed this run); shape drift at a tracked ID was
                // healed by steps (1)/(2) above, not quarantined.
                continue;
            }
            if self.quarantine_if_foreign_shape(&nh) {
                continue;
            }
            if self.state.adopted_unreferenced.contains_key(&id) {
                continue;
            }
            match self.state.nh_id_alloc.reserve(id) {
                Ok(()) => {
                    self.state.adopted_unreferenced.insert(id, nh);
                    adopted_any = true;
                }
                Err(e) => {
                    // Allocator rejected: the ID's high-nibble
                    // doesn't match our tag space (foreign tag), or
                    // its bitmap slot is outside `NH_ID_MAX`, or a
                    // prior pass already reserved it. The first two
                    // cases are operator-visible drift that we can't
                    // adopt-and-cleanup ourselves; log so they
                    // surface in operator runs instead of silently
                    // hanging around in the kernel forever.
                    tracing::warn!(
                        error = %e,
                        id,
                        "drift: untracked tagged NHID could not be reserved; \
                         operator intervention may be required (rustbgpd cannot \
                         take ownership of kernel-orphaned IDs outside its \
                         reservable range)"
                    );
                }
            }
        }
        if adopted_any {
            tracing::info!(
                adopted = self.state.adopted_unreferenced.len(),
                "drift: discovered untracked tagged NHIDs; running adoption cleanup in-line"
            );
        }
        // Run cleanup directly with the snapshot we already have
        // rather than clearing `adoption_done`. Clearing it would
        // reopen the startup-adoption `dump_owned_nexthops` path
        // on the next reconcile pass (a second netlink dump, plus
        // `reserve()` warnings for IDs we already reserved here)
        // AND defer the actual delete by up to another
        // `periodic_dump` interval. The retention set is built
        // from the current snapshot, which still lists the FDB rows
        // that step (3) collected (`remove_leftover_fdb` removes
        // them later in this pass), so the orphan
        // NHID may retain this pass and clean up cleanly on the
        // next drift cycle when the snapshot is fresh.
        //
        // Re-run even when nothing NEW was adopted this cycle: an ID
        // retained at adoption time loses its protection when the
        // kernel FDB row that referenced it is later REPLACEd onto a
        // fresh group — e.g. the ADR-0083 restart-mid-failover shape,
        // where the first reconcile retargets the crash-leftover rows
        // at a new group and the prior lifetime's group + member NHs
        // become permanently unreferenced. The retention set is
        // recomputed from the fresh snapshot each cycle, so anything
        // still referenced stays protected.
        if !self.state.adopted_unreferenced.is_empty() {
            let _ = self.cleanup_unreferenced_adoptions(snapshot).await;
        }
        if self.state.pending_l3.is_none() {
            self.reconcile_l3_nhg_drift(actual_l3_by_id, allow_l3_unreferenced_cleanup)
                .await;
        }
        // The kernel refuses a group or row that names a nexthop it lost, and
        // the steps above restore those. So every refused group or row write
        // runs once more after each check, planned again from the current
        // intent, whatever restored the nexthop. The ordinary backoff would
        // instead wake a full pass per MAC every few seconds while a kernel
        // keeps refusing.
        let refused = self.state.nhg_permanent_failures.len() + self.state.permanent_failures.len();
        self.state.nhg_permanent_failures.clear();
        self.state
            .permanent_failures
            .retain(|_, op| !matches!(op, DataplaneOp::InstallFdbNhg { .. }));
        if self.state.permanent_failures.len() < refused {
            self.state.nhg_refusals_due = Some(Instant::now());
        }
        // L3 ops run after this check, so refused installs run in this same
        // pass. One that is withheld there runs in the first pass that can
        // write it, and gets no retry timer: that would wake a full pass per
        // router MAC.
        self.retry_refused_l3_ops(|op| matches!(op, DataplaneOp::InstallL3FdbNhg { .. }));
        true
    }

    /// Let the refused L3 ops that `retry` selects run once more.
    fn retry_refused_l3_ops(&mut self, retry: impl Fn(&DataplaneOp) -> bool) {
        let refused = std::mem::take(&mut self.state.l3_permanent_failures);
        let (cleared, kept): (BTreeMap<_, _>, _) =
            refused.into_iter().partition(|(_, op)| retry(op));
        self.state.l3_permanent_failures = kept;
        self.state.l3_refusals_cleared.extend(cleared);
    }

    /// Steady-state drift recovery for the ADR-0090 L3 FDB-NHG
    /// namespace.
    async fn reconcile_l3_nhg_drift(
        &mut self,
        actual_by_id: BTreeMap<u32, crate::dataplane::KernelNexthop>,
        allow_unreferenced_cleanup: bool,
    ) {
        let tracked_vteps: Vec<(IpAddr, u32)> = self
            .state
            .l3_groups
            .iter_vtep_nhs()
            .map(|(ip, nh)| (*ip, nh.id))
            .collect();
        let tracked_groups: Vec<(crate::group_state::L3NhgKey, u32, BTreeSet<IpAddr>)> = self
            .state
            .l3_groups
            .iter_groups()
            .map(|(k, g)| (*k, g.id, g.members.clone()))
            .collect();
        let tracked_ids: BTreeSet<u32> = tracked_vteps
            .iter()
            .map(|(_, id)| *id)
            .chain(tracked_groups.iter().map(|(_, id, _)| *id))
            .collect();

        self.repair_l3_nhg_members(&actual_by_id, &tracked_vteps)
            .await;
        self.repair_l3_nhg_groups(&actual_by_id, &tracked_groups)
            .await;

        let mut adopted_any = false;
        for (id, nh) in actual_by_id {
            if tracked_ids.contains(&id) {
                // Ours by construction; shape drift healed by the
                // repair helpers above, not quarantined.
                continue;
            }
            if self.quarantine_if_foreign_shape(&nh) {
                continue;
            }
            if self.state.adopted_l3_unreferenced.contains_key(&id) {
                continue;
            }
            match self.state.nh_id_alloc.reserve(id) {
                Ok(()) => {
                    self.state.adopted_l3_unreferenced.insert(id, nh);
                    adopted_any = true;
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        id,
                        "drift: untracked L3 tagged NHID could not be reserved"
                    );
                }
            }
        }
        if adopted_any {
            tracing::info!(
                adopted = self.state.adopted_l3_unreferenced.len(),
                cleanup_allowed = allow_unreferenced_cleanup,
                "drift: discovered untracked L3 tagged NHIDs"
            );
        }
        if allow_unreferenced_cleanup && !self.state.adopted_l3_unreferenced.is_empty() {
            let _ = self.cleanup_unreferenced_l3_adoptions().await;
        } else if !allow_unreferenced_cleanup && !self.state.adopted_l3_unreferenced.is_empty() {
            tracing::debug!(
                adopted = self.state.adopted_l3_unreferenced.len(),
                "drift: preserving unreferenced L3 tagged NHIDs until IP-VRF adoption context is available"
            );
        }
    }

    /// Reconcile owned L3VXLAN Router-MAC FDB rows (both single-destination
    /// and group-backed) against the complete L3 census already fetched for
    /// this pass (`l3_live`). Zero extra netlink dumps are issued.
    ///
    /// Rules enforced here:
    /// - Require both a `Ready` VRF at `ifindex` and a verified census scope
    ///   at `ifindex` so failed or partial reads perform zero repairs.
    /// - Confirm every suspect row via `prepare_l3_fdb_write` (cached once per
    ///   key per pass, so rows already written in this pass are skipped with
    ///   zero extra lookups and live foreign rows are never overwritten).
    /// - Attempt at most one repair per key per read; failed repairs and
    ///   lookup errors back off through `l3_retry`, and keys with an existing
    ///   retry entry run last so one failing key cannot starve healthy keys.
    ///   Log `warn!` on the first repair of a key (summarized for mass
    ///   repairs) and `debug!` on repeats until one healthy read clears it.
    #[expect(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "single-destination and group Router-MAC FDB drift share one ordered census pass over the pass's cursors and plan keys"
    )]
    async fn reconcile_l3_fdb_drift(
        &mut self,
        live: &crate::l3_adoption::L3AdoptionDump,
        ready_l3vxlan_ifindex: &BTreeMap<IpVrfId, u32>,
        l3_now_ms: u64,
        lookup_cache: &mut L3FdbLookupCache,
        blocked_l3_now: &mut BTreeSet<L3OpKey>,
        l3_pass_had_failures: &mut bool,
        planned_l3_keys: &BTreeSet<L3OpKey>,
    ) {
        #[derive(Clone, Copy)]
        struct L3FdbDriftCandidate {
            vrf_id: IpVrfId,
            ifindex: u32,
            router_mac: MacAddress,
            expected: AdoptedL3VxlanFdbTarget,
        }

        let mut candidates: Vec<L3FdbDriftCandidate> = self
            .state
            .l3_owned
            .kernel_fdb
            .iter()
            .map(|(&(ifindex, router_mac), &receipt)| L3FdbDriftCandidate {
                vrf_id: receipt.vrf_id,
                ifindex,
                router_mac,
                expected: AdoptedL3VxlanFdbTarget::SingleDst {
                    dst: Some(receipt.value),
                },
            })
            .collect();
        candidates.extend(
            self.state
                .l3_groups
                .iter_groups()
                .filter(|(_, g)| !g.ref_routes.is_empty() && g.displaced.is_none())
                .map(|(&gk, g)| L3FdbDriftCandidate {
                    vrf_id: gk.vrf_id,
                    ifindex: gk.l3vxlan_ifindex,
                    router_mac: gk.router_mac,
                    expected: AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id: g.id },
                }),
        );
        // Untried keys go first so one persistently failing key cannot starve
        // healthy keys behind it when a lookup error stops the pass.
        candidates.sort_by_key(|c| {
            self.state
                .l3_retry
                .next_due_for(L3OpKey::Fdb {
                    l3vxlan_ifindex: c.ifindex,
                    router_mac: c.router_mac,
                })
                .is_some()
        });
        let active_l3_fdb_keys: BTreeSet<(u32, MacAddress)> = candidates
            .iter()
            .map(|c| (c.ifindex, c.router_mac))
            .collect();

        let mut first_repaired: usize = 0;
        let mut failed_repairs: usize = 0;

        for (idx, candidate) in candidates.iter().copied().enumerate() {
            self.state.progress.checkpoint();
            let key = (candidate.ifindex, candidate.router_mac);
            if ready_l3vxlan_ifindex.get(&candidate.vrf_id) != Some(&candidate.ifindex)
                || live
                    .verified_scopes
                    .get(&candidate.vrf_id)
                    .map(|&(_, idx)| idx)
                    != Some(candidate.ifindex)
            {
                continue;
            }
            let op_key = L3OpKey::Fdb {
                l3vxlan_ifindex: candidate.ifindex,
                router_mac: candidate.router_mac,
            };
            // A planned write that failed transiently owns this key's
            // retry; the unchanged old row must not cancel it.
            if planned_l3_keys.contains(&op_key)
                && self.state.l3_retry.next_due_for(op_key).is_some()
            {
                *l3_pass_had_failures = true;
                continue;
            }
            let observed = live.l3vxlan_fdb.get(&key).map(|row| row.target);
            if observed == Some(candidate.expected) && !live.foreign_fdb.contains(&key) {
                self.state.warned_l3_fdb_drift.remove(&key);
                self.state.l3_retry.record_success(op_key);
                continue;
            }
            if self
                .state
                .l3_retry
                .next_due_for(op_key)
                .is_some_and(|due| due > l3_now_ms)
            {
                *l3_pass_had_failures = true;
                continue;
            }
            let want_nhg = matches!(
                candidate.expected,
                AdoptedL3VxlanFdbTarget::NexthopGroup { .. }
            );
            let (confirmed, kind_mismatch, repair_result) = match prepare_l3_fdb_write(
                &mut self.dataplane,
                lookup_cache,
                candidate.vrf_id,
                candidate.ifindex,
                candidate.router_mac,
                want_nhg,
            )
            .await
            {
                L3FdbWriteGuard::Ready {
                    observed: Some(target),
                    ..
                } if target == candidate.expected => {
                    self.state.warned_l3_fdb_drift.remove(&key);
                    self.state.l3_retry.record_success(op_key);
                    continue;
                }
                L3FdbWriteGuard::Foreign => {
                    if !self.state.warned_foreign_l3.contains(&op_key) {
                        self.state.foreign_since_report.replaces_blocked += 1;
                        tracing::warn!(
                            vrf_id = candidate.vrf_id.as_u32(),
                            l3vxlan_ifindex = candidate.ifindex,
                            router_mac = %candidate.router_mac,
                            expected = ?candidate.expected,
                            "drift: foreign L3VXLAN FDB row occupies Router-MAC key; repair withheld (fail-closed)"
                        );
                    }
                    blocked_l3_now.insert(op_key);
                    *l3_pass_had_failures = true;
                    continue;
                }
                L3FdbWriteGuard::LookupFailed(e) if lookup_cache.failed => {
                    *l3_pass_had_failures = true;
                    let _ = self.state.l3_retry.record_failure(op_key, l3_now_ms);
                    tracing::warn!(
                        error = %e,
                        vrf_id = candidate.vrf_id.as_u32(),
                        l3vxlan_ifindex = candidate.ifindex,
                        router_mac = %candidate.router_mac,
                        remaining = candidates.len().saturating_sub(idx + 1),
                        "drift: keyed L3VXLAN FDB confirmation lookup failed; retrying on backoff"
                    );
                    break;
                }
                L3FdbWriteGuard::LookupFailed(e) => (None, false, Err(e)),
                L3FdbWriteGuard::RemoveFailed(e) => (None, true, Err(e)),
                L3FdbWriteGuard::Ready {
                    observed,
                    kind_mismatch,
                } => {
                    let res = match candidate.expected {
                        AdoptedL3VxlanFdbTarget::SingleDst { dst: Some(dst) } => {
                            let repair_op = DataplaneOp::AddL3VxlanFdb {
                                vrf_id: candidate.vrf_id,
                                l3vxlan_ifindex: candidate.ifindex,
                                router_mac: candidate.router_mac,
                                dst,
                            };
                            self.dataplane.apply(&repair_op).await
                        }
                        AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id } => {
                            self.dataplane
                                .install_l3_fdb_nhg_row(
                                    candidate.ifindex,
                                    candidate.router_mac,
                                    nh_id,
                                )
                                .await
                        }
                        AdoptedL3VxlanFdbTarget::SingleDst { dst: None } => Ok(()),
                    };
                    if res.is_ok() {
                        lookup_cache.record_written(
                            candidate.ifindex,
                            candidate.router_mac,
                            candidate.expected,
                        );
                    }
                    (observed, kind_mismatch, res)
                }
            };

            match repair_result {
                Ok(()) => {
                    self.state.l3_retry.record_success(op_key);
                    self.state.fdb_nhg_drift_since_report.l3_fdb_repaired += 1;
                    if self.state.warned_l3_fdb_drift.insert(key) {
                        first_repaired += 1;
                    }
                    tracing::debug!(
                        vrf_id = candidate.vrf_id.as_u32(),
                        l3vxlan_ifindex = candidate.ifindex,
                        router_mac = %candidate.router_mac,
                        expected = ?candidate.expected,
                        observed = ?confirmed,
                        kind_mismatch,
                        "drift: repaired L3VXLAN Router-MAC FDB row"
                    );
                }
                Err(e) => {
                    *l3_pass_had_failures = true;
                    if matches!(e, DataplaneError::Unconfirmed(_)) {
                        let target = Some(candidate.expected);
                        self.state
                            .hold_l3_fdb(candidate.vrf_id, key, target, lookup_cache);
                        break;
                    }
                    if e.class() == FailureClass::Permanent {
                        let refused = &mut self.state.refused_l3_fdb_repairs;
                        refused.insert(key, candidate.vrf_id);
                    }
                    let next_due_ms = self.state.l3_retry.record_failure(op_key, l3_now_ms);
                    let retry_in_ms =
                        u32::try_from(next_due_ms.saturating_sub(l3_now_ms)).unwrap_or(u32::MAX);
                    failed_repairs += 1;
                    tracing::debug!(
                        error = %e,
                        retry_in_ms,
                        vrf_id = candidate.vrf_id.as_u32(),
                        l3vxlan_ifindex = candidate.ifindex,
                        router_mac = %candidate.router_mac,
                        expected = ?candidate.expected,
                        kind_mismatch,
                        "drift: failed to repair L3VXLAN Router-MAC FDB row; retrying on backoff"
                    );
                }
            }
        }

        if first_repaired > 0 {
            tracing::warn!(
                repaired = first_repaired,
                "drift: repaired missing or mismatched L3VXLAN Router-MAC FDB row(s)"
            );
        }
        if failed_repairs > 0 {
            tracing::warn!(
                failed = failed_repairs,
                "drift: failed to repair L3VXLAN Router-MAC FDB row(s); retrying on backoff"
            );
        }

        // Drop warn-once entries for Router-MAC keys no longer owned by either
        // single-destination or active group state so a later re-advertised
        // key warns fresh if it drifts.
        self.state
            .warned_l3_fdb_drift
            .retain(|key| active_l3_fdb_keys.contains(key));
        // A repair that is still due has a retry. A planned write of the same
        // row counts by itself.
        let retries = &self.state.l3_retry;
        self.state
            .refused_l3_fdb_repairs
            .retain(|&(l3vxlan_ifindex, router_mac), vrf_id| {
                let key = L3OpKey::Fdb {
                    l3vxlan_ifindex,
                    router_mac,
                };
                ready_l3vxlan_ifindex.contains_key(vrf_id)
                    && !planned_l3_keys.contains(&key)
                    && retries.next_due_for(key).is_some()
            });
    }

    async fn repair_l3_nhg_members(
        &mut self,
        actual_by_id: &BTreeMap<u32, crate::dataplane::KernelNexthop>,
        tracked_vteps: &[(IpAddr, u32)],
    ) {
        use crate::dataplane::KernelNexthopKind;

        for (ip, id) in tracked_vteps {
            self.state.progress.checkpoint();
            let needs_action = match actual_by_id.get(id) {
                None => true,
                Some(nh) => match &nh.kind {
                    KernelNexthopKind::Member { gateway } => gateway != ip,
                    // A tracked ID is ours by construction; a group or
                    // shape-conflicting object squatting on it is
                    // drift to heal (LAN-290 quarantine applies only
                    // to untracked IDs).
                    KernelNexthopKind::Group { .. } | KernelNexthopKind::ShapeConflict => true,
                },
            };
            if !needs_action {
                continue;
            }
            match self.dataplane.add_nexthop_member(*id, *ip).await {
                Ok(()) => {
                    self.state.fdb_nhg_drift_since_report.members_repaired += 1;
                    tracing::info!(
                        id = *id,
                        gateway = %ip,
                        "drift: re-installed L3 FDB nexthop member"
                    );
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    id = *id,
                    gateway = %ip,
                    "drift: L3 re-add member failed; deferring"
                ),
            }
        }
    }

    async fn repair_l3_nhg_groups(
        &mut self,
        actual_by_id: &BTreeMap<u32, crate::dataplane::KernelNexthop>,
        tracked_groups: &[(crate::group_state::L3NhgKey, u32, BTreeSet<IpAddr>)],
    ) {
        use crate::dataplane::KernelNexthopKind;

        for (key, g_id, members) in tracked_groups {
            self.state.progress.checkpoint();
            let expected_member_ids: Vec<u32> = members
                .iter()
                .filter_map(|ip| self.state.l3_groups.vtep_nh(ip).map(|nh| nh.id))
                .collect();
            let needs_action = match actual_by_id.get(g_id) {
                None => true,
                Some(nh) => match &nh.kind {
                    KernelNexthopKind::Group { member_ids } => {
                        let kset: BTreeSet<u32> = member_ids.iter().copied().collect();
                        let eset: BTreeSet<u32> = expected_member_ids.iter().copied().collect();
                        kset != eset
                    }
                    KernelNexthopKind::Member { .. } | KernelNexthopKind::ShapeConflict => true,
                },
            };
            if !needs_action {
                continue;
            }
            match self
                .dataplane
                .add_nexthop_group(*g_id, &expected_member_ids)
                .await
            {
                Ok(()) => {
                    self.state.fdb_nhg_drift_since_report.groups_replaced += 1;
                    tracing::info!(
                        id = *g_id,
                        ?key,
                        members = expected_member_ids.len(),
                        "drift: re-added/replaced L3 FDB nexthop group"
                    );
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    id = *g_id,
                    ?key,
                    "drift: L3 re-add group failed; deferring"
                ),
            }
        }
    }

    /// Adopt each marked L2 row in `snapshot` that has no record, unless this
    /// process wrote a row at its key before.
    fn adopt_fdb_rows(&mut self, snapshot: &KernelSnapshot, instances: &EvpnInstanceTable) {
        let Some(released) = &self.state.owned.released else {
            return;
        };
        for ((vni, mac), kernel_entry) in snapshot.iter_fdb() {
            let Some(instance) = instances.get(vni) else {
                continue;
            };
            let instance_vlan = instance.bridge_vlan.map(rustbgpd_evpn::BridgeVlan::as_u16);
            if kernel_entry.vlan != instance_vlan {
                continue;
            }
            let key = (vni, kernel_entry.vlan, mac);
            if kernel_entry.matches_adopted(kernel_entry.dst)
                && !self.state.owned.contains(vni, mac)
                && !released.macs.contains(&(vni, mac))
                && !self.state.surrendered_pairs.contains(&key)
                && !self.state.adopted_fdb.contains_key(&key)
            {
                self.state.adopted_fdb.insert(key, kernel_entry.dst);
                self.state.fdb_nhg_drift_since_report.single_dst_adopted += 1;
                tracing::info!(
                    ?vni,
                    %mac,
                    "adopted extern_learn FDB row from a previous daemon lifetime"
                );
            }
        }
        for (&key @ (vni, vlan, mac), (ifindex, row)) in &snapshot.local_fdb {
            // An entry without a VLAN comes with one for each VLAN.
            let ours = [vlan, None]
                .iter()
                .any(|&vlan| self.state.owned.peer_sync.contains_key(&(vni, vlan, mac)));
            if row.is_extern_learned()
                && !ours
                && !released.macs.contains(&(vni, mac))
                && instances.get(vni).is_some_and(|instance| {
                    instance
                        .bridge_vlan
                        .is_none_or(|configured| Some(configured.as_u16()) == vlan)
                })
            {
                self.state.adopted_peer_sync.entry(key).or_insert(*ifindex);
            }
        }
        for (vni, entry) in snapshot.iter_flood() {
            if !entry.owned || instances.get(vni).is_none() {
                continue;
            }
            for &dst in &entry.dsts {
                if !self.state.owned.owns_flood(vni, dst)
                    && !released.flood.contains(&(vni, dst))
                    && self.state.adopted_flood.insert((vni, dst))
                {
                    self.state.fdb_nhg_drift_since_report.single_dst_adopted += 1;
                    tracing::info!(
                        ?vni,
                        %dst,
                        "adopted extern_learn flood FDB row from a previous daemon lifetime"
                    );
                }
            }
        }
    }

    /// Adopt each marked L3 row in `dump` that has no record, unless this
    /// process wrote a row at its key before.
    fn adopt_l3_scalar_rows(
        &mut self,
        dump: &crate::l3_adoption::L3AdoptionDump,
        ip_vrfs: &IpVrfTable,
    ) {
        // The census may also cover retained departed
        // VRFs. Adoption stays scoped to current config:
        // a retained definition is cleanup evidence,
        // never a reason to adopt a new row.
        let current_has_vrf = |id| ip_vrfs.get_by_id(id).is_some();
        for (&(vrf_id, prefix), route) in &dump.routes {
            let key = (route.table_id, prefix);
            if current_has_vrf(vrf_id)
                && !self.state.l3_owned.installs.contains_key(&key)
                && !self.state.l3_released.contains(&L3RowKey::Route(key))
                && !self.state.adopted_l3_routes.contains_key(&key)
            {
                self.state.adopted_l3_routes.insert(
                    key,
                    AdoptedL3RouteReceipt {
                        vrf_id,
                        l3vxlan_ifindex: route.l3vxlan_ifindex,
                        next_hop: route.next_hop,
                        next_hops: route.next_hops.clone(),
                    },
                );
                self.state.l3_adoption_since_report.routes_adopted += 1;
                tracing::info!(
                    vrf_id = vrf_id.as_u32(),
                    table_id = route.table_id,
                    %prefix,
                    next_hop = %route.next_hop,
                    "adopted proto-bgp onlink VRF route from a previous daemon lifetime"
                );
            }
        }
        for (&(ifindex, next_hop), row) in &dump.neighbors {
            let vrf_id = row.vrf_id;
            let key = (ifindex, next_hop);
            if current_has_vrf(vrf_id)
                && !self.state.l3_owned.kernel_neighbors.contains_key(&key)
                && !self.state.l3_released.contains(&L3RowKey::Neighbor(key))
                && !self.state.adopted_l3_neighbors.contains_key(&key)
            {
                self.state.adopted_l3_neighbors.insert(
                    key,
                    L3ResolutionReceipt {
                        vrf_id,
                        value: row.router_mac,
                    },
                );
                self.state.l3_adoption_since_report.neighbors_adopted += 1;
                tracing::info!(
                    vrf_id = vrf_id.as_u32(),
                    l3vxlan_ifindex = ifindex,
                    %next_hop,
                    "adopted extern_learn L3 neighbor from a previous daemon lifetime"
                );
            }
        }
    }

    fn adopt_l3_rows(&mut self, dump: &crate::l3_adoption::L3AdoptionDump, ip_vrfs: &IpVrfTable) {
        let deadline = Instant::now() + self.config.l3_adoption_reap_deferral;
        let ordinary = self.state.l3_adoption_open();
        if ordinary {
            self.state.l3_adoption_reap_after.get_or_insert(deadline);
            self.adopt_l3_scalar_rows(dump, ip_vrfs);
        }
        let inventory_ready = !self.inventory_missing(InventoryRead::L3Nexthops);
        if inventory_ready {
            self.state.l3_nhg_reap_after.get_or_insert(deadline);
        }
        for (&(ifindex, router_mac), &row) in &dump.l3vxlan_fdb {
            let key = (ifindex, router_mac);
            let group_key = crate::group_state::L3NhgKey::new(row.vrf_id, ifindex, router_mac);
            if ip_vrfs.get_by_id(row.vrf_id).is_some()
                && !self.state.l3_owned.kernel_fdb.contains_key(&key)
                && self.state.l3_groups.group(&group_key).is_none()
                && !self.state.l3_released.contains(&L3RowKey::Fdb(key))
                && !self.state.adopted_l3_fdb.contains_key(&key)
            {
                // The drift sweep can also see a retired object. Keep it for
                // reference-checked collection, never adopt a live receipt
                // for it or for a group that still names a retired member.
                let eligible = match row.target {
                    AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id } => {
                        inventory_ready && !self.retiring_l3_group(nh_id)
                    }
                    AdoptedL3VxlanFdbTarget::SingleDst { .. } => ordinary,
                };
                if !eligible {
                    continue;
                }
                self.state.adopted_l3_fdb.insert(
                    key,
                    L3ResolutionReceipt {
                        vrf_id: row.vrf_id,
                        value: row.target,
                    },
                );
                if let AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id } = row.target {
                    self.adopt_l3_fdb_nhg_group(group_key, nh_id);
                }
                self.state.l3_adoption_since_report.l3vxlan_fdb_adopted += 1;
                tracing::info!(
                    vrf_id = row.vrf_id.as_u32(),
                    l3vxlan_ifindex = ifindex,
                    %router_mac,
                    "adopted extern_learn L3VXLAN FDB row from a previous daemon lifetime"
                );
            }
        }
    }

    /// ADR-0079 slice 2 reap: remove adopted single-dst FDB rows that
    /// no EVPN route re-claimed, once the deferral deadline has
    /// passed and the current pass had no failed ops (the same
    /// convergence gate the ADR-0059 cleanup uses — reaping before
    /// BGP reconverges is the known traffic-gap failure mode).
    ///
    /// Claims are implicit (ADR-0079 rule 2): a desired MAC's claim
    /// `UpdateRemoteFdb` lands in the [`OwnedSet`] via
    /// `record_success`, so this method first drops every adopted key
    /// the [`OwnedSet`] now covers — the set shrinks as claims happen.
    /// Before the deadline, adopted-but-unclaimed rows are left
    /// exactly as-is: they keep forwarding, which is the point.
    /// A failed removal stays in the set and retries next pass.
    /// Keys whose VNI is no longer in the current intent's instance
    /// table are skipped (kept tracked, never removed): rows of
    /// unmanaged VNIs are out of scope, same rationale as the L3
    /// reap's empty-config guard.
    /// LAN-283 rule 2 for the Gate 9 L3 surfaces: drop owned route /
    /// neighbor / scalar-FDB keys whose live dump shows a FOREIGN row
    /// under the key and no marker row of ours — another writer took
    /// the slot. The foreign row is never touched; a still-desired
    /// key re-emits an Add on the next diff, which the foreign guard
    /// then fails closed until the foreign row goes away. L3 FDB-NHG
    /// rows are guarded at op level instead (`SpareNhgRow`) — their
    /// group bookkeeping lives in `l3_groups`, and the takeover
    /// disposition runs the refcount teardown there.
    ///
    /// Foreign evidence alone is not enough: a partial or colliding
    /// census could name another writer's row at a key that no longer
    /// belongs to our original VRF/device identity. Relinquish only
    /// when the census also proves that identity, so unverified
    /// evidence never discards the wrong owner.
    fn relinquish_foreign_l3(&mut self, live: &crate::l3_adoption::L3AdoptionDump) {
        if live.foreign_routes.is_empty()
            && live.foreign_neighbors.is_empty()
            && live.foreign_fdb.is_empty()
        {
            return;
        }
        let taken: Vec<_> = self
            .state
            .l3_owned
            .l3_receipt_scopes()
            .filter(|scope| scope.replaced_by_foreign(live))
            .collect();
        for scope in taken {
            let released;
            match scope.key {
                ReceiptKey::Route(key) => {
                    self.state.l3_owned.record_remove(&key);
                    released = L3RowKey::Route(key);
                    tracing::warn!(
                        vrf_id = scope.owner.as_u32(),
                        prefix = %key.1,
                        "owned VRF route was replaced by a foreign entry; relinquishing ownership \
                         (foreign row preserved)"
                    );
                }
                ReceiptKey::Neighbor(key) => {
                    self.state.l3_owned.kernel_neighbors.remove(&key);
                    released = L3RowKey::Neighbor(key);
                    tracing::warn!(
                        l3vxlan_ifindex = key.0,
                        next_hop = %key.1,
                        "owned L3 neighbor was replaced by a foreign entry; relinquishing ownership \
                         (foreign row preserved)"
                    );
                }
                ReceiptKey::Fdb(key) => {
                    self.state.l3_owned.kernel_fdb.remove(&key);
                    released = L3RowKey::Fdb(key);
                    tracing::warn!(
                        l3vxlan_ifindex = key.0,
                        router_mac = %key.1,
                        "owned L3VXLAN FDB row was replaced by a foreign entry; relinquishing \
                         ownership (foreign row preserved)"
                    );
                }
                // Group references are not scalar written rows.
                ReceiptKey::Group(..) => continue,
            }
            self.state.remember_l3_releases(&[released]);
            self.state.foreign_since_report.owned_relinquished += 1;
        }
    }

    /// Confirm owned and eligible adopted remote MACs whose full-dump entry in
    /// `snapshot` would cause ownership retirement or a foreign-takeover
    /// relinquish, and wanted MACs that seem to have only a bridge row. Also
    /// confirm missing flood entries that are about to lose a destination.
    ///
    /// Completely missing non-`repaired_self` owned rows are NOT looked up in
    /// a normal pass: wanted rows re-install via `compute_diff` (so a
    /// whole-device flush recovers at full speed), withdrawn `SingleDst` rows
    /// keep ownership, and withdrawn `FdbNhg` rows issue `RemoveFdbNhg`
    /// directly.
    ///
    /// - Missing-target errors (`LinkNotFound` / `InvalidArgument`) skip only
    ///   that VNI/key without stopping healthy VNIs or arming error backoff.
    /// - Real kernel/socket errors stop further lookups for the pass, remember
    ///   the failing key so untried keys run first next time, and arm one
    ///   exponential backoff timer (`confirm_remote_fdb_followup`).
    /// - Hitting the per-pass count (`1_000`) or duration (`1 s`) cap saves a
    ///   cursor and schedules one `coalesce_window` follow-up; once the cursor
    ///   reaches the end of the sorted suspect list, the round ends without
    ///   spinning.
    #[expect(
        clippy::too_many_lines,
        reason = "unified owned + adopted confirmation loop keeps cursor, cap, and backoff state together"
    )]
    async fn confirm_skipped_remote_fdb(
        &mut self,
        snapshot: &mut KernelSnapshot,
        desired: &RemoteMacTable,
        instances: &EvpnInstanceTable,
        probes: &InstanceProbes,
    ) -> BTreeSet<FdbVlanKey> {
        let mut suspects: BTreeSet<FdbVlanKey> = self
            .state
            .owned
            .iter()
            .filter_map(|(&(vni, mac), owned)| {
                let self_only = self.state.repaired_self.contains(&(vni, owned.vlan, mac));
                let row = snapshot.find_fdb_in_vlan(vni, mac, owned.vlan);
                needs_remote_fdb_confirm(owned, self_only, row).then_some((vni, owned.vlan, mac))
            })
            .collect();
        // This includes MACs whose VXLAN row the kernel refuses for good. The
        // lookup is how another program's row gets noticed there, and the cap
        // of one pass (`MAX_REMOTE_FDB_CONFIRM_LOOKUPS_PER_PASS`) bounds it.
        suspects.extend(self.lone_bridge_rows(snapshot, desired, instances, probes));
        self.state
            .surrendered_pairs
            .retain(|&(vni, _, _)| instances.get(vni).is_some());
        suspects.extend(
            self.state
                .surrendered_pairs
                .iter()
                .copied()
                .filter(|&(vni, vlan, mac)| snapshot.find_fdb_in_vlan(vni, mac, vlan).is_none()),
        );

        // A VLAN copy belongs to an entry without a VLAN. If this read left
        // out the bridge half of that entry, ask once before this pass reports
        // the copy as another program's. A static copy is another program's,
        // but it blocks the MAC only next to a lone bridge entry.
        for &(vni, mac, _) in &snapshot.vlan_copies {
            let shown = snapshot
                .find_fdb(vni, mac)
                .is_some_and(|row| row.flags.master);
            if shown || self.state.warned_foreign_fdb.contains(&(vni, mac)) {
                continue;
            }
            let owned = self.state.owned.get(vni, mac);
            if owned.is_some_and(|owned| owned.vlan.is_none())
                || (probes.is_ready(vni) && wants_remote_fdb(desired, instances, vni, None, mac))
            {
                suspects.insert((vni, None, mac));
            }
        }

        let adopted_eligible = self.state.pending_fdb_attempt.is_none()
            && self
                .state
                .fdb_adoption_reap_after
                .is_some_and(|deadline| Instant::now() >= deadline);
        if adopted_eligible {
            for (&key @ (vni, vlan, mac), &dst) in &self.state.adopted_fdb {
                if self
                    .state
                    .owned
                    .get(vni, mac)
                    .is_some_and(|o| o.vlan == vlan)
                {
                    continue;
                }
                if instances.get(vni).is_none() {
                    continue;
                }
                if wants_remote_fdb(desired, instances, vni, vlan, mac) {
                    continue;
                }
                let snap_row = snapshot.find_fdb_in_vlan(vni, mac, vlan);
                if !snap_row.is_some_and(|row| row.matches_adopted(dst))
                    && !snap_row.is_some_and(crate::snapshot::KernelFdbEntry::is_owned_remote)
                {
                    suspects.insert(key);
                }
            }
        }

        // Before a destination of a flood entry that this read left out is
        // removed, the kernel must say that the entry is still ours. Adopted
        // ones are asked for early, as the deadline can pass during this pass.
        let adopted = self.state.adopted_flood.iter().copied();
        let adopted = adopted.filter(|(vni, _)| instances.get(*vni).is_some());
        for (vni, dst) in self.state.owned.iter_flood().chain(adopted) {
            let wanted = probes.is_ready(vni)
                && desired
                    .flood_vteps(vni)
                    .is_some_and(|vteps| vteps.contains(&dst));
            if !wanted && snapshot.flood(vni).is_none() {
                suspects.insert(flood_key(vni));
            }
        }

        if suspects.is_empty() {
            self.state.confirm_remote_fdb_cursor = None;
            self.state.confirm_remote_fdb_backoff = None;
            self.state.confirm_remote_fdb_followup = None;
            self.state.confirm_remote_fdb_failed.clear();
            return BTreeSet::new();
        }

        self.state
            .confirm_remote_fdb_failed
            .retain(|key, _| suspects.contains(key));

        // Honor active error backoff across intent/event passes: keep every
        // suspect unconfirmed without issuing lookups until the timer fires.
        if self.state.confirm_remote_fdb_backoff.is_some()
            && self
                .state
                .confirm_remote_fdb_followup
                .is_some_and(|due| Instant::now() < due)
        {
            return suspects;
        }

        // Untried keys run before previously failing keys so one bad MAC
        // cannot delay healthy keys behind it.
        let mut sorted: Vec<(Option<Instant>, FdbVlanKey)> = suspects
            .iter()
            .copied()
            .map(|key| {
                let last_failed = self.state.confirm_remote_fdb_failed.get(&key).copied();
                (last_failed, key)
            })
            .collect();
        sorted.sort_unstable();

        let generation = self.state.last_intent_generation;
        let (round_generation, mut start) = match self.state.confirm_remote_fdb_cursor {
            Some((started, cursor)) => (started, sorted.partition_point(|entry| *entry < cursor)),
            None => (generation, 0),
        };
        if start >= sorted.len() {
            self.state.confirm_remote_fdb_cursor = None;
            start = 0;
        }

        let mut unconfirmed: BTreeSet<FdbVlanKey> =
            sorted[..start].iter().map(|&(_, key)| key).collect();
        let mut missing_target_vnis: BTreeSet<EvpnInstanceId> = BTreeSet::new();
        let mut stopped_early = false;

        for (idx, &sort_key @ (_, key @ (vni, vlan, mac))) in sorted.iter().enumerate().skip(start)
        {
            self.state.progress.checkpoint();
            if missing_target_vnis.contains(&vni) {
                unconfirmed.insert(key);
                continue;
            }
            if self.state.lookup_budget.exhausted() {
                for &(_, rem_key) in &sorted[idx..] {
                    unconfirmed.insert(rem_key);
                }
                self.state.confirm_remote_fdb_cursor = Some((round_generation, sort_key));
                self.state.confirm_remote_fdb_followup =
                    Some(Instant::now() + self.config.coalesce_window);
                stopped_early = true;
                break;
            }
            let lookup = self.dataplane.confirm_remote_fdb(
                vni,
                mac,
                vlan,
                self.state.surrendered_pairs.contains(&key),
            );
            match self.state.lookup_budget.spend(lookup).await {
                Ok(Some(entry)) if mac == ZERO_MAC => {
                    snapshot.insert_flood_answer(vni, &entry);
                    self.state.confirm_remote_fdb_failed.remove(&key);
                }
                Ok(Some(entry)) => {
                    let native = vlan.is_none() && entry.flags.master && entry.is_extern_learned();
                    snapshot.insert_fdb(vni, entry);
                    if native {
                        snapshot.remove_vlan_copies(vni, mac);
                    }
                    self.state.confirm_remote_fdb_failed.remove(&key);
                }
                Ok(None) => {
                    snapshot.remove_fdb_in_vlan(vni, mac, vlan);
                    self.state.surrendered_pairs.remove(&key);
                    self.state.confirm_remote_fdb_failed.remove(&key);
                }
                Err(DataplaneError::LinkNotFound { .. }) => {
                    missing_target_vnis.insert(vni);
                    unconfirmed.insert(key);
                    tracing::debug!(
                        ?vni,
                        %mac,
                        ?vlan,
                        "remote FDB confirmation skipped: VXLAN target not found for VNI"
                    );
                }
                // Every retry gets the same answer, so the dump has to decide.
                // A flood entry waits for one that shows it.
                Err(error) if error.is_unsupported_read() => {
                    if mac == ZERO_MAC {
                        unconfirmed.insert(key);
                    }
                    self.state.confirm_remote_fdb_failed.remove(&key);
                }
                Err(DataplaneError::InvalidArgument(reason)) => {
                    unconfirmed.insert(key);
                    tracing::debug!(
                        %reason,
                        ?vni,
                        %mac,
                        ?vlan,
                        "remote FDB confirmation skipped: invalid or ambiguous target"
                    );
                }
                Err(error) => {
                    self.state
                        .confirm_remote_fdb_failed
                        .insert(key, Instant::now());
                    for &(_, rem_key) in &sorted[idx..] {
                        unconfirmed.insert(rem_key);
                    }
                    let delay = self
                        .state
                        .confirm_remote_fdb_backoff
                        .map_or(REMOTE_FDB_CONFIRM_BACKOFF_INITIAL, |prev| {
                            (prev * 2).min(REMOTE_FDB_CONFIRM_BACKOFF_MAX)
                        });
                    self.state.confirm_remote_fdb_backoff = Some(delay);
                    self.state.confirm_remote_fdb_followup = Some(Instant::now() + delay);
                    self.state.confirm_remote_fdb_cursor = None;
                    stopped_early = true;
                    tracing::warn!(
                        %error,
                        ?vni,
                        %mac,
                        ?vlan,
                        retry_in_ms = delay.as_millis(),
                        remaining = sorted.len().saturating_sub(idx + 1),
                        "remote FDB keyed confirmation lookup failed; keeping records until backoff"
                    );
                    break;
                }
            }
        }

        // A flood entry goes with its device; the delete then drops the record.
        unconfirmed.retain(|&(vni, _, mac)| mac != ZERO_MAC || !missing_target_vnis.contains(&vni));
        // A detached device can keep its SELF rows. The link inventory
        // includes unattached devices; any SVD may still carry this VNI.
        if !snapshot.link_dump_incomplete
            && !missing_target_vnis.is_empty()
            && !self.state.surrendered_pairs.is_empty()
        {
            let mut gone = missing_target_vnis;
            for link in snapshot.vxlans.values() {
                if link.collect_metadata || link.has_no_fixed_vni() {
                    gone.clear();
                    break;
                }
                if let Some(vni) = link.vni.and_then(|id| EvpnInstanceId::new(id).ok()) {
                    gone.remove(&vni);
                }
            }
            self.state
                .surrendered_pairs
                .retain(|(vni, _, _)| !gone.contains(vni));
        }

        if !stopped_early {
            self.state.confirm_remote_fdb_cursor = None;
            self.state.confirm_remote_fdb_backoff = None;
            // This pass left out the keys before the cursor. If the intent
            // changed during the round, one of them may be a new withdrawal:
            // run one more round instead of waiting for the periodic read.
            self.state.confirm_remote_fdb_followup = (start > 0 && round_generation != generation)
                .then(|| Instant::now() + self.config.coalesce_window);
        }

        unconfirmed
    }

    /// MACs whose only row is a bridge row that a VXLAN SELF leg of ours can
    /// complete: wanted ones without a receipt, and ones on a nexthop group
    /// that lost their SELF leg.
    ///
    /// The kernel does not say who wrote that row. It can be what our own
    /// withdrawal or shutdown left under a repaired SELF leg, or another
    /// program's. So it is never written or deleted. A static row, or any
    /// other foreign row that the write would reach, still blocks the MAC.
    fn lone_bridge_rows(
        &self,
        snapshot: &KernelSnapshot,
        desired: &RemoteMacTable,
        instances: &EvpnInstanceTable,
        probes: &InstanceProbes,
    ) -> Vec<FdbVlanKey> {
        let lone = |vni: EvpnInstanceId, row: &KernelFdbEntry| {
            unproven_master_only(row)
                && !row.flags.is_static_or_permanent()
                && row.vlan == crate::diff::desired_vlan(instances, vni)
        };
        let mut keys: Vec<FdbVlanKey> = snapshot
            .iter_fdb()
            .filter(|&((vni, mac), row)| {
                lone(vni, row)
                    && match self.state.owned.get(vni, mac) {
                        None => probes.is_ready(vni) && desired.get(vni, mac).is_some(),
                        Some(owned) => {
                            owned.vlan == row.vlan
                                && matches!(owned.kind, OwnedEntryKind::FdbNhg { .. })
                        }
                    }
            })
            .map(|((vni, mac), row)| (vni, row.vlan, mac))
            .collect();
        if !keys.is_empty() {
            let foreign = ForeignFdbEntries::new(
                snapshot
                    .iter_fdb()
                    .filter(|&((vni, _), row)| !lone(vni, row)),
            );
            keys.retain(|&(vni, vlan, mac)| !foreign.contains(vni, mac, vlan));
        }
        keys
    }

    /// Rows whose MAC may only get, keep or lose a VXLAN SELF leg of ours, and
    /// how the planner sees them: a lone bridge row as no row at all, and our
    /// SELF leg on a nexthop group as a normal row. Everything else in the
    /// pass reads the real rows.
    ///
    /// This includes rows that still wait for their keyed lookup. The caller
    /// drops their ops, but the planner must not take such a row for a foreign
    /// one: that would freeze the group for every other MAC on it.
    fn self_only_rows(
        &self,
        desired: &RemoteMacTable,
        instances: &EvpnInstanceTable,
        snapshot: &KernelSnapshot,
        probes: &InstanceProbes,
    ) -> SelfOnlyRows {
        let mut rows: SelfOnlyRows = self
            .lone_bridge_rows(snapshot, desired, instances, probes)
            .into_iter()
            .filter_map(|key @ (vni, vlan, mac)| {
                let row = snapshot.find_fdb_in_vlan(vni, mac, vlan)?;
                Some((key, (row.clone(), None)))
            })
            .collect();
        for &key @ (vni, vlan, mac) in &self.state.repaired_self {
            let Some(OwnedEntryKind::FdbNhg { group_key }) =
                self.state.owned.get(vni, mac).map(|entry| &entry.kind)
            else {
                continue;
            };
            let group = self.state.groups.group(group_key);
            if let Some(row) = snapshot.find_fdb_in_vlan(vni, mac, vlan)
                && row.is_repaired_self()
                && row.self_target() == group.map(|group| SelfTarget::Group(group.id))
            {
                let mut view = row.clone();
                view.flags.self_repair = false;
                rows.insert(key, (row.clone(), Some(view)));
            }
        }
        rows
    }

    /// Scoped VXLAN SELF-leg reconciliation for tracked scalar MACs.
    ///
    /// A full-pair write installs both the VXLAN SELF (encapsulation)
    /// leg and the bridge-master leg. If the SELF leg disappears, the
    /// surviving masters carry only `extern_learn` — mainline kernels
    /// do not round-trip `NDA_PROTOCOL` — so the pair no longer proves
    /// ownership and normal planning fails closed; rewriting the pair
    /// would claim those masters. This pass maintains only our SELF leg
    /// through [`Dataplane::apply_remote_self`] and records a self-only
    /// receipt in [`ActorState::repaired_self`]. A receipt is always
    /// backed by an [`OwnedEntry`]; the marker is never a tombstone.
    ///
    /// For updates and withdrawals, `expected` is always the destination
    /// this actor recorded (the missing-SELF create passes `None` per
    /// the trait contract), so a repair-shaped replacement is not ours:
    /// the receipt is relinquished instead of being promoted back to
    /// full-pair ownership. A missing whole row is left to normal
    /// planning, which installs a full pair on the now-unoccupied slot.
    ///
    /// Returns the keys this pass took responsibility for, the keys whose
    /// plan must be suppressed because their receipt was relinquished, and
    /// the keys with SELF work. Only the last may keep a retry entry that no
    /// planned op has: a due entry that nothing clears would wake the actor
    /// without end.
    #[expect(
        clippy::too_many_lines,
        reason = "one receipt ledger keeps repair, withdrawal and retirement policy together"
    )]
    async fn reconcile_tracked_self_legs(
        &mut self,
        desired: &RemoteMacTable,
        instances: &EvpnInstanceTable,
        snapshot: &mut KernelSnapshot,
        probes: &InstanceProbes,
        unconfirmed: &FdbKeySet,
    ) -> (FdbKeySet, FdbKeySet, FdbKeySet) {
        enum Step {
            Apply {
                key: (EvpnInstanceId, Option<u16>, MacAddress),
                expected: Option<IpAddr>,
                want: Option<IpAddr>,
                receipt: SelfReceiptAction,
            },
            Retire {
                key: (EvpnInstanceId, Option<u16>, MacAddress),
                count: bool,
            },
        }

        self.state
            .warned_self_conflict
            .retain(|key| self.state.repaired_self.contains(key));
        // Without this, a repaired MAC on such a segment would lose its row
        // here and get it back from the planner, in every pass. MACs that the
        // planner leaves out as foreign have a say here: at worst a repaired
        // MAC stays on its VTEP when the group would do.
        let conflicting = if self.state.repaired_self.is_empty() {
            BTreeSet::new()
        } else {
            crate::diff::conflicting_groups(desired, probes, instances, |_, _| true)
        };
        let mut scoped = BTreeSet::new();
        let mut steps = Vec::new();
        for (&(vni, mac), owned) in self.state.owned.iter() {
            if unconfirmed.contains(&(vni, mac)) {
                continue;
            }
            let key = (vni, owned.vlan, mac);
            let self_only = self.state.repaired_self.contains(&key);
            let row = snapshot.find_fdb_in_vlan(vni, mac, owned.vlan);
            let OwnedEntryKind::SingleDst {
                dst: receipt_dst, ..
            } = owned.kind
            else {
                // The planner keeps group MACs. Only a full pair over our
                // SELF leg, also on the same group, is not ours to keep.
                if self_only && row.is_some_and(KernelFdbEntry::is_owned_remote) {
                    scoped.insert((vni, mac));
                    steps.push(Step::Retire { key, count: true });
                }
                continue;
            };
            let repair_shape = row.is_some_and(crate::snapshot::KernelFdbEntry::is_repaired_self);
            let live_repair = repair_shape && row.and_then(|row| row.dst) == Some(receipt_dst);
            let master_only = row.is_some_and(unproven_master_only);
            if !self_only && !repair_shape && !master_only {
                continue;
            }
            // This pass owns the key's foreign classification: the
            // unproven masters under a tracked receipt are not a
            // takeover.
            scoped.insert((vni, mac));

            let desired_vlan = instances
                .get(vni)
                .and_then(|instance| instance.bridge_vlan.map(rustbgpd_evpn::BridgeVlan::as_u16));
            let want = (desired_vlan == owned.vlan)
                .then_some(desired.get(vni, mac))
                .flatten()
                .filter(|entry| {
                    crate::diff::desired_programs_single_dst(
                        vni,
                        entry,
                        instances.get(vni),
                        &conflicting,
                    )
                })
                .map(|entry| entry.remote_vtep_ip);
            let ready = probes.is_ready(vni);
            let apply = |expected, want, receipt| Step::Apply {
                key,
                expected,
                want,
                receipt,
            };
            let retire = |count| Step::Retire { key, count };

            if !self_only {
                if repair_shape {
                    // A repair-shaped SELF is never a full-pair receipt.
                    steps.push(retire(true));
                } else if master_only {
                    match want.filter(|_| ready) {
                        Some(target) => {
                            steps.push(apply(None, Some(target), SelfReceiptAction::Own));
                        }
                        // Still desired: keep the receipt for the ready
                        // pass's initial repair. Not desired: the SELF leg
                        // can still be there, because without its VLAN on
                        // the VXLAN port it is read without a VLAN. Only a
                        // ready pass can tell, and delete the pair.
                        None if !ready => {}
                        // Withdrawal or shape/VLAN change: our SELF leg
                        // is already gone, so only the receipt retires.
                        None => steps.push(retire(false)),
                    }
                }
                continue;
            }

            match (ready.then_some(want).flatten(), row.is_none()) {
                (Some(target), false) if master_only => {
                    steps.push(apply(None, Some(target), SelfReceiptAction::Own));
                }
                (Some(target), false) if live_repair => {
                    if receipt_dst != target {
                        steps.push(apply(
                            Some(receipt_dst),
                            Some(target),
                            SelfReceiptAction::Own,
                        ));
                    }
                }
                // The whole row vanished: normal planning installs a
                // full pair on the unoccupied slot.
                (_, true) => steps.push(retire(false)),
                (None, false) if live_repair || master_only => {
                    let receipt = if want.is_some() {
                        SelfReceiptAction::Keep
                    } else {
                        SelfReceiptAction::Drop
                    };
                    steps.push(apply(Some(receipt_dst), None, receipt));
                }
                // Mismatched repair-shaped, foreign, or full-pair
                // replacement: not ours, and never promoted.
                (_, false) => steps.push(retire(true)),
            }
        }

        sort_failed_last(&mut steps, |step| match step {
            Step::Apply {
                key: (vni, _, mac), ..
            } => Some((*vni, self.state.retry.next_due_for((*vni, *mac)))),
            Step::Retire { .. } => None,
        });
        // Retirements come first: an unanswered check ends this loop, and the
        // plan must not touch a row whose receipt is still to be dropped.
        steps.sort_by_key(|step| matches!(step, Step::Apply { .. }));
        let legs: FdbKeySet = steps
            .iter()
            .filter_map(|step| match step {
                Step::Apply {
                    key: (vni, _, mac), ..
                } => Some((*vni, *mac)),
                Step::Retire { .. } => None,
            })
            .collect();
        let mut suppressed = BTreeSet::new();
        for step in steps {
            match step {
                Step::Retire { key, count } => {
                    let (vni, vlan, mac) = key;
                    if let Some(OwnedEntryKind::FdbNhg { group_key }) = self
                        .state
                        .owned
                        .record_withdrawn(vni, mac)
                        .map(|entry| entry.kind)
                    {
                        release_fdb_nhg_group_refs(&mut self.state, vni, mac, group_key);
                    }
                    self.state.repaired_self.remove(&key);
                    self.state.retry.record_success((vni, mac));
                    if count {
                        self.state.surrender_pair(key);
                        suppressed.insert((vni, mac));
                        self.state.foreign_since_report.owned_relinquished += 1;
                        tracing::warn!(
                            ?vni,
                            %mac,
                            ?vlan,
                            "tracked VXLAN SELF receipt was replaced by state this writer \
                             does not own; relinquishing (row preserved)"
                        );
                    }
                }
                Step::Apply {
                    key,
                    expected,
                    want,
                    receipt,
                } => {
                    let (vni, vlan, mac) = key;
                    // Another attempted write already has an unknown
                    // outcome; nothing planned from the pre-attempt view
                    // may run in this pass.
                    if self.state.pending_fdb_attempt.is_some() {
                        tracing::debug!(
                            ?vni,
                            %mac,
                            ?vlan,
                            "tracked VXLAN SELF write withheld until the unconfirmed attempt \
                             is settled"
                        );
                        continue;
                    }
                    if self
                        .state
                        .retry
                        .next_due_for((vni, mac))
                        .is_some_and(|due| due > self.state.now_ms())
                    {
                        continue;
                    }
                    match self
                        .dataplane
                        .apply_remote_self(
                            vni,
                            mac,
                            vlan,
                            expected.map(SelfTarget::Vtep),
                            want.map(SelfTarget::Vtep),
                        )
                        .await
                    {
                        Ok(()) => {
                            // Only the bridge row is left. A MAC that is now
                            // wanted on a nexthop group starts from it.
                            if want.is_none()
                                && let Some(row) = snapshot.find_fdb_in_vlan(vni, mac, vlan)
                            {
                                let mut row = row.clone();
                                row.dst = None;
                                row.flags = crate::snapshot::KernelFdbFlags {
                                    extern_learn: true,
                                    master: true,
                                    ..Default::default()
                                };
                                snapshot.insert_fdb(vni, row);
                            }
                            self.record_self_receipt(key, receipt, want, desired);
                            self.state.retry.record_success((vni, mac));
                        }
                        Err(error) if error.stops_fdb_pass() => {
                            let now = self.state.now_ms();
                            self.state.retry.record_failure((vni, mac), now);
                            if matches!(&error, DataplaneError::Unconfirmed(_)) {
                                tracing::warn!(
                                    error = %error,
                                    ?vni,
                                    %mac,
                                    ?vlan,
                                    ?expected,
                                    ?want,
                                    "tracked VXLAN SELF leg reply lost; holding the attempt for \
                                     the next snapshot"
                                );
                                self.state.pending_fdb_attempt = Some(PendingFdbAttempt::SelfLeg {
                                    vni,
                                    mac,
                                    vlan,
                                    expected,
                                    want,
                                    receipt,
                                });
                            } else {
                                tracing::warn!(
                                    error = %error,
                                    ?vni,
                                    %mac,
                                    ?vlan,
                                    "tracked VXLAN SELF leg check unanswered; stopping tracked SELF \
                                     writes this pass"
                                );
                            }
                            break;
                        }
                        Err(error) => match (error.class(), want.is_none()) {
                            (FailureClass::Transient, _) | (FailureClass::Conflict, true) => {
                                let now = self.state.now_ms();
                                self.state.retry.record_failure((vni, mac), now);
                                if matches!(error.class(), FailureClass::Conflict) {
                                    if self.state.warned_self_conflict.insert(key) {
                                        tracing::warn!(
                                            error = %error,
                                            ?vni,
                                            %mac,
                                            ?vlan,
                                            "tracked VXLAN SELF leg cannot be withdrawn because \
                                             the kernel entry changed; it may still forward; \
                                             retrying (see the EVPN troubleshooting guide)"
                                        );
                                    } else {
                                        tracing::debug!(
                                            error = %error,
                                            ?vni,
                                            %mac,
                                            ?vlan,
                                            "tracked VXLAN SELF withdrawal conflict persists"
                                        );
                                    }
                                } else {
                                    tracing::debug!(
                                        error = %error,
                                        ?vni,
                                        %mac,
                                        ?vlan,
                                        "tracked VXLAN SELF leg write deferred for re-plan"
                                    );
                                }
                            }
                            (FailureClass::Conflict, false) => {
                                // A replacement appeared between the
                                // snapshot and the guarded write.
                                self.state.surrender_pair(key);
                                self.state.owned.record_withdrawn(vni, mac);
                                self.state.repaired_self.remove(&(vni, vlan, mac));
                                self.state.retry.record_success((vni, mac));
                                suppressed.insert((vni, mac));
                                self.state.foreign_since_report.owned_relinquished += 1;
                                tracing::warn!(
                                    error = %error,
                                    ?vni,
                                    %mac,
                                    ?vlan,
                                    "tracked VXLAN SELF receipt was replaced before the \
                                     guarded write; relinquishing (row preserved)"
                                );
                            }
                            (FailureClass::Permanent, _) => {
                                self.state.owned.record_withdrawn(vni, mac);
                                self.state.repaired_self.remove(&(vni, vlan, mac));
                                self.state.retry.record_success((vni, mac));
                                tracing::warn!(
                                    error = %error,
                                    ?vni,
                                    %mac,
                                    ?vlan,
                                    "tracked VXLAN SELF leg cannot be programmed in this \
                                     kernel shape; leaving the kernel row untouched"
                                );
                            }
                        },
                    }
                }
            }
        }
        (scoped, suppressed, legs)
    }

    /// LAN-283 rule 2 for the L2 FDB surface: drop every owned
    /// `(VNI, MAC)` whose live snapshot row exists but is not ours
    /// (`extern_learn` missing, or a foreign `NDA_PROTOCOL` stamp) —
    /// another writer replaced our row. The foreign row is never
    /// touched; `FdbNhg` entries release their group reference so the
    /// tagged kernel nexthop objects (still ours) are GC'd when this
    /// MAC was the last referrer. A missing row is NOT a takeover
    /// (interface flap self-heals through the normal diff).
    fn relinquish_foreign_l2(
        &mut self,
        snapshot: &KernelSnapshot,
        scoped_self: &BTreeSet<(EvpnInstanceId, MacAddress)>,
    ) {
        let flood_takeovers: Vec<(EvpnInstanceId, IpAddr)> = self
            .state
            .owned
            .iter_flood()
            .filter(|&(vni, _)| snapshot.flood(vni).is_some_and(|entry| !entry.owned))
            .collect();
        for (vni, dst) in flood_takeovers {
            self.state.owned.record_flood_withdrawn(vni, dst);
            self.state.flood_retry.record_success((vni, dst));
            self.state.foreign_since_report.owned_relinquished += 1;
            tracing::warn!(
                ?vni,
                %dst,
                "owned zero-MAC flood entry was taken over by a foreign writer; relinquishing \
                 ownership (foreign entry preserved)"
            );
        }
        let takeovers: Vec<(EvpnInstanceId, MacAddress, Option<u16>, OwnedEntryKind)> = self
            .state
            .owned
            .iter()
            .filter(|entry| {
                let (&(vni, mac), owned) = *entry;
                !scoped_self.contains(&(vni, mac))
                    && snapshot
                        .find_fdb_in_vlan(vni, mac, owned.vlan)
                        .is_some_and(|k| !k.is_owned_remote())
            })
            .map(|(&(vni, mac), owned)| (vni, mac, owned.vlan, owned.kind.clone()))
            .collect();
        for (vni, mac, vlan, kind) in takeovers {
            self.state.surrender_pair((vni, vlan, mac));
            self.state.owned.record_withdrawn(vni, mac);
            self.state.repaired_self.remove(&(vni, vlan, mac));
            self.state.retry.record_success((vni, mac));
            if let OwnedEntryKind::FdbNhg { group_key } = kind {
                release_fdb_nhg_group_refs(&mut self.state, vni, mac, group_key);
            }
            self.state.foreign_since_report.owned_relinquished += 1;
            tracing::warn!(
                ?vni,
                %mac,
                ?vlan,
                "owned FDB row was replaced by a foreign entry; relinquishing ownership \
                 (foreign row preserved)"
            );
        }
    }

    /// Remove our flood destinations of every VNI in `of` at shutdown. An
    /// entry that turned foreign keeps every destination. `true` ends the FDB
    /// drain: a call got no answer.
    async fn drain_flood(
        &mut self,
        snapshot: &KernelSnapshot,
        of: impl Fn(EvpnInstanceId) -> bool,
    ) -> bool {
        let rows = self.state.owned.iter_flood();
        let rows: Vec<_> = rows.filter(|&(vni, _)| of(vni)).collect();
        self.drain_flood_rows(snapshot, rows).await
    }

    /// The flood rows of one VNI, reached by a range without scanning the
    /// other VNIs.
    async fn drain_flood_vni(&mut self, snapshot: &KernelSnapshot, vni: EvpnInstanceId) -> bool {
        let rows: Vec<_> = self.state.owned.iter_flood_vni(vni).collect();
        self.drain_flood_rows(snapshot, rows).await
    }

    async fn drain_flood_rows(
        &mut self,
        snapshot: &KernelSnapshot,
        rows: Vec<(EvpnInstanceId, IpAddr)>,
    ) -> bool {
        for (vni, dst) in rows {
            if snapshot.flood(vni).is_some_and(|entry| !entry.owned) {
                self.state.owned.record_flood_withdrawn(vni, dst);
                self.state.foreign_since_report.deletes_skipped += 1;
                tracing::warn!(
                    ?vni,
                    %dst,
                    "foreign zero-MAC flood entry; leaving it"
                );
                continue;
            }
            let op = DataplaneOp::RemoveFloodFdb { vni, dst };
            if let Err(e) = self.dataplane.apply(&op).await {
                if e.stops_fdb_pass() {
                    tracing::warn!(error = %e, ?op, "flood drain unanswered; stopping FDB drain");
                    return true;
                }
                tracing::debug!(error = %e, ?op, "drain apply failed");
            } else {
                self.state.owned.record_flood_withdrawn(vni, dst);
            }
        }
        false
    }

    /// The same for the entries that the dump left out. Without an answer they
    /// stay, and the next startup adopts them.
    async fn drain_skipped_flood(&mut self, snapshot: &mut KernelSnapshot) -> bool {
        let rows = self.state.owned.iter_flood();
        let vnis: BTreeSet<_> = rows
            .map(|(vni, _)| vni)
            .filter(|&vni| snapshot.flood(vni).is_none())
            .collect();
        for vni in vnis {
            match self.dataplane.lookup_remote_fdb(vni, ZERO_MAC, None).await {
                Ok(row) => {
                    if let Some(row) = &row {
                        snapshot.insert_flood_answer(vni, row);
                    }
                    if self.drain_flood_vni(snapshot, vni).await {
                        return true;
                    }
                }
                Err(DataplaneError::LinkNotFound { .. } | DataplaneError::InvalidArgument(_)) => {}
                Err(error) => {
                    tracing::warn!(%error, ?vni, "shutdown flood lookup failed; leaving the rest");
                    return error.stops_fdb_pass();
                }
            }
        }
        false
    }

    /// Remove `stale_rows` from the drift check and, once their deadline has
    /// passed and this pass converged, the adopted rows that no route claimed.
    /// The first unanswered call ends the pass for all of them, and its VNI
    /// goes last in the next one, so that a silent device can't block the rest.
    #[expect(
        clippy::too_many_arguments,
        reason = "leftover cleanup keeps the pass snapshot, intent, and probe evidence explicit"
    )]
    async fn remove_leftover_fdb(
        &mut self,
        stale_rows: Vec<(FdbVlanKey, u32)>,
        snapshot: &KernelSnapshot,
        desired: &RemoteMacTable,
        instances: &EvpnInstanceTable,
        probes: &InstanceProbes,
        pass_had_failures: bool,
        unconfirmed: &BTreeSet<FdbVlanKey>,
    ) {
        let state = &mut self.state;
        let owned = &state.owned;
        state
            .adopted_flood
            .retain(|&(vni, dst)| !owned.owns_flood(vni, dst));
        state
            .adopted_fdb
            .retain(|&(vni, vlan, mac), _| owned.get(vni, mac).is_none_or(|o| o.vlan != vlan));
        // Any FDB-family write whose reply was lost leaves the pass's
        // view behind the kernel; no adopted-row delete may aim from it.
        let unsettled = self.state.pending_fdb_attempt.is_some();
        if unsettled {
            tracing::debug!("adopted FDB reaps withheld until the unconfirmed FDB write settles");
        }
        let reap_after = self.state.fdb_adoption_reap_after;
        let reap =
            !unsettled && !pass_had_failures && reap_after.is_some_and(|at| Instant::now() >= at);
        let mut vnis: BTreeSet<_> = stale_rows.iter().map(|(key, _)| key.0).collect();
        if reap {
            vnis.extend(self.state.adopted_flood.iter().map(|key| key.0));
            vnis.extend(self.state.adopted_fdb.keys().map(|key| key.0));
        }
        let mut vnis: Vec<_> = vnis.into_iter().collect();
        vnis.sort_by_key(|vni| self.state.leftover_stopped.get(vni));
        for vni in vnis {
            let stopped = self.remove_stale_rows(vni, &stale_rows).await
                || reap
                    && (self
                        .reap_adopted_flood(vni, snapshot, desired, instances, probes, unconfirmed)
                        .await
                        || self
                            .reap_adopted_fdb(vni, snapshot, desired, instances, unconfirmed)
                            .await);
            if stopped {
                self.state.leftover_stopped.insert(vni, Instant::now());
                return;
            }
        }
    }

    /// Remove the stale tagged rows of one VNI. `true` ends the pass: a call
    /// got no answer.
    async fn remove_stale_rows(
        &mut self,
        stale_vni: EvpnInstanceId,
        stale_rows: &[(FdbVlanKey, u32)],
    ) -> bool {
        // The rows come from the snapshot, which sorts them by VNI.
        let start = stale_rows.partition_point(|(key, _)| key.0 < stale_vni);
        let rows = stale_rows[start..].iter();
        for &((vni, vlan, mac), nh_id) in rows.take_while(|(key, _)| key.0 == stale_vni) {
            self.state.progress.checkpoint();
            match self
                .dataplane
                .remove_fdb_nhg_row(vni, mac, vlan, Some(nh_id))
                .await
            {
                Ok(crate::FdbApplyOutcome::Applied) => tracing::info!(
                    ?vni,
                    %mac,
                    "drift: removed stale tagged FDB row left over from prior daemon"
                ),
                Ok(crate::FdbApplyOutcome::Preserved) => {
                    self.state.surrender_pair((vni, vlan, mac));
                }
                // No ownership hangs on this row, so there is nothing to
                // settle: the next drift pass reads the kernel again.
                Err(e) if e.stops_fdb_pass() => {
                    tracing::warn!(
                        error = %e,
                        ?vni,
                        %mac,
                        "drift: stale FDB row remove unanswered; leaving the rest for the next check"
                    );
                    return true;
                }
                Err(e) => tracing::warn!(
                    error = %e,
                    ?vni,
                    %mac,
                    "drift: stale FDB row remove failed; deferring"
                ),
            }
        }
        false
    }

    /// Reap the adopted unicast rows of one VNI. `true` ends the pass: a call
    /// got no answer, or a newer intent is waiting.
    async fn reap_adopted_fdb(
        &mut self,
        reap_vni: EvpnInstanceId,
        snapshot: &KernelSnapshot,
        desired: &RemoteMacTable,
        instances: &EvpnInstanceTable,
        unconfirmed: &BTreeSet<FdbVlanKey>,
    ) -> bool {
        // Snapshot the keys into a Vec so the loop body can mutate
        // `adopted_fdb`; cheaper than cloning the tree structure.
        let candidates: Vec<_> = self
            .state
            .adopted_fdb
            .range((reap_vni, None, MacAddress::new([0; 6]))..)
            .take_while(|(key, _)| key.0 == reap_vni)
            .map(|(&key, &dst)| (key, dst))
            .collect();
        for (key @ (vni, vlan, mac), dst) in candidates {
            self.state.progress.checkpoint();
            if instances.get(vni).is_none() {
                // The VNI dropped out of the intent's instance table
                // since adoption — its rows are no longer ours to
                // manage (same rationale as the L3 reap's empty-
                // config guard). Keep tracking the key untouched so a
                // later intent that re-adds the instance decides
                // claim vs reap.
                continue;
            }
            let instance_vlan = instances
                .get(vni)
                .and_then(|inst| inst.bridge_vlan.map(rustbgpd_evpn::BridgeVlan::as_u16));
            if desired.get(vni, mac).is_some() && instance_vlan == vlan {
                // Desired but not yet applied (instance NotReady, or
                // a retry pending). Never reap a desired MAC — the
                // eventual claim exempts it.
                continue;
            }
            if unconfirmed.contains(&key) {
                continue;
            }
            let snap_row = snapshot.find_fdb_in_vlan(vni, mac, vlan);
            if !snap_row.is_some_and(|row| row.matches_adopted(dst)) {
                self.state.adopted_fdb.remove(&key);
                continue;
            }
            let current = || matches!(self.intent_rx.has_changed(), Ok(false));
            match self
                .dataplane
                .reap_remote_fdb(vni, vlan, mac, dst, current)
                .await
            {
                Ok(crate::ReapOutcome::Deferred) => return true,
                Ok(crate::ReapOutcome::Replaced) => {
                    self.state.adopted_fdb.remove(&key);
                }
                Ok(crate::ReapOutcome::Removed) => {
                    self.state.adopted_fdb.remove(&key);
                    self.state.fdb_nhg_drift_since_report.single_dst_reaped += 1;
                    tracing::info!(
                        ?vni,
                        %mac,
                        "reaped adopted single-dst FDB row that no EVPN route re-claimed"
                    );
                }
                Err(e) if e.stops_fdb_pass() => {
                    tracing::warn!(error = %e, ?vni, %mac, "reap unanswered; stopping reaps this pass");
                    if matches!(&e, DataplaneError::Unconfirmed(_)) {
                        self.state.pending_fdb_attempt =
                            Some(PendingFdbAttempt::Op(DataplaneOp::RemoveRemoteFdb {
                                vni,
                                mac,
                                vlan,
                                dst,
                                nh_id: None,
                            }));
                    }
                    return true;
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        ?vni,
                        %mac,
                        "failed to reap adopted single-dst FDB row; will retry next pass"
                    );
                }
            }
        }
        false
    }

    /// [`Self::reap_adopted_fdb`] for adopted zero-MAC flood destinations. A
    /// desired destination is re-claimed by the diff's idempotent append
    /// instead.
    async fn reap_adopted_flood(
        &mut self,
        reap_vni: EvpnInstanceId,
        snapshot: &KernelSnapshot,
        desired: &RemoteMacTable,
        instances: &EvpnInstanceTable,
        probes: &InstanceProbes,
        unconfirmed: &BTreeSet<FdbVlanKey>,
    ) -> bool {
        let candidates: Vec<_> = self
            .state
            .adopted_flood
            .range((reap_vni, IpAddr::from([0; 4]))..)
            .take_while(|key| key.0 == reap_vni)
            .copied()
            .collect();
        for (vni, dst) in candidates {
            self.state.progress.checkpoint();
            if instances.get(vni).is_none()
                || unconfirmed.contains(&flood_key(vni))
                || desired
                    .flood_vteps(vni)
                    .is_some_and(|vteps| vteps.contains(&dst))
            {
                continue;
            }
            if snapshot.flood(vni).is_some_and(|entry| !entry.owned) {
                // Taken over since adoption: not ours to reap. Otherwise the
                // entry is ours or gone, as the read or a lookup showed, and
                // the delete names its destination.
                self.state.adopted_flood.remove(&(vni, dst));
                continue;
            }
            if !probes.target_resolved(vni) {
                continue;
            }
            let op = DataplaneOp::RemoveFloodFdb { vni, dst };
            match self.dataplane.apply(&op).await {
                Ok(()) => {
                    self.state.adopted_flood.remove(&(vni, dst));
                    self.state.fdb_nhg_drift_since_report.single_dst_reaped += 1;
                    tracing::info!(
                        ?vni,
                        %dst,
                        "reaped adopted flood FDB row that no IMET route re-claimed"
                    );
                }
                Err(e) if e.stops_fdb_pass() => {
                    tracing::warn!(error = %e, ?vni, %dst, "flood reap unanswered; stopping reaps this pass");
                    if matches!(&e, DataplaneError::Unconfirmed(_)) {
                        self.state.pending_fdb_attempt = Some(PendingFdbAttempt::Op(op));
                    }
                    return true;
                }
                Err(DataplaneError::LinkNotFound { .. }) => {
                    // The target vanished after the probe. Keep the adopted
                    // receipt so a later pass retries once the probe resolves
                    // the target again.
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        ?vni,
                        %dst,
                        "failed to reap adopted flood FDB row; will retry next pass"
                    );
                }
            }
        }
        false
    }

    /// ADR-0079 L3 reap: remove adopted crash-leftover L3 rows (VRF
    /// routes, L3 neighbors, L3VXLAN FDB) that no Type 5 re-claimed,
    /// once the deferral deadline has passed and the current L3 pass
    /// had no failed ops (the same convergence gate as
    /// [`Self::remove_leftover_fdb`] — reaping before BGP reconverges is
    /// the known traffic-gap failure mode).
    ///
    /// Claims are implicit (ADR-0079 rule 2): every L3 add applies
    /// with netlink replace semantics, so a desired prefix's
    /// re-install lands in [`crate::l3_diff::L3OwnedState`] via
    /// `record_l3_success`, and the apply loop retires the matching
    /// adopted receipt at that acknowledgement. An adopted receipt and
    /// its owned receipt therefore never coexist at one physical slot,
    /// so this pass needs no retained-against-owned sweep.
    /// Before the deadline, adopted-but-unclaimed rows are left
    /// exactly as-is: they keep forwarding, which is the point. A
    /// failed removal stays in its set and retries next pass.
    ///
    /// Reap order is routes → neighbors → FDB, most-dependent first:
    /// a route's forwarding depends on its `(neighbor, FDB)`
    /// resolution rows, so the route must leave the FIB before the
    /// rows that resolve its inner DMAC / tunnel endpoint go away —
    /// the inverse of the install pipeline's resolution-before-route
    /// ordering.
    #[expect(
        clippy::too_many_lines,
        reason = "three reap surfaces share one gate and ordering contract"
    )]
    async fn reap_adopted_l3(
        &mut self,
        desired: &rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable,
        refused: &BTreeSet<(IpVrfId, EvpnIpPrefixValue)>,
        ip_vrfs: &rustbgpd_evpn::ip_vrf::IpVrfTable,
        scope: &IpVrfTable,
        ready_l3vxlan_ifindex: &BTreeMap<IpVrfId, u32>,
        pass_had_failures: bool,
    ) {
        if pass_had_failures || self.state.l3_adoption_open() {
            return;
        }
        let defer_groups = self.state.l3_nhg_adoption_open();
        if self.state.adopted_l3_routes.is_empty()
            && self.state.adopted_l3_neighbors.is_empty()
            && self.state.adopted_l3_fdb.values().all(|r| {
                defer_groups && matches!(r.value, AdoptedL3VxlanFdbTarget::NexthopGroup { .. })
            })
        {
            return;
        }
        // Re-dump before removing anything: a row that vanished, lost
        // its markers, or was replaced by a foreign row since
        // adoption is no longer ours to reap — kernel reality wins,
        // and emitting a remove would risk deleting an operator's
        // replacement row (same rationale as the slice-2 snapshot
        // re-check). On dump failure, keep everything and retry next
        // pass — never reap off a stale view.
        let Some(mut fresh) = self
            .state
            .l3_census
            .observe(&mut self.dataplane, scope, ReceiptSource::Adopted)
            .await
        else {
            return;
        };
        let state = &self.state;
        let adopted = state
            .adopted_l3_routes
            .keys()
            .map(|&key| L3RowKey::Route(key))
            .chain(
                state
                    .adopted_l3_neighbors
                    .keys()
                    .map(|&key| L3RowKey::Neighbor(key)),
            )
            .chain(state.adopted_l3_fdb.keys().map(|&key| L3RowKey::Fdb(key)))
            .collect();
        self.confirm_skipped_l3(&mut fresh, ReceiptSource::Adopted, adopted)
            .await;
        // Desired-exempt: never reap a key the current intent still
        // wants — its claim arrives once the VRF is ready and the
        // apply succeeds. Resolution keys are derived exactly as
        // `compute_l3_diff` derives `desired_neighbors` /
        // `desired_fdb`: per desired prefix with a Ready VRF,
        // `(l3vxlan_ifindex, route next hop)` and `(l3vxlan_ifindex,
        // router_mac)`.
        let mut desired_route_keys: BTreeSet<(u32, EvpnIpPrefixValue)> = BTreeSet::new();
        let mut desired_neighbor_keys: BTreeSet<(u32, IpAddr)> = BTreeSet::new();
        let mut desired_fdb_keys: BTreeSet<(u32, MacAddress)> = BTreeSet::new();
        for ((vrf_id, prefix), entry) in desired.iter() {
            // The plan refused it, so no claim will arrive.
            if refused.contains(&(*vrf_id, *prefix)) {
                continue;
            }
            if let Some(vrf) = ip_vrfs.get_by_id(*vrf_id) {
                desired_route_keys.insert((vrf.table_id, *prefix));
            }
            if let Some(ifindex) = ready_l3vxlan_ifindex.get(vrf_id) {
                for next_hop in entry.route_next_hops() {
                    desired_neighbor_keys.insert((*ifindex, *next_hop));
                }
                desired_fdb_keys.insert((*ifindex, entry.router_mac));
            }
        }

        // A route that stays keeps forwarding through its original device.
        let mut failed_route_ifindexes = BTreeSet::new();
        let route_candidates: Vec<(u32, EvpnIpPrefixValue)> =
            self.state.adopted_l3_routes.keys().copied().collect();
        for (table_id, prefix) in route_candidates {
            self.state.progress.checkpoint();
            let receipt = &self.state.adopted_l3_routes[&(table_id, prefix)];
            match l3_adopted_route_withdrawal(receipt, table_id, prefix, &fresh, ip_vrfs) {
                L3Withdrawal::Exact => {}
                L3Withdrawal::Inconclusive => {
                    failed_route_ifindexes.insert(receipt.l3vxlan_ifindex);
                    continue;
                }
                L3Withdrawal::Absent | L3Withdrawal::Foreign => {
                    self.state.adopted_l3_routes.remove(&(table_id, prefix));
                    continue;
                }
            }
            if desired_route_keys.contains(&(table_id, prefix)) {
                // Desired but not yet applied (VRF NotReady, or a
                // retry pending). Never reap a desired prefix — the
                // eventual claim exempts it.
                continue;
            }
            let vrf_id = receipt.vrf_id;
            let l3vxlan_ifindex = receipt.l3vxlan_ifindex;
            let op = if receipt.next_hops.len() >= 2 {
                DataplaneOp::RemoveRemoteIpRouteEcmp {
                    vrf_id,
                    prefix,
                    table_id,
                    l3vxlan_ifindex,
                    next_hops: receipt.next_hops.clone(),
                }
            } else {
                DataplaneOp::RemoveRemoteIpRoute {
                    vrf_id,
                    prefix,
                    table_id,
                    l3vxlan_ifindex,
                    next_hop: receipt.next_hop,
                }
            };
            match self.dataplane.apply(&op).await {
                Ok(()) => {
                    self.state.adopted_l3_routes.remove(&(table_id, prefix));
                    self.state.l3_adoption_since_report.routes_reaped += 1;
                    tracing::info!(
                        vrf_id = vrf_id.as_u32(),
                        %prefix,
                        "reaped adopted VRF route that no Type 5 re-claimed"
                    );
                }
                Err(e) if self.state.hold_l3_op(&op, &L3FdbLookupCache::default(), &e) => {
                    return;
                }
                Err(e) => {
                    failed_route_ifindexes.insert(l3vxlan_ifindex);
                    tracing::warn!(
                        error = %e,
                        vrf_id = vrf_id.as_u32(),
                        %prefix,
                        "failed to reap adopted VRF route; will retry next pass"
                    );
                }
            }
        }

        // Exact rows carry the owner verified by this census. It may be a
        // configured successor rather than the VRF recorded at adoption.
        let awaiting_claim = |owner, ifindex| {
            ip_vrfs.get_by_id(owner).is_some()
                && ready_l3vxlan_ifindex.get(&owner) != Some(&ifindex)
        };
        let neighbor_candidates: Vec<(u32, IpAddr)> =
            self.state.adopted_l3_neighbors.keys().copied().collect();
        for (ifindex, next_hop) in neighbor_candidates {
            self.state.progress.checkpoint();
            if failed_route_ifindexes.contains(&ifindex) {
                continue;
            }
            let receipt = self.state.adopted_l3_neighbors[&(ifindex, next_hop)];
            match l3_neighbor_receipt_withdrawal(
                &receipt,
                ifindex,
                next_hop,
                &fresh,
                &self.state.l3_census.departed,
                ip_vrfs,
            ) {
                L3Withdrawal::Exact => {}
                L3Withdrawal::Inconclusive => continue,
                L3Withdrawal::Absent | L3Withdrawal::Foreign => {
                    self.state.adopted_l3_neighbors.remove(&(ifindex, next_hop));
                    continue;
                }
            }
            let vrf_id = receipt.vrf_id;
            if awaiting_claim(fresh.neighbors[&(ifindex, next_hop)].vrf_id, ifindex)
                || desired_neighbor_keys.contains(&(ifindex, next_hop))
            {
                continue;
            }
            let op = DataplaneOp::RemoveL3Neighbor {
                vrf_id,
                l3vxlan_ifindex: ifindex,
                next_hop,
            };
            match self.dataplane.apply(&op).await {
                Ok(()) => {
                    self.state.adopted_l3_neighbors.remove(&(ifindex, next_hop));
                    self.state.l3_adoption_since_report.neighbors_reaped += 1;
                    tracing::info!(
                        vrf_id = vrf_id.as_u32(),
                        l3vxlan_ifindex = ifindex,
                        %next_hop,
                        "reaped adopted L3 neighbor that no Type 5 re-claimed"
                    );
                }
                Err(e) if self.state.hold_l3_op(&op, &L3FdbLookupCache::default(), &e) => {
                    return;
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        l3vxlan_ifindex = ifindex,
                        %next_hop,
                        "failed to reap adopted L3 neighbor; will retry next pass"
                    );
                }
            }
        }

        let fdb_candidates: Vec<(u32, MacAddress)> =
            self.state.adopted_l3_fdb.keys().copied().collect();
        let mut released_nhg = false;
        let mut cache = L3FdbLookupCache::default();
        for (ifindex, router_mac) in fdb_candidates {
            self.state.progress.checkpoint();
            if failed_route_ifindexes.contains(&ifindex) {
                continue;
            }
            let receipt = self.state.adopted_l3_fdb[&(ifindex, router_mac)];
            let (vrf_id, target) = (receipt.vrf_id, receipt.value);
            if defer_groups && matches!(target, AdoptedL3VxlanFdbTarget::NexthopGroup { .. }) {
                continue;
            }
            match l3_fdb_receipt_withdrawal(
                &receipt,
                ifindex,
                router_mac,
                &fresh,
                &self.state.l3_census.departed,
                ip_vrfs,
            ) {
                L3Withdrawal::Exact => {}
                L3Withdrawal::Inconclusive => continue,
                L3Withdrawal::Absent | L3Withdrawal::Foreign => {
                    // Drop the old group's receipt, never the replacement row.
                    if let AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id } = target {
                        self.release_adopted_l3_fdb_nhg(
                            crate::group_state::L3NhgKey::new(vrf_id, ifindex, router_mac),
                            nh_id,
                        );
                        released_nhg = true;
                    }
                    self.state.adopted_l3_fdb.remove(&(ifindex, router_mac));
                    continue;
                }
            }
            if awaiting_claim(fresh.l3vxlan_fdb[&(ifindex, router_mac)].vrf_id, ifindex)
                || desired_fdb_keys.contains(&(ifindex, router_mac))
            {
                continue;
            }
            let res = match target {
                AdoptedL3VxlanFdbTarget::SingleDst { .. } => {
                    remove_matching_l3_fdb(
                        &mut self.dataplane,
                        &mut cache,
                        vrf_id,
                        ifindex,
                        router_mac,
                        target,
                    )
                    .await
                }
                AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id } => {
                    self.reap_adopted_l3_fdb_nhg(
                        crate::group_state::L3NhgKey::new(vrf_id, ifindex, router_mac),
                        &mut cache,
                        nh_id,
                    )
                    .await
                }
            };
            match res {
                Ok(outcome) => {
                    self.state.adopted_l3_fdb.remove(&(ifindex, router_mac));
                    released_nhg |= matches!(target, AdoptedL3VxlanFdbTarget::NexthopGroup { .. });
                    if outcome == crate::FdbApplyOutcome::Preserved {
                        continue;
                    }
                    self.state.l3_adoption_since_report.l3vxlan_fdb_reaped += 1;
                    tracing::info!(
                        vrf_id = vrf_id.as_u32(),
                        l3vxlan_ifindex = ifindex,
                        %router_mac,
                        "reaped adopted L3VXLAN FDB row that no Type 5 re-claimed"
                    );
                }
                Err(DataplaneError::Unconfirmed(_)) => {
                    self.state
                        .hold_l3_fdb(vrf_id, (ifindex, router_mac), None, &cache);
                    return;
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        l3vxlan_ifindex = ifindex,
                        %router_mac,
                        "failed to reap adopted L3VXLAN FDB row; will retry next pass"
                    );
                }
            }
        }
        if released_nhg && !self.state.adopted_l3_unreferenced.is_empty() {
            let _ = self.cleanup_unreferenced_l3_adoptions().await;
        }
    }

    /// The key of the unconfirmed write, if `snapshot` shows no row for it or
    /// only the bridge half: the dump may have left out the rest.
    fn skipped_pending_fdb_key(&self, snapshot: &KernelSnapshot) -> Option<FdbVlanKey> {
        let key @ (vni, vlan, mac) = match &self.state.pending_fdb_attempt {
            Some(PendingFdbAttempt::SelfLeg { vni, mac, vlan, .. }) => (*vni, *vlan, *mac),
            Some(PendingFdbAttempt::Op(op)) => remote_fdb_key(op)?,
            None => return None,
        };
        snapshot
            .find_fdb_in_vlan(vni, mac, vlan)
            .is_none_or(unproven_master_only)
            .then_some(key)
    }

    /// Read the key of the unconfirmed write if the dump may have left it out,
    /// before the snapshot settles the write. An error means the answer is
    /// still unknown and the write must stay pending.
    async fn confirm_pending_fdb_attempt(
        &mut self,
        snapshot: &mut KernelSnapshot,
    ) -> Result<(), DataplaneError> {
        let Some((vni, vlan, mac)) = self.skipped_pending_fdb_key(snapshot) else {
            return Ok(());
        };
        self.state.progress.checkpoint();
        match self.dataplane.lookup_remote_fdb(vni, mac, vlan).await {
            Ok(Some(row)) => {
                let native = vlan.is_none() && row.flags.master && row.is_extern_learned();
                snapshot.insert_fdb(vni, row);
                if native {
                    snapshot.remove_vlan_copies(vni, mac);
                }
            }
            // A missing mapping can outlast the instance. Do not hold up
            // every VNI waiting for it, or claim a write we cannot verify.
            Err(DataplaneError::LinkNotFound { .. }) => {
                if vlan.is_some()
                    && !self.state.vxlan_device_is_gone(vni)
                    && self.state.bound_instances.get(vni).is_some_and(|it| {
                        it.bridge_vlan.map(rustbgpd_evpn::BridgeVlan::as_u16) == vlan
                    })
                {
                    tracing::warn!(
                        ?vni, %mac, ?vlan,
                        "unconfirmed FDB write lost its VXLAN mapping; the entry may still forward"
                    );
                }
                snapshot.remove_fdb_in_vlan(vni, mac, vlan);
            }
            Ok(None) => {
                snapshot.remove_fdb_in_vlan(vni, mac, vlan);
            }
            // An ambiguous device, or a kernel without single-row reads:
            // a retry gets the same answer, so the dump has to decide.
            Err(DataplaneError::InvalidArgument(_)) => {}
            Err(error) if error.is_unsupported_read() => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Settle the attempt against the first complete snapshot since it
    /// failed, by its own key/value and never by current intent.
    #[expect(
        clippy::too_many_lines,
        reason = "one settlement keeps each write shape's ownership effect together"
    )]
    fn settle_pending_fdb_attempt(&mut self, snapshot: &KernelSnapshot, desired: &RemoteMacTable) {
        let Some(attempt) = self.state.pending_fdb_attempt.take() else {
            return;
        };
        let op = match attempt {
            PendingFdbAttempt::SelfLeg {
                vni,
                mac,
                vlan,
                expected,
                want,
                receipt,
            } => {
                self.settle_pending_self_attempt(
                    snapshot, desired, vni, mac, vlan, expected, want, receipt,
                );
                return;
            }
            PendingFdbAttempt::Op(op) => op,
        };
        // The snapshot, not the failure backoff, decides this pass. The entry
        // stays, so that a write that never gets an answer runs last.
        let now_ms = self.state.now_ms();
        match &op {
            DataplaneOp::AddFloodFdb { vni, dst } | DataplaneOp::RemoveFloodFdb { vni, dst } => {
                self.state.flood_retry.make_due((*vni, *dst), now_ms);
            }
            _ => self
                .state
                .retry
                .make_due((fdb_op_vni(&op), fdb_op_mac(&op)), now_ms),
        }
        match fdb_attempt_outcome(&op, snapshot, &self.state) {
            FdbSettlement::Applied => {
                self.record_success(&op, desired);
                if let Some(key @ (vni, vlan, mac)) = remote_fdb_key(&op)
                    && snapshot
                        .find_fdb_in_vlan(vni, mac, vlan)
                        .is_some_and(KernelFdbEntry::is_repaired_self)
                {
                    self.state.repaired_self.insert(key);
                }
            }
            FdbSettlement::Retry => {
                self.release_attempted_group_ref(&op);
                // A partially installed scalar row still needs a reap on withdrawal.
                if let DataplaneOp::AddRemoteFdb { vni, mac, vlan, .. }
                | DataplaneOp::UpdateRemoteFdb { vni, mac, vlan, .. } = &op
                    && let Some(dst) = snapshot
                        .find_fdb_in_vlan(*vni, *mac, *vlan)
                        .filter(|row| row_is_self_only(row))
                        .and_then(|row| row.dst)
                {
                    self.state
                        .adopted_fdb
                        .insert((*vni, *vlan, *mac), Some(dst));
                }
                tracing::debug!(
                    ?op,
                    "unconfirmed FDB write did not land; retrying from desired state"
                );
            }
            FdbSettlement::Replaced => {
                // Another writer's row holds the key: release a stale
                // claim so nothing deletes it.
                self.release_attempted_group_ref(&op);
                let released = match &op {
                    DataplaneOp::AddFloodFdb { vni, dst }
                    | DataplaneOp::RemoveFloodFdb { vni, dst } => {
                        self.state.owned.record_flood_withdrawn(*vni, *dst)
                    }
                    DataplaneOp::AddPeerSyncFdb { vni, mac, vlan, .. }
                    | DataplaneOp::RemovePeerSyncFdb { vni, mac, vlan, .. } => {
                        self.state.owned.release_peer_sync(&(*vni, *vlan, *mac))
                    }
                    DataplaneOp::RemoveFdbNhg {
                        vni,
                        mac,
                        vlan,
                        group_key,
                    } => {
                        release_fdb_nhg_group_refs(&mut self.state, *vni, *mac, *group_key);
                        self.state.repaired_self.remove(&(*vni, *vlan, *mac));
                        self.state.owned.record_withdrawn(*vni, *mac).is_some()
                    }
                    DataplaneOp::AddRemoteFdb { vni, mac, .. }
                    | DataplaneOp::UpdateRemoteFdb { vni, mac, .. }
                    | DataplaneOp::InstallFdbNhg { vni, mac, .. } => {
                        let on_group = self.state.owned.get(*vni, *mac).is_some_and(|entry| {
                            matches!(entry.kind, OwnedEntryKind::FdbNhg { .. })
                        });
                        // A MAC that was on this group before keeps its
                        // receipt and its repair marker: this pass then sees
                        // from the marker that a full pair on the row is not
                        // ours.
                        !on_group && self.state.owned.record_withdrawn(*vni, *mac).is_some()
                    }
                    DataplaneOp::RemoveRemoteFdb { vni, mac, vlan, .. } => {
                        let single_dst = self.state.owned.get(*vni, *mac).is_some_and(|entry| {
                            matches!(entry.kind, OwnedEntryKind::SingleDst { .. })
                        });
                        let released =
                            single_dst && self.state.owned.record_withdrawn(*vni, *mac).is_some();
                        // An adopted key is not in `owned`; drop it so
                        // no later reap deletes the replacement.
                        let adopted = self
                            .state
                            .adopted_fdb
                            .remove(&(*vni, *vlan, *mac))
                            .is_some();
                        self.state.repaired_self.remove(&(*vni, *vlan, *mac));
                        released || adopted
                    }
                    _ => false,
                };
                // A failed group create can leave just the original master.
                // Nothing took our SELF leg in that case.
                if let Some(key @ (vni, vlan, mac)) = remote_fdb_key(&op)
                    && !self.state.owned.contains(vni, mac)
                    && snapshot
                        .find_fdb_in_vlan(vni, mac, vlan)
                        .is_some_and(|row| !unproven_master_only(row))
                {
                    self.state.surrender_pair(key);
                }
                tracing::warn!(
                    ?op,
                    released,
                    "unconfirmed FDB write settled on another writer's row; ownership released \
                     (row preserved)"
                );
            }
        }
        debug_assert!(
            self.state.repaired_self.iter().all(|&(vni, vlan, mac)| {
                let receipt = self.state.owned.get(vni, mac);
                receipt.is_some_and(|entry| entry.vlan == vlan)
            }),
            "repair marker without a receipt after {op:?}"
        );
    }

    /// Drop the group reference an unconfirmed `InstallFdbNhg` held while
    /// its row might have been live, unless the MAC already owned a row on
    /// that group before the attempt.
    fn release_attempted_group_ref(&mut self, op: &DataplaneOp) {
        let DataplaneOp::InstallFdbNhg {
            vni,
            mac,
            vlan,
            group_key,
            ..
        } = op
        else {
            return;
        };
        let still_owned = self.state.owned.get(*vni, *mac).is_some_and(|entry| {
            matches!(entry.kind, OwnedEntryKind::FdbNhg { group_key: owned } if owned == *group_key)
        });
        if !still_owned {
            self.state.repaired_self.remove(&(*vni, *vlan, *mac));
            release_fdb_nhg_group_refs(&mut self.state, *vni, *mac, *group_key);
        }
    }

    /// Settle one guarded SELF-only write from the fresh snapshot. Only
    /// the SELF leg is judged: an unknown ACK may have landed, may not
    /// have, or may have been replaced, and none of those outcomes lets
    /// this path credit or delete the unproven bridge-master leg.
    #[expect(
        clippy::too_many_arguments,
        reason = "the held attempt's exact key and destinations stay explicit"
    )]
    fn settle_pending_self_attempt(
        &mut self,
        snapshot: &KernelSnapshot,
        desired: &RemoteMacTable,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        expected: Option<IpAddr>,
        want: Option<IpAddr>,
        receipt: SelfReceiptAction,
    ) {
        use FdbSettlement::{Applied, Replaced, Retry};
        // The snapshot, not the failure backoff, decides this pass. The entry
        // stays, so that a write that never gets an answer runs last.
        let now_ms = self.state.now_ms();
        self.state.retry.make_due((vni, mac), now_ms);
        let row = snapshot.find_fdb_in_vlan(vni, mac, vlan);
        // Only the exact repair-shaped SELF leg proves this path's
        // write; a full-pair, stamped, permanent, or foreign row at the
        // same destination is another writer's leg, not ours.
        let repair_leg_at =
            |dst: IpAddr| row.is_some_and(|row| row.is_repaired_self() && row.dst == Some(dst));
        let settlement = match want {
            Some(dst) if repair_leg_at(dst) => Applied,
            Some(_)
                if row.is_none()
                    || expected.is_some_and(repair_leg_at)
                    || (expected.is_none() && row.is_some_and(unproven_master_only)) =>
            {
                Retry
            }
            None if row
                .is_none_or(|r| r.dst.is_none() && r.nh_id.is_none() && !r.flags.self_flag) =>
            {
                Applied
            }
            None if expected.is_some_and(repair_leg_at) => Retry,
            _ => Replaced,
        };
        match settlement {
            Applied => self.record_self_receipt((vni, vlan, mac), receipt, want, desired),
            Retry => {
                tracing::debug!(
                    ?vni,
                    %mac,
                    ?vlan,
                    ?expected,
                    ?want,
                    "unconfirmed SELF-only write did not land; retrying from desired state"
                );
            }
            Replaced => {
                // Another writer holds the leg: release the receipt so
                // no later pass deletes the replacement, and leave the
                // bridge-master leg exactly as observed.
                self.state.surrender_pair((vni, vlan, mac));
                self.state.owned.record_withdrawn(vni, mac);
                self.state.repaired_self.remove(&(vni, vlan, mac));
                self.state.foreign_since_report.owned_relinquished += 1;
                tracing::warn!(
                    ?vni,
                    %mac,
                    ?vlan,
                    ?expected,
                    ?want,
                    "unconfirmed SELF-only write settled on another writer's leg; \
                     receipt relinquished (row preserved)"
                );
            }
        }
    }

    fn record_self_receipt(
        &mut self,
        key: (EvpnInstanceId, Option<u16>, MacAddress),
        receipt: SelfReceiptAction,
        target: Option<IpAddr>,
        desired: &RemoteMacTable,
    ) {
        let (vni, vlan, mac) = key;
        self.state.warned_self_conflict.remove(&key);
        match receipt {
            SelfReceiptAction::Own => {
                let dst = target.expect("an owned SELF receipt has a destination");
                let seq = desired.get(vni, mac).and_then(|e| e.mobility_sequence);
                self.state.owned.record_applied(
                    vni,
                    mac,
                    OwnedEntry::single_dst_in_vlan(dst, seq, vlan),
                );
                self.state.repaired_self.insert(key);
            }
            SelfReceiptAction::Keep => {
                self.state.repaired_self.insert(key);
            }
            SelfReceiptAction::Drop => {
                self.state.owned.record_withdrawn(vni, mac);
                self.state.repaired_self.remove(&key);
            }
        }
    }

    fn record_full_fdb(&mut self, vni: EvpnInstanceId, mac: MacAddress, entry: OwnedEntry) {
        self.state.repaired_self.remove(&(vni, entry.vlan, mac));
        // A VLAN move whose old row could not be deleted.
        if let Some(old) = self.state.owned.get(vni, mac) {
            self.state.repaired_self.remove(&(vni, old.vlan, mac));
        }
        self.state.owned.record_applied(vni, mac, entry);
        self.state.retry.record_success((vni, mac));
    }

    /// On successful apply, mirror state into `owned` so the next
    /// diff pass treats the entry as ours and the next failure
    /// schedule resets.
    fn record_success(&mut self, op: &DataplaneOp, desired: &RemoteMacTable) {
        match op {
            DataplaneOp::AddPeerSyncFdb {
                vni,
                mac,
                vlan,
                ifindex,
            } => {
                let key = (*vni, *vlan, *mac);
                self.state.owned.peer_sync.insert(key, *ifindex);
                self.state.adopted_peer_sync.remove(&key);
                self.state.retry.record_success((*vni, *mac));
            }
            DataplaneOp::RemovePeerSyncFdb { vni, mac, vlan, .. } => {
                self.state.owned.release_peer_sync(&(*vni, *vlan, *mac));
                self.state.retry.record_success((*vni, *mac));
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
                let seq = desired.get(*vni, *mac).and_then(|e| e.mobility_sequence);
                self.record_full_fdb(*vni, *mac, OwnedEntry::single_dst_in_vlan(*dst, seq, *vlan));
            }
            DataplaneOp::RemoveRemoteFdb { vni, mac, vlan, .. }
            | DataplaneOp::RemoveFdbNhg { vni, mac, vlan, .. } => {
                self.state.adopted_fdb.remove(&(*vni, *vlan, *mac));
                self.state.owned.record_withdrawn(*vni, *mac);
                self.state.repaired_self.remove(&(*vni, *vlan, *mac));
                self.state.retry.record_success((*vni, *mac));
            }
            DataplaneOp::AddFloodFdb { vni, dst } => {
                self.state.owned.record_flood_applied(*vni, *dst);
                self.state.adopted_flood.remove(&(*vni, *dst));
                self.state.flood_retry.record_success((*vni, *dst));
            }
            DataplaneOp::RemoveFloodFdb { vni, dst } => {
                self.state.owned.record_flood_withdrawn(*vni, *dst);
                self.state.flood_retry.record_success((*vni, *dst));
            }
            DataplaneOp::SetBumPortFlags { ifindex, .. } => {
                // BUM-port-flag ops do not interact with the FDB
                // OwnedSet — they program a different kernel surface
                // (bridge port `IFLA_PROTINFO` rather than FDB).
                // Clear the BUM-side retry schedule for the ifindex.
                self.state.bum_retry.record_success(*ifindex);
                self.state.bum_refusals.remove(ifindex);
            }
            DataplaneOp::SetAcPortState { ifindex, .. } => {
                // Same bridge-port surface as BUM flags; no FDB
                // OwnedSet interaction. Clear the AC-gate retry
                // schedule for the ifindex.
                self.state.ac_gate_retry.record_success(*ifindex);
            }
            DataplaneOp::InstallFdbNhg {
                vni,
                mac,
                vlan,
                group_key,
                ..
            } => {
                self.record_full_fdb(*vni, *mac, OwnedEntry::fdb_nhg_in_vlan(*group_key, *vlan));
            }
            // Gate 9 slice 6c L3 ops have their own owned-set and retry
            // tracking inside the L3 diff loop, handled by
            // `record_success_l3`. ADR-0059 slice 3 `UpdateFdbNhgMembers`
            // is a group-level update with no per-`(VNI, MAC)` owned-set
            // delta — the slice 3b coordinator updates `group_state`
            // separately. Both arms share the no-op body.
            DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => {
                // Group-level op — no per-MAC owned-set delta; the
                // slice 3b coordinator updates `group_state`
                // separately. Clear the NHG-keyed retry schedule on
                // success so subsequent failures get a fresh backoff.
                self.state.nhg_retry.record_success(*group_key);
            }
            DataplaneOp::CreateManagedBridge { .. }
            | DataplaneOp::RemoveManagedBridge { .. }
            | DataplaneOp::CreateManagedVxlan { .. }
            | DataplaneOp::RemoveManagedVxlan { .. }
            | DataplaneOp::CreateManagedSvdVxlan { .. }
            | DataplaneOp::RemoveManagedSvdVxlan { .. }
            | DataplaneOp::CreateManagedVrf { .. }
            | DataplaneOp::RemoveManagedVrf { .. }
            | DataplaneOp::CreateManagedL3Vxlan { .. }
            | DataplaneOp::RemoveManagedL3Vxlan { .. }
            | DataplaneOp::CreateManagedVlanUpper { .. }
            | DataplaneOp::RemoveManagedVlanUpper { .. } => {
                let key = managed_op_key(op).expect("managed op has a key");
                self.state.managed_retry.record_success(key);
            }
            // Gate 9 slice 6c L3 ops have their own owned-set and retry
            // tracking inside the L3 diff loop, handled by
            // `record_success_l3`.
            DataplaneOp::AddRemoteIpRoute { .. }
            | DataplaneOp::RemoveRemoteIpRoute { .. }
            | DataplaneOp::AddRemoteIpRouteEcmp { .. }
            | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
            | DataplaneOp::AddL3Neighbor { .. }
            | DataplaneOp::RemoveL3Neighbor { .. }
            | DataplaneOp::AddL3VxlanFdb { .. }
            | DataplaneOp::RemoveL3VxlanFdb { .. }
            | DataplaneOp::InstallL3FdbNhg { .. }
            | DataplaneOp::RemoveL3FdbNhg { .. } => {}
        }
    }

    /// A BUM or AC-gate failure is keyed by bridge-port ifindex. Once a
    /// complete link dump no longer contains that port, the failure cannot
    /// describe a later port that reuses the ifindex; drop it so the new
    /// port receives its own writes. A still-present port keeps its
    /// suppression, so a genuinely permanent rejection is not repeated.
    fn prune_missing_bridge_port_permanent_failures(
        &mut self,
        snapshot: &KernelSnapshot,
        port_names: &BTreeMap<u32, &str>,
    ) {
        if self.state.bum_permanent_failures.is_empty()
            && self.state.ac_gate_permanent_failures.is_empty()
        {
            return;
        }
        if snapshot.link_dump_incomplete {
            return;
        }
        let before =
            self.state.bum_permanent_failures.len() + self.state.ac_gate_permanent_failures.len();
        self.state
            .bum_permanent_failures
            .retain(|ifindex, _| port_names.contains_key(ifindex));
        self.state
            .ac_gate_permanent_failures
            .retain(|ifindex, _| port_names.contains_key(ifindex));
        let removed = before.saturating_sub(
            self.state.bum_permanent_failures.len() + self.state.ac_gate_permanent_failures.len(),
        );
        if removed > 0 {
            tracing::debug!(
                removed,
                "pruned BUM/AC permanent-failure suppressions for vanished bridge ports"
            );
        }
    }

    /// A refusal is about the state that the port had to take. Once the port
    /// must take another one, forget it, whether or not that needs a write:
    /// the refused state never took effect, so there may be nothing to undo.
    /// A port without a plan goes back to flooding and forwarding, but an
    /// incomplete link list or an old VLAN row can hide its plan.
    fn forget_refusals_of_other_port_states(
        &mut self,
        bum_plan: &[crate::bum_filter::BumPortFlagPlan],
        ac_managed: &BTreeMap<u32, crate::ac_gate::AcGateManagedPort>,
        snapshot: &KernelSnapshot,
    ) {
        use crate::bum_filter::BumPortFlags;
        let flags: BTreeMap<u32, BumPortFlags> = bum_plan
            .iter()
            .map(|plan| (plan.ifindex, plan.flags))
            .collect();
        let incomplete = snapshot.link_dump_incomplete;
        let flags = |ifindex: &u32| {
            let unknown = incomplete || snapshot.hold_bum_port(*ifindex);
            let unplanned = (!unknown).then(BumPortFlags::allow_all);
            flags.get(ifindex).copied().or(unplanned)
        };
        self.state.bum_refusals.retain(|ifindex, _| {
            flags(ifindex).is_none_or(|flags| flags == BumPortFlags::suppress_all())
        });
        self.state.bum_permanent_failures.retain(|&ifindex, op| {
            flags(&ifindex)
                .is_none_or(|flags| *op == DataplaneOp::SetBumPortFlags { ifindex, flags })
        });
        self.state
            .ac_gate_permanent_failures
            .retain(|&ifindex, op| {
                let port = ac_managed.get(&ifindex).map(|port| port.blocked);
                port.or((!incomplete).then_some(false))
                    .is_none_or(|blocked| *op == DataplaneOp::SetAcPortState { ifindex, blocked })
            });
    }

    fn prune_stale_fdb_permanent_failures(&mut self, desired: &RemoteMacTable) {
        let owned = &self.state.owned;
        self.state
            .flood_permanent_failures
            .retain(|&(vni, dst), _| {
                owned.owns_flood(vni, dst)
                    || desired
                        .flood_vteps(vni)
                        .is_some_and(|vteps| vteps.contains(&dst))
            });
        if self.state.permanent_failures.is_empty() {
            return;
        }

        let mut live_keys: BTreeSet<(EvpnInstanceId, MacAddress)> =
            desired.iter().map(|(&(vni, mac), _)| (vni, mac)).collect();
        live_keys.extend(desired.peer_sync_fdb().keys().copied());
        live_keys.extend(
            self.state
                .owned
                .peer_sync
                .keys()
                .map(|&(vni, _, mac)| (vni, mac)),
        );
        live_keys.extend(self.state.owned.iter().map(|(&(vni, mac), _)| (vni, mac)));
        live_keys.extend(
            self.state
                .adopted_fdb
                .keys()
                .map(|&(vni, _, mac)| (vni, mac)),
        );

        let before = self.state.permanent_failures.len();
        self.state
            .permanent_failures
            .retain(|key, _| live_keys.contains(key));
        let removed = before.saturating_sub(self.state.permanent_failures.len());
        if removed > 0 {
            tracing::debug!(
                removed,
                "pruned stale FDB permanent-failure suppressions for withdrawn desired rows"
            );
        }
    }

    /// LAN-290 counterpart of [`Self::prune_stale_fdb_permanent_failures`]
    /// for the FDB-NHG group-op suppression map. A group key is live
    /// while any desired remote-MAC entry still derives it or while the
    /// group is still tracked in owned state; once the intent is
    /// withdrawn and the group torn down, the suppression record must
    /// go — it would otherwise block a later same-shape
    /// `UpdateFdbNhgMembers` forever and permanently wedge the
    /// adoption-cleanup gate (which blocks while this map is non-empty).
    fn prune_stale_nhg_permanent_failures(&mut self, desired: &RemoteMacTable) {
        if self.state.nhg_permanent_failures.is_empty() {
            return;
        }

        let mut live_keys: BTreeSet<crate::group_state::AliasGroupKey> = desired
            .iter()
            .filter_map(|(&(vni, _mac), entry)| {
                entry
                    .alias_group_key
                    .map(|(esi, tag)| crate::group_state::AliasGroupKey::new(vni, esi, tag))
            })
            .collect();
        live_keys.extend(self.state.groups.iter_groups().map(|(key, _)| *key));

        let before = self.state.nhg_permanent_failures.len();
        self.state
            .nhg_permanent_failures
            .retain(|key, _| live_keys.contains(key));
        let removed = before.saturating_sub(self.state.nhg_permanent_failures.len());
        if removed > 0 {
            tracing::debug!(
                removed,
                "pruned stale FDB-NHG permanent-failure suppressions for withdrawn groups"
            );
        }
    }

    /// The counterpart for managed devices. A failed operation is planned again
    /// in every pass that still wants it, so one that is missing from the plan
    /// is over: withdrawn intent, or a link created or deleted out of band. It
    /// is tried again if it comes back. An incomplete link list prunes nothing,
    /// because it can hide the link or its parent.
    fn prune_stale_managed_permanent_failures(&mut self, plan: &Plan, snapshot: &KernelSnapshot) {
        if snapshot.link_dump_incomplete {
            return;
        }
        let before = self.state.managed_permanent_failures.len();
        self.state.managed_permanent_failures.retain(|_, failure| {
            plan.ops.contains(&failure.op)
                && failure.blocker.as_ref().is_none_or(|blocker| {
                    managed_parent_blocker(&failure.op, snapshot) == Some(blocker)
                })
        });
        let removed = before.saturating_sub(self.state.managed_permanent_failures.len());
        if removed > 0 {
            tracing::debug!(
                removed,
                "pruned stale managed-netdev permanent-failure suppressions"
            );
        }
    }

    fn prune_stale_l3_permanent_failures(
        &mut self,
        desired: &rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable,
        ip_vrfs: &IpVrfTable,
        ready_l3vxlan_ifindex: &BTreeMap<IpVrfId, u32>,
    ) {
        if self.state.l3_permanent_failures.is_empty() {
            return;
        }

        let mut wanted = BTreeSet::new();
        let mut desired_vrfs = BTreeSet::new();

        for ((vrf_id, prefix), entry) in desired.iter() {
            if let Some(vrf) = ip_vrfs.get_by_id(*vrf_id) {
                wanted.insert(ReceiptKey::Route((vrf.table_id, *prefix)));
            }
            desired_vrfs.insert(*vrf_id);
            if let Some(ifindex) = ready_l3vxlan_ifindex.get(vrf_id) {
                for next_hop in entry.route_next_hops() {
                    wanted.insert(ReceiptKey::Neighbor((*ifindex, *next_hop)));
                }
                wanted.insert(ReceiptKey::Fdb((*ifindex, entry.router_mac)));
                if entry.targets.next_hops().len() >= 2 {
                    wanted.insert(ReceiptKey::Group(
                        crate::group_state::L3NhgKey::new(*vrf_id, *ifindex, entry.router_mac),
                        *prefix,
                    ));
                }
            }
        }

        // Only withdrawn keys need a receipt scan. Keep scratch space
        // proportional to outstanding failures, not installed routes.
        let mut stale: BTreeSet<_> = self
            .state
            .l3_permanent_failures
            .iter()
            .filter_map(|(&key, op)| {
                let slot = ReceiptKey::from(key);
                let waiting_for_device = match slot {
                    ReceiptKey::Route(_) => false,
                    ReceiptKey::Neighbor(_) | ReceiptKey::Fdb(_) => {
                        l3_op_vrf_id(op).is_some_and(|vrf| {
                            desired_vrfs.contains(&vrf) && !ready_l3vxlan_ifindex.contains_key(&vrf)
                        })
                    }
                    ReceiptKey::Group(group, prefix) => {
                        !ready_l3vxlan_ifindex.contains_key(&group.vrf_id)
                            && ip_vrfs.get_by_id(group.vrf_id).is_some_and(|vrf| {
                                wanted.contains(&ReceiptKey::Route((vrf.table_id, prefix)))
                            })
                    }
                };
                (!wanted.contains(&slot) && !waiting_for_device).then_some(slot)
            })
            .collect();
        if stale.is_empty() {
            return;
        }
        for (_, scope) in self.state.l3_receipt_scopes() {
            stale.remove(&scope.key);
            if stale.is_empty() {
                return;
            }
        }
        let before = self.state.l3_permanent_failures.len();
        self.state
            .l3_permanent_failures
            .retain(|key, _| !stale.contains(&ReceiptKey::from(*key)));
        let removed = before.saturating_sub(self.state.l3_permanent_failures.len());
        if removed > 0 {
            tracing::debug!(
                removed,
                "pruned stale L3 permanent-failure suppressions for withdrawn desired rows"
            );
        }
    }

    /// A failed probe may reuse a verdict only for the same VRF definition.
    /// On departure or migration, project the outstanding receipts before
    /// replacing the last definition that names their devices.
    fn invalidate_changed_ip_vrf_status(&mut self, current: &Arc<IpVrfTable>) {
        let mut refresh = !self.state.l3_census.current_only();
        if let Some(previous) = &self.state.last_ip_vrf_definitions {
            if Arc::ptr_eq(previous, current) {
                if refresh {
                    self.state.refresh_l3_census(current);
                }
                return;
            }
            for old in previous.iter() {
                if current.get(&old.name) == Some(old) {
                    continue;
                }
                refresh |= current
                    .get_by_id(old.id)
                    .is_none_or(|vrf| vrf.table_id != old.table_id);
                self.state.last_ip_vrf_status.remove(&old.id);
                self.state.last_ip_vrf_routes.remove(&old.id);
            }
        }
        if refresh {
            self.state.refresh_l3_census(current);
        }
        self.state.last_ip_vrf_definitions = Some(Arc::clone(current));
    }

    /// Diff `current` IP-VRF readiness against `last` and emit one
    /// log line per VRF whose status changed. `last` is updated in
    /// place to reflect the new state. Steady-state is silent — this
    /// is structured-log output for an operator, not a metric.
    fn log_ip_vrf_transitions(
        last: &mut BTreeMap<IpVrfId, IpVrfStatus>,
        current: &std::collections::HashMap<IpVrfId, IpVrfStatus>,
    ) {
        for (id, status) in current {
            let changed = match last.get(id) {
                Some(prev) => prev != status,
                None => true,
            };
            if !changed {
                continue;
            }
            match status {
                IpVrfStatus::Ready {
                    vrf_ifindex,
                    l3vxlan_ifindex,
                    table_id,
                    ..
                } => {
                    tracing::info!(
                        vrf_id = id.as_u32(),
                        vrf_ifindex,
                        l3vxlan_ifindex,
                        table_id,
                        "IP-VRF ready"
                    );
                }
                IpVrfStatus::NotReady { reasons } => {
                    tracing::warn!(vrf_id = id.as_u32(), ?reasons, "IP-VRF not ready");
                }
            }
            last.insert(*id, status.clone());
        }
        // Drop entries for IP-VRFs no longer in the intent. Operator
        // removed `[[evpn_ip_vrfs]]` for them; future re-add must log
        // the transition fresh, not as a delta against stale state.
        last.retain(|id, _| current.contains_key(id));
    }

    /// Update which VLAN-aware instances flood, or lose, BUM frames against
    /// their role. An `undecided` service keeps an earlier failure and does not
    /// hide a known one. An instance without a port that carries its VLAN has
    /// nothing to suppress.
    fn record_vlan_bum(
        &mut self,
        intent: &DataplaneIntent,
        snapshot: &KernelSnapshot,
        applied: &[AppliedOp],
        (flooding, undecided, refused): (
            &BTreeSet<SegmentService>,
            &BTreeSet<SegmentService>,
            &BTreeSet<u32>,
        ),
        rows: &mut [rustbgpd_evpn::BumEnforcementStatus],
    ) {
        use rustbgpd_evpn::BumEnforcementReadiness::NotReady;
        if !self.config.apply_bum_enforcement {
            return;
        }
        let known = &mut self.state.bum_known_flags;
        if !snapshot.link_dump_incomplete {
            known.clear();
        }
        for port in snapshot.bridge_ports.values() {
            let (old, new) = (known.entry(port.ifindex).or_default(), port.flood_flags);
            old.unicast_flood = new.unicast_flood.or(old.unicast_flood);
            old.multicast_flood = new.multicast_flood.or(old.multicast_flood);
            old.broadcast_flood = new.broadcast_flood.or(old.broadcast_flood);
        }
        let mut failures = std::mem::take(&mut self.state.vlan_bum_failures);
        let mut unknown: BTreeSet<_> = undecided.iter().map(|&(_, vni)| vni).collect();
        if snapshot.link_dump_incomplete {
            // The list can lack a port or VLAN unnoticed, so it ends no failure.
            unknown.extend(rows.iter().map(|row| row.vni));
        }
        failures.retain(|vni, _| unknown.contains(vni));
        for row in rows {
            if intent
                .instances
                .get(row.vni)
                .is_none_or(|i| i.bridge_vlan.is_none())
            {
                continue;
            }
            let desired = crate::BumPortFlags::for_action(row.action);
            let flooding = flooding.contains(&(row.esi, row.vni));
            if !flooding
                && row.ce_port_ifindexes.iter().any(|port| {
                    let enforced = row.action == rustbgpd_evpn::BumForwardingAction::Suppress
                        || refused.contains(port);
                    !self.bum_port_settled(*port, desired, enforced, applied)
                })
            {
                row.readiness = NotReady {
                    reason: "BUM flood flag change not confirmed".into(),
                };
            } else if !flooding {
                continue;
            }
            let NotReady { reason } = &row.readiness else {
                continue;
            };
            // A single-active backup already gates every frame. A desired
            // block alone is not evidence: require observation or an ACK.
            if let Some(gate) = intent.bum_enforcement.ac_gate(row.esi)
                && gate.state.is_blocked()
                && let Some(port) = snapshot.bridge_ports.get(&gate.interface)
                && snapshot
                    .bum_vlans
                    .get(&row.bridge)
                    .is_some_and(|v| v.ports.contains(&port.ifindex))
                && (port.state == Some(crate::ac_gate::BR_STATE_DISABLED)
                    || applied.iter().any(|op| {
                        op.kind
                            == DataplaneOpKind::SetAcPortState {
                                ifindex: port.ifindex,
                                blocked: true,
                            }
                    }))
            {
                continue;
            }
            failures.insert(row.vni, reason.clone());
        }
        for op in applied {
            if let DataplaneOpKind::SetBumPortFlags { ifindex } = op.kind {
                let written = self.state.last_bum_plan.get(&ifindex).copied();
                let written = written.unwrap_or(crate::BumPortFlags::allow_all());
                let written = crate::bum_filter::ObservedBumPortFlags::from_flags(written);
                self.state.bum_known_flags.insert(ifindex, written);
            }
        }
        // Only a complete list ends a reported failure, so read again soon.
        let kept = snapshot.link_dump_incomplete && !failures.is_empty();
        self.state.vlan_bum_failures = failures;
        let now_ms = self.state.now_ms();
        let retry = &mut self.state.inventory_retry;
        if undecided.is_empty() && !kept {
            retry.record_success(InventoryRead::BumPorts);
        } else {
            retry.record_failure(InventoryRead::BumPorts, now_ms);
        }
    }

    /// Whether `port` has the `desired` flood flags. Known flags are proof, also
    /// if the kernel refused to set them and somebody else did. Otherwise the
    /// daemon must have set them. The first write of a plan counts at once,
    /// because the known flags are older. A port seen flooding again does not
    /// count until a later pass sees it suppressed, not even if this pass wrote
    /// its flags: another program may keep turning flooding on. Other known
    /// flags are the operator's choice where they are not `enforced`, see
    /// [`Self::bum_ports_to_rewrite`].
    fn bum_port_settled(
        &self,
        port: u32,
        desired: crate::BumPortFlags,
        enforced: bool,
        applied: &[AppliedOp],
    ) -> bool {
        let state = &self.state;
        if state.bum_unconfirmed.contains(&port) {
            return false;
        }
        let known = state.bum_known_flags.get(&port);
        if known.is_some_and(|flags| flags.matches(desired)) {
            return true;
        }
        if state.last_bum_plan.get(&port) != Some(&desired) {
            return false;
        }
        let written = DataplaneOpKind::SetBumPortFlags { ifindex: port };
        !(enforced && known.is_some_and(|flags| flags.contradicts(desired)))
            || !state.bum_rewrite_counts.contains_key(&port)
                && applied.iter().any(|op| op.kind == written)
    }

    /// Send a report, dropping it if the daemon-side receiver has gone
    /// away (it shouldn't during normal operation, but it's not worth
    /// crashing the actor over).
    async fn emit_report(&mut self, mut payload: ReconcileReportPayload) {
        let mut current_apply_failures = BTreeMap::new();
        let mut by_vni: BTreeMap<EvpnInstanceId, InstanceFailureSummary<'_>> = BTreeMap::new();
        let mut unscoped = InstanceFailureSummary::default();
        for (key, failure) in &self.state.current_apply_failures {
            let vni = current_failure_scope(*key);
            *current_apply_failures
                .entry((
                    vni,
                    current_failure_kind(*key),
                    current_failure_class(failure.class),
                ))
                .or_insert(0) += 1;
            let entry = vni.map_or(&mut unscoped, |vni| by_vni.entry(vni).or_default());
            entry.count += 1;
            if failure.class == FailureClass::Permanent
                && entry
                    .latest_permanent
                    .is_none_or(|(sequence, _)| failure.sequence > sequence)
            {
                entry.latest_permanent = failure
                    .error
                    .as_deref()
                    .map(|error| (failure.sequence, error));
            }
        }
        // A refusal that a check cleared stays one until its write has run.
        let refused = self.state.l3_permanent_failures.values();
        let refused = refused.chain(self.state.l3_refusals_cleared.values());
        let repairs = self.state.refused_l3_fdb_repairs.values().copied();
        for vrf in refused.map(l3_op_vrf_id).chain(repairs.map(Some)) {
            let vni = vrf.and_then(|vrf| EvpnInstanceId::new(vrf.as_u32()).ok());
            *current_apply_failures
                .entry((vni, "l3", current_failure_class(FailureClass::Permanent)))
                .or_insert(0) += 1;
        }
        for row in &mut payload.instance_status {
            if row.state == InstanceState::Ready
                && let Some(reason) = self.state.vlan_bum_failures.get(&row.vni)
            {
                row.state = InstanceState::NotReady;
                row.message = Some(format!("BUM: {reason}"));
            }
            if let Some(summary) = by_vni.get(&row.vni) {
                row.current_apply_failure_count = summary.count;
                row.latest_permanent_apply_error =
                    summary.latest_permanent.map(|(_, error)| error.to_string());
            }
        }
        let unscoped_apply_failures = rustbgpd_evpn::CurrentApplyFailureSummary {
            count: unscoped.count,
            latest_permanent_error: unscoped
                .latest_permanent
                .map(|(_, error)| error.to_string()),
        };
        self.warn_managed_netdev_status_once(&payload.managed_netdevs);

        // Gate 9 slice 6c: snapshot installed-route counts per VRF
        // for the gRPC `IpVrfState.installed_routes_count` surface
        // and the Prometheus `evpn_ip_vrf_installed_routes` gauge.
        // Only routes whose `route_installed` flag is true and that the
        // last read did not miss contribute — kernel-resolution rows
        // (neighbor / FDB) are shared across prefixes and tracked
        // separately.
        //
        // **Pre-populate every configured VRF at 0** before the
        // incrementing pass: downstream consumers (notably the
        // Prometheus gauge publisher) drive `set(label, value)` from
        // this map, so a VRF whose count transitions from N → 0 must
        // appear here as `(vrf_id, 0)` for the gauge to converge to
        // zero. Without this pre-population, a VRF that drained
        // would never reappear in the map and the gauge would retain
        // a stale non-zero value until daemon restart.
        let mut ip_vrf_installed_routes: std::collections::HashMap<IpVrfId, u32> = payload
            .ip_vrf_status
            .iter()
            .map(|row| (row.vrf_id, 0))
            .collect();
        let owned = &self.state.l3_owned;
        for (&key, install) in &owned.installs {
            if install.route_installed && !owned.missing.contains(&L3RowKey::Route(key)) {
                *ip_vrf_installed_routes.entry(install.vrf_id).or_insert(0) += 1;
            }
        }
        let fdb_nhg_drift_counters = std::mem::take(&mut self.state.fdb_nhg_drift_since_report);
        let l3_adoption_counters = std::mem::take(&mut self.state.l3_adoption_since_report);
        let single_active_counters = std::mem::take(&mut self.state.single_active_since_report);
        let foreign_state_counters = std::mem::take(&mut self.state.foreign_since_report);
        let report = DataplaneReport {
            intent_generation: self.state.last_intent_generation,
            reconcile_generation: self.state.reconcile_generation,
            instance_status: payload.instance_status,
            applied: payload.applied,
            failed: payload.failed,
            current_apply_failures,
            unscoped_apply_failures,
            bum_enforcement: payload.bum_enforcement,
            ip_vrf_status: payload.ip_vrf_status,
            ip_vrf_definitions: self
                .state
                .last_ip_vrf_definitions
                .clone()
                .unwrap_or_default(),
            ip_vrf_routes: payload.ip_vrf_routes,
            managed_netdevs: payload.managed_netdevs,
            ip_vrf_installed_routes,
            ip_vrf_install_drop_counts: self.state.last_l3_drop_counts.clone(),
            fdb_nexthops: build_fdb_nexthop_status(&self.state),
            fdb_nhg_drift_counters,
            l3_adoption_counters,
            single_active_counters,
            foreign_state_counters,
        };
        if let Err(e) = self.report_tx.send(report).await {
            tracing::trace!(error = %e, "report receiver gone; report dropped");
        }
        self.state.progress.complete_pass();
    }

    fn warn_managed_netdev_status_once(&mut self, rows: &[ManagedNetdevStatus]) {
        let mut current = BTreeSet::new();
        for row in rows {
            if !matches!(
                row.state,
                ManagedNetdevState::ForeignPresent
                    | ManagedNetdevState::OwnedUnsafe
                    | ManagedNetdevState::Orphaned
            ) {
                continue;
            }
            let key = (row.class, row.name.clone(), row.state.as_str());
            current.insert(key.clone());
            if self.state.warned_managed_netdevs.insert(key) {
                tracing::warn!(
                    class = row.class.as_str(),
                    name = row.name.as_str(),
                    desired = row.desired,
                    state = row.state.as_str(),
                    reason = row.reason.as_str(),
                    "managed-netdev fail-closed state observed"
                );
            }
        }
        self.state
            .warned_managed_netdevs
            .retain(|key| current.contains(key));
    }

    /// Revalidate and delete one owned non-repaired remote FDB row during
    /// shutdown drain, updating `owned` / `deletes_skipped` or setting
    /// `fdb_drain_stopped` on a lost reply.
    async fn drain_owned_fdb_entry(
        &mut self,
        vni: EvpnInstanceId,
        mac: MacAddress,
        vlan: Option<u16>,
        kind: OwnedEntryKind,
        live: Option<&crate::snapshot::KernelFdbEntry>,
        fdb_drain_stopped: &mut bool,
    ) {
        // LAN-283 rule 3, tightened to the exact recorded row: another shape
        // or value (including a different nh_id) is never deleted under this
        // claim.
        let exact = match (&kind, live) {
            (OwnedEntryKind::SingleDst { dst, .. }, Some(row)) => {
                row.is_owned_remote() && row_is_ours(row, None, Some(*dst))
            }
            (OwnedEntryKind::FdbNhg { group_key }, Some(row)) => {
                row.is_owned_remote()
                    && row_is_ours(
                        row,
                        self.state.groups.group(group_key).map(|group| group.id),
                        None,
                    )
            }
            _ => false,
        };
        if !exact {
            // Row vanished or was replaced since the last pass — spare it and
            // relinquish. For FdbNhg entries the tagged group objects stay for
            // the next startup's adoption sweep.
            let replaced = live.is_some();
            self.state.owned.record_withdrawn(vni, mac);
            if replaced {
                self.state.foreign_since_report.deletes_skipped += 1;
                tracing::warn!(?vni, %mac, ?vlan, "FDB row changed before its removal; skipping it");
            }
            return;
        }
        let op = match kind {
            OwnedEntryKind::SingleDst { dst, .. } => DataplaneOp::RemoveRemoteFdb {
                vni,
                mac,
                vlan,
                dst: Some(dst),
                nh_id: None,
            },
            OwnedEntryKind::FdbNhg { group_key } => DataplaneOp::RemoveFdbNhg {
                vni,
                mac,
                vlan,
                group_key,
            },
        };
        let res = match (&op, &kind) {
            (DataplaneOp::RemoveFdbNhg { .. }, _) => {
                apply_nhg_op(&mut self.dataplane, &mut self.state, &op, false).await
            }
            // Revalidate the exact destination at submission: the pass
            // snapshot can be stale, and drain is post-cancellation, so
            // ignoring the intent channel must not defer the delete.
            (_, OwnedEntryKind::SingleDst { dst, .. }) => {
                match self
                    .dataplane
                    .reap_remote_fdb(vni, vlan, mac, Some(*dst), || true)
                    .await
                {
                    Ok(crate::ReapOutcome::Removed) => Ok(()),
                    Ok(crate::ReapOutcome::Replaced) => {
                        self.state.owned.record_withdrawn(vni, mac);
                        self.state.foreign_since_report.deletes_skipped += 1;
                        return;
                    }
                    Ok(crate::ReapOutcome::Deferred) => {
                        *fdb_drain_stopped = true;
                        return;
                    }
                    Err(e) => Err(e),
                }
            }
            _ => self.dataplane.apply(&op).await,
        };
        match res {
            Ok(()) => {
                self.state.owned.record_withdrawn(vni, mac);
            }
            Err(e) if e.stops_fdb_pass() => {
                // An unanswered check or lost write reply stops the remaining
                // FDB drain instead of waiting once per owned MAC.
                tracing::warn!(error = %e, ?op, "drain unanswered; stopping FDB drain");
                *fdb_drain_stopped = true;
            }
            // Best-effort: apply rechecks visible foreign rows.
            Err(e) => tracing::debug!(error = %e, ?op, "drain apply failed"),
        }
    }

    /// Repaired-SELF receipts are drained through the guarded SELF-only
    /// path only: the unproven masters under them must survive shutdown
    /// exactly as observed. The expected target is the one this writer
    /// recorded, so a mismatched replacement is left untouched. Returns
    /// `true` when a lost reply must stop the FDB drain. `keep_refused` keeps
    /// the record of a leg that is still there.
    async fn drain_repaired_self(
        &mut self,
        of: impl Fn(EvpnInstanceId) -> bool,
        keep_refused: bool,
    ) -> bool {
        let rows: Vec<(FdbVlanKey, OwnedEntryKind)> = self
            .state
            .repaired_self
            .iter()
            .filter(|&&(vni, _, _)| of(vni))
            .filter_map(|&key @ (vni, _, mac)| {
                Some((key, self.state.owned.get(vni, mac)?.kind.clone()))
            })
            .collect();
        for ((vni, vlan, mac), kind) in rows {
            // The ordinary group delete treats a missing link as success:
            // drift cleanup can retry when it returns. After a move it cannot.
            let target = match kind {
                OwnedEntryKind::SingleDst { dst, .. } => Some(SelfTarget::Vtep(dst)),
                OwnedEntryKind::FdbNhg { group_key } => self
                    .state
                    .groups
                    .group(&group_key)
                    .map(|group| SelfTarget::Group(group.id)),
            };
            let result = if let Some(target) = target {
                self.dataplane
                    .apply_remote_self(vni, mac, vlan, Some(target), None)
                    .await
            } else {
                Ok(())
            };
            if let Err(e) = &result {
                if e.stops_fdb_pass() {
                    tracing::warn!(
                        error = %e,
                        ?vni,
                        %mac,
                        ?vlan,
                        "repaired SELF drain unanswered; stopping FDB drain"
                    );
                    return true;
                }
                tracing::debug!(
                    error = %e,
                    ?vni,
                    %mac,
                    ?vlan,
                    "repaired SELF drain failed; leaving kernel row"
                );
                let gone = matches!(e, DataplaneError::LinkNotFound { .. })
                    && self.state.vxlan_device_is_gone(vni);
                if keep_refused && !gone {
                    continue;
                }
            }
            if let OwnedEntryKind::FdbNhg { group_key } = kind
                && (result.is_ok() || matches!(result, Err(DataplaneError::LinkNotFound { .. })))
            {
                release_fdb_nhg_group_refs(&mut self.state, vni, mac, group_key);
            }
            self.state.owned.record_withdrawn(vni, mac);
            self.state.repaired_self.remove(&(vni, vlan, mac));
        }
        false
    }

    /// Tell the operator that blocking cannot be applied to the `hidden` ports
    /// while the kernel link list stays incomplete, and when it is complete.
    fn warn_about_hidden_ports(&mut self, hidden: BTreeSet<String>, incomplete: bool) {
        let state = &mut self.state.hidden_ports;
        let before = std::mem::take(&mut state.passes);
        state.passes = hidden
            .into_iter()
            .map(|port| {
                let passes = before
                    .get(&port)
                    .map_or(1, |passes| passes.saturating_add(1));
                (port, passes)
            })
            .collect();
        if !incomplete && std::mem::take(&mut state.warned) {
            tracing::info!("kernel link list is complete again");
        }
        let ports: Vec<_> = state
            .passes
            .iter()
            .filter(|&(_, &passes)| passes >= HIDDEN_PORT_PASSES)
            .map(|(port, _)| port)
            .collect();
        let now = Instant::now();
        let recent = state
            .warned_at
            .is_some_and(|at| now.duration_since(at) < HIDDEN_PORT_WARN_INTERVAL);
        if ports.is_empty() || recent {
            return;
        }
        tracing::warn!(
            ?ports,
            "kernel link list stays incomplete because links keep changing; BUM blocking could \
             not be applied or checked on these ports, so they may send duplicate broadcast \
             traffic"
        );
        state.warned = true;
        state.warned_at = Some(now);
    }

    /// Whether a refused suppression write is worth another attempt. The kernel
    /// answers a write to a port outside a bridge with `EOPNOTSUPP`, like one
    /// with an unsupported flag, and one to a deleted link with `ENODEV`.
    /// Refusals count only if a complete link list showed the port in its bridge
    /// just before the write.
    fn port_may_have_left_its_bridge(&mut self, ifindex: u32, incomplete: bool) -> bool {
        if incomplete {
            return true;
        }
        let refusals = self.state.bum_refusals.entry(ifindex).or_default();
        *refusals += 1;
        *refusals < BUM_SUPPRESS_ATTEMPTS
    }

    /// Confirmed ports whose observed flood flags require a rewrite.
    ///
    /// Linux turns flooding on when a port joins a bridge. A port that leaves
    /// its bridge and joins again between two passes keeps its name and
    /// ifindex, so only the observed flags show that its suppression is gone,
    /// and the CE would receive BUM frames twice. Leave operator changes
    /// to `allow_all` ports alone except on refused trunks: leaving those
    /// suppressed would also cut off a forwarding VLAN.
    ///
    /// Partly reported flags and incomplete link dumps prove nothing, so they
    /// neither cause a rewrite nor end the tracking of an earlier one.
    fn bum_ports_to_rewrite(
        &mut self,
        snapshot: &KernelSnapshot,
        port_names: &BTreeMap<u32, &str>,
        new_bum_plan: &[crate::bum_filter::BumPortFlagPlan],
        bum_changes: &[crate::bum_filter::BumPortFlagPlan],
        refused: &BTreeSet<u32>,
    ) -> BTreeMap<u32, crate::BumPortFlags> {
        let suppress = crate::bum_filter::BumPortFlags::suppress_all();
        let mut rewrites = BTreeMap::new();
        if !self.config.apply_bum_enforcement {
            return rewrites;
        }
        let now_ms = self.state.now_ms();
        if snapshot.link_dump_incomplete {
            self.state.bum_rewrite.defer_due(now_ms);
            return rewrites;
        }
        let mut waiting = BTreeSet::new();
        for plan in new_bum_plan
            .iter()
            .filter(|plan| plan.flags == suppress || refused.contains(&plan.ifindex))
        {
            let ifindex = plan.ifindex;
            if bum_changes.iter().any(|change| change.ifindex == ifindex) {
                continue;
            }
            let name = port_names.get(&ifindex).copied();
            let observed = name
                .map(|name| snapshot.bridge_ports[name].flood_flags)
                .unwrap_or_default();
            let due_ms = self.state.bum_rewrite.next_due_for(ifindex);
            if due_ms.is_some_and(|due_ms| due_ms > now_ms) {
                waiting.insert(ifindex);
            } else if !observed.is_complete() {
                if due_ms.is_some() {
                    self.state.bum_rewrite.record_failure(ifindex, now_ms);
                    waiting.insert(ifindex);
                }
            } else if !observed.matches(plan.flags) {
                rewrites.insert(ifindex, plan.flags);
                if plan.flags != suppress
                    || self.state.bum_permanent_failures.contains_key(&ifindex)
                {
                    continue;
                }
                let count = self.state.bum_rewrite_counts.entry(ifindex).or_default();
                match *count {
                    0 => tracing::info!(
                        interface = name,
                        "suppressed bridge port floods again; writing its BUM flood flags again"
                    ),
                    3 => tracing::warn!(
                        interface = name,
                        "bridge port keeps flooding after repeated BUM flood-flag writes; \
                         another program may be changing its flags"
                    ),
                    _ => {}
                }
                *count = count.saturating_add(1);
            }
        }
        let tracked = |ifindex: &u32| {
            waiting.contains(ifindex)
                || rewrites.contains_key(ifindex)
                || snapshot.hold_bum_port(*ifindex)
        };
        self.state.bum_rewrite.retain(tracked);
        self.state
            .bum_rewrite_counts
            .retain(|ifindex, _| tracked(ifindex));
        rewrites
    }

    /// Settle previously unconfirmed `SetBumPortFlags` and `SetAcPortState`
    /// writes from a fresh complete `KernelSnapshot` that started after those
    /// writes. A partial/interrupted link dump settles nothing. Confirmed BUM
    /// ports are untouched here.
    fn settle_unconfirmed_ports(
        &mut self,
        snapshot: &KernelSnapshot,
        new_bum_plan: &[crate::bum_filter::BumPortFlagPlan],
        ac_resolution: &crate::ac_gate::AcGateResolution,
    ) {
        if snapshot.link_dump_incomplete {
            return;
        }
        self.state.forget_moved_ports(snapshot);
        self.settle_unconfirmed_bum_ports(snapshot, new_bum_plan);
        self.settle_unconfirmed_ac_ports(snapshot, ac_resolution);
    }

    fn settle_unconfirmed_bum_ports(
        &mut self,
        snapshot: &KernelSnapshot,
        new_bum_plan: &[crate::bum_filter::BumPortFlagPlan],
    ) {
        let bum_keys: Vec<u32> = self.state.bum_unconfirmed.iter().copied().collect();
        for ifindex in bum_keys {
            if snapshot.hold_bum_port(ifindex) {
                continue;
            }
            let mut ports = snapshot.bridge_ports.values();
            let observed_port = ports.find(|port| port.ifindex == ifindex);
            let port_gone = observed_port.is_none()
                && !snapshot
                    .links
                    .values()
                    .any(|link| link.ce_port_ifindexes.contains(&ifindex));
            if port_gone {
                self.state.bum_unconfirmed.remove(&ifindex);
                self.state.last_bum_plan.remove(&ifindex);
                self.state.last_bum_ports.remove(&ifindex);
                self.state.bum_retry.record_success(ifindex);
                self.state.bum_refusals.remove(&ifindex);
                self.state.bum_permanent_failures.remove(&ifindex);
                self.state
                    .current_apply_failures
                    .remove(&CurrentFailureKey::Bum(ifindex));
                continue;
            }
            let observed = observed_port
                .map(|port| port.flood_flags)
                .unwrap_or_default();
            let desired_in_plan = new_bum_plan
                .iter()
                .find(|plan| plan.ifindex == ifindex)
                .map(|plan| plan.flags);
            let desired_flags =
                desired_in_plan.unwrap_or_else(crate::bum_filter::BumPortFlags::allow_all);
            if observed.matches(desired_flags) {
                self.state.bum_unconfirmed.remove(&ifindex);
                if desired_in_plan.is_some() {
                    self.state.last_bum_plan.insert(ifindex, desired_flags);
                } else {
                    self.state.last_bum_plan.remove(&ifindex);
                    self.state.last_bum_ports.remove(&ifindex);
                }
                self.state.bum_retry.record_success(ifindex);
                self.state.bum_refusals.remove(&ifindex);
                self.state.bum_permanent_failures.remove(&ifindex);
                self.state
                    .current_apply_failures
                    .remove(&CurrentFailureKey::Bum(ifindex));
            } else if let (Some(u), Some(m), Some(b)) = (
                observed.unicast_flood,
                observed.multicast_flood,
                observed.broadcast_flood,
            ) {
                let actual = crate::bum_filter::BumPortFlags {
                    unicast_flood: u,
                    multicast_flood: m,
                    broadcast_flood: b,
                };
                self.state.bum_unconfirmed.remove(&ifindex);
                if actual == crate::bum_filter::BumPortFlags::allow_all() {
                    self.state.last_bum_plan.remove(&ifindex);
                } else {
                    self.state.last_bum_plan.insert(ifindex, actual);
                }
            }
        }
    }

    fn settle_unconfirmed_ac_ports(
        &mut self,
        snapshot: &KernelSnapshot,
        ac_resolution: &crate::ac_gate::AcGateResolution,
    ) {
        let ac_keys: Vec<u32> = self.state.ac_gate_unconfirmed.iter().copied().collect();
        for ifindex in ac_keys {
            let mut ports = snapshot.bridge_ports.values();
            let Some(observed) = ports.find(|port| port.ifindex == ifindex) else {
                continue;
            };
            let managed_desired = ac_resolution.managed.get(&ifindex).map(|p| p.blocked);
            let desired_state = if managed_desired.unwrap_or(false) {
                crate::ac_gate::BR_STATE_DISABLED
            } else {
                crate::ac_gate::BR_STATE_FORWARDING
            };
            let is_stp = observed.state.is_some_and(|s| {
                matches!(
                    s,
                    crate::ac_gate::BR_STATE_LISTENING
                        | crate::ac_gate::BR_STATE_LEARNING
                        | crate::ac_gate::BR_STATE_BLOCKING
                )
            });
            if observed.state == Some(desired_state) || (managed_desired.is_none() && is_stp) {
                self.state.ac_gate_unconfirmed.remove(&ifindex);
                self.state.ac_gate_retry.record_success(ifindex);
                self.state.ac_gate_permanent_failures.remove(&ifindex);
                self.state
                    .current_apply_failures
                    .remove(&CurrentFailureKey::AcGate(ifindex));
                if managed_desired.is_none() {
                    self.state.last_ac_gate_managed.remove(&ifindex);
                }
            } else if let Some(state) = observed.state {
                self.state.ac_gate_unconfirmed.remove(&ifindex);
                if state != crate::ac_gate::BR_STATE_DISABLED && managed_desired.is_none() {
                    self.state.last_ac_gate_managed.remove(&ifindex);
                }
            }
        }
    }

    /// Shutdown drain (ADR-0054 §7). Restore every BUM-suppressed CE
    /// port to `allow_all` and withdraw every owned remote FDB entry
    /// within `drain_timeout`; if the timeout fires, exit without
    /// finishing — the next startup's reconcile cleans up stale FDB
    /// entries. BUM restoration is best-effort because leaving a CE
    /// port suppressed after the daemon exits is more operator-hostile
    /// than a redundant allow-all write.
    #[expect(
        clippy::too_many_lines,
        reason = "drain coordinates ordered withdrawal across all managed object classes"
    )]
    async fn drain(&mut self) {
        self.state.last_drain_ports = PortDrainOutcome::Clean;
        let bum_candidates: BTreeSet<u32> = if self.config.apply_bum_enforcement {
            self.state
                .last_bum_plan
                .iter()
                .filter_map(|(&ifindex, &flags)| {
                    (flags != crate::bum_filter::BumPortFlags::allow_all()).then_some(ifindex)
                })
                .chain(self.state.bum_unconfirmed.iter().copied())
                .collect()
        } else {
            BTreeSet::new()
        };

        // Restore any gate-blocked or unconfirmed AC port to forwarding — same
        // rationale as the BUM restore: a daemon exit must not leave
        // a CE-facing port disabled (the next daemon decides afresh;
        // a kernel carrier flap would re-enable it anyway).
        let ac_candidates: BTreeSet<u32> = if self.config.apply_bum_enforcement {
            self.state
                .last_ac_gate_managed
                .iter()
                .filter_map(|(&ifindex, port)| port.blocked.then_some(ifindex))
                .chain(self.state.ac_gate_unconfirmed.iter().copied())
                .collect()
        } else {
            BTreeSet::new()
        };

        // Compute the L3 drain plan up front so the early-return
        // guard below also gates on Gate 9 owned state. Drain is
        // built by running the diff against an empty intent — the
        // standard remove-everything path through `compute_l3_diff`.
        // Cancellation can win before a published VRF removal is applied.
        // Retain its previously applied scope, and use one intent snapshot
        // for both the drain plan and its census.
        let drain_intent = Arc::clone(&self.intent_rx.borrow());
        let l3_ip_vrfs = &drain_intent.ip_vrfs;
        self.invalidate_changed_ip_vrf_status(l3_ip_vrfs);
        let mut occupied_fdb = None;

        if self.state.owned.is_empty()
            && self.state.owned.peer_sync.is_empty()
            && self.state.owned.iter_flood().next().is_none()
            && self.state.repaired_self.is_empty()
            && bum_candidates.is_empty()
            && ac_candidates.is_empty()
            && self.state.l3_owned.is_empty()
            && self.state.l3_groups.is_empty()
            && self.state.pending_l3.is_none()
            // A retained attempt may settle into an owned row below.
            && self.state.pending_fdb_attempt.is_none()
            && self.state.pending_deletes.is_empty()
        {
            return;
        }

        // Captured before the async block borrows `self` mutably.
        let drain_timeout = self.config.drain_timeout;
        let drain_fut = async {
            let mut port_restore_incomplete = false;
            // A port may have been replaced after the last pass, with its
            // ifindex taken by an unrelated link. Revalidate each restore
            // against a fresh complete snapshot, under the drain timeout, by the
            // recorded name and bridge of the ifindex. A restore whose
            // identity cannot be confirmed, including every restore when the
            // dump fails or is interrupted, is skipped rather than aimed at an
            // unknown device, and shutdown does not report a clean restore.
            let port_snapshot = if bum_candidates.is_empty() && ac_candidates.is_empty() {
                None
            } else {
                match self.dataplane.dump_snapshot().await {
                    Ok(snapshot) if snapshot.link_dump_incomplete => {
                        port_restore_incomplete = true;
                        tracing::warn!(
                            "kernel link dump was interrupted during drain; skipping AC-gate and \
                             BUM restores whose port identity cannot be confirmed"
                        );
                        None
                    }
                    Ok(snapshot) => Some(snapshot),
                    Err(e) => {
                        port_restore_incomplete = true;
                        tracing::warn!(
                            error = %e,
                            "kernel dump failed during drain; skipping AC-gate and BUM \
                             restores whose port identity cannot be confirmed"
                        );
                        None
                    }
                }
            };
            let mut bum_restore_ops = Vec::new();
            let mut ac_gate_restore_ops = Vec::new();
            if let Some(snapshot) = port_snapshot.as_ref() {
                self.state.forget_moved_ports(snapshot);
                for ifindex in bum_candidates {
                    let unconfirmed = self.state.bum_unconfirmed.contains(&ifindex);
                    if !unconfirmed && !self.state.last_bum_plan.contains_key(&ifindex) {
                        continue;
                    }
                    // Observed flood flags only settle unconfirmed BUM writes;
                    // confirmed ports keep trusting `last_bum_plan`.
                    let already_allow_all = unconfirmed
                        && snapshot.bridge_ports.values().any(|port| {
                            port.ifindex == ifindex
                                && port
                                    .flood_flags
                                    .matches(crate::bum_filter::BumPortFlags::allow_all())
                        });
                    if already_allow_all {
                        self.state.last_bum_plan.remove(&ifindex);
                        self.state.bum_unconfirmed.remove(&ifindex);
                        self.state.last_bum_ports.remove(&ifindex);
                        self.state.bum_retry.record_success(ifindex);
                        self.state.bum_permanent_failures.remove(&ifindex);
                        continue;
                    }
                    bum_restore_ops.push(DataplaneOp::SetBumPortFlags {
                        ifindex,
                        flags: crate::bum_filter::BumPortFlags::allow_all(),
                    });
                }
                for ifindex in ac_candidates {
                    let port = self.state.last_ac_gate_managed.get(&ifindex);
                    let Some(observed) =
                        port.and_then(|port| snapshot.bridge_ports.get(&port.interface))
                    else {
                        continue;
                    };
                    let already_restored = observed.state
                        == Some(crate::ac_gate::BR_STATE_FORWARDING)
                        || observed.state.is_some_and(|s| {
                            matches!(
                                s,
                                crate::ac_gate::BR_STATE_LISTENING
                                    | crate::ac_gate::BR_STATE_LEARNING
                                    | crate::ac_gate::BR_STATE_BLOCKING
                            )
                        });
                    if already_restored {
                        self.state.last_ac_gate_managed.remove(&ifindex);
                        self.state.ac_gate_unconfirmed.remove(&ifindex);
                        self.state.ac_gate_retry.record_success(ifindex);
                        self.state.ac_gate_permanent_failures.remove(&ifindex);
                        continue;
                    }
                    ac_gate_restore_ops.push(DataplaneOp::SetAcPortState {
                        ifindex,
                        blocked: false,
                    });
                }
            }
            for op in bum_restore_ops {
                let DataplaneOp::SetBumPortFlags { ifindex, .. } = op else {
                    unreachable!("BUM restore ops are always SetBumPortFlags")
                };
                if let Err(e) = self.dataplane.apply(&op).await {
                    port_restore_incomplete = true;
                    if matches!(e, DataplaneError::Unconfirmed(_)) {
                        self.state.bum_unconfirmed.insert(ifindex);
                    }
                    tracing::warn!(error = %e, ?op, "BUM restore during drain failed");
                    // Best-effort — keep going so one stale ifindex
                    // doesn't prevent FDB drain.
                } else {
                    self.state.last_bum_plan.remove(&ifindex);
                    self.state.bum_unconfirmed.remove(&ifindex);
                    self.state.last_bum_ports.remove(&ifindex);
                    self.state.bum_retry.record_success(ifindex);
                    self.state.bum_permanent_failures.remove(&ifindex);
                }
            }

            for op in ac_gate_restore_ops {
                let DataplaneOp::SetAcPortState { ifindex, .. } = op else {
                    unreachable!("AC-gate restore ops are always SetAcPortState")
                };
                if let Err(e) = self.dataplane.apply(&op).await {
                    port_restore_incomplete = true;
                    if matches!(e, DataplaneError::Unconfirmed(_)) {
                        self.state.ac_gate_unconfirmed.insert(ifindex);
                    }
                    tracing::warn!(error = %e, ?op, "AC-gate restore during drain failed");
                    // Best-effort, like the BUM restore above.
                } else {
                    self.state.last_ac_gate_managed.remove(&ifindex);
                    self.state.ac_gate_unconfirmed.remove(&ifindex);
                    self.state.ac_gate_retry.record_success(ifindex);
                    self.state.ac_gate_permanent_failures.remove(&ifindex);
                }
            }

            // LAN-283 rule 3 (revalidate before delete): re-dump the
            // kernel FDB so shutdown only deletes rows that are still
            // ours — a foreign row that replaced ours after the last
            // reconcile pass must survive the daemon's exit. On dump
            // failure, fail closed: skip the FDB drain entirely (the
            // rows carry our durable extern_learn marker, so the next
            // startup's adoption sweep owns the cleanup).
            let mut drain_snapshot = match self.dataplane.dump_snapshot().await {
                Ok(s) => {
                    // The check of an unconfirmed write below needs this dump's
                    // evidence of device deletion.
                    self.state.observe_vxlan_ports(&s);
                    Some(s)
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "shutdown snapshot dump failed; skipping owned-FDB drain (fail \
                         closed) — next startup adopts the marker rows"
                    );
                    None
                }
            };

            // Settle a write whose outcome was never confirmed before
            // the FDB loops below judge any row from it. If that takes a
            // lookup, it waits until the rows are deleted.
            if let Some(snapshot) = &drain_snapshot
                && self.state.pending_fdb_attempt.is_some()
                && self.skipped_pending_fdb_key(snapshot).is_none()
            {
                let desired = self.intent_rx.borrow().remote_macs.clone();
                self.settle_pending_fdb_attempt(snapshot, desired.as_ref());
            }
            let mut fdb_drain_stopped = false;
            if let Some(snapshot) = &drain_snapshot {
                let rows: Vec<_> = self
                    .state
                    .owned
                    .peer_sync
                    .iter()
                    .map(|(&key, &port)| (key, port))
                    .collect();
                for ((vni, vlan, mac), ifindex) in rows {
                    if snapshot
                        .local_fdb
                        .get(&(vni, vlan, mac))
                        .is_none_or(|(port, row)| *port == ifindex && row.is_extern_learned())
                    {
                        let op = DataplaneOp::RemovePeerSyncFdb {
                            vni,
                            mac,
                            vlan,
                            ifindex,
                        };
                        if let Err(error) = self.dataplane.apply(&op).await {
                            if error.stops_fdb_pass() {
                                tracing::warn!(%error, ?op, "drain unanswered; stopping FDB drain");
                                fdb_drain_stopped = true;
                                break;
                            }
                            tracing::warn!(%error, ?op, "peer-sync FDB shutdown removal failed");
                            continue;
                        }
                    }
                    self.state.owned.peer_sync.remove(&(vni, vlan, mac));
                }
            }

            // Snapshot the owned set with kind info — for FdbNhg
            // entries we route through `apply_nhg_op` (so the FDB
            // row → group → members teardown sequence runs and the
            // refcount state stays consistent for sibling MACs that
            // share the group). Without this, drain would issue
            // `RemoveRemoteFdb` for FdbNhg-owned MACs — which
            // `Dataplane::apply` rejects with `InvalidArgument` and
            // the kernel group/members stay orphaned across restart.
            // Rows the dump already proves go first, with zero lookups. Rows
            // that are missing or incomplete in the dump need a lookup and
            // wait until everything else is gone, so a hanging lookup or a
            // huge backlog of vanished records never strands healthy state.
            let mut proved_drain: Vec<(EvpnInstanceId, MacAddress, Option<u16>, OwnedEntryKind)> =
                Vec::new();
            if let Some(snapshot) = &drain_snapshot
                && !fdb_drain_stopped
            {
                for (&(vni, mac), entry) in self.state.owned.iter() {
                    if self.state.repaired_self.contains(&(vni, entry.vlan, mac)) {
                        continue;
                    }
                    let live = snapshot.find_fdb_in_vlan(vni, mac, entry.vlan);
                    if live.is_some_and(crate::snapshot::KernelFdbEntry::is_owned_remote) {
                        proved_drain.push((vni, mac, entry.vlan, entry.kind.clone()));
                    }
                }
            }
            if drain_snapshot.is_some() && !fdb_drain_stopped {
                fdb_drain_stopped = self.drain_repaired_self(|_| true, false).await;
            }
            for (vni, mac, vlan, kind) in proved_drain {
                if fdb_drain_stopped {
                    break;
                }
                let live = drain_snapshot
                    .as_ref()
                    .and_then(|snap| snap.find_fdb_in_vlan(vni, mac, vlan))
                    .cloned();
                self.drain_owned_fdb_entry(
                    vni,
                    mac,
                    vlan,
                    kind,
                    live.as_ref(),
                    &mut fdb_drain_stopped,
                )
                .await;
            }
            // Entries that the dump left out need a lookup and wait too.
            if let Some(snapshot) = &drain_snapshot
                && !fdb_drain_stopped
            {
                fdb_drain_stopped = self
                    .drain_flood(snapshot, |vni| snapshot.flood(vni).is_some())
                    .await;
            }

            // Gate 9 slice 6c L3 drain. Withdraw every owned route
            // + tear down the kernel resolution rows. Failed ops are
            // best-effort like the L2 path; the next startup's diff
            // re-converges against whatever the kernel still has.
            // LAN-283 rule 3: revalidate against a live ownership census
            // that includes retained departed VRF definitions. On failure
            // the whole L3 drain is skipped (fail closed — durable markers
            // let the next startup adopt it). With no scope at all the
            // drain is withheld, never run through a fallback identity.
            let mut l3_drain_live = if self.state.pending_l3.is_none()
                && self.state.l3_owned.is_empty()
                && self.state.l3_groups.is_empty()
            {
                None
            } else {
                let scope = self.state.l3_census.tables(l3_ip_vrfs);
                self.state
                    .l3_census
                    .observe(&mut self.dataplane, &scope, ReceiptSource::Written)
                    .await
            };
            if let Some(live) = &mut l3_drain_live {
                self.settle_l3(live, l3_ip_vrfs).await;
            }
            let l3_drain_plan = if self.state.pending_l3.is_some() {
                crate::l3_diff::L3Plan::default()
            } else {
                crate::l3_diff::compute_l3_diff(
                    &rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable::new(),
                    &self.state.l3_owned,
                    &self.state.l3_groups,
                    &std::collections::BTreeMap::new(),
                    l3_ip_vrfs.as_ref(),
                )
            };
            if let Some(live) = &mut l3_drain_live {
                self.state.lookup_budget = LookupBudget::default();
                self.state.l3_confirm[ReceiptSource::Written as usize].followup = None;
                let rows = withdrawn_l3_rows(&l3_drain_plan.ops);
                self.confirm_skipped_l3(live, ReceiptSource::Written, rows)
                    .await;
            }
            let mut l3_drain_withheld = self.state.pending_l3.is_some()
                || (!l3_drain_plan.ops.is_empty() && l3_drain_live.is_none());
            if l3_drain_withheld {
                tracing::warn!(
                    "shutdown L3 ownership census unavailable; skipping L3 drain (fail closed) — \
                     next startup adopts the marker rows"
                );
            }
            let l3_drain_ops: &[DataplaneOp] = if l3_drain_withheld {
                &[]
            } else {
                &l3_drain_plan.ops
            };
            let mut held_rows = None;
            let mut drain_cache = L3FdbLookupCache::default();
            for op in l3_drain_ops {
                if l3_drain_live.as_ref().is_some_and(|live| {
                    let owned = &self.state.l3_owned;
                    resolves_standing_route(op, l3_drain_ops, owned, live, &mut held_rows)
                }) {
                    l3_drain_withheld = true;
                    tracing::warn!(
                        ?op,
                        "shutdown L3 delete withheld: a route that stays still needs this row"
                    );
                    continue;
                }
                if let Some(live) = &l3_drain_live
                    && let Some(withdrawal) = l3_withdrawal_revalidation(
                        op,
                        live,
                        &self.state.l3_owned,
                        &self.state.l3_census.departed,
                        l3_ip_vrfs.as_ref(),
                    )
                {
                    match withdrawal {
                        L3Withdrawal::Exact => {}
                        L3Withdrawal::Absent | L3Withdrawal::Foreign => {
                            if withdrawal == L3Withdrawal::Foreign {
                                self.state.foreign_since_report.deletes_skipped += 1;
                                tracing::warn!(
                                    ?op,
                                    "L3 row at this key is foreign or holds a different \
                                     value; shutdown delete withheld and ownership \
                                     relinquished"
                                );
                            } else {
                                tracing::debug!(
                                    ?op,
                                    "L3 owned row is proven absent; retiring shutdown bookkeeping"
                                );
                            }
                            crate::l3_diff::record_l3_success(&mut self.state.l3_owned, op);
                            continue;
                        }
                        L3Withdrawal::Inconclusive => {
                            l3_drain_withheld = true;
                            tracing::warn!(
                                ?op,
                                "shutdown L3 delete withheld: the census did not prove the \
                                 exact owned row under its original VRF/device identity"
                            );
                            continue;
                        }
                    }
                }
                // The NHG row delete uses the same census identity and
                // dependent-receipt guard as the normal pass: an
                // unproven identity withholds the row delete and the
                // group GC (and therefore the pending-delete retries
                // below), while an absent or replaced row still runs
                // the refcount teardown without touching the row.
                let mut spare_l3_nhg_row = false;
                if let Some(live) = &l3_drain_live
                    && matches!(op, DataplaneOp::RemoveL3FdbNhg { .. })
                {
                    match l3_nhg_row_withdrawal(
                        op,
                        live,
                        &self.state.l3_owned,
                        &self.state.l3_groups,
                        &self.state.l3_census.departed,
                        l3_ip_vrfs.as_ref(),
                        &mut occupied_fdb,
                    ) {
                        Some(L3Withdrawal::Exact) | None => {}
                        Some(L3Withdrawal::Absent | L3Withdrawal::Foreign) => {
                            spare_l3_nhg_row = true;
                            tracing::debug!(
                                ?op,
                                "shutdown L3 FDB-NHG row is absent or replaced; kernel row \
                                 spared, refcount teardown only"
                            );
                        }
                        Some(L3Withdrawal::Inconclusive) => {
                            l3_drain_withheld = true;
                            tracing::warn!(
                                ?op,
                                "shutdown L3 FDB-NHG delete withheld: the census did not \
                                 prove the exact owned row or its dependent route"
                            );
                            continue;
                        }
                    }
                }
                if let Some(live) = &l3_drain_live
                    && let Some(disposition) = l3_foreign_disposition(op, live)
                {
                    match disposition {
                        L3ForeignDisposition::SkipDelete => {
                            self.state.foreign_since_report.deletes_skipped += 1;
                            tracing::warn!(
                                ?op,
                                "foreign row under owned L3 key at shutdown; drain skips it"
                            );
                            crate::l3_diff::record_l3_success(&mut self.state.l3_owned, op);
                            continue;
                        }
                        L3ForeignDisposition::SpareNhgRow => {
                            // The kernel row was foreign-replaced: run
                            // the tagged-NHID refcount teardown, never
                            // the row delete.
                            self.state.foreign_since_report.deletes_skipped += 1;
                            tracing::warn!(
                                ?op,
                                "L3VXLAN FDB row under this key is foreign at shutdown; \
                                 row delete skipped, group objects GC'd"
                            );
                            spare_l3_nhg_row = true;
                        }
                        L3ForeignDisposition::BlockReplace => {
                            // Drain plans are remove-only; a blocked
                            // replace has nothing to apply.
                            self.state.foreign_since_report.deletes_skipped += 1;
                            continue;
                        }
                    }
                }
                let result = match op {
                    DataplaneOp::InstallL3FdbNhg { .. } | DataplaneOp::RemoveL3FdbNhg { .. } => {
                        apply_l3_nhg_op(
                            &mut self.dataplane,
                            &mut self.state,
                            &mut drain_cache,
                            op,
                            spare_l3_nhg_row,
                        )
                        .await
                        .map(|_| ())
                    }
                    _ => {
                        apply_l3_scalar(
                            &mut self.dataplane,
                            &self.state.l3_owned,
                            &mut drain_cache,
                            op,
                        )
                        .await
                    }
                };
                if let Err(e) = result {
                    tracing::debug!(error = %e, ?op, "L3 drain op failed");
                    if self.state.hold_l3_op(op, &drain_cache, &e) {
                        l3_drain_withheld = true;
                        break;
                    }
                } else {
                    crate::l3_diff::record_l3_success(&mut self.state.l3_owned, op);
                }
            }
            // Everything below needs lookups. Settle the unconfirmed write
            // first: it may add an owned row, and while it is open it holds
            // back every nexthop delete.
            let mut suspect_drain = Vec::new();
            if let Some(snapshot) = drain_snapshot.as_mut()
                && !fdb_drain_stopped
            {
                if self.state.pending_fdb_attempt.is_some() {
                    match self.confirm_pending_fdb_attempt(snapshot).await {
                        Ok(()) => {
                            let desired = self.intent_rx.borrow().remote_macs.clone();
                            self.settle_pending_fdb_attempt(snapshot, desired.as_ref());
                            fdb_drain_stopped = self.drain_repaired_self(|_| true, false).await;
                        }
                        Err(error) => fdb_drain_stopped = error.stops_fdb_pass(),
                    }
                }
                for (&(vni, mac), entry) in self.state.owned.iter() {
                    if !self.state.repaired_self.contains(&(vni, entry.vlan, mac)) {
                        suspect_drain.push((vni, mac, entry.vlan, entry.kind.clone()));
                    }
                }
                if !fdb_drain_stopped {
                    fdb_drain_stopped = self.drain_skipped_flood(snapshot).await;
                }
            }
            let mut missing_target_vnis: BTreeSet<EvpnInstanceId> = BTreeSet::new();
            for (vni, mac, vlan, kind) in suspect_drain {
                if fdb_drain_stopped {
                    break;
                }
                if missing_target_vnis.contains(&vni) {
                    continue;
                }
                match self.dataplane.lookup_remote_fdb(vni, mac, vlan).await {
                    Ok(live) => {
                        self.drain_owned_fdb_entry(
                            vni,
                            mac,
                            vlan,
                            kind,
                            live.as_ref(),
                            &mut fdb_drain_stopped,
                        )
                        .await;
                    }
                    Err(DataplaneError::LinkNotFound { .. }) => {
                        missing_target_vnis.insert(vni);
                    }
                    Err(DataplaneError::InvalidArgument(_)) => {}
                    Err(error) => {
                        fdb_drain_stopped = error.stops_fdb_pass();
                        tracing::warn!(
                            %error,
                            ?vni,
                            %mac,
                            ?vlan,
                            remaining = self.state.owned.len(),
                            "shutdown remote FDB lookup failed; stopping remaining suspect drain"
                        );
                        break;
                    }
                }
            }
            // A pending L3 write pins only L3 IDs in the collector.
            if !fdb_drain_stopped && (!l3_drain_withheld || self.state.pending_l3.is_some()) {
                self.state.last_held_delete_check = None;
                let _ = self.drain_pending_deletes().await;
            }
            if fdb_drain_stopped {
                tracing::warn!(
                    remaining = self.state.owned.len(),
                    peer_sync_remaining = self.state.owned.peer_sync.len(),
                    repaired_self_remaining = self.state.repaired_self.len(),
                    flood_remaining = self.state.owned.iter_flood().count(),
                    "shutdown stopped FDB cleanup after an unanswered or unconfirmed FDB call; \
                     remaining owned entries left for next startup"
                );
            }
            if l3_drain_withheld || !self.state.l3_owned.is_empty() {
                tracing::warn!(
                    withheld = l3_drain_withheld,
                    l3_remaining = self.state.l3_owned.installs.len(),
                    l3_neighbors_remaining = self.state.l3_owned.kernel_neighbors.len(),
                    l3_fdb_remaining = self.state.l3_owned.kernel_fdb.len(),
                    "shutdown left L3 cleanup unresolved; next startup adopts the marker rows"
                );
            }
            if self.config.apply_bum_enforcement {
                let bum_remaining = self
                    .state
                    .last_bum_plan
                    .values()
                    .filter(|&&flags| flags != crate::bum_filter::BumPortFlags::allow_all())
                    .count();
                let ac_remaining = self
                    .state
                    .last_ac_gate_managed
                    .values()
                    .filter(|port| port.blocked)
                    .count();
                if port_restore_incomplete
                    || bum_remaining > 0
                    || ac_remaining > 0
                    || !self.state.bum_unconfirmed.is_empty()
                    || !self.state.ac_gate_unconfirmed.is_empty()
                {
                    self.state.last_drain_ports = PortDrainOutcome::Incomplete;
                    tracing::warn!(
                        bum_remaining,
                        bum_unconfirmed = self.state.bum_unconfirmed.len(),
                        ac_remaining,
                        ac_unconfirmed = self.state.ac_gate_unconfirmed.len(),
                        "shutdown left bridge-port BUM or AC-gate restore incomplete or unconfirmed"
                    );
                }
            }
        };

        if tokio::time::timeout(drain_timeout, drain_fut)
            .await
            .is_err()
        {
            self.state.last_drain_ports = PortDrainOutcome::Incomplete;
            tracing::warn!(
                remaining = self.state.owned.len(),
                peer_sync_remaining = self.state.owned.peer_sync.len(),
                pending_l3 = self.state.pending_l3.is_some(),
                l3_remaining = self.state.l3_owned.installs.len(),
                l3_neighbors_remaining = self.state.l3_owned.kernel_neighbors.len(),
                l3_fdb_remaining = self.state.l3_owned.kernel_fdb.len(),
                bum_unconfirmed = self.state.bum_unconfirmed.len(),
                ac_unconfirmed = self.state.ac_gate_unconfirmed.len(),
                "drain timeout exceeded; remaining owned entries left for next startup"
            );
        }
    }
}

/// Anchor `last_drift_check` to the start of the reconcile pass so a check
/// that takes time does not push the next `periodic_dump` tick slightly under
/// the interval and skip it. If the pass itself took at least one full
/// interval, anchor to completion time instead so the timer does not remain
/// overdue and immediately re-run on the next trigger.
fn drift_check_anchor(pass_started: Instant, finished: Instant, interval: Duration) -> Instant {
    if finished.saturating_duration_since(pass_started) >= interval {
        finished
    } else {
        pass_started
    }
}

/// Whether the steady-state kernel drift check should run on this pass.
///
/// The age of the last check is measured at `pass_started`, the same point
/// `drift_check_anchor` saves. Measuring at the time the pass reaches the
/// drift stage instead would count work done earlier in the pass, so a pass
/// that starts at 10 s and reaches the stage at 60 s would run a check, save
/// 10 s, and make the next pass at 70 s due again.
///
/// Periodic ticks get a small slack (`interval / 10`) so a tick whose previous
/// pass started slightly late (because another pass was running or due to
/// scheduling delay) does not fall a few seconds short of `interval` and skip
/// the next tick. Non-periodic passes (intent/event/retry) require the full
/// `interval` so continuous intent updates cannot accelerate checks.
fn drift_check_due(
    last_drift_check: Option<Instant>,
    pass_started: Instant,
    interval: Duration,
    from_periodic_tick: bool,
) -> bool {
    last_drift_check.is_none_or(|t| {
        let age = pass_started.saturating_duration_since(t);
        if from_periodic_tick {
            age.saturating_add(interval / 10) >= interval
        } else {
            age >= interval
        }
    })
}

/// Helper — async sleep until an optional `Instant`. If `None`, sleeps
/// forever (`tokio::select!` with this branch effectively disables it).
async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(when) => sleep_until(when).await,
        None => std::future::pending::<()>().await,
    }
}

/// Build the ADR-0091 managed-netdev status block from desired config
/// and the latest read-only kernel snapshot.
fn build_managed_netdev_status(
    managed: &ManagedNetdevTable,
    snapshot: Option<&KernelSnapshot>,
) -> Vec<ManagedNetdevStatus> {
    let mut rows = Vec::new();
    let desired = desired_managed_netdev_statuses(managed, snapshot, &mut rows);

    if let Some(snapshot) = snapshot
        && managed.owner_token().is_some()
    {
        unconfigured_managed_netdev_statuses(managed, snapshot, &desired, &mut rows);
    }

    rows.sort_by(|a, b| {
        (
            a.class,
            a.name.as_str(),
            std::cmp::Reverse(a.desired),
            a.state.as_str(),
        )
            .cmp(&(
                b.class,
                b.name.as_str(),
                std::cmp::Reverse(b.desired),
                b.state.as_str(),
            ))
    });
    rows
}

#[derive(Default)]
struct DesiredManagedNetdevNames {
    bridges: BTreeSet<String>,
    vxlans: BTreeSet<String>,
    svd_vxlans: BTreeSet<String>,
    vrfs: BTreeSet<String>,
    l3vxlans: BTreeSet<String>,
    vlan_uppers: BTreeSet<String>,
}

fn desired_managed_netdev_statuses(
    managed: &ManagedNetdevTable,
    snapshot: Option<&KernelSnapshot>,
    rows: &mut Vec<ManagedNetdevStatus>,
) -> DesiredManagedNetdevNames {
    let mut desired = DesiredManagedNetdevNames::default();
    for bridge in managed.bridges() {
        desired.bridges.insert(bridge.name.clone());
        rows.push(desired_managed_bridge_status(
            bridge,
            snapshot.and_then(|kernel| kernel.links.get(&bridge.name)),
            snapshot.is_some(),
            snapshot.is_some_and(|kernel| kernel.link_name_exists(&bridge.name)),
        ));
    }
    for vxlan in managed.vxlans() {
        desired.vxlans.insert(vxlan.name.clone());
        rows.push(desired_managed_vxlan_status(
            vxlan,
            snapshot.and_then(|kernel| kernel.vxlans.get(&vxlan.name)),
            snapshot.is_some(),
            snapshot.is_some_and(|kernel| kernel.link_name_exists(&vxlan.name)),
        ));
    }
    for svd_vxlan in managed.svd_vxlans() {
        desired.svd_vxlans.insert(svd_vxlan.name.clone());
        rows.push(desired_managed_svd_vxlan_status(
            svd_vxlan,
            snapshot.and_then(|kernel| kernel.vxlans.get(&svd_vxlan.name)),
            snapshot.and_then(|kernel| kernel.links.get(&svd_vxlan.spec.bridge)),
            snapshot.is_some(),
            snapshot.is_some_and(|kernel| kernel.link_name_exists(&svd_vxlan.name)),
        ));
    }
    for vrf in managed.vrfs() {
        desired.vrfs.insert(vrf.name.clone());
        rows.push(desired_managed_vrf_status(
            vrf,
            snapshot.and_then(|kernel| kernel.vrfs.get(&vrf.name)),
            snapshot.is_some(),
            snapshot.is_some_and(|kernel| kernel.link_name_exists(&vrf.name)),
        ));
    }
    for l3vxlan in managed.l3vxlans() {
        desired.l3vxlans.insert(l3vxlan.name.clone());
        rows.push(desired_managed_l3vxlan_status(
            l3vxlan,
            snapshot.and_then(|kernel| kernel.vxlans.get(&l3vxlan.name)),
            snapshot.is_some(),
            snapshot.is_some_and(|kernel| kernel.link_name_exists(&l3vxlan.name)),
        ));
    }
    for vlan_upper in managed.vlan_uppers() {
        desired.vlan_uppers.insert(vlan_upper.name.clone());
        rows.push(desired_managed_vlan_upper_status(
            vlan_upper,
            snapshot.and_then(|kernel| kernel.vlan_uppers.get(&vlan_upper.name)),
            snapshot.is_some(),
            snapshot.is_some_and(|kernel| kernel.link_name_exists(&vlan_upper.name)),
        ));
    }
    desired
}

/// Index a single named reason per bridge only if there is an orphan to
/// consider. A child scheduled for removal is still attached until a later
/// dump proves otherwise. Desired children count even before their create.
fn bridge_dependents<'a>(
    managed: &'a ManagedNetdevTable,
    snapshot: &'a KernelSnapshot,
) -> BTreeMap<&'a str, &'a str> {
    let mut users = BTreeMap::new();
    for (parent, child) in managed
        .vxlans()
        .map(|v| (&v.spec.bridge, &v.name))
        .chain(managed.svd_vxlans().map(|v| (&v.spec.bridge, &v.name)))
        .chain(managed.vlan_uppers().map(|v| (&v.spec.bridge, &v.name)))
    {
        users.entry(parent.as_str()).or_insert(child.as_str());
    }
    for (parent, names) in snapshot.master_slaves.iter() {
        if let Some(name) = names.first() {
            users.entry(parent.as_str()).or_insert(name.as_str());
        }
    }
    for (name, link) in &snapshot.vxlans {
        if let Some(parent) = link.bridge.as_deref().or(link.master.as_deref()) {
            users.entry(parent).or_insert(name);
        }
    }
    for (name, upper) in &snapshot.vlan_uppers {
        if let Some(parent) = upper.bridge.as_deref() {
            users.entry(parent).or_insert(name);
        }
    }
    users
}

fn unconfigured_managed_netdev_statuses(
    managed: &ManagedNetdevTable,
    snapshot: &KernelSnapshot,
    desired: &DesiredManagedNetdevNames,
    rows: &mut Vec<ManagedNetdevStatus>,
) {
    let dependents = std::cell::LazyCell::new(|| bridge_dependents(managed, snapshot));
    for (name, link) in &snapshot.links {
        if desired.bridges.contains(name) {
            continue;
        }
        // Normal path: the bridge-class stamps. ADR-0091 Decision 6 fallback:
        // if a bridge-kind link carries no bridge-class stamp but does carry a
        // rustbgpd stamp of another class, surface it (as owned-unsafe via the
        // kind's status fn) rather than silently dropping it.
        let mut stamps = rustbgpd_stamps_for_class(&link.altnames, ManagedNetdevClass::Bridge);
        if stamps.is_empty() {
            stamps = rustbgpd_stamps(&link.altnames);
        }
        if !stamps.is_empty() {
            rows.push(unconfigured_managed_bridge_status(
                name,
                link,
                stamps,
                managed.owner_token(),
                dependents.get(name.as_str()).copied(),
            ));
        }
    }
    for (name, link) in &snapshot.vxlans {
        push_unconfigured_vxlan_status(name, link, managed, desired, rows);
    }
    for (name, link) in &snapshot.vrfs {
        if desired.vrfs.contains(name) {
            continue;
        }
        // Normal path: the vrf-class stamps. ADR-0091 Decision 6 fallback: a
        // vrf-kind link carrying only a wrong-class rustbgpd stamp must still
        // surface (owned-unsafe), never be silently dropped.
        let mut stamps = rustbgpd_stamps_for_class(&link.altnames, ManagedNetdevClass::Vrf);
        if stamps.is_empty() {
            stamps = rustbgpd_stamps(&link.altnames);
        }
        if !stamps.is_empty() {
            rows.push(unconfigured_managed_vrf_status(
                name,
                link,
                stamps,
                managed.owner_token(),
            ));
        }
    }
    for (name, link) in &snapshot.vlan_uppers {
        if desired.vlan_uppers.contains(name) {
            continue;
        }
        let mut stamps = rustbgpd_stamps_for_class(&link.altnames, ManagedNetdevClass::VlanUpper);
        if stamps.is_empty() {
            stamps = rustbgpd_stamps(&link.altnames);
        }
        if !stamps.is_empty() {
            rows.push(unconfigured_managed_vlan_upper_status(
                name,
                link,
                stamps,
                managed.owner_token(),
            ));
        }
    }
}

fn push_unconfigured_vxlan_status(
    name: &str,
    link: &KernelVxlanLinkInfo,
    managed: &ManagedNetdevTable,
    desired: &DesiredManagedNetdevNames,
    rows: &mut Vec<ManagedNetdevStatus>,
) {
    // A vxlan-kind link legitimately hosts fixed-VNI, SVD, or L3VXLAN
    // classes, so class-matching emits are kept. Track whether any fired
    // so the all-class fallback below never double-emits on a link that already
    // produced a class row.
    let mut emitted = false;
    if !desired.vxlans.contains(name) {
        let stamps = rustbgpd_stamps_for_class(&link.altnames, ManagedNetdevClass::Vxlan);
        if !stamps.is_empty() {
            rows.push(unconfigured_managed_vxlan_status(
                name,
                link,
                stamps,
                managed.owner_token(),
            ));
            emitted = true;
        }
    }
    if !desired.l3vxlans.contains(name) {
        let stamps = rustbgpd_stamps_for_class(&link.altnames, ManagedNetdevClass::L3Vxlan);
        if !stamps.is_empty() {
            rows.push(unconfigured_managed_l3vxlan_status(
                name,
                link,
                stamps,
                managed.owner_token(),
            ));
            emitted = true;
        }
    }
    if !desired.svd_vxlans.contains(name) {
        let stamps = rustbgpd_stamps_for_class(&link.altnames, ManagedNetdevClass::SvdVxlan);
        if !stamps.is_empty() {
            rows.push(unconfigured_managed_svd_vxlan_status(
                name,
                link,
                stamps,
                managed.owner_token(),
            ));
            emitted = true;
        }
    }
    // ADR-0091 Decision 6: a vxlan-kind link carrying only a wrong-class
    // rustbgpd stamp (e.g. a `rustbgpd:bridge:...` / `rustbgpd:vrf:...`) must
    // still surface. Emit exactly ONE fallback row (reported as class Vxlan,
    // since this is a vxlan-kind link), never two. Only fire when the link is
    // unconfigured for every VXLAN-kind class: a desired row already has its
    // row from the desired-status pass, so skipping it here avoids a duplicate.
    let unconfigured = !desired.vxlans.contains(name)
        && !desired.svd_vxlans.contains(name)
        && !desired.l3vxlans.contains(name);
    if unconfigured && !emitted {
        let all = rustbgpd_stamps(&link.altnames);
        if !all.is_empty() {
            rows.push(unconfigured_managed_vxlan_status(
                name,
                link,
                all,
                managed.owner_token(),
            ));
        }
    }
}

fn compute_managed_netdev_ops(
    managed: &ManagedNetdevTable,
    snapshot: &KernelSnapshot,
) -> Vec<DataplaneOp> {
    let mut ops = Vec::new();
    let desired = compute_managed_netdev_create_ops(managed, snapshot, &mut ops);
    let Some(owner_token) = managed.owner_token() else {
        return ops;
    };

    compute_managed_netdev_orphan_reap_ops(managed, snapshot, &desired, owner_token, &mut ops);
    ops
}

#[expect(
    clippy::too_many_lines,
    reason = "one flat absent-or-ours-down arm per managed netdev class; splitting it hides the shared rule"
)]
fn compute_managed_netdev_create_ops(
    managed: &ManagedNetdevTable,
    snapshot: &KernelSnapshot,
    ops: &mut Vec<DataplaneOp>,
) -> DesiredManagedNetdevNames {
    let mut desired = DesiredManagedNetdevNames::default();

    for bridge in managed.bridges() {
        desired.bridges.insert(bridge.name.clone());
        let absent =
            !snapshot.links.contains_key(&bridge.name) && !snapshot.link_name_exists(&bridge.name);
        // LAN-2894: an exactly-ours bridge that is administratively down
        // gets the convergent Create again, whose adopt path raises it.
        let ours_down = snapshot.links.get(&bridge.name).is_some_and(|link| {
            !link.up
                && classify_managed_bridge_identity(bridge, link, &rustbgpd_stamps(&link.altnames))
                    .is_none()
        });
        if absent || ours_down {
            ops.push(DataplaneOp::CreateManagedBridge {
                name: bridge.name.clone(),
                vlan_filtering: bridge.vlan_filtering,
                ownership_stamp: bridge.ownership_stamp.clone(),
            });
        }
    }
    for vxlan in managed.vxlans() {
        desired.vxlans.insert(vxlan.name.clone());
        let absent =
            !snapshot.vxlans.contains_key(&vxlan.name) && !snapshot.link_name_exists(&vxlan.name);
        // LAN-2894: same convergent re-create for an exactly-ours VXLAN
        // that is administratively down.
        let ours_down = snapshot.vxlans.get(&vxlan.name).is_some_and(|link| {
            !link.up
                && classify_managed_vxlan_identity(vxlan, link, &rustbgpd_stamps(&link.altnames))
                    .is_none()
        });
        if absent || ours_down {
            ops.push(DataplaneOp::CreateManagedVxlan {
                name: vxlan.name.clone(),
                spec: vxlan.spec.clone(),
                ownership_stamp: vxlan.ownership_stamp.clone(),
            });
        }
    }
    for svd_vxlan in managed.svd_vxlans() {
        desired.svd_vxlans.insert(svd_vxlan.name.clone());
        match snapshot.vxlans.get(&svd_vxlan.name) {
            None if !snapshot.link_name_exists(&svd_vxlan.name) => {
                ops.push(DataplaneOp::CreateManagedSvdVxlan {
                    name: svd_vxlan.name.clone(),
                    spec: svd_vxlan.spec.clone(),
                    ownership_stamp: svd_vxlan.ownership_stamp.clone(),
                });
            }
            // LAN-290: a link that carries exactly our stamp but whose
            // bridge VLAN/tunnel bindings are missing is our own
            // incomplete creation (stamp landed, binding steps failed).
            // Re-emit the convergent Create so the completion steps are
            // retried instead of the link sitting incomplete forever.
            Some(link) if svd_stamped_ours_incomplete(svd_vxlan, link, snapshot) => {
                ops.push(DataplaneOp::CreateManagedSvdVxlan {
                    name: svd_vxlan.name.clone(),
                    spec: svd_vxlan.spec.clone(),
                    ownership_stamp: svd_vxlan.ownership_stamp.clone(),
                });
            }
            _ => {}
        }
    }
    for vrf in managed.vrfs() {
        desired.vrfs.insert(vrf.name.clone());
        let absent =
            !snapshot.vrfs.contains_key(&vrf.name) && !snapshot.link_name_exists(&vrf.name);
        let ours_down = snapshot
            .vrfs
            .get(&vrf.name)
            .is_some_and(|link| vrf_stamped_ours_down(vrf, link));
        if absent || ours_down {
            ops.push(DataplaneOp::CreateManagedVrf {
                name: vrf.name.clone(),
                spec: vrf.spec.clone(),
                ownership_stamp: vrf.ownership_stamp.clone(),
            });
        }
    }
    for l3vxlan in managed.l3vxlans() {
        desired.l3vxlans.insert(l3vxlan.name.clone());
        let absent = !snapshot.vxlans.contains_key(&l3vxlan.name)
            && !snapshot.link_name_exists(&l3vxlan.name);
        let ours_down = snapshot
            .vxlans
            .get(&l3vxlan.name)
            .is_some_and(|link| l3vxlan_stamped_ours_down(l3vxlan, link));
        if absent || ours_down {
            ops.push(DataplaneOp::CreateManagedL3Vxlan {
                name: l3vxlan.name.clone(),
                spec: l3vxlan.spec.clone(),
                ownership_stamp: l3vxlan.ownership_stamp.clone(),
            });
        }
    }
    for vlan_upper in managed.vlan_uppers() {
        desired.vlan_uppers.insert(vlan_upper.name.clone());
        match snapshot.vlan_uppers.get(&vlan_upper.name) {
            None if !snapshot.link_name_exists(&vlan_upper.name) => {
                ops.push(DataplaneOp::CreateManagedVlanUpper {
                    name: vlan_upper.name.clone(),
                    spec: vlan_upper.spec.clone(),
                    ownership_stamp: vlan_upper.ownership_stamp.clone(),
                });
            }
            // LAN-290: exactly-ours-stamped but administratively down —
            // the post-stamp set-up step failed. Re-emit the convergent
            // Create so the completion step is retried.
            Some(link) if vlan_upper_stamped_ours_incomplete(vlan_upper, link) => {
                ops.push(DataplaneOp::CreateManagedVlanUpper {
                    name: vlan_upper.name.clone(),
                    spec: vlan_upper.spec.clone(),
                    ownership_stamp: vlan_upper.ownership_stamp.clone(),
                });
            }
            _ => {}
        }
    }

    desired
}

/// A desired SVD VXLAN that exists, is exclusively ours (exactly one
/// rustbgpd stamp, equal to the expected one), and whose protected link
/// attrs all match — but which is administratively down (LAN-2951) or
/// whose bridge VLAN/tunnel bindings are not fully observed (a partial
/// creation). Admin state is not a protected attribute, so it is safe to
/// re-run the convergent Create, whose adopt path raises the link.
fn svd_stamped_ours_incomplete(
    svd_vxlan: &ManagedSvdVxlanNetdev,
    link: &KernelVxlanLinkInfo,
    snapshot: &KernelSnapshot,
) -> bool {
    let stamps = rustbgpd_stamps(&link.altnames);
    if stamps.len() != 1 || stamps[0] != svd_vxlan.ownership_stamp {
        return false;
    }
    if classify_svd_protected_attrs(svd_vxlan, link).is_some() {
        return false;
    }
    !link.up
        || !snapshot
            .links
            .get(&svd_vxlan.spec.bridge)
            .is_some_and(|bridge| {
                svd_vlan_bindings_present(
                    &bridge.vlans,
                    &bridge.port_vlan_inventory,
                    link.ifindex,
                    &link.name,
                    &svd_vxlan.spec.bindings,
                )
            })
}

/// LAN-2951: a desired VRF that is administratively down but otherwise
/// exactly ours (its stamp and protected attrs classify owned-safe once
/// raised). Admin state is not a protected attribute, so the convergent
/// Create may run again; its adopt path raises the link.
fn vrf_stamped_ours_down(vrf: &ManagedVrfNetdev, link: &KernelVrfLinkInfo) -> bool {
    let mut raised = link.clone();
    raised.up = true;
    !link.up
        && classify_desired_managed_vrf(vrf, &raised, &rustbgpd_stamps(&link.altnames)).0
            == ManagedNetdevState::OwnedSafe
}

/// LAN-2951: the L3VXLAN counterpart of [`vrf_stamped_ours_down`].
fn l3vxlan_stamped_ours_down(l3vxlan: &ManagedL3VxlanNetdev, link: &KernelVxlanLinkInfo) -> bool {
    let mut raised = link.clone();
    raised.up = true;
    !link.up
        && classify_desired_managed_l3vxlan(l3vxlan, &raised, &rustbgpd_stamps(&link.altnames)).0
            == ManagedNetdevState::OwnedSafe
}

/// A desired VLAN upper that exists with exactly our stamp and matching
/// bridge/VLAN attrs, but is administratively down — the post-stamp
/// set-up completion step failed. Safe to re-run the convergent Create.
fn vlan_upper_stamped_ours_incomplete(
    vlan_upper: &ManagedVlanUpperNetdev,
    link: &KernelVlanUpperLinkInfo,
) -> bool {
    let stamps = rustbgpd_stamps(&link.altnames);
    stamps.len() == 1
        && stamps[0] == vlan_upper.ownership_stamp
        && link.bridge.as_deref() == Some(vlan_upper.spec.bridge.as_str())
        && link.vlan == Some(vlan_upper.spec.vlan)
        && !link.up
}

fn compute_managed_netdev_orphan_reap_ops(
    managed: &ManagedNetdevTable,
    snapshot: &KernelSnapshot,
    desired: &DesiredManagedNetdevNames,
    owner_token: &str,
    ops: &mut Vec<DataplaneOp>,
) {
    for (name, link) in &snapshot.vlan_uppers {
        if desired.vlan_uppers.contains(name) {
            continue;
        }
        if let Some(ownership_stamp) = safe_orphan_vlan_upper_stamp_for_owner(link, owner_token) {
            ops.push(DataplaneOp::RemoveManagedVlanUpper {
                name: name.clone(),
                ownership_stamp,
            });
        }
    }
    let dependents = std::cell::LazyCell::new(|| bridge_dependents(managed, snapshot));
    for (name, link) in &snapshot.links {
        if desired.bridges.contains(name) {
            continue;
        }
        if let Some(ownership_stamp) = safe_orphan_bridge_stamp_for_owner(link, owner_token)
            && !dependents.contains_key(name.as_str())
        {
            ops.push(DataplaneOp::RemoveManagedBridge {
                name: name.clone(),
                ownership_stamp,
            });
        }
    }
    for (name, link) in &snapshot.vxlans {
        if desired.vxlans.contains(name) {
            continue;
        }
        if let Some(ownership_stamp) = safe_orphan_vxlan_stamp_for_owner(link, owner_token) {
            ops.push(DataplaneOp::RemoveManagedVxlan {
                name: name.clone(),
                ownership_stamp,
            });
        }
    }
    for (name, link) in &snapshot.vxlans {
        if desired.svd_vxlans.contains(name) {
            continue;
        }
        if let Some(ownership_stamp) = safe_orphan_svd_vxlan_stamp_for_owner(link, owner_token) {
            ops.push(DataplaneOp::RemoveManagedSvdVxlan {
                name: name.clone(),
                ownership_stamp,
            });
        }
    }
    for (name, link) in &snapshot.vxlans {
        if desired.l3vxlans.contains(name) {
            continue;
        }
        if let Some(ownership_stamp) = safe_orphan_l3vxlan_stamp_for_owner(link, owner_token) {
            ops.push(DataplaneOp::RemoveManagedL3Vxlan {
                name: name.clone(),
                ownership_stamp,
            });
        }
    }
    for (name, link) in &snapshot.vrfs {
        if desired.vrfs.contains(name) {
            continue;
        }
        let Some(ownership_stamp) = safe_orphan_vrf_stamp_for_owner(link, owner_token) else {
            continue;
        };
        // Even a scheduled L3VXLAN removal can fail. Reap the VRF only
        // once a later dump confirms every slave is gone.
        if snapshot.master_slaves.contains_key(name)
            || snapshot
                .vxlans
                .values()
                .any(|link| link.master.as_deref() == Some(name))
        {
            continue;
        }
        ops.push(DataplaneOp::RemoveManagedVrf {
            name: name.clone(),
            ownership_stamp,
        });
    }
}

fn desired_managed_bridge_status(
    bridge: &ManagedBridgeNetdev,
    link: Option<&KernelLinkInfo>,
    snapshot_available: bool,
    name_occupied: bool,
) -> ManagedNetdevStatus {
    let Some(link) = link else {
        let (state, reason) = if snapshot_available {
            if name_occupied {
                (
                    ManagedNetdevState::ForeignPresent,
                    "desired bridge name is occupied by a non-bridge link".to_string(),
                )
            } else {
                (
                    ManagedNetdevState::DesiredAbsent,
                    "bridge is not present".to_string(),
                )
            }
        } else {
            (
                ManagedNetdevState::Unknown,
                "kernel snapshot unavailable".to_string(),
            )
        };
        return ManagedNetdevStatus {
            class: ManagedNetdevClass::Bridge,
            name: bridge.name.clone(),
            desired: true,
            ownership_stamp: Some(bridge.ownership_stamp.clone()),
            state,
            reason,
            ifindex: None,
            observed_vlan_filtering: None,
            observed_vni: None,
            observed_vlan: None,
            observed_local_ip: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: None,
            observed_table_id: None,
            observed_up: None,
            observed_master: None,
            observed_router_mac: None,
            observed_stamps: Vec::new(),
        };
    };

    let observed_stamps = rustbgpd_stamps(&link.altnames);
    let (state, reason) = classify_desired_managed_bridge(bridge, link, &observed_stamps);
    ManagedNetdevStatus {
        class: ManagedNetdevClass::Bridge,
        name: bridge.name.clone(),
        desired: true,
        ownership_stamp: Some(bridge.ownership_stamp.clone()),
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: Some(link.vlan_filtering),
        observed_vni: None,
        observed_vlan: None,
        observed_local_ip: None,
        observed_dstport: None,
        observed_learning_disabled: None,
        observed_collect_metadata: None,
        observed_vnifilter: None,
        observed_bridge: None,
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: None,
        observed_router_mac: None,
        observed_stamps,
    }
}

fn classify_desired_managed_bridge(
    bridge: &ManagedBridgeNetdev,
    link: &KernelLinkInfo,
    observed_stamps: &[String],
) -> (ManagedNetdevState, String) {
    if let Some(outcome) = classify_managed_bridge_identity(bridge, link, observed_stamps) {
        return outcome;
    }
    if !link.up {
        return (
            ManagedNetdevState::OwnedUnsafe,
            "bridge is administratively down; managed lifecycle requires UP".to_string(),
        );
    }
    (ManagedNetdevState::OwnedSafe, String::new())
}

fn classify_managed_bridge_identity(
    bridge: &ManagedBridgeNetdev,
    link: &KernelLinkInfo,
    observed_stamps: &[String],
) -> Option<(ManagedNetdevState, String)> {
    let has_expected_stamp = observed_stamps
        .iter()
        .any(|stamp| stamp == &bridge.ownership_stamp);
    if !has_expected_stamp {
        return Some(if observed_stamps.is_empty() {
            (
                ManagedNetdevState::ForeignPresent,
                "bridge exists without the expected rustbgpd ownership stamp".to_string(),
            )
        } else {
            (
                ManagedNetdevState::OwnedUnsafe,
                format!(
                    "bridge carries rustbgpd ownership stamp(s) but not expected stamp {:?}",
                    bridge.ownership_stamp
                ),
            )
        });
    }
    if observed_stamps.len() != 1 {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "bridge carries expected ownership stamp plus additional rustbgpd stamp(s): {observed_stamps:?}"
            ),
        ));
    }
    if link.vlan_filtering != bridge.vlan_filtering {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "vlan_filtering mismatch: observed {}, desired {}",
                link.vlan_filtering, bridge.vlan_filtering
            ),
        ));
    }
    None
}

fn unconfigured_managed_bridge_status(
    name: &str,
    link: &KernelLinkInfo,
    observed_stamps: Vec<String>,
    owner_token: Option<&str>,
    dependent: Option<&str>,
) -> ManagedNetdevStatus {
    let safe_orphan =
        owner_token.is_none_or(|owner| safe_orphan_bridge_stamp_for_owner(link, owner).is_some());
    let (state, reason) = if safe_orphan {
        (
            ManagedNetdevState::Orphaned,
            dependent.map_or_else(
                || "rustbgpd-stamped bridge is not configured".to_string(),
                |child| {
                    format!("rustbgpd-stamped bridge is not configured; reap blocked by {child}")
                },
            ),
        )
    } else {
        (
            ManagedNetdevState::OwnedUnsafe,
            "rustbgpd-stamped bridge is not configured and not a safe single-owner orphan \
             (wrong class, multiple stamps, or stamp/name mismatch)"
                .to_string(),
        )
    };
    ManagedNetdevStatus {
        class: ManagedNetdevClass::Bridge,
        name: name.to_string(),
        desired: false,
        ownership_stamp: None,
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: Some(link.vlan_filtering),
        observed_vni: None,
        observed_vlan: None,
        observed_local_ip: None,
        observed_dstport: None,
        observed_learning_disabled: None,
        observed_collect_metadata: None,
        observed_vnifilter: None,
        observed_bridge: None,
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: None,
        observed_router_mac: None,
        observed_stamps,
    }
}

fn desired_managed_vxlan_status(
    vxlan: &ManagedVxlanNetdev,
    link: Option<&KernelVxlanLinkInfo>,
    snapshot_available: bool,
    name_occupied: bool,
) -> ManagedNetdevStatus {
    let Some(link) = link else {
        let (state, reason) = if snapshot_available {
            if name_occupied {
                (
                    ManagedNetdevState::ForeignPresent,
                    "desired VXLAN name is occupied by a non-VXLAN link".to_string(),
                )
            } else {
                (
                    ManagedNetdevState::DesiredAbsent,
                    "VXLAN is not present".to_string(),
                )
            }
        } else {
            (
                ManagedNetdevState::Unknown,
                "kernel snapshot unavailable".to_string(),
            )
        };
        return ManagedNetdevStatus {
            class: ManagedNetdevClass::Vxlan,
            name: vxlan.name.clone(),
            desired: true,
            ownership_stamp: Some(vxlan.ownership_stamp.clone()),
            state,
            reason,
            ifindex: None,
            observed_vlan_filtering: None,
            observed_vni: None,
            observed_vlan: None,
            observed_local_ip: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: None,
            observed_table_id: None,
            observed_up: None,
            observed_master: None,
            observed_router_mac: None,
            observed_stamps: Vec::new(),
        };
    };

    let observed_stamps = rustbgpd_stamps(&link.altnames);
    let (state, reason) = classify_desired_managed_vxlan(vxlan, link, &observed_stamps);
    ManagedNetdevStatus {
        class: ManagedNetdevClass::Vxlan,
        name: vxlan.name.clone(),
        desired: true,
        ownership_stamp: Some(vxlan.ownership_stamp.clone()),
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: link.vni,
        observed_vlan: None,
        observed_local_ip: link.local_ip,
        observed_dstport: link.dstport,
        observed_learning_disabled: link.learning_disabled,
        observed_collect_metadata: Some(link.collect_metadata),
        observed_vnifilter: Some(link.vnifilter),
        observed_bridge: link.bridge.clone(),
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: None,
        observed_router_mac: None,
        observed_stamps,
    }
}

fn classify_desired_managed_vxlan(
    vxlan: &ManagedVxlanNetdev,
    link: &KernelVxlanLinkInfo,
    observed_stamps: &[String],
) -> (ManagedNetdevState, String) {
    if let Some(outcome) = classify_managed_vxlan_identity(vxlan, link, observed_stamps) {
        return outcome;
    }
    if !link.up {
        return (
            ManagedNetdevState::OwnedUnsafe,
            "VXLAN is administratively down; managed lifecycle requires UP".to_string(),
        );
    }
    (ManagedNetdevState::OwnedSafe, String::new())
}

fn classify_managed_vxlan_identity(
    vxlan: &ManagedVxlanNetdev,
    link: &KernelVxlanLinkInfo,
    observed_stamps: &[String],
) -> Option<(ManagedNetdevState, String)> {
    let has_expected_stamp = observed_stamps
        .iter()
        .any(|stamp| stamp == &vxlan.ownership_stamp);
    if !has_expected_stamp {
        return Some(if observed_stamps.is_empty() {
            (
                ManagedNetdevState::ForeignPresent,
                "VXLAN exists without the expected rustbgpd ownership stamp".to_string(),
            )
        } else {
            (
                ManagedNetdevState::OwnedUnsafe,
                format!(
                    "VXLAN carries rustbgpd ownership stamp(s) but not expected stamp {:?}",
                    vxlan.ownership_stamp
                ),
            )
        });
    }
    if observed_stamps.len() != 1 {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "VXLAN carries expected ownership stamp plus additional rustbgpd stamp(s): {observed_stamps:?}"
            ),
        ));
    }
    if link.vni != Some(vxlan.spec.vni) {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "vni mismatch: observed {:?}, desired {}",
                link.vni, vxlan.spec.vni
            ),
        ));
    }
    if link.local_ip != Some(vxlan.spec.local_ip) {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "local IP mismatch: observed {:?}, desired {}",
                link.local_ip, vxlan.spec.local_ip
            ),
        ));
    }
    if link.dstport != Some(vxlan.spec.dstport) {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "dstport mismatch: observed {:?}, desired {}",
                link.dstport, vxlan.spec.dstport
            ),
        ));
    }
    if link.learning_disabled != Some(true) {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "learning mismatch: observed {:?}, desired nolearning",
                link.learning_disabled
            ),
        ));
    }
    if link.collect_metadata {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            "collect-metadata/external VXLAN is outside fixed-VNI lifecycle scope".to_string(),
        ));
    }
    if link.vnifilter {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            "vnifilter is enabled; fixed-VNI lifecycle requires vnifilter off".to_string(),
        ));
    }
    if link.bridge.as_deref() != Some(vxlan.spec.bridge.as_str()) {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "bridge attachment mismatch: observed {:?}, desired {}",
                link.bridge, vxlan.spec.bridge
            ),
        ));
    }
    None
}

fn unconfigured_managed_vxlan_status(
    name: &str,
    link: &KernelVxlanLinkInfo,
    observed_stamps: Vec<String>,
    owner_token: Option<&str>,
) -> ManagedNetdevStatus {
    let safe_orphan =
        owner_token.is_none_or(|owner| safe_orphan_vxlan_stamp_for_owner(link, owner).is_some());
    let (state, reason) = if safe_orphan {
        (
            ManagedNetdevState::Orphaned,
            "rustbgpd-stamped VXLAN is not configured".to_string(),
        )
    } else {
        (
            ManagedNetdevState::OwnedUnsafe,
            "rustbgpd-stamped VXLAN is not configured and not a safe single-owner orphan \
             (wrong class, multiple stamps, or stamp/name mismatch)"
                .to_string(),
        )
    };
    ManagedNetdevStatus {
        class: ManagedNetdevClass::Vxlan,
        name: name.to_string(),
        desired: false,
        ownership_stamp: None,
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: link.vni,
        observed_vlan: None,
        observed_local_ip: link.local_ip,
        observed_dstport: link.dstport,
        observed_learning_disabled: link.learning_disabled,
        observed_collect_metadata: Some(link.collect_metadata),
        observed_vnifilter: Some(link.vnifilter),
        observed_bridge: link.bridge.clone(),
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: None,
        observed_router_mac: None,
        observed_stamps,
    }
}

fn desired_managed_svd_vxlan_status(
    svd_vxlan: &ManagedSvdVxlanNetdev,
    link: Option<&KernelVxlanLinkInfo>,
    bridge: Option<&KernelLinkInfo>,
    snapshot_available: bool,
    name_occupied: bool,
) -> ManagedNetdevStatus {
    let Some(link) = link else {
        let (state, reason) = if snapshot_available {
            if name_occupied {
                (
                    ManagedNetdevState::ForeignPresent,
                    "desired SVD VXLAN name is occupied by a non-VXLAN link".to_string(),
                )
            } else {
                (
                    ManagedNetdevState::DesiredAbsent,
                    "SVD VXLAN is not present".to_string(),
                )
            }
        } else {
            (
                ManagedNetdevState::Unknown,
                "kernel snapshot unavailable".to_string(),
            )
        };
        return ManagedNetdevStatus {
            class: ManagedNetdevClass::SvdVxlan,
            name: svd_vxlan.name.clone(),
            desired: true,
            ownership_stamp: Some(svd_vxlan.ownership_stamp.clone()),
            state,
            reason,
            ifindex: None,
            observed_vlan_filtering: None,
            observed_vni: None,
            observed_vlan: None,
            observed_local_ip: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: None,
            observed_table_id: None,
            observed_up: None,
            observed_master: None,
            observed_router_mac: None,
            observed_stamps: Vec::new(),
        };
    };

    let observed_stamps = rustbgpd_stamps(&link.altnames);
    let (state, reason) =
        classify_desired_managed_svd_vxlan(svd_vxlan, link, bridge, &observed_stamps);
    ManagedNetdevStatus {
        class: ManagedNetdevClass::SvdVxlan,
        name: svd_vxlan.name.clone(),
        desired: true,
        ownership_stamp: Some(svd_vxlan.ownership_stamp.clone()),
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: link.vni,
        observed_vlan: None,
        observed_local_ip: link.local_ip,
        observed_dstport: link.dstport,
        observed_learning_disabled: link.learning_disabled,
        observed_collect_metadata: Some(link.collect_metadata),
        observed_vnifilter: Some(link.vnifilter),
        observed_bridge: link.bridge.clone(),
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: link.master.clone(),
        observed_router_mac: link.mac,
        observed_stamps,
    }
}

fn classify_desired_managed_svd_vxlan(
    svd_vxlan: &ManagedSvdVxlanNetdev,
    link: &KernelVxlanLinkInfo,
    bridge: Option<&KernelLinkInfo>,
    observed_stamps: &[String],
) -> (ManagedNetdevState, String) {
    if let Some(result) = classify_svd_stamp_state(svd_vxlan, observed_stamps) {
        return result;
    }
    if let Some(result) = classify_svd_link_attrs(svd_vxlan, link) {
        return result;
    }
    let Some(bridge) = bridge else {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "bridge {} is missing or not observable",
                svd_vxlan.spec.bridge
            ),
        );
    };
    if !svd_vlan_bindings_present(
        &bridge.vlans,
        &bridge.port_vlan_inventory,
        link.ifindex,
        &link.name,
        &svd_vxlan.spec.bindings,
    ) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            "bridge VLAN/tunnel mappings do not match desired SVD bindings".to_string(),
        );
    }
    (ManagedNetdevState::OwnedSafe, String::new())
}

fn classify_svd_stamp_state(
    svd_vxlan: &ManagedSvdVxlanNetdev,
    observed_stamps: &[String],
) -> Option<(ManagedNetdevState, String)> {
    let has_expected_stamp = observed_stamps
        .iter()
        .any(|stamp| stamp == &svd_vxlan.ownership_stamp);
    if !has_expected_stamp {
        return Some(if observed_stamps.is_empty() {
            (
                ManagedNetdevState::ForeignPresent,
                "SVD VXLAN exists without the expected rustbgpd ownership stamp".to_string(),
            )
        } else {
            (
                ManagedNetdevState::OwnedUnsafe,
                format!(
                    "SVD VXLAN carries rustbgpd ownership stamp(s) but not expected stamp {:?}",
                    svd_vxlan.ownership_stamp
                ),
            )
        });
    }
    (observed_stamps.len() != 1).then(|| {
        (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "SVD VXLAN carries expected ownership stamp plus additional rustbgpd stamp(s): {observed_stamps:?}"
            ),
        )
    })
}

fn classify_svd_link_attrs(
    svd_vxlan: &ManagedSvdVxlanNetdev,
    link: &KernelVxlanLinkInfo,
) -> Option<(ManagedNetdevState, String)> {
    if let Some(result) = classify_svd_protected_attrs(svd_vxlan, link) {
        return Some(result);
    }
    (!link.up).then(|| {
        (
            ManagedNetdevState::OwnedUnsafe,
            "SVD VXLAN is administratively down; managed lifecycle requires UP".to_string(),
        )
    })
}

fn classify_svd_protected_attrs(
    svd_vxlan: &ManagedSvdVxlanNetdev,
    link: &KernelVxlanLinkInfo,
) -> Option<(ManagedNetdevState, String)> {
    if !link.has_no_fixed_vni() {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "fixed VNI mismatch: observed {:?}, desired collect-metadata/external",
                link.vni
            ),
        ));
    }
    if link.local_ip != svd_vxlan.spec.local_ip {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "local IP mismatch: observed {:?}, desired {:?}",
                link.local_ip, svd_vxlan.spec.local_ip
            ),
        ));
    }
    if link.dstport != Some(svd_vxlan.spec.dstport) {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "dstport mismatch: observed {:?}, desired {}",
                link.dstport, svd_vxlan.spec.dstport
            ),
        ));
    }
    if link.learning_disabled != Some(true) {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "learning mismatch: observed {:?}, desired nolearning",
                link.learning_disabled
            ),
        ));
    }
    if !link.collect_metadata {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            "collect-metadata/external mode is disabled; SVD lifecycle requires it".to_string(),
        ));
    }
    if !link.vnifilter {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            "vnifilter is disabled; SVD lifecycle requires it".to_string(),
        ));
    }
    if link.bridge.as_deref() != Some(svd_vxlan.spec.bridge.as_str()) {
        return Some((
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "bridge attachment mismatch: observed {:?}, desired {}",
                link.bridge, svd_vxlan.spec.bridge
            ),
        ));
    }
    None
}

fn unconfigured_managed_svd_vxlan_status(
    name: &str,
    link: &KernelVxlanLinkInfo,
    observed_stamps: Vec<String>,
    owner_token: Option<&str>,
) -> ManagedNetdevStatus {
    let safe_orphan = owner_token
        .is_none_or(|owner| safe_orphan_svd_vxlan_stamp_for_owner(link, owner).is_some());
    let (state, reason) = if safe_orphan {
        (
            ManagedNetdevState::Orphaned,
            "rustbgpd-stamped SVD VXLAN is not configured".to_string(),
        )
    } else {
        (
            ManagedNetdevState::OwnedUnsafe,
            "rustbgpd-stamped SVD VXLAN is not configured and not a safe single-owner orphan \
             (wrong class, multiple stamps, stamp/name mismatch, or protected mode drift)"
                .to_string(),
        )
    };
    ManagedNetdevStatus {
        class: ManagedNetdevClass::SvdVxlan,
        name: name.to_string(),
        desired: false,
        ownership_stamp: None,
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: link.vni,
        observed_vlan: None,
        observed_local_ip: link.local_ip,
        observed_dstport: link.dstport,
        observed_learning_disabled: link.learning_disabled,
        observed_collect_metadata: Some(link.collect_metadata),
        observed_vnifilter: Some(link.vnifilter),
        observed_bridge: link.bridge.clone(),
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: link.master.clone(),
        observed_router_mac: link.mac,
        observed_stamps,
    }
}

fn desired_managed_vrf_status(
    vrf: &ManagedVrfNetdev,
    link: Option<&KernelVrfLinkInfo>,
    snapshot_available: bool,
    name_occupied: bool,
) -> ManagedNetdevStatus {
    let Some(link) = link else {
        let (state, reason) = if snapshot_available {
            if name_occupied {
                (
                    ManagedNetdevState::ForeignPresent,
                    "desired VRF name is occupied by a non-VRF link".to_string(),
                )
            } else {
                (
                    ManagedNetdevState::DesiredAbsent,
                    "VRF is not present".to_string(),
                )
            }
        } else {
            (
                ManagedNetdevState::Unknown,
                "kernel snapshot unavailable".to_string(),
            )
        };
        return ManagedNetdevStatus {
            class: ManagedNetdevClass::Vrf,
            name: vrf.name.clone(),
            desired: true,
            ownership_stamp: Some(vrf.ownership_stamp.clone()),
            state,
            reason,
            ifindex: None,
            observed_vlan_filtering: None,
            observed_vni: None,
            observed_vlan: None,
            observed_local_ip: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: None,
            observed_table_id: None,
            observed_up: None,
            observed_master: None,
            observed_router_mac: None,
            observed_stamps: Vec::new(),
        };
    };

    let observed_stamps = rustbgpd_stamps(&link.altnames);
    let (state, reason) = classify_desired_managed_vrf(vrf, link, &observed_stamps);
    ManagedNetdevStatus {
        class: ManagedNetdevClass::Vrf,
        name: vrf.name.clone(),
        desired: true,
        ownership_stamp: Some(vrf.ownership_stamp.clone()),
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: None,
        observed_vlan: None,
        observed_local_ip: None,
        observed_dstport: None,
        observed_learning_disabled: None,
        observed_collect_metadata: None,
        observed_vnifilter: None,
        observed_bridge: None,
        observed_table_id: link.table_id,
        observed_up: Some(link.up),
        observed_master: None,
        observed_router_mac: None,
        observed_stamps,
    }
}

fn classify_desired_managed_vrf(
    vrf: &ManagedVrfNetdev,
    link: &KernelVrfLinkInfo,
    observed_stamps: &[String],
) -> (ManagedNetdevState, String) {
    let has_expected_stamp = observed_stamps
        .iter()
        .any(|stamp| stamp == &vrf.ownership_stamp);
    if !has_expected_stamp {
        return if observed_stamps.is_empty() {
            (
                ManagedNetdevState::ForeignPresent,
                "VRF exists without the expected rustbgpd ownership stamp".to_string(),
            )
        } else {
            (
                ManagedNetdevState::OwnedUnsafe,
                format!(
                    "VRF carries rustbgpd ownership stamp(s) but not expected stamp {:?}",
                    vrf.ownership_stamp
                ),
            )
        };
    }
    if observed_stamps.len() != 1 {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "VRF carries expected ownership stamp plus additional rustbgpd stamp(s): {observed_stamps:?}"
            ),
        );
    }
    if link.table_id != Some(vrf.spec.table_id) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "table_id mismatch: observed {:?}, desired {}",
                link.table_id, vrf.spec.table_id
            ),
        );
    }
    if !link.up {
        return (
            ManagedNetdevState::OwnedUnsafe,
            "VRF is administratively down; managed lifecycle requires UP".to_string(),
        );
    }
    (ManagedNetdevState::OwnedSafe, String::new())
}

fn unconfigured_managed_vrf_status(
    name: &str,
    link: &KernelVrfLinkInfo,
    observed_stamps: Vec<String>,
    owner_token: Option<&str>,
) -> ManagedNetdevStatus {
    let safe_orphan =
        owner_token.is_none_or(|owner| safe_orphan_vrf_stamp_for_owner(link, owner).is_some());
    let (state, reason) = if safe_orphan {
        (
            ManagedNetdevState::Orphaned,
            "rustbgpd-stamped VRF is not configured".to_string(),
        )
    } else {
        (
            ManagedNetdevState::OwnedUnsafe,
            "rustbgpd-stamped VRF is not configured and not a safe single-owner orphan \
             (wrong class, multiple stamps, or stamp/name mismatch)"
                .to_string(),
        )
    };
    ManagedNetdevStatus {
        class: ManagedNetdevClass::Vrf,
        name: name.to_string(),
        desired: false,
        ownership_stamp: None,
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: None,
        observed_vlan: None,
        observed_local_ip: None,
        observed_dstport: None,
        observed_learning_disabled: None,
        observed_collect_metadata: None,
        observed_vnifilter: None,
        observed_bridge: None,
        observed_table_id: link.table_id,
        observed_up: Some(link.up),
        observed_master: None,
        observed_router_mac: None,
        observed_stamps,
    }
}

fn desired_managed_l3vxlan_status(
    l3vxlan: &ManagedL3VxlanNetdev,
    link: Option<&KernelVxlanLinkInfo>,
    snapshot_available: bool,
    name_occupied: bool,
) -> ManagedNetdevStatus {
    let Some(link) = link else {
        let (state, reason) = if snapshot_available {
            if name_occupied {
                (
                    ManagedNetdevState::ForeignPresent,
                    "desired L3VXLAN name is occupied by a non-VXLAN link".to_string(),
                )
            } else {
                (
                    ManagedNetdevState::DesiredAbsent,
                    "L3VXLAN is not present".to_string(),
                )
            }
        } else {
            (
                ManagedNetdevState::Unknown,
                "kernel snapshot unavailable".to_string(),
            )
        };
        return ManagedNetdevStatus {
            class: ManagedNetdevClass::L3Vxlan,
            name: l3vxlan.name.clone(),
            desired: true,
            ownership_stamp: Some(l3vxlan.ownership_stamp.clone()),
            state,
            reason,
            ifindex: None,
            observed_vlan_filtering: None,
            observed_vni: None,
            observed_vlan: None,
            observed_local_ip: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: None,
            observed_table_id: None,
            observed_up: None,
            observed_master: None,
            observed_router_mac: None,
            observed_stamps: Vec::new(),
        };
    };

    let observed_stamps = rustbgpd_stamps(&link.altnames);
    let (state, reason) = classify_desired_managed_l3vxlan(l3vxlan, link, &observed_stamps);
    ManagedNetdevStatus {
        class: ManagedNetdevClass::L3Vxlan,
        name: l3vxlan.name.clone(),
        desired: true,
        ownership_stamp: Some(l3vxlan.ownership_stamp.clone()),
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: link.vni,
        observed_vlan: None,
        observed_local_ip: link.local_ip,
        observed_dstport: link.dstport,
        observed_learning_disabled: link.learning_disabled,
        observed_collect_metadata: Some(link.collect_metadata),
        observed_vnifilter: Some(link.vnifilter),
        observed_bridge: None,
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: link.master.clone(),
        observed_router_mac: link.mac,
        observed_stamps,
    }
}

fn classify_desired_managed_l3vxlan(
    l3vxlan: &ManagedL3VxlanNetdev,
    link: &KernelVxlanLinkInfo,
    observed_stamps: &[String],
) -> (ManagedNetdevState, String) {
    let has_expected_stamp = observed_stamps
        .iter()
        .any(|stamp| stamp == &l3vxlan.ownership_stamp);
    if !has_expected_stamp {
        return if observed_stamps.is_empty() {
            (
                ManagedNetdevState::ForeignPresent,
                "L3VXLAN exists without the expected rustbgpd ownership stamp".to_string(),
            )
        } else {
            (
                ManagedNetdevState::OwnedUnsafe,
                format!(
                    "L3VXLAN carries rustbgpd ownership stamp(s) but not expected stamp {:?}",
                    l3vxlan.ownership_stamp
                ),
            )
        };
    }
    if observed_stamps.len() != 1 {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "L3VXLAN carries expected ownership stamp plus additional rustbgpd stamp(s): {observed_stamps:?}"
            ),
        );
    }
    if link.vni != Some(l3vxlan.spec.vni) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "vni mismatch: observed {:?}, desired {}",
                link.vni, l3vxlan.spec.vni
            ),
        );
    }
    if link.local_ip != Some(l3vxlan.spec.local_ip) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "local IP mismatch: observed {:?}, desired {}",
                link.local_ip, l3vxlan.spec.local_ip
            ),
        );
    }
    if link.dstport != Some(l3vxlan.spec.dstport) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "dstport mismatch: observed {:?}, desired {}",
                link.dstport, l3vxlan.spec.dstport
            ),
        );
    }
    if link.learning_disabled != Some(true) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "learning mismatch: observed {:?}, desired nolearning",
                link.learning_disabled
            ),
        );
    }
    if link.collect_metadata {
        return (
            ManagedNetdevState::OwnedUnsafe,
            "collect-metadata/external VXLAN is outside L3VXLAN lifecycle scope".to_string(),
        );
    }
    if link.vnifilter {
        return (
            ManagedNetdevState::OwnedUnsafe,
            "vnifilter is enabled; L3VXLAN lifecycle requires vnifilter off".to_string(),
        );
    }
    if link.master.as_deref() != Some(l3vxlan.spec.vrf.as_str()) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "VRF attachment mismatch: observed {:?}, desired {}",
                link.master, l3vxlan.spec.vrf
            ),
        );
    }
    if link.mac != Some(l3vxlan.spec.router_mac) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "router MAC mismatch: observed {:?}, desired {:?}",
                link.mac, l3vxlan.spec.router_mac
            ),
        );
    }
    if !link.up {
        return (
            ManagedNetdevState::OwnedUnsafe,
            "L3VXLAN is administratively down; managed lifecycle requires UP".to_string(),
        );
    }
    (ManagedNetdevState::OwnedSafe, String::new())
}

fn unconfigured_managed_l3vxlan_status(
    name: &str,
    link: &KernelVxlanLinkInfo,
    observed_stamps: Vec<String>,
    owner_token: Option<&str>,
) -> ManagedNetdevStatus {
    let safe_orphan =
        owner_token.is_none_or(|owner| safe_orphan_l3vxlan_stamp_for_owner(link, owner).is_some());
    let (state, reason) = if safe_orphan {
        (
            ManagedNetdevState::Orphaned,
            "rustbgpd-stamped L3VXLAN is not configured".to_string(),
        )
    } else {
        (
            ManagedNetdevState::OwnedUnsafe,
            "rustbgpd-stamped L3VXLAN is not configured and not a safe single-owner orphan \
             (wrong class, multiple stamps, or stamp/name mismatch)"
                .to_string(),
        )
    };
    ManagedNetdevStatus {
        class: ManagedNetdevClass::L3Vxlan,
        name: name.to_string(),
        desired: false,
        ownership_stamp: None,
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: link.vni,
        observed_vlan: None,
        observed_local_ip: link.local_ip,
        observed_dstport: link.dstport,
        observed_learning_disabled: link.learning_disabled,
        observed_collect_metadata: Some(link.collect_metadata),
        observed_vnifilter: Some(link.vnifilter),
        observed_bridge: None,
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: link.master.clone(),
        observed_router_mac: link.mac,
        observed_stamps,
    }
}

fn desired_managed_vlan_upper_status(
    vlan_upper: &ManagedVlanUpperNetdev,
    link: Option<&KernelVlanUpperLinkInfo>,
    snapshot_available: bool,
    name_occupied: bool,
) -> ManagedNetdevStatus {
    let Some(link) = link else {
        let (state, reason) = if snapshot_available {
            if name_occupied {
                (
                    ManagedNetdevState::ForeignPresent,
                    "desired VLAN upper name is occupied by a non-VLAN-upper link".to_string(),
                )
            } else {
                (
                    ManagedNetdevState::DesiredAbsent,
                    "VLAN upper is not present".to_string(),
                )
            }
        } else {
            (
                ManagedNetdevState::Unknown,
                "kernel snapshot unavailable".to_string(),
            )
        };
        return ManagedNetdevStatus {
            class: ManagedNetdevClass::VlanUpper,
            name: vlan_upper.name.clone(),
            desired: true,
            ownership_stamp: Some(vlan_upper.ownership_stamp.clone()),
            state,
            reason,
            ifindex: None,
            observed_vlan_filtering: None,
            observed_vni: None,
            observed_vlan: None,
            observed_local_ip: None,
            observed_dstport: None,
            observed_learning_disabled: None,
            observed_collect_metadata: None,
            observed_vnifilter: None,
            observed_bridge: None,
            observed_table_id: None,
            observed_up: None,
            observed_master: None,
            observed_router_mac: None,
            observed_stamps: Vec::new(),
        };
    };

    let observed_stamps = rustbgpd_stamps(&link.altnames);
    let (state, reason) = classify_desired_managed_vlan_upper(vlan_upper, link, &observed_stamps);
    ManagedNetdevStatus {
        class: ManagedNetdevClass::VlanUpper,
        name: vlan_upper.name.clone(),
        desired: true,
        ownership_stamp: Some(vlan_upper.ownership_stamp.clone()),
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: None,
        observed_vlan: link.vlan,
        observed_local_ip: None,
        observed_dstport: None,
        observed_learning_disabled: None,
        observed_collect_metadata: None,
        observed_vnifilter: None,
        observed_bridge: link.bridge.clone(),
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: None,
        observed_router_mac: None,
        observed_stamps,
    }
}

fn classify_desired_managed_vlan_upper(
    vlan_upper: &ManagedVlanUpperNetdev,
    link: &KernelVlanUpperLinkInfo,
    observed_stamps: &[String],
) -> (ManagedNetdevState, String) {
    let has_expected_stamp = observed_stamps
        .iter()
        .any(|stamp| stamp == &vlan_upper.ownership_stamp);
    if !has_expected_stamp {
        return if observed_stamps.is_empty() {
            (
                ManagedNetdevState::ForeignPresent,
                "VLAN upper exists without the expected rustbgpd ownership stamp".to_string(),
            )
        } else {
            (
                ManagedNetdevState::OwnedUnsafe,
                format!(
                    "VLAN upper carries rustbgpd ownership stamp(s) but not expected stamp {:?}",
                    vlan_upper.ownership_stamp
                ),
            )
        };
    }
    if observed_stamps.len() != 1 {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "VLAN upper carries expected ownership stamp plus additional rustbgpd stamp(s): {observed_stamps:?}"
            ),
        );
    }
    if link.bridge.as_deref() != Some(vlan_upper.spec.bridge.as_str()) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "bridge attachment mismatch: observed {:?}, desired {}",
                link.bridge, vlan_upper.spec.bridge
            ),
        );
    }
    if link.vlan != Some(vlan_upper.spec.vlan) {
        return (
            ManagedNetdevState::OwnedUnsafe,
            format!(
                "vlan mismatch: observed {:?}, desired {}",
                link.vlan, vlan_upper.spec.vlan
            ),
        );
    }
    if !link.up {
        return (
            ManagedNetdevState::OwnedUnsafe,
            "VLAN upper is administratively down; managed lifecycle requires UP".to_string(),
        );
    }
    (ManagedNetdevState::OwnedSafe, String::new())
}

fn unconfigured_managed_vlan_upper_status(
    name: &str,
    link: &KernelVlanUpperLinkInfo,
    observed_stamps: Vec<String>,
    owner_token: Option<&str>,
) -> ManagedNetdevStatus {
    let safe_orphan = owner_token
        .is_none_or(|owner| safe_orphan_vlan_upper_stamp_for_owner(link, owner).is_some());
    let (state, reason) = if safe_orphan {
        (
            ManagedNetdevState::Orphaned,
            "rustbgpd-stamped VLAN upper is not configured".to_string(),
        )
    } else {
        (
            ManagedNetdevState::OwnedUnsafe,
            "rustbgpd-stamped VLAN upper is not configured and not a safe single-owner orphan \
             (wrong class, multiple stamps, missing lower/VLAN, or stamp/name mismatch)"
                .to_string(),
        )
    };
    ManagedNetdevStatus {
        class: ManagedNetdevClass::VlanUpper,
        name: name.to_string(),
        desired: false,
        ownership_stamp: None,
        state,
        reason,
        ifindex: Some(link.ifindex),
        observed_vlan_filtering: None,
        observed_vni: None,
        observed_vlan: link.vlan,
        observed_local_ip: None,
        observed_dstport: None,
        observed_learning_disabled: None,
        observed_collect_metadata: None,
        observed_vnifilter: None,
        observed_bridge: link.bridge.clone(),
        observed_table_id: None,
        observed_up: Some(link.up),
        observed_master: None,
        observed_router_mac: None,
        observed_stamps,
    }
}

fn rustbgpd_stamps(altnames: &[String]) -> Vec<String> {
    let mut stamps: Vec<String> = altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname).map(|stamp| stamp.raw))
        .collect();
    stamps.sort();
    stamps.dedup();
    stamps
}

fn rustbgpd_stamps_for_class(altnames: &[String], class: ManagedNetdevClass) -> Vec<String> {
    let mut stamps: Vec<String> = altnames
        .iter()
        .filter_map(|altname| {
            parse_ownership_stamp(altname)
                .filter(|stamp| stamp.class == class)
                .map(|stamp| stamp.raw)
        })
        .collect();
    stamps.sort();
    stamps.dedup();
    stamps
}

fn safe_orphan_bridge_stamp_for_owner(link: &KernelLinkInfo, owner_token: &str) -> Option<String> {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() != 1 {
        return None;
    }
    let stamp = &stamps[0];
    if stamp.class == ManagedNetdevClass::Bridge
        && stamp.owner_token == owner_token
        && stamp.name == link.bridge_name
    {
        Some(stamp.raw.clone())
    } else {
        None
    }
}

fn safe_orphan_vxlan_stamp_for_owner(
    link: &KernelVxlanLinkInfo,
    owner_token: &str,
) -> Option<String> {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() != 1 {
        return None;
    }
    let stamp = &stamps[0];
    if stamp.class != ManagedNetdevClass::Vxlan
        || stamp.owner_token != owner_token
        || stamp.name != link.name
    {
        return None;
    }
    // collect-metadata and vnifilter are VXLAN modes the fixed-VNI lifecycle
    // never creates, so a stamped link mutated into one of them is preserved
    // (owned-unsafe), not reaped — consistent with
    // `classify_desired_managed_vxlan`, which already treats those as
    // owned-unsafe for desired links. Plain VNI/local/dstport/learning/bridge
    // drift still reaps: a de-configured own-stamped plain VXLAN is reapable.
    if link.collect_metadata || link.vnifilter {
        return None;
    }
    Some(stamp.raw.clone())
}

fn safe_orphan_svd_vxlan_stamp_for_owner(
    link: &KernelVxlanLinkInfo,
    owner_token: &str,
) -> Option<String> {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() != 1 {
        return None;
    }
    let stamp = &stamps[0];
    if stamp.class != ManagedNetdevClass::SvdVxlan
        || stamp.owner_token != owner_token
        || stamp.name != link.name
    {
        return None;
    }
    if !link.has_no_fixed_vni()
        || !link.collect_metadata
        || !link.vnifilter
        || link.learning_disabled != Some(true)
        || link.bridge.is_none()
    {
        return None;
    }
    Some(stamp.raw.clone())
}

fn safe_orphan_vrf_stamp_for_owner(link: &KernelVrfLinkInfo, owner_token: &str) -> Option<String> {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() != 1 {
        return None;
    }
    let stamp = &stamps[0];
    if stamp.class == ManagedNetdevClass::Vrf
        && stamp.owner_token == owner_token
        && stamp.name == link.name
    {
        Some(stamp.raw.clone())
    } else {
        None
    }
}

fn safe_orphan_l3vxlan_stamp_for_owner(
    link: &KernelVxlanLinkInfo,
    owner_token: &str,
) -> Option<String> {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() != 1 {
        return None;
    }
    let stamp = &stamps[0];
    if stamp.class == ManagedNetdevClass::L3Vxlan
        && stamp.owner_token == owner_token
        && stamp.name == link.name
    {
        // collect-metadata and vnifilter are VXLAN modes the managed
        // L3VXLAN lifecycle never creates, so a de-configured stamped link
        // that drifted into one of them is preserved as owned-unsafe rather
        // than reaped.
        if link.collect_metadata || link.vnifilter {
            return None;
        }
        Some(stamp.raw.clone())
    } else {
        None
    }
}

fn safe_orphan_vlan_upper_stamp_for_owner(
    link: &KernelVlanUpperLinkInfo,
    owner_token: &str,
) -> Option<String> {
    let stamps: Vec<_> = link
        .altnames
        .iter()
        .filter_map(|altname| parse_ownership_stamp(altname))
        .collect();
    if stamps.len() != 1 {
        return None;
    }
    let stamp = &stamps[0];
    if stamp.class == ManagedNetdevClass::VlanUpper
        && stamp.owner_token == owner_token
        && stamp.name == link.name
        && link.lower_ifindex.is_some()
        && link.bridge.is_some()
        && link.vlan.is_some()
    {
        Some(stamp.raw.clone())
    } else {
        None
    }
}

/// Build the per-IP-VRF status block for a [`DataplaneReport`] (Gate 9).
///
/// Joins the operator-facing handle from the [`rustbgpd_evpn::ip_vrf::IpVrfTable`]
/// with the last observed [`IpVrfStatus`] per VRF. Only observed VRFs
/// are emitted; a failed inventory leaves the previous rows in place
/// and a never-observed VRF is omitted (downstream reports
/// readiness-unknown). Empty when no IP-VRFs are configured.
fn build_ip_vrf_status(
    ip_vrfs: &rustbgpd_evpn::ip_vrf::IpVrfTable,
    observed: &BTreeMap<IpVrfId, IpVrfStatus>,
) -> Vec<rustbgpd_evpn::IpVrfDataplaneStatus> {
    // Only observed verdicts are reported. A never-observed VRF is
    // omitted rather than reported as `NotReady{VrfDeviceMissing}`:
    // downstream renders an absent row as readiness-unknown (and the
    // L3 originator treats it as not-ready), which keeps "we could not
    // look" distinct from "the device is gone". Kernel mutations never
    // read this row — they are gated by the pass's complete inventory.
    let mut rows: Vec<rustbgpd_evpn::IpVrfDataplaneStatus> = ip_vrfs
        .iter()
        .filter_map(|vrf| {
            observed
                .get(&vrf.id)
                .map(|status| rustbgpd_evpn::IpVrfDataplaneStatus {
                    vrf_id: vrf.id,
                    vrf_name: vrf.name.clone(),
                    status: status.clone(),
                })
        })
        .collect();
    rows.sort_by_key(|r| r.vrf_id);
    rows
}

/// A failed read cannot renew a verdict for a changed binding. Drop the
/// observation itself so removing and re-adding the same definition during
/// the outage cannot resurrect its old bridge MAC or readiness.
fn forget_changed_probes(
    probes: &mut InstanceProbes,
    previous: &EvpnInstanceTable,
    current: &EvpnInstanceTable,
) {
    for inst in previous.iter() {
        if current.get(inst.id) != Some(inst) {
            probes.remove(inst.id);
        }
    }
}

/// Build the per-instance status block for a [`DataplaneReport`].
fn build_instance_status(
    instances: &EvpnInstanceTable,
    probes: &InstanceProbes,
) -> Vec<InstanceDataplaneStatus> {
    let mut rows: Vec<InstanceDataplaneStatus> = instances
        .iter()
        .map(|inst| {
            let (state, message) = match probes.get(inst.id) {
                Some(InstanceProbe::Ready) => (InstanceState::Ready, None),
                Some(InstanceProbe::NotReady { reason }) => {
                    (InstanceState::NotReady, Some(reason.clone()))
                }
                Some(InstanceProbe::Unbound) => (InstanceState::Unbound, None),
                None => {
                    if inst.bridge.is_none() {
                        (InstanceState::Unbound, None)
                    } else {
                        (InstanceState::NotReady, Some("not yet probed".into()))
                    }
                }
            };
            // Bridge MAC is only meaningful when the bridge is Ready
            // and the kernel reported a six-octet link-layer address.
            // For NotReady / Unbound rows, leave it `None`: the SVI
            // task originates whatever MAC the row has.
            let bridge_mac = if matches!(state, InstanceState::Ready) {
                probes.bridge_mac(inst.id)
            } else {
                None
            };
            InstanceDataplaneStatus {
                vni: inst.id,
                state,
                message,
                bridge_mac,
                current_apply_failure_count: 0,
                latest_permanent_apply_error: None,
            }
        })
        .collect();
    rows.sort_by_key(|r| r.vni);
    rows
}

/// Build the operator-facing FDB-NHG snapshot for a
/// [`DataplaneReport`].
///
/// This is a projection of the actor-owned allocator/refcount state,
/// not a raw kernel dump. The fields are the pieces operators need
/// when comparing rustbgpd's view against `ip nexthop show` and
/// `bridge fdb show`: group ID, per-VTEP member IDs, MAC refs, and
/// counts for orphan / retry cleanup state.
fn build_fdb_nexthop_status(state: &ActorState) -> FdbNexthopDataplaneStatus {
    let mut groups: Vec<FdbNexthopGroupStatus> = state
        .groups
        .iter_groups()
        .map(|(key, group)| {
            let members: Vec<FdbNexthopMemberStatus> = group
                .members
                .iter()
                .map(|gateway| FdbNexthopMemberStatus {
                    gateway: *gateway,
                    nexthop_id: state.groups.vtep_nh(gateway).map_or(0, |nh| nh.id),
                })
                .collect();
            let ref_macs: Vec<MacAddress> = group.ref_macs.iter().map(|(_, mac)| *mac).collect();
            FdbNexthopGroupStatus {
                vni: key.vni,
                esi: key.esi,
                ethernet_tag: key.ethernet_tag,
                group_id: group.id,
                members,
                ref_macs,
            }
        })
        .collect();
    groups.sort_by_key(|g| (g.vni, g.esi, g.ethernet_tag, g.group_id));

    // The retry queue is shared by L2 and L3 IDs; report each layer
    // in its own fields, splitting held-by-reference from failed deletes.
    let pending_counts = |is_layer: fn(u32) -> bool| {
        let mut total = 0usize;
        let mut held = 0usize;
        let mut failed = 0usize;
        for (&id, &reason) in &state.pending_deletes {
            if !is_layer(id) {
                continue;
            }
            total += 1;
            match reason {
                PendingDeleteState::HeldByReference => held += 1,
                PendingDeleteState::DeleteFailed => failed += 1,
                PendingDeleteState::Fresh => {}
            }
        }
        (
            u32::try_from(total).unwrap_or(u32::MAX),
            u32::try_from(held).unwrap_or(u32::MAX),
            u32::try_from(failed).unwrap_or(u32::MAX),
        )
    };
    let (pending_delete_count, pending_delete_held_count, pending_delete_failed_count) =
        pending_counts(crate::nh_id_alloc::NhIdAllocator::is_l2_ours);
    let (l3_pending_delete_count, l3_pending_delete_held_count, l3_pending_delete_failed_count) =
        pending_counts(crate::nh_id_alloc::NhIdAllocator::is_l3_ours);
    FdbNexthopDataplaneStatus {
        groups,
        orphan_nexthops_count: u32::try_from(state.adopted_unreferenced.len()).unwrap_or(u32::MAX),
        pending_delete_count,
        pending_delete_held_count,
        pending_delete_failed_count,
        l3_orphan_nexthops_count: u32::try_from(state.adopted_l3_unreferenced.len())
            .unwrap_or(u32::MAX),
        l3_pending_delete_count,
        l3_pending_delete_held_count,
        l3_pending_delete_failed_count,
        drift_recovery_disabled: state.drift_disabled,
    }
}

/// ADR-0083 slice 3: record + log a single-active backup swap when a
/// group-membership REPLACE changed a one-member group's sole member.
/// One-member groups are single-active by construction — all-active
/// aliasing groups always carry the primary plus at least one alias
/// (`alias_group_key` is only set when an alias survived), so their
/// canonical membership never has fewer than two entries.
fn note_single_active_swap(
    state: &mut ActorState,
    group_key: crate::group_state::AliasGroupKey,
    old_members: &[std::net::IpAddr],
    new_members: &[std::net::IpAddr],
) {
    if let ([old_pe], [new_pe]) = (old_members, new_members)
        && old_pe != new_pe
    {
        state.single_active_since_report.backup_swaps += 1;
        tracing::info!(
            vni = group_key.vni.as_u32(),
            esi = %group_key.esi,
            ethernet_tag = ?group_key.ethernet_tag,
            old_pe = %old_pe,
            new_pe = %new_pe,
            "ADR-0083 single-active backup swap: group membership \
             atomically retargeted (one NLM_F_REPLACE; every MAC row \
             behind the group follows, no per-MAC churn)"
        );
    }
}

/// ADR-0059 slice 3b coordinator: apply an FDB-NHG op by calling
/// [`crate::dataplane::NexthopOps`] methods in ADR §5 invariant 1+2 order, updating
/// the allocator + [`crate::group_state::GroupOwnedMap`] state.
///
/// Free function (not a method) so it can borrow `dataplane` and
/// `state` mutably from disjoint fields of the actor.
///
/// On install: per-VTEP members → group (replace if exists) → FDB row.
/// On update: per-VTEP members (added) → group REPLACE → GC removed members.
/// On remove: FDB row → group (if last ref) → members (each if last ref).
///
/// With `self_only`, only the VXLAN SELF leg is written or deleted; the
/// bridge row of the MAC can be another program's.
async fn apply_nhg_op<D>(
    dataplane: &mut D,
    state: &mut ActorState,
    op: &DataplaneOp,
    self_only: bool,
) -> Result<(), crate::error::DataplaneError>
where
    D: crate::dataplane::NexthopOps + Dataplane,
{
    match op {
        DataplaneOp::InstallFdbNhg {
            vni,
            mac,
            vlan,
            group_key,
            members,
            standby,
            convert_from_dst,
        } => {
            apply_install_fdb_nhg(
                dataplane,
                state,
                *vni,
                *mac,
                *vlan,
                *group_key,
                members,
                *standby,
                *convert_from_dst,
                self_only,
            )
            .await
        }
        DataplaneOp::UpdateFdbNhgMembers {
            group_key,
            members,
            standby,
        } => apply_update_fdb_nhg_members(dataplane, state, *group_key, members, *standby).await,
        DataplaneOp::RemoveFdbNhg {
            vni,
            mac,
            vlan,
            group_key,
        } => apply_remove_fdb_nhg(dataplane, state, *vni, *mac, *vlan, *group_key, self_only).await,
        _ => unreachable!("apply_nhg_op called for non-FDB-NHG op"),
    }
}

/// Reuse a Router MAC lookup across all prefixes in a pass. A delete
/// always checks again, and an unanswered read stops further lookups.
#[derive(Default)]
struct L3FdbLookupCache {
    // Populated only on the unanswered sub-operation that ends this pass.
    switch_delete: Option<AdoptedL3VxlanFdbTarget>,
    created: Option<(crate::group_state::L3NhgKey, u32)>,
    by_key: BTreeMap<(u32, MacAddress), crate::dataplane::L3VxlanFdbLookup>,
    failed: bool,
}

impl L3FdbLookupCache {
    async fn read<D: Dataplane>(
        &mut self,
        dataplane: &mut D,
        vrf_id: IpVrfId,
        ifindex: u32,
        mac: MacAddress,
    ) -> Result<crate::dataplane::L3VxlanFdbLookup, DataplaneError> {
        if self.failed {
            return Err(DataplaneError::Other(
                "L3VXLAN FDB keyed lookup skipped after earlier failure in this pass".to_owned(),
            ));
        }
        dataplane
            .lookup_l3_vxlan_fdb(vrf_id, ifindex, mac)
            .await
            .inspect_err(|e| {
                // An errno answers this key only. A lost reply means the socket is unhealthy.
                self.failed = !matches!(e, DataplaneError::Io(io) if io.raw_os_error().is_some());
            })
    }

    fn record_written(
        &mut self,
        l3vxlan_ifindex: u32,
        router_mac: MacAddress,
        target: AdoptedL3VxlanFdbTarget,
    ) {
        self.by_key.insert(
            (l3vxlan_ifindex, router_mac),
            crate::dataplane::L3VxlanFdbLookup::Owned(target),
        );
    }
}

enum L3FdbWriteGuard {
    Ready {
        observed: Option<AdoptedL3VxlanFdbTarget>,
        kind_mismatch: bool,
    },
    Foreign,
    LookupFailed(crate::error::DataplaneError),
    RemoveFailed(crate::error::DataplaneError),
}

enum L3NhgApplyOutcome {
    Applied,
    /// The row was there after all: the read had skipped it.
    AlreadyThere,
    ForeignBlocked,
}

/// Install a route or neighbor again that the last read did not show. The
/// read can have skipped it, or another program's row in its place, so
/// neither write may replace a row unseen.
///
/// A route gets an exclusive create. If another program's route turns out to
/// hold the key, our record stays until a read shows that route.
///
/// Traffic leaves an unresolved entry where a neighbor was, and an exclusive
/// create would fail on it. So the kernel is asked first.
async fn restore_l3_row<D: Dataplane>(
    dataplane: &mut D,
    op: &DataplaneOp,
    vrf_id: IpVrfId,
    row: L3RowKey,
    lookups: &mut LookupBudget,
) -> Result<L3NhgApplyOutcome, DataplaneError> {
    if let L3RowKey::Neighbor(_) = row {
        let mut found = crate::l3_adoption::L3AdoptionDump::default();
        lookups
            .spend(dataplane.lookup_l3_row(vrf_id, row, &mut found))
            .await?;
        if found.has_resolution(row) {
            return Ok(L3NhgApplyOutcome::AlreadyThere);
        }
        if found.saw(vrf_id, row) {
            return Ok(L3NhgApplyOutcome::ForeignBlocked);
        }
        dataplane.apply(op).await?;
    } else if !dataplane.add_missing_ip_route(op).await? {
        return Ok(L3NhgApplyOutcome::AlreadyThere);
    }
    Ok(L3NhgApplyOutcome::Applied)
}

/// Prepare one L3VXLAN Router-MAC FDB row right before writing it: confirm the
/// live kernel entry (cached once per key per pass, stopping after the first
/// lookup error), stop on a foreign row, and delete our own row first if it
/// holds the opposite kind (`NDA_DST` vs `NDA_NH_ID`).
async fn prepare_l3_fdb_write<D>(
    dataplane: &mut D,
    cache: &mut L3FdbLookupCache,
    vrf_id: IpVrfId,
    l3vxlan_ifindex: u32,
    router_mac: MacAddress,
    want_nhg: bool,
) -> L3FdbWriteGuard
where
    D: Dataplane + crate::dataplane::NexthopOps,
{
    let key = (l3vxlan_ifindex, router_mac);
    let current = if let Some(&cached) = cache.by_key.get(&key) {
        cached
    } else {
        match cache
            .read(dataplane, vrf_id, l3vxlan_ifindex, router_mac)
            .await
        {
            Ok(lookup) => {
                cache.by_key.insert(key, lookup);
                lookup
            }
            Err(e) => return L3FdbWriteGuard::LookupFailed(e),
        }
    };

    match current {
        crate::dataplane::L3VxlanFdbLookup::Foreign => L3FdbWriteGuard::Foreign,
        crate::dataplane::L3VxlanFdbLookup::Absent => L3FdbWriteGuard::Ready {
            observed: None,
            kind_mismatch: false,
        },
        crate::dataplane::L3VxlanFdbLookup::Owned(actual) => {
            let actual_nhg = matches!(actual, AdoptedL3VxlanFdbTarget::NexthopGroup { .. });
            if actual_nhg == want_nhg {
                L3FdbWriteGuard::Ready {
                    observed: Some(actual),
                    kind_mismatch: false,
                }
            } else {
                if let Err(e) = dataplane
                    .remove_l3_fdb_nhg_row(l3vxlan_ifindex, router_mac)
                    .await
                {
                    if matches!(e, DataplaneError::Unconfirmed(_)) {
                        cache.switch_delete = Some(actual);
                    }
                    return L3FdbWriteGuard::RemoveFailed(e);
                }
                cache
                    .by_key
                    .insert(key, crate::dataplane::L3VxlanFdbLookup::Absent);
                L3FdbWriteGuard::Ready {
                    observed: Some(actual),
                    kind_mismatch: true,
                }
            }
        }
    }
}

/// Apply a first Type 5 route install without replace semantics. An
/// existing route is looked up once and either claimed (ours), withheld
/// (another writer's), or retried if it disappeared before the read.
async fn apply_first_l3_route<D: Dataplane>(
    dataplane: &mut D,
    owned: &crate::l3_diff::L3OwnedState,
    op: &DataplaneOp,
    live: &crate::l3_adoption::L3AdoptionDump,
    lookups: &mut LookupBudget,
) -> Result<Option<L3NhgApplyOutcome>, crate::error::DataplaneError> {
    let (vrf_id, table_id, prefix) = match op {
        DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            table_id,
            prefix,
            ..
        }
        | DataplaneOp::AddRemoteIpRouteEcmp {
            vrf_id,
            table_id,
            prefix,
            ..
        } => (*vrf_id, *table_id, *prefix),
        _ => return Ok(None),
    };
    if owned
        .installs
        .get(&(table_id, prefix))
        .is_some_and(|install| install.route_installed)
    {
        return Ok(None);
    }
    for _ in 0..2 {
        if dataplane.add_missing_ip_route(op).await? {
            return Ok(Some(L3NhgApplyOutcome::Applied));
        }
        if lookups.exhausted() {
            // Not proof of another writer: hand this route to the existing
            // transient retry path and leave the next conflicts for that pass.
            return Err(crate::error::DataplaneError::Other(
                "route conflict waits for a route lookup in a later pass".to_owned(),
            ));
        }
        let mut found = crate::l3_adoption::L3AdoptionDump::default();
        found.vrf_ifindexes.clone_from(&live.vrf_ifindexes);
        let row = crate::l3_adoption::L3RowKey::Route((table_id, prefix));
        lookups
            .spend(dataplane.lookup_l3_row(vrf_id, row, &mut found))
            .await?;
        if let Some(found) = found.routes.get(&(vrf_id, prefix)) {
            if found.metric == own_route_metric(prefix) && found.tos == 0 {
                dataplane.apply(op).await?;
                return Ok(Some(L3NhgApplyOutcome::Applied));
            }
            return Ok(Some(L3NhgApplyOutcome::ForeignBlocked));
        }
        if found.foreign_in_lookup.contains(&row) {
            return Ok(Some(L3NhgApplyOutcome::ForeignBlocked));
        }
        // Gone or unproven: a second exclusive try either installs it or
        // hands the next pass the same bounded decision.
    }
    Err(crate::error::DataplaneError::Other(
        "L3 route appeared and disappeared during an exclusive install".to_owned(),
    ))
}

/// ADR-0090 L3 all-active coordinator. Mirrors the L2 FDB-NHG
/// ordering, but uses the L3 NHID tag ranges and a direct L3VXLAN
/// FDB row keyed by ifindex rather than VNI/link-cache lookup.
async fn apply_l3_nhg_op<D>(
    dataplane: &mut D,
    state: &mut ActorState,
    lookup_cache: &mut L3FdbLookupCache,
    op: &DataplaneOp,
    spare_foreign_nhg_row: bool,
) -> Result<L3NhgApplyOutcome, crate::error::DataplaneError>
where
    D: Dataplane + crate::dataplane::NexthopOps,
{
    match op {
        DataplaneOp::InstallL3FdbNhg {
            table_id,
            prefix,
            group_key,
            router_mac,
            l3vxlan_ifindex,
            members,
            ..
        } => {
            apply_install_l3_fdb_nhg(
                dataplane,
                state,
                lookup_cache,
                (*table_id, *prefix),
                *group_key,
                *router_mac,
                *l3vxlan_ifindex,
                members,
            )
            .await
        }
        DataplaneOp::RemoveL3FdbNhg {
            table_id,
            prefix,
            group_key,
            ..
        } => apply_remove_l3_fdb_nhg(
            dataplane,
            state,
            (*table_id, *prefix),
            *group_key,
            lookup_cache,
            spare_foreign_nhg_row,
        )
        .await
        .map(|()| L3NhgApplyOutcome::Applied),
        _ => unreachable!("apply_l3_nhg_op called for non-L3-FDB-NHG op"),
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "install coordinates members, group, live FDB guard, and route-ref state together"
)]
async fn apply_install_l3_fdb_nhg<D>(
    dataplane: &mut D,
    state: &mut ActorState,
    lookup_cache: &mut L3FdbLookupCache,
    route: crate::group_state::L3RouteKey,
    group_key: crate::group_state::L3NhgKey,
    router_mac: rustbgpd_evpn::MacAddress,
    l3vxlan_ifindex: u32,
    members: &[std::net::IpAddr],
) -> Result<L3NhgApplyOutcome, crate::error::DataplaneError>
where
    D: Dataplane + crate::dataplane::NexthopOps,
{
    use std::collections::BTreeSet;

    if members.len() < 2 {
        return Err(crate::error::DataplaneError::InvalidArgument(format!(
            "ADR-0090: L3 FDB-NHG install for {group_key:?} requires at least two members"
        )));
    }
    if lookup_cache.failed
        && !lookup_cache
            .by_key
            .contains_key(&(l3vxlan_ifindex, router_mac))
    {
        return Err(crate::error::DataplaneError::Other(
            "L3VXLAN FDB keyed lookup skipped after earlier failure in this pass".to_owned(),
        ));
    }

    let mut new_members: Vec<(std::net::IpAddr, u32)> = Vec::new();
    for ip in members {
        state.progress.checkpoint();
        if state.l3_groups.vtep_nh(ip).is_none() {
            let id = match state.nh_id_alloc.alloc_l3_vtep_nh() {
                Ok(id) => id,
                Err(e) => {
                    rollback_l3_partial_install(state, &new_members, None);
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "ADR-0090: L3 VTEP NH alloc failed: {e}"
                    )));
                }
            };
            if let Err(e) = dataplane.add_nexthop_member(id, *ip).await {
                failed_nexthop_add(state, id, &e);
                rollback_l3_partial_install(state, &new_members, None);
                return Err(e);
            }
            state.l3_groups.record_member_install(*ip, id);
            new_members.push((*ip, id));
        }
    }

    let member_ids: Vec<u32> = members
        .iter()
        .map(|ip| {
            state
                .l3_groups
                .vtep_nh(ip)
                .expect("every member is pre-existing or was recorded by the install loop above")
                .id
        })
        .collect();
    let existing = state
        .l3_groups
        .group(&group_key)
        .map(|g| (g.id, g.members.clone()));
    let mut new_group: Option<(crate::group_state::L3NhgKey, u32)> = None;
    let group_id = if let Some((id, old_members)) = existing {
        let new_members_set: BTreeSet<_> = members.iter().copied().collect();
        if old_members != new_members_set {
            if let Err(e) = dataplane.add_nexthop_group(id, &member_ids).await {
                rollback_l3_partial_install(state, &new_members, None);
                return Err(e);
            }
            let removed = state
                .l3_groups
                .record_group_member_change(group_key, new_members_set);
            for ip in removed {
                state.progress.checkpoint();
                if state.l3_groups.vtep_nh_is_orphan(&ip)
                    && let Some(member_id) = state.l3_groups.drop_vtep_nh(&ip)
                {
                    queue_pending_delete(state, member_id);
                }
            }
        }
        id
    } else {
        let id = match state.nh_id_alloc.alloc_l3_nhg() {
            Ok(id) => id,
            Err(e) => {
                rollback_l3_partial_install(state, &new_members, None);
                return Err(crate::error::DataplaneError::InvalidArgument(format!(
                    "ADR-0090: L3 NHG alloc failed: {e}"
                )));
            }
        };
        if let Err(e) = dataplane.add_nexthop_group(id, &member_ids).await {
            failed_nexthop_add(state, id, &e);
            rollback_l3_partial_install(state, &new_members, None);
            return Err(e);
        }
        state
            .l3_groups
            .record_group_install(group_key, id, members.iter().copied().collect());
        new_group = Some((group_key, id));
        id
    };

    match prepare_l3_fdb_write(
        dataplane,
        lookup_cache,
        group_key.vrf_id,
        l3vxlan_ifindex,
        router_mac,
        true,
    )
    .await
    {
        L3FdbWriteGuard::Ready { .. } => {}
        L3FdbWriteGuard::Foreign => {
            rollback_l3_partial_install(state, &new_members, new_group);
            return Ok(L3NhgApplyOutcome::ForeignBlocked);
        }
        L3FdbWriteGuard::LookupFailed(e) | L3FdbWriteGuard::RemoveFailed(e) => {
            if lookup_cache.switch_delete.is_some() {
                lookup_cache.created = new_group;
            } else {
                rollback_l3_partial_install(state, &new_members, new_group);
            }
            return Err(e);
        }
    }

    if let Err(e) = dataplane
        .install_l3_fdb_nhg_row(l3vxlan_ifindex, router_mac, group_id)
        .await
    {
        if matches!(e, DataplaneError::Unconfirmed(_)) {
            lookup_cache.created = new_group;
        } else {
            rollback_l3_partial_install(state, &new_members, new_group);
        }
        return Err(e);
    }
    lookup_cache.record_written(
        l3vxlan_ifindex,
        router_mac,
        AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id: group_id },
    );

    if let Some(delta) = state.l3_groups.record_route_ref(group_key, route) {
        cleanup_l3_ref_delta(state, delta);
    }
    Ok(L3NhgApplyOutcome::Applied)
}

async fn apply_remove_l3_fdb_nhg<D>(
    dataplane: &mut D,
    state: &mut ActorState,
    route: crate::group_state::L3RouteKey,
    group_key: crate::group_state::L3NhgKey,
    cache: &mut L3FdbLookupCache,
    spare_foreign_row: bool,
) -> Result<(), crate::error::DataplaneError>
where
    D: Dataplane + crate::dataplane::NexthopOps,
{
    let Some(group) = state.l3_groups.group(&group_key) else {
        state
            .l3_groups
            .record_route_unref_from_group(group_key, route);
        return Ok(());
    };
    let last_ref = group.displaced == Some(route)
        || (group.ref_routes.len() == 1 && group.ref_routes.contains(&route));
    if !last_ref {
        state
            .l3_groups
            .record_route_unref_from_group(group_key, route);
        return Ok(());
    }

    if !spare_foreign_row {
        // LAN-283: when a foreign writer replaced the kernel FDB row
        // under this key, the row is not ours to delete — only the
        // tagged nexthop objects below are.
        remove_matching_l3_fdb(
            dataplane,
            cache,
            group_key.vrf_id,
            group_key.l3vxlan_ifindex,
            group_key.router_mac,
            AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id: group.id },
        )
        .await?;
    }
    let delta = state
        .l3_groups
        .record_route_unref_from_group(group_key, route);
    cleanup_l3_ref_delta(state, delta);
    Ok(())
}

fn cleanup_l3_ref_delta(state: &mut ActorState, delta: crate::group_state::L3RefDelta) {
    let crate::group_state::L3RefDelta::GroupShouldDelete { id, members } = delta else {
        return;
    };
    // A withdrawal (or a retired displaced row) released the group's
    // last route. GC rechecks kernel FDB references before deleting it.
    queue_pending_delete(state, id);
    for ip in members {
        state.progress.checkpoint();
        if state.l3_groups.vtep_nh_is_orphan(&ip)
            && let Some(id) = state.l3_groups.drop_vtep_nh(&ip)
        {
            queue_pending_delete(state, id);
        }
    }
}

fn rollback_l3_partial_install(
    state: &mut ActorState,
    new_members: &[(std::net::IpAddr, u32)],
    new_group: Option<(crate::group_state::L3NhgKey, u32)>,
) {
    if let Some((group_key, expected_id)) = new_group
        && let Some((tracked_id, _members)) = state.l3_groups.drop_unreferenced_group(&group_key)
    {
        debug_assert_eq!(tracked_id, expected_id, "L3 rollback ID mismatch");
        queue_pending_delete(state, tracked_id);
    }
    for (ip, id) in new_members.iter().rev() {
        state.progress.checkpoint();
        if state.l3_groups.vtep_nh_is_orphan(ip) {
            state.l3_groups.drop_vtep_nh(ip);
            queue_pending_delete(state, *id);
        }
    }
}

/// Install path: per-VTEP members (incl. the ADR-0083 standby, if
/// any) → group (replace if exists) → optional dst-row conversion
/// delete → FDB row. ADR-0059 §5 invariants 1 + 3. Reads
/// top-to-bottom; further breaking this up would obscure the rollback
/// ordering.
#[expect(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    reason = "FDB/NHG installation keeps its ordered kernel operations and shared context together"
)]
async fn apply_install_fdb_nhg<D>(
    dataplane: &mut D,
    state: &mut ActorState,
    vni: rustbgpd_evpn::EvpnInstanceId,
    mac: rustbgpd_evpn::MacAddress,
    vlan: Option<u16>,
    group_key: crate::group_state::AliasGroupKey,
    members: &[std::net::IpAddr],
    standby: Option<std::net::IpAddr>,
    convert_from_dst: bool,
    self_only: bool,
) -> Result<(), crate::error::DataplaneError>
where
    D: crate::dataplane::NexthopOps + Dataplane,
{
    use std::collections::BTreeSet;

    // Track resources newly created in this op so a later step's
    // failure can roll them back rather than leak. The standby NH
    // (if newly created) rides `new_members` too — the rollback's
    // orphan check accounts both reference classes.
    let mut new_members: Vec<(std::net::IpAddr, u32)> = Vec::new();
    let mut new_group: Option<(crate::group_state::AliasGroupKey, u32)> = None;

    // Step 1: install any per-VTEP members not yet present. The
    // ADR-0083 standby NH is created through the same path (it is a
    // plain per-VTEP fdb nexthop — only the reference class differs),
    // so a future membership swap allocates nothing.
    for ip in members.iter().chain(standby.iter()) {
        state.progress.checkpoint();
        if state.groups.vtep_nh(ip).is_none() {
            let id = match state.nh_id_alloc.alloc_vtep_nh() {
                Ok(id) => id,
                Err(e) => {
                    rollback_partial_install(state, &new_members, new_group, "install_step1_alloc");
                    // Allocator failure (exhaustion or tag-bit
                    // collision) won't heal on retry — surface as
                    // permanent so the actor suppresses + flags the
                    // op rather than spin forever.
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "ADR-0059: vtep NH alloc failed: {e}"
                    )));
                }
            };
            if let Err(e) = dataplane.add_nexthop_member(id, *ip).await {
                failed_nexthop_add(state, id, &e);
                rollback_partial_install(state, &new_members, new_group, "install_step1_add");
                return Err(e);
            }
            state.groups.record_member_install(*ip, id);
            state.adopted_unreferenced.remove(&id);
            new_members.push((*ip, id));
        }
    }
    // Step 2: ensure group exists with the desired member set.
    let member_ids: Vec<u32> = members
        .iter()
        .map(|ip| {
            state
                .groups
                .vtep_nh(ip)
                .expect("every member is pre-existing or was recorded by the install loop above")
                .id
        })
        .collect();
    // Snapshot the existing group ID + member set before the
    // mutable replace call (which re-borrows `state.groups`).
    let existing = state
        .groups
        .group(&group_key)
        .map(|g| (g.id, g.members.iter().copied().collect::<Vec<_>>()));
    let group_id = if let Some((g_id, existing_members)) = existing {
        if existing_members.as_slice() == members {
            // Members unchanged — the standby intent may still have
            // moved (the derived backup PE changed without touching
            // the active member).
            let old_standby = state.groups.record_group_standby_change(group_key, standby);
            if let Some(old_ip) = old_standby
                && let Some(vtep_id) = state.groups.record_standby_unref(old_ip, group_key)
            {
                queue_pending_delete(state, vtep_id);
            }
        } else {
            // Member set drifted (e.g., re-install after
            // partial-failure recovery). Atomic REPLACE, then GC any
            // per-VTEP members whose last group-ref dropped —
            // mirrors the `UpdateFdbNhgMembers` path. Without this,
            // members removed by the drift heal stay orphaned in
            // `vtep_nhs` and in-kernel.
            if let Err(e) = dataplane.add_nexthop_group(g_id, &member_ids).await {
                rollback_partial_install(state, &new_members, new_group, "install_step2_replace");
                return Err(e);
            }
            // ADR-0083 slice 3: when the plan carries an Install for
            // this group, it runs before the UpdateFdbNhgMembers (then
            // a no-op), so the REPLACE here is where a one-member swap
            // actually lands — surface it the same way as the update
            // path.
            note_single_active_swap(state, group_key, &existing_members, members);
            // ADR-0083: re-pin the standby BEFORE the member GC so a
            // member that just became the standby (or vice versa) is
            // never reaped in the window between the two bookkeeping
            // calls. The old standby's GC follows the member GC.
            let old_standby = state.groups.record_group_standby_change(group_key, standby);
            let new_members_set: BTreeSet<_> = members.iter().copied().collect();
            let removed = state
                .groups
                .record_group_member_change(group_key, new_members_set);
            for ip in removed {
                state.progress.checkpoint();
                if let Some(vtep_id) = state.groups.record_member_unref(ip, group_key) {
                    queue_pending_delete(state, vtep_id);
                }
            }
            if let Some(old_ip) = old_standby
                && let Some(vtep_id) = state.groups.record_standby_unref(old_ip, group_key)
            {
                queue_pending_delete(state, vtep_id);
            }
        }
        g_id
    } else {
        let id = match state.nh_id_alloc.alloc_nhg() {
            Ok(id) => id,
            Err(e) => {
                rollback_partial_install(state, &new_members, new_group, "install_step2_alloc");
                // Permanent for the same reason as the vtep_nh path
                // above — allocator failure doesn't heal on retry.
                return Err(crate::error::DataplaneError::InvalidArgument(format!(
                    "ADR-0059: nhg alloc failed: {e}"
                )));
            }
        };
        if let Err(e) = dataplane.add_nexthop_group(id, &member_ids).await {
            failed_nexthop_add(state, id, &e);
            rollback_partial_install(state, &new_members, new_group, "install_step2_add");
            return Err(e);
        }
        let members_set: BTreeSet<_> = members.iter().copied().collect();
        state
            .groups
            .record_group_install(group_key, id, members_set, standby);
        state.adopted_unreferenced.remove(&id);
        new_group = Some((group_key, id));
        id
    };
    // Step 2.5 (ADR-0083 row-shape conversion): the kernel holds a
    // dst-shaped row at this MAC and rejects in-place dst→nhid
    // conversion with -EOPNOTSUPP, so delete it now — immediately
    // before the nhid install, so the forwarding gap is bounded by
    // one netlink round-trip for this one MAC.
    let cleared = if convert_from_dst {
        match dataplane.remove_fdb_nhg_row(vni, mac, vlan, None).await {
            // A dump can miss the SELF leg of a group we still own. If
            // the live row is already group-shaped, this is the usual
            // in-place drift repair, not a conversion from a plain MAC.
            Ok(crate::FdbApplyOutcome::Preserved)
                if !matches!(
                    state.owned.get(vni, mac).map(|entry| &entry.kind),
                    Some(OwnedEntryKind::FdbNhg { .. })
                ) =>
            {
                state.surrender_pair((vni, vlan, mac));
                state.owned.record_withdrawn(vni, mac);
                state.repaired_self.remove(&(vni, vlan, mac));
                Err(DataplaneError::LocalMacConflict { vni, mac })
            }
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        }
    } else {
        Ok(())
    };
    // Step 3: install the FDB row pointing at the group. On failure,
    // roll back the newly-created group (if any) and members — they
    // have no MAC ref yet, so they're true orphans without rollback.
    let written = match cleared {
        Ok(()) if self_only => {
            dataplane
                .apply_remote_self(vni, mac, vlan, None, Some(SelfTarget::Group(group_id)))
                .await
        }
        Ok(()) => {
            dataplane
                .install_fdb_nhg_row(vni, mac, vlan, group_id)
                .await
        }
        failed => failed,
    };
    match written {
        Ok(()) => {
            state.groups.record_mac_ref(group_key, vni, mac);
            Ok(())
        }
        // The row may be live and name this group, so the attempt keeps
        // the reference until the next snapshot settles it.
        Err(e @ crate::error::DataplaneError::Unconfirmed(_)) => {
            state.groups.record_mac_ref(group_key, vni, mac);
            Err(e)
        }
        Err(e) => {
            rollback_partial_install(state, &new_members, new_group, "install_row");
            Err(e)
        }
    }
}

/// Update path: per-VTEP members (added, incl. the ADR-0083 standby)
/// → group REPLACE → standby re-pin → GC removed members + old
/// standby.
async fn apply_update_fdb_nhg_members<D>(
    dataplane: &mut D,
    state: &mut ActorState,
    group_key: crate::group_state::AliasGroupKey,
    members: &[std::net::IpAddr],
    standby: Option<std::net::IpAddr>,
) -> Result<(), crate::error::DataplaneError>
where
    D: crate::dataplane::NexthopOps,
{
    use std::collections::BTreeSet;

    // An install of the same plan already changed the group. The plan carries
    // both, because that install can also be held back or fail.
    if state
        .groups
        .group(&group_key)
        .is_some_and(|group| group.members.iter().eq(members) && group.standby == standby)
    {
        return Ok(());
    }

    // Track newly-created per-VTEP members so Step 2 failure can
    // roll them back; the group itself pre-exists (the op-name says
    // "Update", not "Install") so it never appears in the rollback's
    // `new_group` slot.
    let mut new_members: Vec<(std::net::IpAddr, u32)> = Vec::new();
    for ip in members.iter().chain(standby.iter()) {
        state.progress.checkpoint();
        if state.groups.vtep_nh(ip).is_none() {
            let id = match state.nh_id_alloc.alloc_vtep_nh() {
                Ok(id) => id,
                Err(e) => {
                    rollback_partial_install(state, &new_members, None, "update_step1_alloc");
                    // Allocator failure (exhaustion or tag-bit
                    // collision) won't heal on retry — surface as
                    // permanent so the actor suppresses + flags the
                    // op rather than spin forever.
                    return Err(crate::error::DataplaneError::InvalidArgument(format!(
                        "ADR-0059: vtep NH alloc failed: {e}"
                    )));
                }
            };
            if let Err(e) = dataplane.add_nexthop_member(id, *ip).await {
                failed_nexthop_add(state, id, &e);
                rollback_partial_install(state, &new_members, None, "update_step1_add");
                return Err(e);
            }
            state.groups.record_member_install(*ip, id);
            state.adopted_unreferenced.remove(&id);
            new_members.push((*ip, id));
        }
    }
    // Compute new member-id list and REPLACE the group.
    let member_ids: Vec<u32> = members
        .iter()
        .map(|ip| {
            state
                .groups
                .vtep_nh(ip)
                .expect("every member is pre-existing or was recorded by the install loop above")
                .id
        })
        .collect();
    let existing = state
        .groups
        .group(&group_key)
        .map(|g| (g.id, g.members.iter().copied().collect::<Vec<_>>()));
    let Some((g_id, old_members)) = existing else {
        // `compute_diff` Pass 1b only emits `UpdateFdbNhgMembers`
        // when the group exists in `GroupOwnedMap`, so hitting this
        // branch means `owned` and `groups` have drifted out of sync
        // — an internal state inconsistency that won't heal on retry.
        // Surface as permanent so the actor suppresses + flags it
        // rather than spinning indefinitely on a bug / invariant
        // violation.
        rollback_partial_install(state, &new_members, None, "update_no_group");
        return Err(crate::error::DataplaneError::InvalidArgument(format!(
            "ADR-0059: UpdateFdbNhgMembers for {group_key:?} but group missing \
             from GroupOwnedMap (owned/groups state drift)",
        )));
    };
    if let Err(e) = dataplane.add_nexthop_group(g_id, &member_ids).await {
        rollback_partial_install(state, &new_members, None, "update_step2");
        return Err(e);
    }
    // ADR-0083 slice 3: a one-member → one-member membership change is
    // the single-active backup swap — surface it (counter + info log).
    note_single_active_swap(state, group_key, &old_members, members);
    // ADR-0083: re-pin the standby BEFORE the member GC so a member
    // that just became the standby (the slice-3 swap shape: backup
    // promoted to member, old active demoted to standby) is never
    // reaped in the window between the two bookkeeping calls.
    let old_standby = state.groups.record_group_standby_change(group_key, standby);
    let new_members_set: BTreeSet<_> = members.iter().copied().collect();
    let removed = state
        .groups
        .record_group_member_change(group_key, new_members_set);
    // GC per-VTEP members whose last group-ref dropped.
    for ip in removed {
        state.progress.checkpoint();
        if let Some(vtep_id) = state.groups.record_member_unref(ip, group_key) {
            queue_pending_delete(state, vtep_id);
        }
    }
    // GC the old standby if the change unpinned its last reference.
    if let Some(old_ip) = old_standby
        && let Some(vtep_id) = state.groups.record_standby_unref(old_ip, group_key)
    {
        queue_pending_delete(state, vtep_id);
    }
    Ok(())
}

/// Remove path: FDB row → group (if last ref) → members (each if last ref).
/// ADR-0059 §5 invariant 2.
async fn apply_remove_fdb_nhg<D>(
    dataplane: &mut D,
    state: &mut ActorState,
    vni: rustbgpd_evpn::EvpnInstanceId,
    mac: rustbgpd_evpn::MacAddress,
    vlan: Option<u16>,
    group_key: crate::group_state::AliasGroupKey,
    self_only: bool,
) -> Result<(), crate::error::DataplaneError>
where
    D: crate::dataplane::NexthopOps + Dataplane,
{
    // FDB row first (ADR §5 invariant 2). The claim can outlive the row:
    // another controller's row at the key uses a different nexthop.
    if let Some(nh_id) = state.groups.group(&group_key).map(|group| group.id) {
        let removed = if self_only {
            dataplane
                .apply_remote_self(vni, mac, vlan, Some(SelfTarget::Group(nh_id)), None)
                .await
                .map(|()| crate::FdbApplyOutcome::Applied)
        } else {
            dataplane
                .remove_fdb_nhg_row(vni, mac, vlan, Some(nh_id))
                .await
        };
        // No VXLAN device serves this VNI. If it was deleted, the row went with
        // it. If it only left its bridge or lost the VLAN mapping of the VNI,
        // the row is still there: the drift check removes it once the device
        // is back, and until then the nexthop cleanup finds the reference and
        // keeps the group.
        match removed {
            Ok(crate::FdbApplyOutcome::Preserved) => state.surrender_pair((vni, vlan, mac)),
            Ok(crate::FdbApplyOutcome::Applied) | Err(DataplaneError::LinkNotFound { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    release_fdb_nhg_group_refs(state, vni, mac, group_key);
    Ok(())
}

/// Drop one MAC's reference on its FDB nexthop group and GC the
/// group / member / standby kernel nexthop objects when it was the
/// last referrer — WITHOUT touching the kernel FDB row. Shared by
/// [`apply_remove_fdb_nhg`] (which deletes the row first) and the
/// LAN-283 foreign-takeover relinquish path (where the row is no
/// longer ours to delete but the tagged NHID objects still are).
fn release_fdb_nhg_group_refs(
    state: &mut ActorState,
    vni: rustbgpd_evpn::EvpnInstanceId,
    mac: rustbgpd_evpn::MacAddress,
    group_key: crate::group_state::AliasGroupKey,
) {
    use crate::group_state::RefDelta;

    match state.groups.record_mac_unref(group_key, vni, mac) {
        RefDelta::GroupStillReferenced => (),
        RefDelta::GroupShouldDelete {
            id,
            members,
            standby,
        } => {
            // ADR-0083 slice 3: a single-active group (one member by
            // construction, and/or a pinned standby) reaching this arm
            // is the ordered teardown — every MAC row already left
            // (never-through-empty), the group goes now, the standby
            // is GC'd with the intent below. Surface it so operators
            // can tell "withdrawal with no survivors → flush" apart
            // from the swap path.
            if standby.is_some() || members.len() == 1 {
                state.single_active_since_report.teardowns += 1;
                tracing::info!(
                    vni = group_key.vni.as_u32(),
                    esi = %group_key.esi,
                    ethernet_tag = ?group_key.ethernet_tag,
                    "ADR-0083 single-active group teardown: MAC rows \
                     removed before the group; standby GC'd with the \
                     group intent"
                );
            }
            queue_pending_delete(state, id);
            for ip in members {
                state.progress.checkpoint();
                if let Some(vtep_id) = state.groups.record_member_unref(ip, group_key) {
                    queue_pending_delete(state, vtep_id);
                }
            }
            // ADR-0083: the group's standby pin died with the group's
            // intent — GC the backup NH unless another group still
            // references it (as member or standby).
            if let Some(ip) = standby
                && let Some(vtep_id) = state.groups.record_standby_unref(ip, group_key)
            {
                queue_pending_delete(state, vtep_id);
            }
        }
    }
}

/// Operations that resolve the VXLAN target for a VNI and remember a
/// permanent failure in the flood or remote-MAC maps.
fn op_waits_for_vxlan_target(op: &DataplaneOp) -> bool {
    matches!(
        op,
        DataplaneOp::AddFloodFdb { .. }
            | DataplaneOp::RemoveFloodFdb { .. }
            | DataplaneOp::AddRemoteFdb { .. }
            | DataplaneOp::UpdateRemoteFdb { .. }
            | DataplaneOp::RemoveRemoteFdb { .. }
            | DataplaneOp::InstallFdbNhg { .. }
            | DataplaneOp::RemoveFdbNhg { .. }
    )
}

/// Clear remembered flood/MAC failures for VNIs waiting on a VXLAN
/// target once the current probe resolves that target, whether or not
/// the instance is ready. A VNI without a probe counts as not resolved,
/// so removing its instance keeps its failures suppressed until the
/// instance returns. A waiting VNI leaves the set only when the target
/// resolves or no remembered flood or MAC failure for it remains. This
/// clears every remembered flood/MAC failure for the VNI; tracking the
/// failure cause per key would need a second per-key map. A refusal for
/// another reason never enters the waiting set on its own, so it stays
/// suppressed across target changes.
fn forget_resolved_vxlan_target_failures(
    waiting: &mut BTreeSet<EvpnInstanceId>,
    flood_failures: &mut BTreeMap<(EvpnInstanceId, IpAddr), DataplaneOp>,
    mac_failures: &mut BTreeMap<(EvpnInstanceId, MacAddress), DataplaneOp>,
    probes: &InstanceProbes,
) -> usize {
    let with_failures: BTreeSet<EvpnInstanceId> = flood_failures
        .keys()
        .map(|(vni, _)| *vni)
        .chain(mac_failures.keys().map(|(vni, _)| *vni))
        .collect();
    let mut cleared = Vec::new();
    waiting.retain(|&vni| {
        if !with_failures.contains(&vni) {
            return false;
        }
        if probes.get(vni).is_some_and(|_| probes.target_resolved(vni)) {
            cleared.push(vni);
            return false;
        }
        true
    });
    if cleared.is_empty() {
        return 0;
    }
    let cleared: BTreeSet<EvpnInstanceId> = cleared.into_iter().collect();
    let before = flood_failures.len() + mac_failures.len();
    flood_failures.retain(|(vni, _), _| !cleared.contains(vni));
    mac_failures.retain(|(vni, _), _| !cleared.contains(vni));
    let removed = before.saturating_sub(flood_failures.len() + mac_failures.len());
    tracing::debug!(
        removed,
        vnis = cleared.len(),
        "forgot permanent failures after the VXLAN target resolved"
    );
    removed
}

/// Op-shape-aware permanent-failure check. Returns `true` if the
/// op should be skipped (recorded shape unchanged), `false` if it
/// should run (no record, or the shape changed since the failure
/// — in which case the suppression is cleared as a side effect).
fn check_permanent_suppression<K: Ord, V: std::borrow::Borrow<DataplaneOp>>(
    map: &mut BTreeMap<K, V>,
    key: &K,
    op: &DataplaneOp,
    surface: &'static str,
) -> bool {
    let Some(recorded) = map.get(key) else {
        return false;
    };
    let recorded = recorded.borrow();
    if recorded == op {
        tracing::trace!(
            ?op,
            surface,
            "suppressed (permanent failure, op shape unchanged)"
        );
        true
    } else {
        tracing::debug!(
            ?op,
            recorded = ?recorded,
            surface,
            "op shape changed since permanent failure; clearing suppression"
        );
        map.remove(key);
        false
    }
}

/// What the LAN-283 foreign-state guard decided for one L3 op against
/// the pass's live ownership dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum L3ForeignDisposition {
    /// An exact-key foreign row exists — the install / replace must
    /// not run (rule 1, fail closed).
    BlockReplace,
    /// The row under the key is foreign and no marker row of ours
    /// remains — the delete must not run; record the op as logically
    /// complete so the owned state drops the key (rules 2 + 3).
    SkipDelete,
    /// `RemoveL3FdbNhg` variant of [`Self::SkipDelete`]: run the group
    /// refcount teardown (the tagged NHID objects are still ours) but
    /// spare the foreign kernel FDB row. A foreign row that itself
    /// references a rustbgpd NHID is LAN-290 (NHID authority)
    /// territory, out of scope here.
    SpareNhgRow,
}

/// Classify one L3 op against the live ownership dump. `None` means
/// no foreign row is involved and the op proceeds normally.
fn l3_foreign_disposition(
    op: &DataplaneOp,
    live: &crate::l3_adoption::L3AdoptionDump,
) -> Option<L3ForeignDisposition> {
    match op {
        DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            prefix,
            table_id,
            ..
        }
        | DataplaneOp::AddRemoteIpRouteEcmp {
            vrf_id,
            prefix,
            table_id,
            ..
        } => {
            let row = L3RowKey::Route((*table_id, *prefix));
            (live.foreign_routes.contains(&(*vrf_id, *prefix))
                || live.foreign_in_lookup.contains(&row))
            .then_some(L3ForeignDisposition::BlockReplace)
        }
        DataplaneOp::AddL3Neighbor {
            l3vxlan_ifindex,
            next_hop,
            ..
        } => live
            .foreign_neighbors
            .contains(&(*l3vxlan_ifindex, *next_hop))
            .then_some(L3ForeignDisposition::BlockReplace),
        DataplaneOp::AddL3VxlanFdb {
            l3vxlan_ifindex,
            router_mac,
            ..
        }
        | DataplaneOp::InstallL3FdbNhg {
            l3vxlan_ifindex,
            router_mac,
            ..
        } => live
            .foreign_fdb
            .contains(&(*l3vxlan_ifindex, *router_mac))
            .then_some(L3ForeignDisposition::BlockReplace),
        DataplaneOp::RemoveRemoteIpRoute {
            vrf_id,
            prefix,
            table_id,
            ..
        }
        | DataplaneOp::RemoveRemoteIpRouteEcmp {
            vrf_id,
            prefix,
            table_id,
            ..
        } => {
            if live.verified_prior_tables.get(table_id) == Some(vrf_id) {
                // Already compared against the separate prior-table census.
                return None;
            }
            let key = (*vrf_id, *prefix);
            (live.foreign_routes.contains(&key) && !live.routes.contains_key(&key))
                .then_some(L3ForeignDisposition::SkipDelete)
        }
        DataplaneOp::RemoveL3Neighbor {
            l3vxlan_ifindex,
            next_hop,
            ..
        } => {
            let key = (*l3vxlan_ifindex, *next_hop);
            (live.foreign_neighbors.contains(&key) && !live.neighbors.contains_key(&key))
                .then_some(L3ForeignDisposition::SkipDelete)
        }
        DataplaneOp::RemoveL3VxlanFdb {
            l3vxlan_ifindex,
            router_mac,
            ..
        } => {
            let key = (*l3vxlan_ifindex, *router_mac);
            (live.foreign_fdb.contains(&key) && !live.l3vxlan_fdb.contains_key(&key))
                .then_some(L3ForeignDisposition::SkipDelete)
        }
        DataplaneOp::RemoveL3FdbNhg {
            l3vxlan_ifindex,
            router_mac,
            ..
        } => {
            let key = (*l3vxlan_ifindex, *router_mac);
            (live.foreign_fdb.contains(&key) && !live.l3vxlan_fdb.contains_key(&key))
                .then_some(L3ForeignDisposition::SpareNhgRow)
        }
        _ => None,
    }
}

fn l3_op_key(op: &DataplaneOp) -> Option<L3OpKey> {
    match op {
        DataplaneOp::AddRemoteIpRoute {
            table_id, prefix, ..
        }
        | DataplaneOp::RemoveRemoteIpRoute {
            table_id, prefix, ..
        }
        | DataplaneOp::AddRemoteIpRouteEcmp {
            table_id, prefix, ..
        }
        | DataplaneOp::RemoveRemoteIpRouteEcmp {
            table_id, prefix, ..
        } => Some(L3OpKey::Route {
            table_id: *table_id,
            prefix: *prefix,
        }),
        DataplaneOp::AddL3Neighbor {
            l3vxlan_ifindex,
            next_hop,
            ..
        }
        | DataplaneOp::RemoveL3Neighbor {
            l3vxlan_ifindex,
            next_hop,
            ..
        } => Some(L3OpKey::Neighbor {
            l3vxlan_ifindex: *l3vxlan_ifindex,
            next_hop: *next_hop,
        }),
        DataplaneOp::AddL3VxlanFdb {
            l3vxlan_ifindex,
            router_mac,
            ..
        }
        | DataplaneOp::RemoveL3VxlanFdb {
            l3vxlan_ifindex,
            router_mac,
            ..
        } => Some(L3OpKey::Fdb {
            l3vxlan_ifindex: *l3vxlan_ifindex,
            router_mac: *router_mac,
        }),
        DataplaneOp::InstallL3FdbNhg {
            table_id,
            group_key,
            prefix,
            ..
        }
        | DataplaneOp::RemoveL3FdbNhg {
            table_id,
            group_key,
            prefix,
            ..
        } => Some(L3OpKey::Group {
            table_id: *table_id,
            group_key: *group_key,
            prefix: *prefix,
        }),
        _ => None,
    }
}

fn l3_op_vrf_id(op: &DataplaneOp) -> Option<IpVrfId> {
    match op {
        DataplaneOp::AddRemoteIpRoute { vrf_id, .. }
        | DataplaneOp::RemoveRemoteIpRoute { vrf_id, .. }
        | DataplaneOp::AddRemoteIpRouteEcmp { vrf_id, .. }
        | DataplaneOp::RemoveRemoteIpRouteEcmp { vrf_id, .. }
        | DataplaneOp::AddL3Neighbor { vrf_id, .. }
        | DataplaneOp::RemoveL3Neighbor { vrf_id, .. }
        | DataplaneOp::AddL3VxlanFdb { vrf_id, .. }
        | DataplaneOp::RemoveL3VxlanFdb { vrf_id, .. }
        | DataplaneOp::InstallL3FdbNhg { vrf_id, .. }
        | DataplaneOp::RemoveL3FdbNhg { vrf_id, .. } => Some(*vrf_id),
        _ => None,
    }
}

/// Owned and adopted routes use the same fresh device, table and gateway proof.
fn l3_adopted_route_withdrawal(
    receipt: &AdoptedL3RouteReceipt,
    table_id: u32,
    prefix: EvpnIpPrefixValue,
    live: &crate::l3_adoption::L3AdoptionDump,
    current: &IpVrfTable,
) -> L3Withdrawal {
    l3_route_withdrawal_for(
        receipt.vrf_id,
        prefix,
        table_id,
        receipt.l3vxlan_ifindex,
        &receipt.next_hops,
        live,
        current,
    )
}

/// An unreadable MAC is not proof of absence or an exact match.
fn l3_neighbor_receipt_withdrawal(
    receipt: &L3ResolutionReceipt<Option<MacAddress>>,
    ifindex: u32,
    next_hop: IpAddr,
    live: &crate::l3_adoption::L3AdoptionDump,
    departed: &BTreeMap<IpVrfId, IpVrf>,
    current: &IpVrfTable,
) -> L3Withdrawal {
    if live.ifindex_absent(ifindex) {
        return L3Withdrawal::Absent;
    }
    let Some(census_vrf) =
        l3_resolution_census_vrf(receipt.vrf_id, ifindex, live, departed, current)
    else {
        return L3Withdrawal::Inconclusive;
    };
    let key = (ifindex, next_hop);
    let foreign = live.foreign_neighbors.contains(&key);
    match live.neighbors.get(&key) {
        Some(_) if foreign => L3Withdrawal::Inconclusive,
        Some(row) if row.vrf_id != census_vrf => L3Withdrawal::Inconclusive,
        Some(row) => match (row.router_mac, receipt.value) {
            (Some(observed), Some(adopted)) if observed == adopted => L3Withdrawal::Exact,
            (Some(_), Some(_)) => L3Withdrawal::Foreign,
            // An unreadable value on either side is not proof.
            _ => L3Withdrawal::Inconclusive,
        },
        None if foreign => L3Withdrawal::Foreign,
        None if live.unconfirmed.contains(&L3RowKey::Neighbor(key)) => L3Withdrawal::Inconclusive,
        None => L3Withdrawal::Absent,
    }
}

/// Compare the full target: moving a MAC between single-destination
/// and group forwarding replaces the original row.
fn l3_fdb_receipt_withdrawal(
    receipt: &L3ResolutionReceipt<AdoptedL3VxlanFdbTarget>,
    ifindex: u32,
    router_mac: MacAddress,
    live: &crate::l3_adoption::L3AdoptionDump,
    departed: &BTreeMap<IpVrfId, IpVrf>,
    current: &IpVrfTable,
) -> L3Withdrawal {
    if live.ifindex_absent(ifindex) {
        return L3Withdrawal::Absent;
    }
    let Some(census_vrf) =
        l3_resolution_census_vrf(receipt.vrf_id, ifindex, live, departed, current)
    else {
        return L3Withdrawal::Inconclusive;
    };
    let key = (ifindex, router_mac);
    let foreign = live.foreign_fdb.contains(&key);
    match live.l3vxlan_fdb.get(&key) {
        Some(_) if foreign => L3Withdrawal::Inconclusive,
        Some(row) if row.vrf_id != census_vrf => L3Withdrawal::Inconclusive,
        Some(row) => match (row.target, receipt.value) {
            (AdoptedL3VxlanFdbTarget::SingleDst { dst: None }, _)
            | (_, AdoptedL3VxlanFdbTarget::SingleDst { dst: None }) => L3Withdrawal::Inconclusive,
            (observed, expected) if observed == expected => L3Withdrawal::Exact,
            _ => L3Withdrawal::Foreign,
        },
        None if foreign => L3Withdrawal::Foreign,
        None if live.unconfirmed.contains(&L3RowKey::Fdb(key)) => L3Withdrawal::Inconclusive,
        None => L3Withdrawal::Absent,
    }
}

/// Add one retained definition unless `IpVrfTable`'s own indexed
/// uniqueness checks reject it. First definition wins for a given id,
/// table or name.
fn insert_l3_scope(scope: &mut IpVrfTable, vrf: &IpVrf) {
    if let Err(error) = scope.insert(vrf.clone()) {
        tracing::debug!(
            error = %error,
            vrf_id = vrf.id.as_u32(),
            "retained L3 scope skipped: conflicts with another definition"
        );
    }
}

/// Verified `(table_id, L3VXLAN ifindex)` for one IP-VRF under the
/// target row's identity.
///
/// The receipt's device must match the census scope verified for the
/// original VRF id. A route receipt may name a same-VRF prior table
/// that this census admitted; neighbor/FDB receipts carry no table and
/// resolve only through the current verified scope.
fn l3_verified_identity(
    vrf_id: IpVrfId,
    target_table: Option<u32>,
    target_ifindex: u32,
    live: &crate::l3_adoption::L3AdoptionDump,
) -> Option<(u32, u32)> {
    let &(verified_table, verified_ifindex) = live.verified_scopes.get(&vrf_id)?;
    if verified_ifindex != target_ifindex {
        return None;
    }
    let Some(target_table) = target_table else {
        return Some((verified_table, verified_ifindex));
    };
    if target_table == verified_table {
        return Some((verified_table, verified_ifindex));
    }
    // A same-VRF table the definition migrated away from is verified
    // only when this census actually admitted that table.
    (live.verified_prior_tables.get(&target_table) == Some(&vrf_id))
        .then_some((target_table, verified_ifindex))
}

/// Full-shape match for one observed route row against the owned
/// receipt. Table, output device and every canonical gateway must
/// agree; the key alone never proves the row is ours.
fn l3_route_shape_matches(
    row: &crate::l3_adoption::AdoptedL3Route,
    table_id: u32,
    l3vxlan_ifindex: u32,
    expected: &[IpAddr],
) -> bool {
    row.table_id == table_id
        && row.l3vxlan_ifindex == l3vxlan_ifindex
        && row.next_hops.as_slice() == expected
}

/// Compare one owned route withdrawal with the current-table census.
/// Both the planned target set and the observed set are already
/// canonical, so the check borrows them without cloning or sorting.
fn l3_route_withdrawal(
    key: (IpVrfId, EvpnIpPrefixValue),
    table_id: u32,
    l3vxlan_ifindex: u32,
    expected: &[IpAddr],
    live: &crate::l3_adoption::L3AdoptionDump,
) -> L3Withdrawal {
    if live.unusable_routes.contains(&key) {
        return L3Withdrawal::Inconclusive;
    }
    let foreign = live.foreign_routes.contains(&key);
    match live.routes.get(&key) {
        Some(_) if foreign => L3Withdrawal::Inconclusive,
        Some(row) => {
            if l3_route_shape_matches(row, table_id, l3vxlan_ifindex, expected) {
                L3Withdrawal::Exact
            } else {
                L3Withdrawal::Foreign
            }
        }
        None if foreign => L3Withdrawal::Foreign,
        None if live
            .unconfirmed
            .contains(&L3RowKey::Route((table_id, key.1))) =>
        {
            L3Withdrawal::Inconclusive
        }
        None => L3Withdrawal::Absent,
    }
}

/// Compare one owned route withdrawal with an admitted same-VRF prior
/// table. A missing observation proves absence only for a table this
/// census admitted; callers reach here through
/// [`l3_verified_identity`], which enforces that admission.
fn l3_prior_route_withdrawal(
    vrf_id: IpVrfId,
    table_id: u32,
    prefix: EvpnIpPrefixValue,
    l3vxlan_ifindex: u32,
    expected: &[IpAddr],
    live: &crate::l3_adoption::L3AdoptionDump,
) -> L3Withdrawal {
    if live.verified_prior_tables.get(&table_id) != Some(&vrf_id) {
        return L3Withdrawal::Inconclusive;
    }
    match live.prior_table_routes.get(&(table_id, prefix)) {
        Some(crate::l3_adoption::PriorTableRoute::Exact(row)) => {
            if l3_route_shape_matches(row, table_id, l3vxlan_ifindex, expected) {
                L3Withdrawal::Exact
            } else {
                L3Withdrawal::Foreign
            }
        }
        Some(crate::l3_adoption::PriorTableRoute::Unusable) => L3Withdrawal::Inconclusive,
        Some(crate::l3_adoption::PriorTableRoute::Foreign) => L3Withdrawal::Foreign,
        None if live
            .unconfirmed
            .contains(&L3RowKey::Route((table_id, prefix))) =>
        {
            L3Withdrawal::Inconclusive
        }
        None => L3Withdrawal::Absent,
    }
}

/// Revalidate one owned route withdrawal against the census.
///
/// A receipt whose original VRF/device identity is not verified is
/// compared under a *different* configured VRF that owns the receipt's
/// table when this census verified that successor at the same device.
/// Only an exact live row under the successor's identity authorizes
/// the delete; every other mismatch — including a same-VRF same-table
/// stale ifindex — stays inconclusive.
fn l3_route_withdrawal_for(
    vrf_id: IpVrfId,
    prefix: EvpnIpPrefixValue,
    table_id: u32,
    l3vxlan_ifindex: u32,
    expected: &[IpAddr],
    live: &crate::l3_adoption::L3AdoptionDump,
    current: &IpVrfTable,
) -> L3Withdrawal {
    if live.ifindex_absent(l3vxlan_ifindex) {
        return L3Withdrawal::Absent;
    }
    let Some((verified_table, verified_ifindex)) =
        l3_verified_identity(vrf_id, Some(table_id), l3vxlan_ifindex, live)
    else {
        let Some(owner) = l3_verified_table_owner(table_id, vrf_id, l3vxlan_ifindex, live, current)
        else {
            return L3Withdrawal::Inconclusive;
        };
        // Compare the successor's physical row with the same guard the
        // original identity uses, so mixed foreign + marked evidence
        // stays inconclusive on both paths.
        return l3_route_withdrawal((owner, prefix), table_id, l3vxlan_ifindex, expected, live);
    };
    if live.verified_scopes.get(&vrf_id).map(|(table, _)| *table) == Some(verified_table) {
        l3_route_withdrawal(
            (vrf_id, prefix),
            verified_table,
            verified_ifindex,
            expected,
            live,
        )
    } else {
        l3_prior_route_withdrawal(
            vrf_id,
            verified_table,
            prefix,
            verified_ifindex,
            expected,
            live,
        )
    }
}

/// Verified successor of a rekeyed receipt: the configured IP-VRF that
/// now owns `table_id`, provided this census verified that owner's
/// scope at exactly the receipt's device.
///
/// A missing owner, a table still owned by the original VRF, or a
/// device mismatch proves nothing about the old row, so callers stay
/// [`L3Withdrawal::Inconclusive`].
fn l3_verified_table_owner(
    table_id: u32,
    old_vrf_id: IpVrfId,
    target_ifindex: u32,
    live: &crate::l3_adoption::L3AdoptionDump,
    current: &IpVrfTable,
) -> Option<IpVrfId> {
    let owner = current.get_by_table_id(table_id)?;
    (owner.id != old_vrf_id
        && live.verified_scopes.get(&owner.id) == Some(&(table_id, target_ifindex)))
    .then_some(owner.id)
}

/// Resolution rows live on the device, not in the route table. A successor
/// must own the table at departure, even if it changed since the row was written.
fn l3_resolution_census_vrf(
    vrf_id: IpVrfId,
    ifindex: u32,
    live: &crate::l3_adoption::L3AdoptionDump,
    departed: &BTreeMap<IpVrfId, IpVrf>,
    current: &IpVrfTable,
) -> Option<IpVrfId> {
    if l3_verified_identity(vrf_id, None, ifindex, live).is_some() {
        return Some(vrf_id);
    }
    l3_verified_table_owner(
        departed.get(&vrf_id)?.table_id,
        vrf_id,
        ifindex,
        live,
        current,
    )
}

/// Revalidate one owned L3 withdrawal against the complete census.
///
/// Returns `None` for ops outside the route/neighbor/scalar-FDB
/// withdrawal families. Otherwise the returned value says whether the
/// exact owned row is present under the original identity, is proven
/// absent, was replaced by a foreign value, or cannot be proven at all.
/// A complete link inventory without the receipt's output device proves
/// the row absent before identity is considered; an unknown or partial
/// inventory proves nothing. A delete is authorized only for
/// [`L3Withdrawal::Exact`].
fn l3_withdrawal_revalidation(
    op: &DataplaneOp,
    live: &crate::l3_adoption::L3AdoptionDump,
    owned: &crate::l3_diff::L3OwnedState,
    departed: &BTreeMap<IpVrfId, IpVrf>,
    current: &IpVrfTable,
) -> Option<L3Withdrawal> {
    match op {
        DataplaneOp::RemoveRemoteIpRoute {
            vrf_id,
            prefix,
            table_id,
            l3vxlan_ifindex,
            next_hop,
        } => Some(l3_route_withdrawal_for(
            *vrf_id,
            *prefix,
            *table_id,
            *l3vxlan_ifindex,
            std::slice::from_ref(next_hop),
            live,
            current,
        )),
        DataplaneOp::RemoveRemoteIpRouteEcmp {
            vrf_id,
            prefix,
            table_id,
            l3vxlan_ifindex,
            next_hops,
        } => Some(l3_route_withdrawal_for(
            *vrf_id,
            *prefix,
            *table_id,
            *l3vxlan_ifindex,
            next_hops,
            live,
            current,
        )),
        DataplaneOp::RemoveL3Neighbor {
            l3vxlan_ifindex, ..
        }
        | DataplaneOp::RemoveL3VxlanFdb {
            l3vxlan_ifindex, ..
        } if live.ifindex_absent(*l3vxlan_ifindex) => Some(L3Withdrawal::Absent),
        DataplaneOp::RemoveL3Neighbor {
            vrf_id,
            l3vxlan_ifindex,
            next_hop,
            ..
        } => {
            let Some(receipt) = owned
                .kernel_neighbors
                .get(&(*l3vxlan_ifindex, *next_hop))
                .filter(|r| r.vrf_id == *vrf_id)
            else {
                return Some(L3Withdrawal::Inconclusive);
            };
            Some(l3_neighbor_receipt_withdrawal(
                &receipt.map(Some),
                *l3vxlan_ifindex,
                *next_hop,
                live,
                departed,
                current,
            ))
        }
        DataplaneOp::RemoveL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex,
            router_mac,
            ..
        } => {
            let Some(receipt) = owned
                .kernel_fdb
                .get(&(*l3vxlan_ifindex, *router_mac))
                .filter(|r| r.vrf_id == *vrf_id)
            else {
                return Some(L3Withdrawal::Inconclusive);
            };
            Some(l3_fdb_receipt_withdrawal(
                &receipt.map(|dst| AdoptedL3VxlanFdbTarget::SingleDst { dst: Some(dst) }),
                *l3vxlan_ifindex,
                *router_mac,
                live,
                departed,
                current,
            ))
        }
        _ => None,
    }
}

/// Revalidate one owned `RemoveL3FdbNhg` against the complete census.
///
/// Returns `None` for every other op. The delete is authorized only
/// when the census proves the exact owned NHG row under the original
/// VRF/device identity, the live row names this group's kernel ID, and
/// no still-installed physical route receipt looks up this row.
///
/// An absent or replaced row keeps the kernel row untouched but still
/// permits the refcount teardown (`Absent` / `Foreign`); an unproven
/// identity or a live dependent receipt (`Inconclusive`) withholds both
/// the row delete and the group GC. The group reference is keyed by
/// the physical `(table, prefix)` receipt, so a table migration keeps
/// the old receipt's ref instead of losing it when the new table
/// installs its own group.
fn l3_nhg_row_withdrawal(
    op: &DataplaneOp,
    live: &crate::l3_adoption::L3AdoptionDump,
    owned: &crate::l3_diff::L3OwnedState,
    groups: &crate::group_state::L3FdbNhgOwnedMap,
    departed: &BTreeMap<IpVrfId, IpVrf>,
    current: &IpVrfTable,
    occupied_fdb: &mut Option<BTreeSet<(u32, MacAddress)>>,
) -> Option<L3Withdrawal> {
    let DataplaneOp::RemoveL3FdbNhg {
        vrf_id,
        table_id,
        prefix,
        group_key,
        router_mac,
        l3vxlan_ifindex,
    } = op
    else {
        return None;
    };
    let Some(group) = groups.group(group_key) else {
        // The group is no longer tracked, so no kernel object of ours
        // is protected here. Keep an unverified row but retire the
        // stale bookkeeping ref.
        return Some(L3Withdrawal::Absent);
    };
    if group.displaced.is_none()
        && owned
            .installs
            .get(&(*table_id, *prefix))
            .is_some_and(|r| r.route_installed)
    {
        return Some(L3Withdrawal::Inconclusive);
    }
    let withdrawal = l3_fdb_receipt_withdrawal(
        &L3ResolutionReceipt {
            vrf_id: *vrf_id,
            value: AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id: group.id },
        },
        *l3vxlan_ifindex,
        *router_mac,
        live,
        departed,
        current,
    );
    // A transfer can precede the replacement route ACK. Only the
    // displaced case needs the physical dependency index, and only
    // once in the removal phase (before this plan installs any rows).
    if group.displaced.is_some() && withdrawal == L3Withdrawal::Exact {
        let occupied = occupied_fdb.get_or_insert_with(|| {
            let installs = owned
                .installs
                .values()
                .filter(|r| r.route_installed)
                .map(|r| (r.l3vxlan_ifindex, r.router_mac));
            let referenced = groups
                .iter_groups()
                .filter(|(_, g)| !g.ref_routes.is_empty())
                .map(|(k, _)| (k.l3vxlan_ifindex, k.router_mac));
            installs.chain(referenced).collect()
        });
        if occupied.contains(&(*l3vxlan_ifindex, *router_mac)) {
            return Some(L3Withdrawal::Inconclusive);
        }
    }
    Some(withdrawal)
}

async fn apply_l3_scalar<D: Dataplane + crate::dataplane::NexthopOps>(
    dataplane: &mut D,
    owned: &crate::l3_diff::L3OwnedState,
    cache: &mut L3FdbLookupCache,
    op: &DataplaneOp,
) -> Result<(), DataplaneError> {
    let &DataplaneOp::RemoveL3VxlanFdb {
        vrf_id,
        l3vxlan_ifindex,
        router_mac,
    } = op
    else {
        return dataplane.apply(op).await;
    };
    // Both callers already verified this receipt against the census.
    let dst = owned.kernel_fdb[&(l3vxlan_ifindex, router_mac)].value;
    remove_matching_l3_fdb(
        dataplane,
        cache,
        vrf_id,
        l3vxlan_ifindex,
        router_mac,
        AdoptedL3VxlanFdbTarget::SingleDst { dst: Some(dst) },
    )
    .await
    .map(|_| ())
}

/// All callers require an exact match in the current census. Narrow the
/// race with another writer by reading again, bypassing the write cache.
/// Only kernels that reject the lookup rely on the census alone.
async fn remove_matching_l3_fdb<D: Dataplane + crate::dataplane::NexthopOps>(
    dataplane: &mut D,
    cache: &mut L3FdbLookupCache,
    vrf_id: IpVrfId,
    ifindex: u32,
    router_mac: MacAddress,
    expected: AdoptedL3VxlanFdbTarget,
) -> Result<crate::FdbApplyOutcome, DataplaneError> {
    use crate::dataplane::L3VxlanFdbLookup;
    let key = (ifindex, router_mac);
    let checked = match cache.read(dataplane, vrf_id, ifindex, router_mac).await {
        Ok(found) if found != L3VxlanFdbLookup::Owned(expected) => {
            cache.by_key.insert(key, found);
            tracing::debug!(?found, ?expected, %router_mac, "Router MAC changed before deletion; keeping kernel row");
            return Ok(crate::FdbApplyOutcome::Preserved);
        }
        Ok(_) => true,
        Err(error) if error.is_unsupported_read() => false,
        Err(error) => return Err(error),
    };
    match expected {
        AdoptedL3VxlanFdbTarget::SingleDst { .. } => {
            dataplane
                .apply(&DataplaneOp::RemoveL3VxlanFdb {
                    vrf_id,
                    l3vxlan_ifindex: ifindex,
                    router_mac,
                })
                .await
        }
        AdoptedL3VxlanFdbTarget::NexthopGroup { .. } => {
            dataplane.remove_l3_fdb_nhg_row(ifindex, router_mac).await
        }
    }?;
    if checked {
        cache.by_key.insert(key, L3VxlanFdbLookup::Absent);
    } else {
        // The census fallback must not authorize a subsequent install.
        cache.by_key.remove(&key);
    }
    Ok(crate::FdbApplyOutcome::Applied)
}

fn managed_op_key(op: &DataplaneOp) -> Option<ManagedNetdevOpKey> {
    match op {
        DataplaneOp::CreateManagedBridge { name, .. } => Some(ManagedNetdevOpKey::new(1, name)),
        DataplaneOp::RemoveManagedBridge { name, .. } => Some(ManagedNetdevOpKey::new(2, name)),
        DataplaneOp::CreateManagedVxlan { name, .. } => Some(ManagedNetdevOpKey::new(3, name)),
        DataplaneOp::RemoveManagedVxlan { name, .. } => Some(ManagedNetdevOpKey::new(4, name)),
        DataplaneOp::CreateManagedSvdVxlan { name, .. } => Some(ManagedNetdevOpKey::new(5, name)),
        DataplaneOp::RemoveManagedSvdVxlan { name, .. } => Some(ManagedNetdevOpKey::new(6, name)),
        DataplaneOp::CreateManagedVrf { name, .. } => Some(ManagedNetdevOpKey::new(7, name)),
        DataplaneOp::RemoveManagedVrf { name, .. } => Some(ManagedNetdevOpKey::new(8, name)),
        DataplaneOp::CreateManagedL3Vxlan { name, .. } => Some(ManagedNetdevOpKey::new(9, name)),
        DataplaneOp::RemoveManagedL3Vxlan { name, .. } => Some(ManagedNetdevOpKey::new(10, name)),
        DataplaneOp::CreateManagedVlanUpper { name, .. } => Some(ManagedNetdevOpKey::new(11, name)),
        DataplaneOp::RemoveManagedVlanUpper { name, .. } => Some(ManagedNetdevOpKey::new(12, name)),
        _ => None,
    }
}

fn record_l3_prerequisite_failure(
    op: &DataplaneOp,
    failed_neighbor_keys: &mut std::collections::HashSet<(u32, IpAddr)>,
    failed_fdb_keys: &mut std::collections::HashSet<(u32, MacAddress)>,
    failed_l3_group_keys: &mut std::collections::HashSet<crate::group_state::L3NhgKey>,
) {
    match op {
        DataplaneOp::AddL3Neighbor {
            l3vxlan_ifindex,
            next_hop,
            ..
        } => {
            failed_neighbor_keys.insert((*l3vxlan_ifindex, *next_hop));
        }
        DataplaneOp::AddL3VxlanFdb {
            l3vxlan_ifindex,
            router_mac,
            ..
        }
        | DataplaneOp::RemoveL3FdbNhg {
            l3vxlan_ifindex,
            router_mac,
            ..
        } => {
            failed_fdb_keys.insert((*l3vxlan_ifindex, *router_mac));
        }
        DataplaneOp::InstallL3FdbNhg { group_key, .. } => {
            failed_l3_group_keys.insert(*group_key);
        }
        _ => {}
    }
}

/// Roll back per-VTEP members and (optionally) a group that were
/// newly created during a partial `InstallFdbNhg` /
/// `UpdateFdbNhgMembers` execution. Called when a later step fails
/// — without this, the surrounding op would return `Err` and the
/// actor would drop the `(VNI, MAC)` retry state on permanent
/// failures, leaving the in-flight members + group permanently
/// orphaned in the kernel + allocator. Queue them for checked collection.
fn rollback_partial_install(
    state: &mut ActorState,
    new_members: &[(std::net::IpAddr, u32)],
    new_group: Option<(crate::group_state::AliasGroupKey, u32)>,
    site: &'static str,
) {
    // Group first (no FDB row exists at this point, so the ADR §5
    // invariant-2 order reduces to group → members). Delete the ID
    // returned by `drop_unreferenced_group` rather than the caller-
    // supplied one — they're expected to match (debug-asserted), but
    // if state ever drifts, the map's ID is what we actually tracked
    // and is the safer kernel reference.
    if let Some((group_key, expected_id)) = new_group
        && let Some((tracked_id, _members, _standby)) =
            state.groups.drop_unreferenced_group(&group_key)
    {
        debug_assert_eq!(tracked_id, expected_id, "rollback ID mismatch");
        queue_pending_delete(state, tracked_id);
    }
    // Members in reverse-creation order (the ADR-0083 standby NH, if
    // newly created this op, rides this list too — the orphan check
    // accounts both reference classes). Skip members that a still-
    // installed group now references — this happens on the
    // existing-group drift-heal path when Step 2's REPLACE succeeded
    // and attached the new members to the (already-live) group, and
    // Step 3 then failed: the members are no longer "newly-orphaned
    // by this op", they're legitimate group members, and deleting
    // them would leave the surviving group's `members` set pointing
    // at gone kernel state. The next reconcile will re-emit Install
    // for the failed MAC and heal the missing FDB row.
    for (ip, id) in new_members.iter().rev() {
        state.progress.checkpoint();
        if state.groups.vtep_nh_is_orphan(ip) {
            state.groups.drop_vtep_nh(ip);
            queue_pending_delete(state, *id);
        } else {
            tracing::debug!(
                ?ip,
                id,
                site,
                "rollback: member now referenced by surviving group; retaining"
            );
        }
    }
}

/// A fresh ID with no reliable add result never reached FDB publication.
/// Retire it like a withdrawn object. GC checks references and releases the
/// slot only on delete ACK or ENOENT, including for a standalone member that
/// the reference dump cannot distinguish from an absent one. Replacements
/// already have an owner and must never come through here.
fn failed_nexthop_add(state: &mut ActorState, id: u32, error: &DataplaneError) {
    if matches!(
        error,
        DataplaneError::UnconfirmedNexthop(_) | DataplaneError::Io(_)
    ) {
        queue_pending_delete(state, id);
    } else {
        forget_deleted_nhid(state, id);
    }
}

/// Enqueue a newly retired tagged nexthop ID so the next drain pass checks
/// kernel references immediately.
fn queue_pending_delete(state: &mut ActorState, id: u32) {
    state.pending_deletes.insert(id, PendingDeleteState::Fresh);
}

/// Bookkeeping once the kernel confirms tagged nexthop `id` is gone:
/// release its allocator slot in the ID's own tag domain (L2 or L3)
/// and drop it from every retry set. A stale retry entry is unsafe
/// once the slot is free — the allocator can hand the same ID to a
/// new object, which the stale entry would then delete.
fn forget_deleted_nhid(state: &mut ActorState, id: u32) {
    if crate::nh_id_alloc::NhIdAllocator::is_l3_ours(id) {
        state.nh_id_alloc.release_l3(id);
    } else {
        state.nh_id_alloc.release(id);
    }
    state.pending_deletes.remove(&id);
    state.adopted_unreferenced.remove(&id);
    state.adopted_l3_unreferenced.remove(&id);
}

/// VNI carried by an FDB op. BUM ops have no VNI surface — the
/// operator-facing key for BUM reports is the `kind` field, which
/// carries the ifindex. The placeholder VNI is only present because
/// `AppliedOp` / `FailedOp` predate BUM-port operations.
fn fdb_op_vni(op: &DataplaneOp) -> rustbgpd_evpn::EvpnInstanceId {
    match op {
        DataplaneOp::AddPeerSyncFdb { vni, .. }
        | DataplaneOp::RemovePeerSyncFdb { vni, .. }
        | DataplaneOp::AddRemoteFdb { vni, .. }
        | DataplaneOp::UpdateRemoteFdb { vni, .. }
        | DataplaneOp::RemoveRemoteFdb { vni, .. }
        | DataplaneOp::InstallFdbNhg { vni, .. }
        | DataplaneOp::RemoveFdbNhg { vni, .. }
        | DataplaneOp::AddFloodFdb { vni, .. }
        | DataplaneOp::RemoveFloodFdb { vni, .. } => *vni,
        DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => group_key.vni,
        DataplaneOp::SetBumPortFlags { .. }
        | DataplaneOp::SetAcPortState { .. }
        | DataplaneOp::CreateManagedBridge { .. }
        | DataplaneOp::RemoveManagedBridge { .. }
        | DataplaneOp::CreateManagedVxlan { .. }
        | DataplaneOp::RemoveManagedVxlan { .. }
        | DataplaneOp::CreateManagedSvdVxlan { .. }
        | DataplaneOp::RemoveManagedSvdVxlan { .. }
        | DataplaneOp::CreateManagedVrf { .. }
        | DataplaneOp::RemoveManagedVrf { .. }
        | DataplaneOp::CreateManagedL3Vxlan { .. }
        | DataplaneOp::RemoveManagedL3Vxlan { .. }
        | DataplaneOp::CreateManagedVlanUpper { .. }
        | DataplaneOp::RemoveManagedVlanUpper { .. }
        | DataplaneOp::AddRemoteIpRoute { .. }
        | DataplaneOp::RemoveRemoteIpRoute { .. }
        | DataplaneOp::AddRemoteIpRouteEcmp { .. }
        | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
        | DataplaneOp::AddL3Neighbor { .. }
        | DataplaneOp::RemoveL3Neighbor { .. }
        | DataplaneOp::AddL3VxlanFdb { .. }
        | DataplaneOp::RemoveL3VxlanFdb { .. }
        | DataplaneOp::InstallL3FdbNhg { .. }
        | DataplaneOp::RemoveL3FdbNhg { .. } => {
            // VNI 0 is invalid in the domain type, so VNI 1 is the
            // harmless report placeholder for non-L2-FDB ops.
            rustbgpd_evpn::EvpnInstanceId::new(1).expect("VNI 1 is always valid")
        }
    }
}

/// MAC carried by an FDB op. BUM ops have no MAC surface — the
/// report placeholder keeps the legacy `DataplaneOpKind` shape
/// harmless for BUM rows.
fn fdb_op_mac(op: &DataplaneOp) -> rustbgpd_evpn::MacAddress {
    match op {
        DataplaneOp::AddPeerSyncFdb { mac, .. }
        | DataplaneOp::RemovePeerSyncFdb { mac, .. }
        | DataplaneOp::AddRemoteFdb { mac, .. }
        | DataplaneOp::UpdateRemoteFdb { mac, .. }
        | DataplaneOp::RemoveRemoteFdb { mac, .. }
        | DataplaneOp::InstallFdbNhg { mac, .. }
        | DataplaneOp::RemoveFdbNhg { mac, .. } => *mac,
        DataplaneOp::UpdateFdbNhgMembers { .. }
        | DataplaneOp::AddFloodFdb { .. }
        | DataplaneOp::RemoveFloodFdb { .. }
        | DataplaneOp::SetBumPortFlags { .. }
        | DataplaneOp::SetAcPortState { .. }
        | DataplaneOp::CreateManagedBridge { .. }
        | DataplaneOp::RemoveManagedBridge { .. }
        | DataplaneOp::CreateManagedVxlan { .. }
        | DataplaneOp::RemoveManagedVxlan { .. }
        | DataplaneOp::CreateManagedSvdVxlan { .. }
        | DataplaneOp::RemoveManagedSvdVxlan { .. }
        | DataplaneOp::CreateManagedVrf { .. }
        | DataplaneOp::RemoveManagedVrf { .. }
        | DataplaneOp::CreateManagedL3Vxlan { .. }
        | DataplaneOp::RemoveManagedL3Vxlan { .. }
        | DataplaneOp::CreateManagedVlanUpper { .. }
        | DataplaneOp::RemoveManagedVlanUpper { .. }
        | DataplaneOp::AddRemoteIpRoute { .. }
        | DataplaneOp::RemoveRemoteIpRoute { .. }
        | DataplaneOp::AddRemoteIpRouteEcmp { .. }
        | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
        | DataplaneOp::AddL3Neighbor { .. }
        | DataplaneOp::RemoveL3Neighbor { .. }
        | DataplaneOp::AddL3VxlanFdb { .. }
        | DataplaneOp::RemoveL3VxlanFdb { .. }
        | DataplaneOp::InstallL3FdbNhg { .. }
        | DataplaneOp::RemoveL3FdbNhg { .. } => rustbgpd_evpn::MacAddress::new([0; 6]),
    }
}

fn op_to_kind(op: &DataplaneOp) -> DataplaneOpKind {
    match op {
        DataplaneOp::AddPeerSyncFdb { mac, ifindex, .. } => DataplaneOpKind::AddPeerSyncFdb {
            mac: *mac,
            ifindex: *ifindex,
        },
        DataplaneOp::RemovePeerSyncFdb { mac, ifindex, .. } => DataplaneOpKind::RemovePeerSyncFdb {
            mac: *mac,
            ifindex: *ifindex,
        },
        DataplaneOp::AddRemoteFdb { mac, dst, .. } => DataplaneOpKind::AddRemoteFdb {
            mac: *mac,
            dst: *dst,
        },
        DataplaneOp::UpdateRemoteFdb { mac, dst, .. } => DataplaneOpKind::UpdateRemoteFdb {
            mac: *mac,
            dst: *dst,
        },
        DataplaneOp::RemoveRemoteFdb { mac, .. } => DataplaneOpKind::RemoveRemoteFdb { mac: *mac },
        DataplaneOp::AddFloodFdb { dst, .. } => DataplaneOpKind::AddFloodFdb { dst: *dst },
        DataplaneOp::RemoveFloodFdb { dst, .. } => DataplaneOpKind::RemoveFloodFdb { dst: *dst },
        DataplaneOp::SetBumPortFlags { ifindex, .. } => {
            DataplaneOpKind::SetBumPortFlags { ifindex: *ifindex }
        }
        DataplaneOp::SetAcPortState { ifindex, blocked } => DataplaneOpKind::SetAcPortState {
            ifindex: *ifindex,
            blocked: *blocked,
        },
        DataplaneOp::CreateManagedBridge { name, .. } => {
            DataplaneOpKind::CreateManagedBridge { name: name.clone() }
        }
        DataplaneOp::RemoveManagedBridge { name, .. } => {
            DataplaneOpKind::RemoveManagedBridge { name: name.clone() }
        }
        DataplaneOp::CreateManagedVxlan { name, .. } => {
            DataplaneOpKind::CreateManagedVxlan { name: name.clone() }
        }
        DataplaneOp::RemoveManagedVxlan { name, .. } => {
            DataplaneOpKind::RemoveManagedVxlan { name: name.clone() }
        }
        DataplaneOp::CreateManagedSvdVxlan { name, .. } => {
            DataplaneOpKind::CreateManagedSvdVxlan { name: name.clone() }
        }
        DataplaneOp::RemoveManagedSvdVxlan { name, .. } => {
            DataplaneOpKind::RemoveManagedSvdVxlan { name: name.clone() }
        }
        DataplaneOp::CreateManagedVrf { name, .. } => {
            DataplaneOpKind::CreateManagedVrf { name: name.clone() }
        }
        DataplaneOp::RemoveManagedVrf { name, .. } => {
            DataplaneOpKind::RemoveManagedVrf { name: name.clone() }
        }
        DataplaneOp::CreateManagedL3Vxlan { name, .. } => {
            DataplaneOpKind::CreateManagedL3Vxlan { name: name.clone() }
        }
        DataplaneOp::RemoveManagedL3Vxlan { name, .. } => {
            DataplaneOpKind::RemoveManagedL3Vxlan { name: name.clone() }
        }
        DataplaneOp::CreateManagedVlanUpper { name, .. } => {
            DataplaneOpKind::CreateManagedVlanUpper { name: name.clone() }
        }
        DataplaneOp::RemoveManagedVlanUpper { name, .. } => {
            DataplaneOpKind::RemoveManagedVlanUpper { name: name.clone() }
        }
        // Gate 9 L3 ops use a parallel accounting surface
        // (`AppliedL3Op` lands with the reconciler diff loop). They
        // never reach the L2 `op_to_kind` path under the current
        // apply_plan, so this arm is structurally unreachable.
        DataplaneOp::AddRemoteIpRoute { .. }
        | DataplaneOp::RemoveRemoteIpRoute { .. }
        | DataplaneOp::AddRemoteIpRouteEcmp { .. }
        | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
        | DataplaneOp::AddL3Neighbor { .. }
        | DataplaneOp::RemoveL3Neighbor { .. }
        | DataplaneOp::AddL3VxlanFdb { .. }
        | DataplaneOp::RemoveL3VxlanFdb { .. }
        | DataplaneOp::InstallL3FdbNhg { .. }
        | DataplaneOp::RemoveL3FdbNhg { .. } => {
            unreachable!("L3 ops use a separate AppliedL3Op accounting path")
        }
        // ADR-0059 slice 3 FDB-NHG ops have their own kind variants
        // so the report layer never relies on sentinel MAC/dst values
        // (which would collide in `permanent_failures` keyed by
        // `(VNI, MAC)` and confuse operators reading the failed-op
        // list).
        DataplaneOp::InstallFdbNhg { mac, .. } => DataplaneOpKind::InstallFdbNhg { mac: *mac },
        DataplaneOp::UpdateFdbNhgMembers { group_key, .. } => {
            DataplaneOpKind::UpdateFdbNhgMembers {
                esi: group_key.esi,
                ethernet_tag: group_key.ethernet_tag,
            }
        }
        DataplaneOp::RemoveFdbNhg { mac, .. } => DataplaneOpKind::RemoveFdbNhg { mac: *mac },
    }
}

fn op_to_applied(op: &DataplaneOp) -> AppliedOp {
    AppliedOp {
        vni: fdb_op_vni(op),
        kind: op_to_kind(op),
    }
}

#[cfg(test)]
mod managed_netdev_tests {
    use super::*;
    use crate::snapshot::{
        KernelLinkInfo, KernelVlanUpperLinkInfo, KernelVrfLinkInfo, KernelVxlanLinkInfo,
    };
    use rustbgpd_evpn::ManagedSvdVxlanBinding;

    #[test]
    fn svd_bindings_require_exact_port_inventory() {
        use crate::snapshot::{
            KernelBridgePortVlanInfo, KernelBridgeVlanFlags, KernelBridgeVlanInfo,
            KernelBridgeVlanTunnelInfo,
        };
        let vlan = |vid| KernelBridgeVlanInfo {
            vid,
            flags: KernelBridgeVlanFlags::default(),
        };
        let tunnel = |vid, vni| KernelBridgeVlanTunnelInfo {
            vid: Some(vid),
            tunnel_id: Some(vni),
            flags: KernelBridgeVlanFlags::default(),
        };
        let bindings = [ManagedSvdVxlanBinding {
            bridge_vlan: 10,
            vni: 100,
        }];
        let mut bridge = KernelLinkInfo {
            vlans: vec![vlan(10), vlan(30)],
            port_vlan_inventory: vec![KernelBridgePortVlanInfo {
                ifindex: 42,
                name: Some("vxsvd".to_string()),
                is_vxlan: true,
                vlans: vec![vlan(10)],
                vlan_tunnels: vec![tunnel(10, 100)],
            }],
            ..Default::default()
        };
        let present = |bridge: &KernelLinkInfo| {
            svd_vlan_bindings_present(
                &bridge.vlans,
                &bridge.port_vlan_inventory,
                42,
                "vxsvd",
                &bindings,
            )
        };
        assert!(present(&bridge));
        bridge.port_vlan_inventory[0]
            .vlan_tunnels
            .push(tunnel(20, 200));
        assert!(!present(&bridge));
        bridge.port_vlan_inventory[0].vlan_tunnels.pop();
        bridge.port_vlan_inventory[0].vlans.push(vlan(20));
        assert!(!present(&bridge));
        bridge.port_vlan_inventory[0].vlans.pop();
        bridge.port_vlan_inventory[0].vlan_tunnels[0] = tunnel(10, 200);
        assert!(!present(&bridge));
        bridge.port_vlan_inventory[0].vlan_tunnels[0] = tunnel(10, 100);
        bridge.vlans.retain(|row| row.vid != 10);
        assert!(!present(&bridge));
    }

    fn link(name: &str, ifindex: u32, vlan_filtering: bool, altnames: Vec<&str>) -> KernelLinkInfo {
        KernelLinkInfo {
            ifindex,
            up: true,
            bridge_name: name.to_string(),
            vlan_filtering,
            altnames: altnames.into_iter().map(str::to_string).collect(),
            ..KernelLinkInfo::default()
        }
    }

    pub(super) fn vxlan_link(
        name: &str,
        ifindex: u32,
        altnames: Vec<&str>,
        vni: u32,
    ) -> KernelVxlanLinkInfo {
        KernelVxlanLinkInfo {
            ifindex,
            name: name.to_string(),
            altnames: altnames.into_iter().map(str::to_string).collect(),
            up: true,
            vni: Some(vni),
            local_ip: Some("10.0.0.1".parse().unwrap()),
            dstport: Some(4789),
            learning_disabled: Some(true),
            collect_metadata: false,
            vnifilter: false,
            bridge: Some("br100".to_string()),
            master: Some("br100".to_string()),
            mac: None,
        }
    }

    fn vrf_link(name: &str, ifindex: u32, altnames: Vec<&str>, table_id: u32) -> KernelVrfLinkInfo {
        KernelVrfLinkInfo {
            ifindex,
            name: name.to_string(),
            altnames: altnames.into_iter().map(str::to_string).collect(),
            up: true,
            table_id: Some(table_id),
        }
    }

    fn vlan_upper_link(
        name: &str,
        ifindex: u32,
        altnames: Vec<&str>,
        bridge: Option<&str>,
        vlan: Option<u16>,
        up: bool,
    ) -> KernelVlanUpperLinkInfo {
        KernelVlanUpperLinkInfo {
            ifindex,
            name: name.to_string(),
            altnames: altnames.into_iter().map(str::to_string).collect(),
            up,
            bridge: bridge.map(str::to_string),
            lower_ifindex: Some(10),
            vlan,
        }
    }

    fn vxlan_table() -> ManagedNetdevTable {
        ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::from([(
                "vxlan100".to_string(),
                rustbgpd_evpn::ManagedVxlanNetdevSpec {
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    dstport: 4789,
                    bridge: "br100".to_string(),
                },
            )]),
        )
    }

    fn vrf_l3vxlan_table() -> ManagedNetdevTable {
        ManagedNetdevTable::from_all_maps(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::from([(
                "vrf100".to_string(),
                rustbgpd_evpn::ManagedVrfNetdevSpec { table_id: 5000 },
            )]),
            BTreeMap::from([(
                "l3vxlan100".to_string(),
                rustbgpd_evpn::ManagedL3VxlanNetdevSpec {
                    vni: 5000,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    dstport: 4789,
                    vrf: "vrf100".to_string(),
                    router_mac: MacAddress::new([0x02, 0, 0, 0, 0, 1]),
                },
            )]),
            BTreeMap::new(),
        )
    }

    fn vlan_upper_table() -> ManagedNetdevTable {
        ManagedNetdevTable::from_all_maps(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::from([(
                "br100.10".to_string(),
                rustbgpd_evpn::ManagedVlanUpperNetdevSpec {
                    bridge: "br100".to_string(),
                    vlan: 10,
                },
            )]),
        )
    }

    #[test]
    fn managed_netdev_status_classifies_desired_rows() {
        let table = ManagedNetdevTable::from_bridge_map(
            "leaf-1".to_string(),
            BTreeMap::from([("br100".to_string(), true)]),
        );

        let unknown = build_managed_netdev_status(&table, None);
        assert_eq!(unknown.len(), 1);
        assert_eq!(unknown[0].state, ManagedNetdevState::Unknown);

        let absent = build_managed_netdev_status(&table, Some(&KernelSnapshot::new()));
        assert_eq!(absent.len(), 1);
        assert_eq!(absent[0].state, ManagedNetdevState::DesiredAbsent);

        let mut non_bridge_collision = KernelSnapshot::new();
        non_bridge_collision.insert_link_name("br100");
        let foreign_name = build_managed_netdev_status(&table, Some(&non_bridge_collision));
        assert_eq!(foreign_name.len(), 1);
        assert_eq!(foreign_name[0].state, ManagedNetdevState::ForeignPresent);
        assert_eq!(
            foreign_name[0].reason,
            "desired bridge name is occupied by a non-bridge link"
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link("br100", 10, true, vec![]));
        let foreign = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(foreign[0].state, ManagedNetdevState::ForeignPresent);

        snapshot.set_links(BTreeMap::from([(
            "br100".to_string(),
            link("br100", 10, true, vec!["rustbgpd:bridge:other:br100"]),
        )]));
        let wrong_stamp = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(wrong_stamp[0].state, ManagedNetdevState::OwnedUnsafe);

        snapshot.set_links(BTreeMap::from([(
            "br100".to_string(),
            link(
                "br100",
                10,
                true,
                vec![
                    "rustbgpd:bridge:leaf-1:br100",
                    "rustbgpd:bridge:other:br100",
                ],
            ),
        )]));
        let extra_stamp = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(extra_stamp[0].state, ManagedNetdevState::OwnedUnsafe);

        snapshot.set_links(BTreeMap::from([(
            "br100".to_string(),
            link("br100", 10, false, vec!["rustbgpd:bridge:leaf-1:br100"]),
        )]));
        let attr_mismatch = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(attr_mismatch[0].state, ManagedNetdevState::OwnedUnsafe);

        snapshot.set_links(BTreeMap::from([(
            "br100".to_string(),
            link("br100", 10, true, vec!["rustbgpd:bridge:leaf-1:br100"]),
        )]));
        let safe = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(safe[0].state, ManagedNetdevState::OwnedSafe);
    }

    #[test]
    fn managed_netdev_status_reports_orphaned_stamped_bridges() {
        let table = ManagedNetdevTable::from_bridge_map("leaf-1".to_string(), BTreeMap::new());
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link(
            "br200",
            20,
            false,
            vec!["rustbgpd:bridge:leaf-1:br200", "operator-alias"],
        ));
        snapshot.insert_link(link("br300", 30, false, vec!["operator-alias"]));

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "br200");
        assert!(!rows[0].desired);
        assert_eq!(rows[0].state, ManagedNetdevState::Orphaned);
        assert_eq!(
            rows[0].observed_stamps,
            vec!["rustbgpd:bridge:leaf-1:br200"]
        );

        let unmanaged = build_managed_netdev_status(&ManagedNetdevTable::new(), Some(&snapshot));
        assert_eq!(unmanaged.len(), 0);
    }

    // ADR-0091 Decision 6: a rustbgpd-stamped link whose stamp class does not
    // match its kind must surface as owned-unsafe, never be silently dropped.
    #[test]
    fn managed_netdev_status_surfaces_cross_class_mis_stamped_bridge_link() {
        let table = ManagedNetdevTable::from_bridge_map("leaf-1".to_string(), BTreeMap::new());
        let mut snapshot = KernelSnapshot::new();
        // A bridge-kind link carrying ONLY a vxlan-class stamp (wrong class for a
        // bridge), not in the desired set.
        snapshot.insert_link(link(
            "br200",
            20,
            false,
            vec!["rustbgpd:vxlan:leaf-1:br200"],
        ));

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 1, "the mis-stamped link must not be dropped");
        assert_eq!(rows[0].name, "br200");
        assert_eq!(rows[0].class, ManagedNetdevClass::Bridge);
        assert_eq!(rows[0].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(rows[0].observed_stamps, vec!["rustbgpd:vxlan:leaf-1:br200"]);
    }

    #[test]
    fn managed_netdev_status_surfaces_cross_class_mis_stamped_vxlan_link_once() {
        let table =
            ManagedNetdevTable::from_maps("leaf-1".to_string(), BTreeMap::new(), BTreeMap::new());
        let mut snapshot = KernelSnapshot::new();
        // A vxlan-kind link carrying ONLY a bridge-class stamp (wrong class for
        // both the Vxlan and L3Vxlan class-matching paths).
        snapshot.insert_vxlan(vxlan_link(
            "vxlan200",
            20,
            vec!["rustbgpd:bridge:leaf-1:vxlan200"],
            200,
        ));

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(
            rows.len(),
            1,
            "the mis-stamped vxlan link must produce exactly one fallback row, not zero and not two"
        );
        assert_eq!(rows[0].name, "vxlan200");
        assert_eq!(rows[0].class, ManagedNetdevClass::Vxlan);
        assert_eq!(rows[0].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(
            rows[0].observed_stamps,
            vec!["rustbgpd:bridge:leaf-1:vxlan200"]
        );
    }

    #[test]
    fn managed_netdev_status_surfaces_unconfigured_svd_stamped_vxlan_link_once() {
        let table =
            ManagedNetdevTable::from_maps("leaf-1".to_string(), BTreeMap::new(), BTreeMap::new());
        let mut snapshot = KernelSnapshot::new();
        // A vxlan-kind link stamped as an SVD VXLAN (collect-metadata + vnifilter
        // + nolearning, no fixed VNI) that is NOT in the desired table: a clean
        // single-owner orphan that should be reapable.
        let mut svd = vxlan_link(
            "vxlan-svd",
            20,
            vec!["rustbgpd:svd-vxlan:leaf-1:vxlan-svd"],
            0,
        );
        svd.vni = None;
        svd.collect_metadata = true;
        svd.vnifilter = true;
        // Anti-tautology: confirm the link is a safe single-owner SVD orphan so we
        // know we are asserting the Orphaned branch, not OwnedUnsafe.
        assert!(safe_orphan_svd_vxlan_stamp_for_owner(&svd, "leaf-1").is_some());
        snapshot.insert_vxlan(svd);

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(
            rows.len(),
            1,
            "the unconfigured SVD-stamped vxlan link must produce exactly one row, not zero and not two"
        );
        assert_eq!(rows[0].name, "vxlan-svd");
        assert_eq!(rows[0].class, ManagedNetdevClass::SvdVxlan);
        assert_eq!(rows[0].state, ManagedNetdevState::Orphaned);
        assert_eq!(
            rows[0].observed_stamps,
            vec!["rustbgpd:svd-vxlan:leaf-1:vxlan-svd"]
        );
    }

    #[test]
    fn managed_netdev_status_surfaces_cross_class_mis_stamped_vlan_upper_link() {
        let table = ManagedNetdevTable::from_all_maps(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let mut snapshot = KernelSnapshot::new();
        // A VLAN-upper-kind link carrying ONLY a bridge-class stamp (wrong class
        // for a VLAN upper), not in the desired set.
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.10",
            30,
            vec!["rustbgpd:bridge:leaf-1:br100.10"],
            Some("br100"),
            Some(10),
            true,
        ));

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 1, "the mis-stamped link must not be dropped");
        assert_eq!(rows[0].name, "br100.10");
        assert_eq!(rows[0].class, ManagedNetdevClass::VlanUpper);
        assert_eq!(rows[0].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(
            rows[0].observed_stamps,
            vec!["rustbgpd:bridge:leaf-1:br100.10"]
        );
    }

    // Regression guard: the normal (class-matching) path is unchanged — a
    // correctly-stamped unconfigured bridge still reports Orphaned.
    #[test]
    fn managed_netdev_status_correctly_stamped_unconfigured_bridge_still_orphaned() {
        let table = ManagedNetdevTable::from_bridge_map("leaf-1".to_string(), BTreeMap::new());
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link(
            "br200",
            20,
            false,
            vec!["rustbgpd:bridge:leaf-1:br200"],
        ));

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "br200");
        assert_eq!(rows[0].class, ManagedNetdevClass::Bridge);
        assert_eq!(rows[0].state, ManagedNetdevState::Orphaned);
    }

    #[test]
    fn managed_netdev_status_classifies_desired_vxlan_presence_and_stamps() {
        let table = vxlan_table();

        let unknown = build_managed_netdev_status(&table, None);
        assert_eq!(unknown.len(), 1);
        assert_eq!(unknown[0].class, ManagedNetdevClass::Vxlan);
        assert_eq!(unknown[0].state, ManagedNetdevState::Unknown);

        let absent = build_managed_netdev_status(&table, Some(&KernelSnapshot::new()));
        assert_eq!(absent.len(), 1);
        assert_eq!(absent[0].state, ManagedNetdevState::DesiredAbsent);

        let mut non_vxlan_collision = KernelSnapshot::new();
        non_vxlan_collision.insert_link_name("vxlan100");
        let foreign_name = build_managed_netdev_status(&table, Some(&non_vxlan_collision));
        assert_eq!(foreign_name.len(), 1);
        assert_eq!(foreign_name[0].state, ManagedNetdevState::ForeignPresent);
        assert_eq!(
            foreign_name[0].reason,
            "desired VXLAN name is occupied by a non-VXLAN link"
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vxlan(vxlan_link("vxlan100", 20, vec![], 100));
        let foreign = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(foreign[0].state, ManagedNetdevState::ForeignPresent);

        snapshot.set_vxlans(BTreeMap::from([(
            "vxlan100".to_string(),
            vxlan_link("vxlan100", 20, vec!["rustbgpd:vxlan:other:vxlan100"], 100),
        )]));
        let wrong_stamp = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(wrong_stamp[0].state, ManagedNetdevState::OwnedUnsafe);

        snapshot.set_vxlans(BTreeMap::from([(
            "vxlan100".to_string(),
            vxlan_link(
                "vxlan100",
                20,
                vec![
                    "rustbgpd:vxlan:leaf-1:vxlan100",
                    "rustbgpd:vxlan:other:vxlan100",
                ],
                100,
            ),
        )]));
        let extra_stamp = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(extra_stamp[0].state, ManagedNetdevState::OwnedUnsafe);
    }

    #[test]
    fn managed_netdev_status_classifies_desired_vxlan_protected_attributes() {
        let table = vxlan_table();
        let mut snapshot = KernelSnapshot::new();

        snapshot.set_vxlans(BTreeMap::from([(
            "vxlan100".to_string(),
            vxlan_link("vxlan100", 20, vec!["rustbgpd:vxlan:leaf-1:vxlan100"], 101),
        )]));
        let attr_mismatch = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(attr_mismatch[0].state, ManagedNetdevState::OwnedUnsafe);
        assert!(attr_mismatch[0].reason.contains("vni mismatch"));

        snapshot.set_vxlans(BTreeMap::from([(
            "vxlan100".to_string(),
            vxlan_link("vxlan100", 20, vec!["rustbgpd:vxlan:leaf-1:vxlan100"], 100),
        )]));
        let safe = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(safe[0].state, ManagedNetdevState::OwnedSafe);
        assert_eq!(safe[0].ifindex, Some(20));
        assert_eq!(safe[0].observed_vni, Some(100));
        assert_eq!(safe[0].observed_local_ip, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(safe[0].observed_dstport, Some(4789));
        assert_eq!(safe[0].observed_learning_disabled, Some(true));
        assert_eq!(safe[0].observed_collect_metadata, Some(false));
        assert_eq!(safe[0].observed_vnifilter, Some(false));
        assert_eq!(safe[0].observed_bridge.as_deref(), Some("br100"));
    }

    #[test]
    fn managed_netdev_status_reports_orphaned_stamped_vxlans() {
        let table =
            ManagedNetdevTable::from_maps("leaf-1".to_string(), BTreeMap::new(), BTreeMap::new());
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vxlan(vxlan_link(
            "vxlan200",
            20,
            vec!["rustbgpd:vxlan:leaf-1:vxlan200", "operator-alias"],
            200,
        ));
        snapshot.insert_vxlan(vxlan_link("vxlan300", 30, vec!["operator-alias"], 300));
        snapshot.insert_vxlan(vxlan_link(
            "vxlan400",
            40,
            vec!["rustbgpd:vxlan:leaf-2:vxlan400"],
            400,
        ));
        snapshot.insert_vxlan(vxlan_link(
            "renamed",
            50,
            vec!["rustbgpd:vxlan:leaf-1:original"],
            500,
        ));

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "renamed");
        assert_eq!(rows[0].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(rows[1].name, "vxlan200");
        assert_eq!(rows[1].state, ManagedNetdevState::Orphaned);
        assert_eq!(
            rows[1].observed_stamps,
            vec!["rustbgpd:vxlan:leaf-1:vxlan200"]
        );
        assert_eq!(rows[2].name, "vxlan400");
        assert_eq!(rows[2].state, ManagedNetdevState::OwnedUnsafe);

        let unmanaged = build_managed_netdev_status(&ManagedNetdevTable::new(), Some(&snapshot));
        assert_eq!(unmanaged.len(), 0);
    }

    #[test]
    fn managed_netdev_status_preserves_orphaned_stamped_vxlan_drifted_to_unsupported_mode() {
        let table =
            ManagedNetdevTable::from_maps("leaf-1".to_string(), BTreeMap::new(), BTreeMap::new());

        // A plain own-stamped orphan is reapable.
        let mut plain = vxlan_link("vxlan100", 10, vec!["rustbgpd:vxlan:leaf-1:vxlan100"], 100);
        assert!(safe_orphan_vxlan_stamp_for_owner(&plain, "leaf-1").is_some());

        // The same own-stamped orphan drifted to collect-metadata is preserved
        // (owned-unsafe), never reaped: the fixed-VNI lifecycle never creates
        // collect-metadata devices.
        let mut collect_metadata = plain.clone();
        collect_metadata.collect_metadata = true;
        assert!(safe_orphan_vxlan_stamp_for_owner(&collect_metadata, "leaf-1").is_none());

        // Likewise for a vnifilter drift.
        let mut vnifilter = plain.clone();
        vnifilter.vnifilter = true;
        assert!(safe_orphan_vxlan_stamp_for_owner(&vnifilter, "leaf-1").is_none());

        // Surfaces through the status pass: plain orphan -> Orphaned (reapable),
        // mode-drifted orphans -> OwnedUnsafe (preserved).
        let mut snapshot = KernelSnapshot::new();
        plain.ifindex = 10;
        collect_metadata.name = "vxlan200".to_string();
        collect_metadata.ifindex = 20;
        collect_metadata.altnames = vec!["rustbgpd:vxlan:leaf-1:vxlan200".to_string()];
        vnifilter.name = "vxlan300".to_string();
        vnifilter.ifindex = 30;
        vnifilter.altnames = vec!["rustbgpd:vxlan:leaf-1:vxlan300".to_string()];
        snapshot.insert_vxlan(plain);
        snapshot.insert_vxlan(collect_metadata);
        snapshot.insert_vxlan(vnifilter);

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "vxlan100");
        assert_eq!(rows[0].state, ManagedNetdevState::Orphaned);
        assert_eq!(rows[1].name, "vxlan200");
        assert_eq!(rows[1].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(rows[2].name, "vxlan300");
        assert_eq!(rows[2].state, ManagedNetdevState::OwnedUnsafe);
    }

    #[test]
    fn managed_netdev_status_preserves_orphaned_stamped_l3vxlan_drifted_to_unsupported_mode() {
        let table = ManagedNetdevTable::from_all_maps(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );

        let mut plain = vxlan_link(
            "l3vxlan100",
            10,
            vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan100"],
            5000,
        );
        plain.bridge = None;
        plain.master = Some("vrf100".to_string());
        plain.mac = Some(MacAddress::new([0x02, 0, 0, 0, 0, 1]));
        assert!(safe_orphan_l3vxlan_stamp_for_owner(&plain, "leaf-1").is_some());

        let mut collect_metadata = plain.clone();
        collect_metadata.collect_metadata = true;
        assert!(safe_orphan_l3vxlan_stamp_for_owner(&collect_metadata, "leaf-1").is_none());

        let mut vnifilter = plain.clone();
        vnifilter.vnifilter = true;
        assert!(safe_orphan_l3vxlan_stamp_for_owner(&vnifilter, "leaf-1").is_none());

        let mut snapshot = KernelSnapshot::new();
        collect_metadata.name = "l3vxlan200".to_string();
        collect_metadata.ifindex = 20;
        collect_metadata.altnames = vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan200".to_string()];
        vnifilter.name = "l3vxlan300".to_string();
        vnifilter.ifindex = 30;
        vnifilter.altnames = vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan300".to_string()];
        snapshot.insert_vxlan(plain);
        snapshot.insert_vxlan(collect_metadata);
        snapshot.insert_vxlan(vnifilter);

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].name, "l3vxlan100");
        assert_eq!(rows[0].state, ManagedNetdevState::Orphaned);
        assert_eq!(rows[1].name, "l3vxlan200");
        assert_eq!(rows[1].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(rows[2].name, "l3vxlan300");
        assert_eq!(rows[2].state, ManagedNetdevState::OwnedUnsafe);
    }

    #[test]
    fn managed_netdev_status_classifies_desired_vrf_and_l3vxlan_rows() {
        let table = vrf_l3vxlan_table();

        let unknown = build_managed_netdev_status(&table, None);
        assert_eq!(unknown.len(), 2);
        assert!(
            unknown
                .iter()
                .all(|row| row.state == ManagedNetdevState::Unknown)
        );

        let absent = build_managed_netdev_status(&table, Some(&KernelSnapshot::new()));
        assert_eq!(absent.len(), 2);
        assert!(
            absent
                .iter()
                .all(|row| row.state == ManagedNetdevState::DesiredAbsent)
        );

        let mut collision = KernelSnapshot::new();
        collision.insert_link_name("vrf100");
        collision.insert_link_name("l3vxlan100");
        let foreign_name = build_managed_netdev_status(&table, Some(&collision));
        assert_eq!(foreign_name.len(), 2);
        assert!(
            foreign_name
                .iter()
                .all(|row| row.state == ManagedNetdevState::ForeignPresent)
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vrf(vrf_link(
            "vrf100",
            30,
            vec!["rustbgpd:vrf:leaf-1:vrf100"],
            5000,
        ));
        let mut l3vxlan = vxlan_link(
            "l3vxlan100",
            40,
            vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan100"],
            5000,
        );
        l3vxlan.bridge = None;
        l3vxlan.master = Some("vrf100".to_string());
        l3vxlan.mac = Some(MacAddress::new([0x02, 0, 0, 0, 0, 1]));
        snapshot.insert_vxlan(l3vxlan);

        let safe = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(safe.len(), 2);
        let l3_row = safe
            .iter()
            .find(|row| row.class == ManagedNetdevClass::L3Vxlan)
            .unwrap();
        assert_eq!(l3_row.state, ManagedNetdevState::OwnedSafe);
        assert_eq!(l3_row.observed_vni, Some(5000));
        assert_eq!(l3_row.observed_master.as_deref(), Some("vrf100"));
        assert_eq!(
            l3_row.observed_router_mac,
            Some(MacAddress::new([0x02, 0, 0, 0, 0, 1]))
        );
        let vrf_row = safe
            .iter()
            .find(|row| row.class == ManagedNetdevClass::Vrf)
            .unwrap();
        assert_eq!(vrf_row.state, ManagedNetdevState::OwnedSafe);
        assert_eq!(vrf_row.observed_table_id, Some(5000));
    }

    #[test]
    fn managed_netdev_status_classifies_vrf_and_l3vxlan_protected_attribute_drift() {
        let table = vrf_l3vxlan_table();
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vrf(vrf_link(
            "vrf100",
            30,
            vec!["rustbgpd:vrf:leaf-1:vrf100"],
            6000,
        ));
        let mut l3vxlan = vxlan_link(
            "l3vxlan100",
            40,
            vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan100"],
            5000,
        );
        l3vxlan.bridge = None;
        l3vxlan.master = Some("wrong-vrf".to_string());
        l3vxlan.mac = Some(MacAddress::new([0x02, 0, 0, 0, 0, 1]));
        snapshot.insert_vxlan(l3vxlan);

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 2);
        let l3_row = rows
            .iter()
            .find(|row| row.class == ManagedNetdevClass::L3Vxlan)
            .unwrap();
        assert_eq!(l3_row.state, ManagedNetdevState::OwnedUnsafe);
        assert!(l3_row.reason.contains("VRF attachment mismatch"));
        let vrf_row = rows
            .iter()
            .find(|row| row.class == ManagedNetdevClass::Vrf)
            .unwrap();
        assert_eq!(vrf_row.state, ManagedNetdevState::OwnedUnsafe);
        assert!(vrf_row.reason.contains("table_id mismatch"));
    }

    #[test]
    fn managed_netdev_status_classifies_desired_vlan_upper_rows() {
        let table = vlan_upper_table();

        let unknown = build_managed_netdev_status(&table, None);
        assert_eq!(unknown.len(), 1);
        assert_eq!(unknown[0].class, ManagedNetdevClass::VlanUpper);
        assert_eq!(unknown[0].state, ManagedNetdevState::Unknown);

        let absent = build_managed_netdev_status(&table, Some(&KernelSnapshot::new()));
        assert_eq!(absent.len(), 1);
        assert_eq!(absent[0].state, ManagedNetdevState::DesiredAbsent);

        let mut non_vlan_collision = KernelSnapshot::new();
        non_vlan_collision.insert_link_name("br100.10");
        let foreign_name = build_managed_netdev_status(&table, Some(&non_vlan_collision));
        assert_eq!(foreign_name.len(), 1);
        assert_eq!(foreign_name[0].state, ManagedNetdevState::ForeignPresent);
        assert_eq!(
            foreign_name[0].reason,
            "desired VLAN upper name is occupied by a non-VLAN-upper link"
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.10",
            50,
            vec![],
            Some("br100"),
            Some(10),
            true,
        ));
        let foreign = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(foreign[0].state, ManagedNetdevState::ForeignPresent);

        snapshot.set_vlan_uppers(BTreeMap::from([(
            "br100.10".to_string(),
            vlan_upper_link(
                "br100.10",
                50,
                vec!["rustbgpd:vlan-upper:other:br100.10"],
                Some("br100"),
                Some(10),
                true,
            ),
        )]));
        let wrong_stamp = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(wrong_stamp[0].state, ManagedNetdevState::OwnedUnsafe);
    }

    #[test]
    fn managed_netdev_status_classifies_vlan_upper_protected_attributes() {
        let table = vlan_upper_table();
        let mut snapshot = KernelSnapshot::new();

        snapshot.set_vlan_uppers(BTreeMap::from([(
            "br100.10".to_string(),
            vlan_upper_link(
                "br100.10",
                50,
                vec![
                    "rustbgpd:vlan-upper:leaf-1:br100.10",
                    "rustbgpd:vlan-upper:other:br100.10",
                ],
                Some("br100"),
                Some(10),
                true,
            ),
        )]));
        let extra_stamp = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(extra_stamp[0].state, ManagedNetdevState::OwnedUnsafe);

        for (case, bridge, vlan, up, expected) in [
            (
                "bridge",
                Some("wrong-br"),
                Some(10),
                true,
                "bridge attachment",
            ),
            ("vlan", Some("br100"), Some(20), true, "vlan mismatch"),
            (
                "up",
                Some("br100"),
                Some(10),
                false,
                "administratively down",
            ),
        ] {
            snapshot.set_vlan_uppers(BTreeMap::from([(
                "br100.10".to_string(),
                vlan_upper_link(
                    "br100.10",
                    50,
                    vec!["rustbgpd:vlan-upper:leaf-1:br100.10"],
                    bridge,
                    vlan,
                    up,
                ),
            )]));
            let rows = build_managed_netdev_status(&table, Some(&snapshot));
            assert_eq!(rows[0].state, ManagedNetdevState::OwnedUnsafe, "{case}");
            assert!(
                rows[0].reason.contains(expected),
                "unexpected {case} reason: {}",
                rows[0].reason
            );
        }

        snapshot.set_vlan_uppers(BTreeMap::from([(
            "br100.10".to_string(),
            vlan_upper_link(
                "br100.10",
                50,
                vec!["rustbgpd:vlan-upper:leaf-1:br100.10"],
                Some("br100"),
                Some(10),
                true,
            ),
        )]));
        let safe = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(safe[0].state, ManagedNetdevState::OwnedSafe);
        assert_eq!(safe[0].ifindex, Some(50));
        assert_eq!(safe[0].observed_bridge.as_deref(), Some("br100"));
        assert_eq!(safe[0].observed_vlan, Some(10));
        assert_eq!(safe[0].observed_up, Some(true));
    }

    #[test]
    fn managed_netdev_status_reports_orphaned_stamped_vlan_uppers() {
        let table = ManagedNetdevTable::from_all_maps(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.10",
            50,
            vec!["rustbgpd:vlan-upper:leaf-1:br100.10"],
            Some("br100"),
            Some(10),
            true,
        ));
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.20",
            51,
            vec!["rustbgpd:vlan-upper:leaf-2:br100.20"],
            Some("br100"),
            Some(20),
            true,
        ));
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.30",
            52,
            vec![
                "rustbgpd:vlan-upper:leaf-1:br100.30",
                "rustbgpd:vlan-upper:other:br100.30",
            ],
            Some("br100"),
            Some(30),
            true,
        ));
        snapshot.insert_vlan_upper(vlan_upper_link(
            "renamed-vlan",
            53,
            vec!["rustbgpd:vlan-upper:leaf-1:original-vlan"],
            Some("br100"),
            Some(40),
            true,
        ));
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.50",
            54,
            vec!["rustbgpd:vlan-upper:leaf-1:br100.50"],
            None,
            Some(50),
            true,
        ));

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].name, "br100.10");
        assert_eq!(rows[0].state, ManagedNetdevState::Orphaned);
        assert_eq!(rows[1].name, "br100.20");
        assert_eq!(rows[1].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(rows[2].name, "br100.30");
        assert_eq!(rows[2].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(rows[3].name, "br100.50");
        assert_eq!(rows[3].state, ManagedNetdevState::OwnedUnsafe);
        assert_eq!(rows[4].name, "renamed-vlan");
        assert_eq!(rows[4].state, ManagedNetdevState::OwnedUnsafe);
    }

    #[test]
    fn managed_netdev_status_reports_orphaned_vrf_and_l3vxlan_with_reap_ops() {
        let table = ManagedNetdevTable::from_all_maps(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vrf(vrf_link(
            "vrf200",
            30,
            vec!["rustbgpd:vrf:leaf-1:vrf200"],
            5000,
        ));
        let mut l3vxlan = vxlan_link(
            "l3vxlan200",
            40,
            vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan200"],
            5000,
        );
        l3vxlan.bridge = None;
        l3vxlan.master = Some("vrf200".to_string());
        l3vxlan.mac = Some(MacAddress::new([0x02, 0, 0, 0, 0, 2]));
        snapshot.insert_vxlan(l3vxlan);

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|row| {
            row.class == ManagedNetdevClass::L3Vxlan && row.state == ManagedNetdevState::Orphaned
        }));
        assert!(rows.iter().any(|row| {
            row.class == ManagedNetdevClass::Vrf && row.state == ManagedNetdevState::Orphaned
        }));
        assert_eq!(
            compute_managed_netdev_ops(&table, &snapshot),
            vec![DataplaneOp::RemoveManagedL3Vxlan {
                name: "l3vxlan200".to_string(),
                ownership_stamp: "rustbgpd:l3vxlan:leaf-1:l3vxlan200".to_string(),
            }],
            "an L3VXLAN removal plan is not proof of detachment"
        );
        snapshot.vxlans.clear();
        assert_eq!(
            compute_managed_netdev_ops(&table, &snapshot),
            vec![DataplaneOp::RemoveManagedVrf {
                name: "vrf200".to_string(),
                ownership_stamp: "rustbgpd:vrf:leaf-1:vrf200".to_string(),
            }]
        );
    }

    #[test]
    fn managed_netdev_ops_create_bridge_and_vxlan_only_when_absent() {
        let table = ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br100".to_string(), true)]),
            BTreeMap::from([(
                "vxlan100".to_string(),
                rustbgpd_evpn::ManagedVxlanNetdevSpec {
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    dstport: 4789,
                    bridge: "br100".to_string(),
                },
            )]),
        );
        let ops = compute_managed_netdev_ops(&table, &KernelSnapshot::new());
        assert_eq!(
            ops,
            vec![
                DataplaneOp::CreateManagedBridge {
                    name: "br100".to_string(),
                    vlan_filtering: true,
                    ownership_stamp: "rustbgpd:bridge:leaf-1:br100".to_string(),
                },
                DataplaneOp::CreateManagedVxlan {
                    name: "vxlan100".to_string(),
                    spec: rustbgpd_evpn::ManagedVxlanNetdevSpec {
                        vni: 100,
                        local_ip: "10.0.0.1".parse().unwrap(),
                        dstport: 4789,
                        bridge: "br100".to_string(),
                    },
                    ownership_stamp: "rustbgpd:vxlan:leaf-1:vxlan100".to_string(),
                }
            ]
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link(
            "br100",
            10,
            true,
            vec!["rustbgpd:bridge:leaf-1:br100"],
        ));
        snapshot.insert_vxlan(vxlan_link(
            "vxlan100",
            20,
            vec!["rustbgpd:vxlan:leaf-1:vxlan100"],
            100,
        ));
        assert_eq!(compute_managed_netdev_ops(&table, &snapshot).len(), 0);

        let mut occupied = KernelSnapshot::new();
        occupied.insert_link_name("br100");
        occupied.insert_link_name("vxlan100");
        assert_eq!(compute_managed_netdev_ops(&table, &occupied).len(), 0);
    }

    #[test]
    fn managed_netdev_ops_create_vrf_before_l3vxlan_only_when_absent() {
        let table = vrf_l3vxlan_table();
        let ops = compute_managed_netdev_ops(&table, &KernelSnapshot::new());
        assert_eq!(
            ops,
            vec![
                DataplaneOp::CreateManagedVrf {
                    name: "vrf100".to_string(),
                    spec: rustbgpd_evpn::ManagedVrfNetdevSpec { table_id: 5000 },
                    ownership_stamp: "rustbgpd:vrf:leaf-1:vrf100".to_string(),
                },
                DataplaneOp::CreateManagedL3Vxlan {
                    name: "l3vxlan100".to_string(),
                    spec: rustbgpd_evpn::ManagedL3VxlanNetdevSpec {
                        vni: 5000,
                        local_ip: "10.0.0.1".parse().unwrap(),
                        dstport: 4789,
                        vrf: "vrf100".to_string(),
                        router_mac: MacAddress::new([0x02, 0, 0, 0, 0, 1]),
                    },
                    ownership_stamp: "rustbgpd:l3vxlan:leaf-1:l3vxlan100".to_string(),
                },
            ]
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vrf(vrf_link(
            "vrf100",
            30,
            vec!["rustbgpd:vrf:leaf-1:vrf100"],
            5000,
        ));
        let mut l3vxlan = vxlan_link(
            "l3vxlan100",
            40,
            vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan100"],
            5000,
        );
        l3vxlan.bridge = None;
        l3vxlan.master = Some("vrf100".to_string());
        l3vxlan.mac = Some(MacAddress::new([0x02, 0, 0, 0, 0, 1]));
        snapshot.insert_vxlan(l3vxlan);
        assert_eq!(compute_managed_netdev_ops(&table, &snapshot).len(), 0);

        let mut occupied = KernelSnapshot::new();
        occupied.insert_link_name("vrf100");
        occupied.insert_link_name("l3vxlan100");
        assert_eq!(compute_managed_netdev_ops(&table, &occupied).len(), 0);
    }

    #[test]
    fn managed_netdev_ops_create_vlan_upper_when_absent() {
        let mut bridges = BTreeMap::new();
        bridges.insert("br100".to_string(), true);
        let mut vlan_uppers = BTreeMap::new();
        vlan_uppers.insert(
            "br100.10".to_string(),
            rustbgpd_evpn::ManagedVlanUpperNetdevSpec {
                bridge: "br100".to_string(),
                vlan: 10,
            },
        );
        let table = ManagedNetdevTable::from_all_maps(
            "leaf-1".to_string(),
            bridges,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            vlan_uppers,
        );
        let ops = compute_managed_netdev_ops(&table, &KernelSnapshot::new());
        assert_eq!(
            ops,
            vec![
                DataplaneOp::CreateManagedBridge {
                    name: "br100".to_string(),
                    vlan_filtering: true,
                    ownership_stamp: "rustbgpd:bridge:leaf-1:br100".to_string(),
                },
                DataplaneOp::CreateManagedVlanUpper {
                    name: "br100.10".to_string(),
                    spec: rustbgpd_evpn::ManagedVlanUpperNetdevSpec {
                        bridge: "br100".to_string(),
                        vlan: 10,
                    },
                    ownership_stamp: "rustbgpd:vlan-upper:leaf-1:br100.10".to_string(),
                },
            ]
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link(
            "br100",
            10,
            true,
            vec!["rustbgpd:bridge:leaf-1:br100"],
        ));
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.10",
            50,
            vec!["rustbgpd:vlan-upper:leaf-1:br100.10"],
            Some("br100"),
            Some(10),
            true,
        ));
        assert_eq!(compute_managed_netdev_ops(&table, &snapshot).len(), 0);

        let mut occupied = KernelSnapshot::new();
        occupied.insert_link(link(
            "br100",
            10,
            true,
            vec!["rustbgpd:bridge:leaf-1:br100"],
        ));
        occupied.insert_link_name("br100.10");
        assert_eq!(compute_managed_netdev_ops(&table, &occupied).len(), 0);
    }

    // LAN-290: a desired SVD VXLAN that exists with exactly our stamp
    // and matching attrs but missing bridge VLAN/tunnel bindings is a
    // stamped-but-incomplete creation — the convergent Create must be
    // re-emitted; once the bindings are observed, no op is emitted.
    #[test]
    fn managed_netdev_ops_reemit_create_for_stamped_incomplete_svd() {
        let spec = rustbgpd_evpn::ManagedSvdVxlanNetdevSpec {
            local_ip: Some("10.0.0.1".parse().unwrap()),
            dstport: 4789,
            bridge: "br100".to_string(),
            bindings: vec![rustbgpd_evpn::ManagedSvdVxlanBinding {
                bridge_vlan: 10,
                vni: 100,
            }],
        };
        let table = ManagedNetdevTable::from_all_maps_with_svd(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::from([("vxlan-svd".to_string(), spec.clone())]),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );

        let mut svd = vxlan_link(
            "vxlan-svd",
            20,
            vec!["rustbgpd:svd-vxlan:leaf-1:vxlan-svd"],
            0,
        );
        svd.vni = None;
        svd.collect_metadata = true;
        svd.vnifilter = true;

        // Bridge present but with no port/VLAN inventory — bindings
        // are missing, so the Create must be re-emitted.
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link("br100", 10, true, Vec::new()));
        snapshot.insert_vxlan(svd.clone());
        assert_eq!(
            compute_managed_netdev_ops(&table, &snapshot),
            vec![DataplaneOp::CreateManagedSvdVxlan {
                name: "vxlan-svd".to_string(),
                spec: spec.clone(),
                ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxlan-svd".to_string(),
            }]
        );

        // With the bindings observed, the link is complete — no op.
        let mut bridge = link("br100", 10, true, Vec::new());
        bridge.vlans.push(crate::snapshot::KernelBridgeVlanInfo {
            vid: 10,
            flags: crate::snapshot::KernelBridgeVlanFlags::default(),
        });
        bridge
            .port_vlan_inventory
            .push(crate::snapshot::KernelBridgePortVlanInfo {
                ifindex: 20,
                name: Some("vxlan-svd".to_string()),
                is_vxlan: true,
                vlans: vec![crate::snapshot::KernelBridgeVlanInfo {
                    vid: 10,
                    flags: crate::snapshot::KernelBridgeVlanFlags::default(),
                }],
                vlan_tunnels: vec![crate::snapshot::KernelBridgeVlanTunnelInfo {
                    tunnel_id: Some(100),
                    vid: Some(10),
                    flags: crate::snapshot::KernelBridgeVlanFlags::default(),
                }],
            });
        let mut complete = KernelSnapshot::new();
        complete.insert_link(bridge.clone());
        complete.insert_vxlan(svd.clone());
        assert_eq!(compute_managed_netdev_ops(&table, &complete).len(), 0);

        // LAN-2951: a complete link that is administratively down is
        // reported owned-unsafe and gets the convergent Create, whose
        // adopt path raises it; a down link whose protected attrs drifted
        // is reported but never raised.
        let mut down_svd = svd.clone();
        down_svd.up = false;
        let mut down = KernelSnapshot::new();
        down.insert_link(bridge.clone());
        down.insert_vxlan(down_svd.clone());
        let rows = build_managed_netdev_status(&table, Some(&down));
        assert_eq!(rows[0].state, ManagedNetdevState::OwnedUnsafe, "{rows:?}");
        assert!(rows[0].reason.contains("administratively down"), "{rows:?}");
        assert_eq!(
            compute_managed_netdev_ops(&table, &down),
            vec![DataplaneOp::CreateManagedSvdVxlan {
                name: "vxlan-svd".to_string(),
                spec: spec.clone(),
                ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxlan-svd".to_string(),
            }]
        );
        down_svd.dstport = Some(4790);
        let mut drifted = KernelSnapshot::new();
        drifted.insert_link(bridge);
        drifted.insert_vxlan(down_svd);
        assert_eq!(compute_managed_netdev_ops(&table, &drifted), Vec::new());
        let rows = build_managed_netdev_status(&table, Some(&drifted));
        assert!(rows[0].reason.contains("dstport mismatch"), "{rows:?}");

        // A foreign (unstamped) incomplete link must NOT be touched.
        let mut foreign_snapshot = KernelSnapshot::new();
        foreign_snapshot.insert_link(link("br100", 10, true, Vec::new()));
        svd.altnames.clear();
        foreign_snapshot.insert_vxlan(svd);
        assert_eq!(
            compute_managed_netdev_ops(&table, &foreign_snapshot).len(),
            0
        );
    }

    // LAN-290: a desired VLAN upper with exactly our stamp and matching
    // attrs but administratively down had its post-stamp set-up step
    // fail — the convergent Create must be re-emitted. Foreign
    // (unstamped) down links are left alone.
    #[test]
    fn managed_netdev_ops_reemit_create_for_stamped_down_vlan_upper() {
        let table = ManagedNetdevTable::from_all_maps(
            "leaf-1".to_string(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::from([(
                "br100.10".to_string(),
                rustbgpd_evpn::ManagedVlanUpperNetdevSpec {
                    bridge: "br100".to_string(),
                    vlan: 10,
                },
            )]),
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link("br100", 10, true, Vec::new()));
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.10",
            50,
            vec!["rustbgpd:vlan-upper:leaf-1:br100.10"],
            Some("br100"),
            Some(10),
            false,
        ));
        assert_eq!(
            compute_managed_netdev_ops(&table, &snapshot),
            vec![DataplaneOp::CreateManagedVlanUpper {
                name: "br100.10".to_string(),
                spec: rustbgpd_evpn::ManagedVlanUpperNetdevSpec {
                    bridge: "br100".to_string(),
                    vlan: 10,
                },
                ownership_stamp: "rustbgpd:vlan-upper:leaf-1:br100.10".to_string(),
            }]
        );

        // Same link but foreign (no stamp): no op.
        let mut foreign_snapshot = KernelSnapshot::new();
        foreign_snapshot.insert_link(link("br100", 10, true, Vec::new()));
        foreign_snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.10",
            50,
            Vec::new(),
            Some("br100"),
            Some(10),
            false,
        ));
        assert_eq!(
            compute_managed_netdev_ops(&table, &foreign_snapshot).len(),
            0
        );
    }

    // LAN-2951: an admin-down managed VRF or L3VXLAN that is exactly ours is
    // reported owned-unsafe and gets the convergent Create again, whose adopt
    // path raises it. A down link whose protected attrs drifted gets no op.
    #[test]
    fn managed_netdev_admin_down_vrf_and_l3vxlan_report_unsafe_and_reemit_create() {
        let table = vrf_l3vxlan_table();
        let ours_vrf = || vrf_link("vrf100", 30, vec!["rustbgpd:vrf:leaf-1:vrf100"], 5000);
        let ours_l3vxlan = || {
            let mut l3vxlan = vxlan_link(
                "l3vxlan100",
                40,
                vec!["rustbgpd:l3vxlan:leaf-1:l3vxlan100"],
                5000,
            );
            l3vxlan.bridge = None;
            l3vxlan.master = Some("vrf100".to_string());
            l3vxlan.mac = Some(MacAddress::new([0x02, 0, 0, 0, 0, 1]));
            l3vxlan
        };
        let snapshot_with = |vrf: KernelVrfLinkInfo, l3vxlan: KernelVxlanLinkInfo| {
            let mut snapshot = KernelSnapshot::new();
            snapshot.insert_vrf(vrf);
            snapshot.insert_vxlan(l3vxlan);
            snapshot
        };

        let all_up = snapshot_with(ours_vrf(), ours_l3vxlan());
        let rows = build_managed_netdev_status(&table, Some(&all_up));
        assert!(
            rows.iter()
                .all(|row| row.state == ManagedNetdevState::OwnedSafe),
            "{rows:?}"
        );
        assert_eq!(compute_managed_netdev_ops(&table, &all_up), Vec::new());

        let mut vrf = ours_vrf();
        vrf.up = false;
        let mut l3vxlan = ours_l3vxlan();
        l3vxlan.up = false;
        let down = snapshot_with(vrf, l3vxlan);
        let rows = build_managed_netdev_status(&table, Some(&down));
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.state, ManagedNetdevState::OwnedUnsafe, "{row:?}");
            assert!(row.reason.contains("administratively down"), "{row:?}");
        }
        let ops = compute_managed_netdev_ops(&table, &down);
        assert_eq!(ops.len(), 2, "{ops:?}");
        assert!(
            ops.iter().any(|op| matches!(
                op,
                DataplaneOp::CreateManagedVrf { name, ownership_stamp, .. }
                    if name == "vrf100" && ownership_stamp == "rustbgpd:vrf:leaf-1:vrf100"
            )),
            "{ops:?}"
        );
        assert!(
            ops.iter().any(|op| matches!(
                op,
                DataplaneOp::CreateManagedL3Vxlan { name, ownership_stamp, .. }
                    if name == "l3vxlan100"
                        && ownership_stamp == "rustbgpd:l3vxlan:leaf-1:l3vxlan100"
            )),
            "{ops:?}"
        );

        // Down but drifted (wrong table / wrong router MAC): reported, never raised.
        let mut drifted_vrf = vrf_link("vrf100", 30, vec!["rustbgpd:vrf:leaf-1:vrf100"], 6000);
        drifted_vrf.up = false;
        let mut drifted_l3vxlan = ours_l3vxlan();
        drifted_l3vxlan.up = false;
        drifted_l3vxlan.mac = Some(MacAddress::new([0x02, 0, 0, 0, 0, 2]));
        let untouchable = snapshot_with(drifted_vrf, drifted_l3vxlan);
        assert_eq!(compute_managed_netdev_ops(&table, &untouchable), Vec::new());
        let rows = build_managed_netdev_status(&table, Some(&untouchable));
        assert!(
            rows.iter()
                .any(|row| row.reason.contains("table_id mismatch")),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .any(|row| row.reason.contains("router MAC mismatch")),
            "{rows:?}"
        );
    }

    // LAN-2894: an admin-down managed bridge or fixed-VNI VXLAN is reported
    // owned-unsafe (never owned-safe) and gets the convergent Create again,
    // whose adopt path raises it. A foreign or drifted down link gets no op.
    #[test]
    fn managed_netdev_admin_down_bridge_and_vxlan_report_unsafe_and_reemit_create() {
        let table = ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br100".to_string(), false)]),
            BTreeMap::from([(
                "vxlan100".to_string(),
                rustbgpd_evpn::ManagedVxlanNetdevSpec {
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    dstport: 4789,
                    bridge: "br100".to_string(),
                },
            )]),
        );
        let ours_bridge = || link("br100", 10, false, vec!["rustbgpd:bridge:leaf-1:br100"]);
        let ours_vxlan = || vxlan_link("vxlan100", 20, vec!["rustbgpd:vxlan:leaf-1:vxlan100"], 100);
        let snapshot_with = |bridge: KernelLinkInfo, vxlan: KernelVxlanLinkInfo| {
            let mut snapshot = KernelSnapshot::new();
            snapshot.insert_link(bridge);
            snapshot.set_vxlans(BTreeMap::from([("vxlan100".to_string(), vxlan)]));
            snapshot
        };

        let all_up = snapshot_with(ours_bridge(), ours_vxlan());
        let rows = build_managed_netdev_status(&table, Some(&all_up));
        assert!(
            rows.iter()
                .all(|row| row.state == ManagedNetdevState::OwnedSafe
                    && row.observed_up == Some(true)),
            "{rows:?}"
        );
        assert_eq!(compute_managed_netdev_ops(&table, &all_up), Vec::new());

        let mut bridge = ours_bridge();
        bridge.up = false;
        let mut vxlan = ours_vxlan();
        vxlan.up = false;
        let down = snapshot_with(bridge, vxlan);
        let rows = build_managed_netdev_status(&table, Some(&down));
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.state, ManagedNetdevState::OwnedUnsafe, "{row:?}");
            assert!(row.reason.contains("administratively down"), "{row:?}");
            assert_eq!(row.observed_up, Some(false));
        }
        assert_eq!(
            compute_managed_netdev_ops(&table, &down),
            vec![
                DataplaneOp::CreateManagedBridge {
                    name: "br100".to_string(),
                    vlan_filtering: false,
                    ownership_stamp: "rustbgpd:bridge:leaf-1:br100".to_string(),
                },
                DataplaneOp::CreateManagedVxlan {
                    name: "vxlan100".to_string(),
                    spec: rustbgpd_evpn::ManagedVxlanNetdevSpec {
                        vni: 100,
                        local_ip: "10.0.0.1".parse().unwrap(),
                        dstport: 4789,
                        bridge: "br100".to_string(),
                    },
                    ownership_stamp: "rustbgpd:vxlan:leaf-1:vxlan100".to_string(),
                },
            ]
        );

        // Down but foreign (no stamp) or drifted (wrong VNI): reported, never raised.
        let mut foreign_bridge = link("br100", 10, false, Vec::new());
        foreign_bridge.up = false;
        let mut drifted_vxlan =
            vxlan_link("vxlan100", 20, vec!["rustbgpd:vxlan:leaf-1:vxlan100"], 101);
        drifted_vxlan.up = false;
        let untouchable = snapshot_with(foreign_bridge, drifted_vxlan);
        assert_eq!(compute_managed_netdev_ops(&table, &untouchable), Vec::new());
        let rows = build_managed_netdev_status(&table, Some(&untouchable));
        assert_eq!(rows[0].state, ManagedNetdevState::ForeignPresent);
        assert!(rows[1].reason.contains("vni mismatch"), "{:?}", rows[1]);
    }

    #[test]
    fn managed_netdev_ops_preserve_foreign_and_unsafe_desired_links() {
        let table = ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br100".to_string(), true)]),
            BTreeMap::from([(
                "vxlan100".to_string(),
                rustbgpd_evpn::ManagedVxlanNetdevSpec {
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    dstport: 4789,
                    bridge: "br100".to_string(),
                },
            )]),
        );

        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link("br100", 10, true, vec![]));
        snapshot.insert_vxlan(vxlan_link("vxlan100", 20, vec![], 100));
        assert_eq!(compute_managed_netdev_ops(&table, &snapshot).len(), 0);

        snapshot.set_links(BTreeMap::from([(
            "br100".to_string(),
            link("br100", 10, false, vec!["rustbgpd:bridge:leaf-1:br100"]),
        )]));
        snapshot.set_vxlans(BTreeMap::from([(
            "vxlan100".to_string(),
            vxlan_link("vxlan100", 20, vec!["rustbgpd:vxlan:leaf-1:vxlan100"], 101),
        )]));
        assert_eq!(compute_managed_netdev_ops(&table, &snapshot).len(), 0);

        snapshot.set_links(BTreeMap::from([(
            "br100".to_string(),
            link(
                "br100",
                10,
                true,
                vec![
                    "rustbgpd:bridge:leaf-1:br100",
                    "rustbgpd:bridge:other:br100",
                ],
            ),
        )]));
        snapshot.set_vxlans(BTreeMap::from([(
            "vxlan100".to_string(),
            vxlan_link(
                "vxlan100",
                20,
                vec![
                    "rustbgpd:vxlan:leaf-1:vxlan100",
                    "rustbgpd:vxlan:other:vxlan100",
                ],
                100,
            ),
        )]));
        assert_eq!(compute_managed_netdev_ops(&table, &snapshot).len(), 0);
    }

    #[test]
    fn managed_bridge_reap_spares_desired_and_observed_dependents() {
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link(
            "br100",
            10,
            true,
            vec!["rustbgpd:bridge:leaf-1:br100"],
        ));
        let empty = ManagedNetdevTable::from_bridge_map("leaf-1".into(), BTreeMap::new());
        let held = |table: &ManagedNetdevTable, kernel: &KernelSnapshot, child: &str| {
            let ops = compute_managed_netdev_ops(table, kernel);
            assert!(
                !ops.iter()
                    .any(|op| matches!(op, DataplaneOp::RemoveManagedBridge { .. })),
                "{child}: {ops:?}"
            );
            let rows = build_managed_netdev_status(table, Some(kernel));
            let bridge = rows.iter().find(|r| r.name == "br100").unwrap();
            assert_eq!(bridge.state, ManagedNetdevState::Orphaned);
            assert!(bridge.reason.contains(child), "{bridge:?}");
        };
        // A desired child may not be attached yet (including an in-pass create).
        held(&vxlan_table(), &snapshot, "vxlan100");
        held(&vlan_upper_table(), &snapshot, "br100.10");
        std::sync::Arc::make_mut(&mut snapshot.master_slaves)
            .insert("br100".into(), vec!["ce0".into()]);
        held(&empty, &snapshot, "ce0");
        std::sync::Arc::make_mut(&mut snapshot.master_slaves).clear();
        snapshot.insert_vxlan(vxlan_link("other", 20, vec![], 200));
        held(&empty, &snapshot, "other");
        snapshot.remove_vxlan("other");
        snapshot.insert_vlan_upper(vlan_upper_link(
            "foreign.10",
            21,
            vec![],
            Some("br100"),
            Some(10),
            true,
        ));
        held(&empty, &snapshot, "foreign.10");
        snapshot.remove_vlan_upper("foreign.10");
        assert!(matches!(
            compute_managed_netdev_ops(&empty, &snapshot).as_slice(),
            [DataplaneOp::RemoveManagedBridge { .. }]
        ));
    }

    #[test]
    fn managed_netdev_ops_reap_only_exact_owner_orphans() {
        let table = ManagedNetdevTable::from_bridge_map("leaf-1".to_string(), BTreeMap::new());
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_link(link(
            "br100",
            10,
            true,
            vec!["rustbgpd:bridge:leaf-1:br100"],
        ));
        snapshot.insert_link(link(
            "br200",
            20,
            true,
            vec!["rustbgpd:bridge:leaf-2:br200"],
        ));
        snapshot.insert_link(link(
            "br300",
            30,
            true,
            vec![
                "rustbgpd:bridge:leaf-1:br300",
                "rustbgpd:bridge:other:br300",
            ],
        ));
        snapshot.insert_link(link(
            "renamed",
            40,
            true,
            vec!["rustbgpd:bridge:leaf-1:original"],
        ));
        snapshot.insert_vxlan(vxlan_link(
            "vxlan100",
            50,
            vec!["rustbgpd:vxlan:leaf-1:vxlan100"],
            100,
        ));
        snapshot.insert_vxlan(vxlan_link(
            "vxlan200",
            60,
            vec!["rustbgpd:vxlan:leaf-2:vxlan200"],
            200,
        ));
        snapshot.insert_vxlan(vxlan_link(
            "vxlan300",
            70,
            vec![
                "rustbgpd:vxlan:leaf-1:vxlan300",
                "rustbgpd:vxlan:other:vxlan300",
            ],
            300,
        ));
        snapshot.insert_vxlan(vxlan_link(
            "renamed-vxlan",
            80,
            vec!["rustbgpd:vxlan:leaf-1:original-vxlan"],
            400,
        ));
        let ops = compute_managed_netdev_ops(&table, &snapshot);
        assert_eq!(
            ops,
            vec![
                // The orphaned VXLAN and foreign siblings still use br100.
                DataplaneOp::RemoveManagedVxlan {
                    name: "vxlan100".to_string(),
                    ownership_stamp: "rustbgpd:vxlan:leaf-1:vxlan100".to_string(),
                }
            ]
        );

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 8);
        for (name, state) in [
            ("br100", ManagedNetdevState::Orphaned),
            ("br200", ManagedNetdevState::OwnedUnsafe),
            ("br300", ManagedNetdevState::OwnedUnsafe),
            ("renamed", ManagedNetdevState::OwnedUnsafe),
            ("renamed-vxlan", ManagedNetdevState::OwnedUnsafe),
            ("vxlan100", ManagedNetdevState::Orphaned),
            ("vxlan200", ManagedNetdevState::OwnedUnsafe),
            ("vxlan300", ManagedNetdevState::OwnedUnsafe),
        ] {
            let row = rows.iter().find(|row| row.name == name).unwrap();
            assert_eq!(row.state, state, "{name}");
        }
    }

    #[test]
    fn managed_netdev_ops_reap_only_exact_owner_vlan_upper_orphans() {
        let table = ManagedNetdevTable::from_bridge_map("leaf-1".to_string(), BTreeMap::new());
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.10",
            90,
            vec!["rustbgpd:vlan-upper:leaf-1:br100.10"],
            Some("br100"),
            Some(10),
            true,
        ));
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.20",
            91,
            vec!["rustbgpd:vlan-upper:leaf-2:br100.20"],
            Some("br100"),
            Some(20),
            true,
        ));
        snapshot.insert_vlan_upper(vlan_upper_link(
            "br100.30",
            92,
            vec![
                "rustbgpd:vlan-upper:leaf-1:br100.30",
                "rustbgpd:vlan-upper:other:br100.30",
            ],
            Some("br100"),
            Some(30),
            true,
        ));

        let ops = compute_managed_netdev_ops(&table, &snapshot);
        assert_eq!(
            ops,
            vec![DataplaneOp::RemoveManagedVlanUpper {
                name: "br100.10".to_string(),
                ownership_stamp: "rustbgpd:vlan-upper:leaf-1:br100.10".to_string(),
            }]
        );

        let rows = build_managed_netdev_status(&table, Some(&snapshot));
        assert_eq!(rows.len(), 3);
        for (name, state) in [
            ("br100.10", ManagedNetdevState::Orphaned),
            ("br100.20", ManagedNetdevState::OwnedUnsafe),
            ("br100.30", ManagedNetdevState::OwnedUnsafe),
        ] {
            let row = rows.iter().find(|row| row.name == name).unwrap();
            assert_eq!(row.state, state, "{name}");
        }
    }
}

#[cfg(test)]
mod l3_delete_bookkeeping_tests {
    //! A retired ID must leave all retry sets when its deletion succeeds;
    //! otherwise GC can delete the next object that reuses its slot.

    use super::*;
    use crate::dataplane::{KernelNexthop, KernelNexthopKind, NexthopOps};
    use crate::in_memory::{InMemoryDataplane, InMemoryHandle};
    use rustbgpd_evpn::Ipv4Prefix;

    const TABLE_ID: u32 = 201;
    const IFINDEX: u32 = 42;

    #[tokio::test]
    async fn failed_group_delete_retains_members_until_group_is_gone() {
        let mut f = fixture();
        let id = install(&mut f).await;
        let before = f.handle.nexthop_ops();
        apply_remove_l3_fdb_nhg(
            &mut f.actor.dataplane,
            &mut f.actor.state,
            route(),
            key(),
            &mut L3FdbLookupCache::default(),
            false,
        )
        .await
        .unwrap();
        f.handle.inject_del_nexthop_failure_io(id);
        f.actor.drain_pending_deletes().await;
        assert_eq!(f.handle.nexthop_ops(), before);
        f.actor.drain_pending_deletes().await;
        assert!(f.handle.nexthop_ops().is_empty());
    }

    struct Fixture {
        actor: ReconcileActor<InMemoryDataplane>,
        handle: InMemoryHandle,
        _intent_tx: watch::Sender<Arc<DataplaneIntent>>,
        _report_rx: mpsc::Receiver<DataplaneReport>,
    }

    fn fixture() -> Fixture {
        let dataplane = InMemoryDataplane::new();
        let handle = dataplane.handle();
        let (intent_tx, intent_rx) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (report_tx, report_rx) = mpsc::channel(1);
        let actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            dataplane,
            intent_rx,
            report_tx,
            CancellationToken::new(),
        );
        Fixture {
            actor,
            handle,
            _intent_tx: intent_tx,
            _report_rx: report_rx,
        }
    }

    #[tokio::test]
    async fn conversion_does_not_reclaim_a_key_surrendered_by_its_first_step() {
        let mut f = fixture();
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
        // The planner saw a marked NHID. Another controller replaced it
        // after the dump but before the delete's guard read.
        let plan = Plan {
            ops: vec![
                DataplaneOp::RemoveRemoteFdb {
                    vni,
                    mac,
                    vlan: None,
                    dst: None,
                    nh_id: Some(0x4000_0001),
                },
                DataplaneOp::AddRemoteFdb {
                    vni,
                    mac,
                    vlan: None,
                    dst: "10.0.0.2".parse().unwrap(),
                },
            ],
            ..Default::default()
        };
        let theirs = crate::snapshot::KernelFdbEntry {
            mac,
            vlan: None,
            dst: Some("10.0.0.9".parse().unwrap()),
            nh_id: None,
            protocol: None,
            flags: crate::snapshot::KernelFdbFlags {
                extern_learn: true,
                master: true,
                self_flag: true,
                ..Default::default()
            },
        };
        f.handle.pre_load_fdb(vni, theirs.clone());
        f.actor
            .apply_plan(
                &plan,
                &RemoteMacTable::default(),
                &KernelSnapshot::new(),
                &SelfOnlyRows::default(),
                &FdbKeySet::default(),
            )
            .await;
        assert_eq!(f.handle.kernel_snapshot().find_fdb(vni, mac), Some(&theirs));
        assert!(f.actor.state.surrendered_pairs.contains(&(vni, None, mac)));
    }

    #[tokio::test]
    async fn pending_lookup_answer_drops_vlan_copies() {
        let mut f = fixture();
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
        f.handle.pre_load_fdb(
            vni,
            crate::snapshot::KernelFdbEntry {
                mac,
                vlan: None,
                dst: Some("10.0.0.2".parse().unwrap()),
                nh_id: None,
                protocol: None,
                flags: crate::snapshot::KernelFdbFlags {
                    extern_learn: true,
                    master: true,
                    self_flag: true,
                    ..Default::default()
                },
            },
        );
        f.actor.state.pending_fdb_attempt = Some(PendingFdbAttempt::Op(
            crate::dataplane::DataplaneOp::UpdateRemoteFdb {
                vni,
                mac,
                vlan: None,
                dst: "10.0.0.2".parse().unwrap(),
            },
        ));
        let mut snapshot = KernelSnapshot::new();
        snapshot.vlan_copies.insert((vni, mac, 2));
        let dynamic_copy = crate::snapshot::KernelFdbEntry {
            mac,
            vlan: Some(2),
            dst: None,
            nh_id: None,
            protocol: None,
            flags: crate::snapshot::KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        };
        snapshot.insert_fdb(vni, dynamic_copy);
        f.actor
            .confirm_pending_fdb_attempt(&mut snapshot)
            .await
            .unwrap();
        assert!(
            !snapshot.vlan_copies.contains(&(vni, mac, 2)),
            "the keyed answer must retire dynamic per-VLAN copies"
        );
        assert!(
            snapshot.find_fdb_in_vlan(vni, mac, Some(2)).is_none(),
            "the dynamic copy row must be removed"
        );
    }

    #[tokio::test]
    async fn pending_lookup_spares_static_copy_next_to_lone_bridge() {
        let mut f = fixture();
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
        let lone = crate::snapshot::KernelFdbEntry {
            mac,
            vlan: None,
            dst: None,
            nh_id: None,
            protocol: None,
            flags: crate::snapshot::KernelFdbFlags {
                extern_learn: true,
                master: true,
                ..Default::default()
            },
        };
        f.handle.pre_load_fdb(vni, lone.clone());
        let copy = crate::snapshot::KernelFdbEntry {
            mac,
            vlan: Some(1),
            dst: None,
            nh_id: None,
            protocol: None,
            flags: crate::snapshot::KernelFdbFlags {
                extern_learn: true,
                noarp: true,
                master: true,
                ..Default::default()
            },
        };
        f.actor.state.pending_fdb_attempt = Some(PendingFdbAttempt::Op(
            crate::dataplane::DataplaneOp::UpdateRemoteFdb {
                vni,
                mac,
                vlan: None,
                dst: "10.0.0.2".parse().unwrap(),
            },
        ));
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(vni, copy.clone());
        snapshot.vlan_copies.insert((vni, mac, 1));
        f.actor
            .confirm_pending_fdb_attempt(&mut snapshot)
            .await
            .unwrap();
        assert_eq!(
            snapshot.find_fdb_in_vlan(vni, mac, Some(1)),
            Some(&copy),
            "a static copy next to a lone bridge row must stay"
        );
        assert!(snapshot.vlan_copies.contains(&(vni, mac, 1)));
    }

    fn first_route_op(prefix: EvpnIpPrefixValue) -> DataplaneOp {
        DataplaneOp::AddRemoteIpRoute {
            vrf_id: vrf(),
            prefix,
            table_id: TABLE_ID,
            l3vxlan_ifindex: IFINDEX,
            next_hop: "10.0.0.2".parse().unwrap(),
            router_mac: router_mac(),
        }
    }

    #[tokio::test]
    async fn first_install_preserves_a_hidden_foreign_route() {
        let mut f = fixture();
        let prefix = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(198, 51, 100, 0),
            24,
        ));
        f.handle.pre_load_l3_route(
            TABLE_ID,
            prefix,
            IFINDEX,
            "10.0.0.9".parse().unwrap(),
            false,
        );
        let mut live = crate::l3_adoption::L3AdoptionDump::default();
        live.vrf_ifindexes.insert(TABLE_ID, 1);
        let outcome = apply_first_l3_route(
            &mut f.actor.dataplane,
            &f.actor.state.l3_owned,
            &first_route_op(prefix),
            &live,
            &mut LookupBudget::default(),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, Some(L3NhgApplyOutcome::ForeignBlocked)));
        assert_eq!(
            f.handle
                .l3_routes()
                .get(&(TABLE_ID, prefix))
                .map(|row| row.next_hop),
            Some("10.0.0.9".parse().unwrap()),
            "foreign route was replaced"
        );
    }

    #[tokio::test]
    async fn first_install_conflict_lookups_share_one_budget() {
        let mut f = fixture();
        let prefixes: Vec<_> = (0..2)
            .map(|i| {
                EvpnIpPrefixValue::V4(Ipv4Prefix::new(
                    std::net::Ipv4Addr::new(198, 51, 101, i),
                    32,
                ))
            })
            .collect();
        let rows: Vec<_> = prefixes
            .iter()
            .map(|prefix| crate::l3_adoption::L3RowKey::Route((TABLE_ID, *prefix)))
            .collect();
        for (i, prefix) in prefixes.iter().enumerate() {
            f.handle.pre_load_l3_route(
                TABLE_ID,
                *prefix,
                IFINDEX,
                format!("10.0.0.{}", 10 + i).parse().unwrap(),
                true,
            );
        }
        f.handle.set_l3_row_lookup_hanging(rows);
        let mut live = crate::l3_adoption::L3AdoptionDump::default();
        live.vrf_ifindexes.insert(TABLE_ID, 1);
        let mut budget = LookupBudget::default();
        for prefix in &prefixes {
            let result = apply_first_l3_route(
                &mut f.actor.dataplane,
                &f.actor.state.l3_owned,
                &first_route_op(*prefix),
                &live,
                &mut budget,
            )
            .await;
            assert!(
                result.is_err(),
                "an unanswered lookup is a retry, not foreign"
            );
        }
        assert_eq!(
            budget.lookups, 1,
            "the first timeout exhausts the pass budget"
        );

        f.handle.set_l3_row_lookup_hanging(Vec::new());
        for prefix in &prefixes {
            let outcome = apply_first_l3_route(
                &mut f.actor.dataplane,
                &f.actor.state.l3_owned,
                &first_route_op(*prefix),
                &live,
                &mut LookupBudget::default(),
            )
            .await
            .unwrap();
            assert!(matches!(outcome, Some(L3NhgApplyOutcome::Applied)));
        }
    }

    #[tokio::test]
    async fn first_install_does_not_replace_a_route_at_another_metric() {
        let mut f = fixture();
        let prefix = EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(
            "2001:db8:30::".parse().unwrap(),
            64,
        ));
        f.handle.pre_load_l3_route_with_metric(
            TABLE_ID,
            prefix,
            IFINDEX,
            "2001:db8:a::3".parse().unwrap(),
            true,
            100,
            0,
        );
        let mut live = crate::l3_adoption::L3AdoptionDump::default();
        live.vrf_ifindexes.insert(TABLE_ID, 1);
        let outcome = apply_first_l3_route(
            &mut f.actor.dataplane,
            &f.actor.state.l3_owned,
            &first_route_op(prefix),
            &live,
            &mut LookupBudget::default(),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, Some(L3NhgApplyOutcome::ForeignBlocked)));
        assert_eq!(
            f.handle
                .l3_routes()
                .get(&(TABLE_ID, prefix))
                .map(|row| row.next_hop),
            Some("2001:db8:a::3".parse().unwrap()),
            "a route at another metric was replaced"
        );
    }

    #[tokio::test]
    async fn first_install_takes_over_our_own_route() {
        let mut f = fixture();
        let prefix = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(198, 51, 100, 0),
            24,
        ));
        f.handle
            .pre_load_l3_route(TABLE_ID, prefix, IFINDEX, "10.0.0.3".parse().unwrap(), true);
        let mut live = crate::l3_adoption::L3AdoptionDump::default();
        live.vrf_ifindexes.insert(TABLE_ID, 1);
        let outcome = apply_first_l3_route(
            &mut f.actor.dataplane,
            &f.actor.state.l3_owned,
            &first_route_op(prefix),
            &live,
            &mut LookupBudget::default(),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, Some(L3NhgApplyOutcome::Applied)));
        assert_eq!(
            f.handle
                .l3_routes()
                .get(&(TABLE_ID, prefix))
                .map(|row| row.next_hop),
            Some("10.0.0.2".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn first_installs_do_not_add_lookups_when_nothing_exists() {
        for count in [3u8, 30] {
            let mut f = fixture();
            let mut live = crate::l3_adoption::L3AdoptionDump::default();
            live.vrf_ifindexes.insert(TABLE_ID, 1);
            for i in 0..count {
                let prefix = EvpnIpPrefixValue::V4(Ipv4Prefix::new(
                    std::net::Ipv4Addr::new(198, 51, 100, i),
                    32,
                ));
                let outcome = apply_first_l3_route(
                    &mut f.actor.dataplane,
                    &f.actor.state.l3_owned,
                    &first_route_op(prefix),
                    &live,
                    &mut LookupBudget::default(),
                )
                .await
                .unwrap();
                assert!(matches!(outcome, Some(L3NhgApplyOutcome::Applied)));
            }
            assert!(
                f.handle.l3_row_lookups().is_empty(),
                "a successful exclusive create needs no lookup"
            );
        }
    }

    fn vrf() -> IpVrfId {
        IpVrfId::new(101).unwrap()
    }

    fn router_mac() -> MacAddress {
        MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])
    }

    fn key() -> crate::group_state::L3NhgKey {
        crate::group_state::L3NhgKey::new(vrf(), IFINDEX, router_mac())
    }

    fn route() -> crate::group_state::L3RouteKey {
        let prefix = Ipv4Prefix::new(std::net::Ipv4Addr::new(198, 51, 100, 0), 24);
        (TABLE_ID, EvpnIpPrefixValue::V4(prefix))
    }

    fn members() -> [IpAddr; 2] {
        ["10.0.0.2".parse().unwrap(), "10.0.0.3".parse().unwrap()]
    }

    async fn install(f: &mut Fixture) -> u32 {
        let mut cache = L3FdbLookupCache::default();
        apply_install_l3_fdb_nhg(
            &mut f.actor.dataplane,
            &mut f.actor.state,
            &mut cache,
            route(),
            key(),
            router_mac(),
            IFINDEX,
            &members(),
        )
        .await
        .unwrap();
        f.actor.state.l3_groups.group(&key()).unwrap().id
    }

    fn held_gc() -> (Fixture, u32, u32) {
        let mut f = fixture();
        hold_route(&mut f, &first_route_op(route().1));
        let state = &mut f.actor.state;
        let l2 = state.nh_id_alloc.alloc_vtep_nh().unwrap();
        let l3 = state.nh_id_alloc.alloc_l3_vtep_nh().unwrap();
        for id in [l2, l3] {
            f.handle.pre_load_nexthop_op(KernelNexthop {
                id,
                kind: KernelNexthopKind::Member {
                    gateway: members()[0],
                },
            });
            queue_pending_delete(state, id);
        }
        (f, l2, l3)
    }

    #[tokio::test(start_paused = true)]
    async fn l3_hold_does_not_accelerate_held_l2_collection() {
        let (mut f, l2, l3) = held_gc();
        f.actor
            .state
            .pending_deletes
            .insert(l2, PendingDeleteState::HeldByReference);
        f.actor.state.last_held_delete_check = Some(Instant::now());
        assert!(!f.actor.drain_pending_deletes().await.census_ran);
        assert_eq!(f.handle.fdb_nexthop_references_calls(), 0);
        tokio::time::advance(f.actor.config.periodic_dump).await;
        assert!(f.actor.drain_pending_deletes().await.census_ran);
        assert_eq!(f.handle.nexthop_ops().len(), 1);
        assert!(f.handle.nexthop_ops().contains_key(&l3));
    }

    #[tokio::test]
    async fn l3_hold_allows_shutdown_to_collect_l2_only() {
        let (mut f, _, l3) = held_gc();
        f.actor.drain().await;
        assert_eq!(f.handle.nexthop_ops().len(), 1);
        assert!(f.handle.nexthop_ops().contains_key(&l3));
    }

    #[tokio::test]
    async fn l3_held_prior_ipv4_cannot_be_excluded_by_a_foreign_route() {
        let mut f = fixture();
        hold_route(&mut f, &first_route_op(route().1));
        let mut live = crate::L3AdoptionDump::default();
        live.verified_scopes.insert(vrf(), (301, IFINDEX));
        live.verified_prior_tables.insert(TABLE_ID, vrf());
        live.prior_table_routes
            .insert(route(), crate::l3_adoption::PriorTableRoute::Foreign);
        assert!(!f.actor.settle_l3(&mut live, &IpVrfTable::new()).await);
    }

    fn hold_route(f: &mut Fixture, op: &DataplaneOp) {
        assert!(f.actor.state.hold_l3_op(
            op,
            &L3FdbLookupCache::default(),
            &DataplaneError::Unconfirmed(String::new())
        ));
    }

    #[tokio::test]
    async fn l3_held_route_needs_both_devices_gone() {
        let mut f = fixture();
        let mut op = first_route_op(route().1);
        crate::l3_diff::record_l3_success(&mut f.actor.state.l3_owned, &op);
        let DataplaneOp::AddRemoteIpRoute {
            l3vxlan_ifindex, ..
        } = &mut op
        else {
            unreachable!()
        };
        *l3vxlan_ifindex += 1;
        hold_route(&mut f, &op);
        let current = IpVrfTable::new();
        let mut live = crate::L3AdoptionDump::default();
        for links in [None, Some([IFINDEX].into()), Some([IFINDEX + 1].into())] {
            live.complete_link_ifindexes = links;
            assert!(!f.actor.settle_l3(&mut live, &current).await);
            assert!(f.actor.state.l3_owned.installs.contains_key(&route()));
        }
        live.complete_link_ifindexes = Some(std::collections::BTreeSet::new());
        assert!(f.actor.settle_l3(&mut live, &current).await);
        assert!(!f.actor.state.l3_owned.installs.contains_key(&route()));
    }

    #[tokio::test]
    async fn l3_held_route_ignores_other_slots_in_lookup() {
        let mut f = fixture();
        let current = IpVrfTable::new();
        let prefix = EvpnIpPrefixValue::V6(rustbgpd_evpn::Ipv6Prefix::new(
            "2001:db8::".parse().unwrap(),
            64,
        ));
        let mut op = first_route_op(prefix);
        let hop = "fd00::2".parse().unwrap();
        let DataplaneOp::AddRemoteIpRoute { next_hop, .. } = &mut op else {
            unreachable!()
        };
        *next_hop = hop;
        hold_route(&mut f, &op);
        for (metric, tos) in [(17, 0), (1024, 8), (1024, 0)] {
            f.handle
                .pre_load_l3_route_with_metric(TABLE_ID, prefix, IFINDEX, hop, true, metric, tos);
            let mut live = crate::L3AdoptionDump::default();
            live.verified_scopes.insert(vrf(), (TABLE_ID, IFINDEX));
            live.vrf_ifindexes.insert(TABLE_ID, 41);
            let exact = (metric, tos) == (1024, 0);
            assert_eq!(
                f.actor.settle_l3(&mut live, &current).await,
                exact,
                "{metric}/{tos}"
            );
            assert_eq!(
                f.actor
                    .state
                    .l3_owned
                    .installs
                    .contains_key(&(TABLE_ID, prefix)),
                exact
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn l3_unstamped_match_is_ambiguous_only_for_a_lost_unstamped_write() {
        use DataplaneError::{Unconfirmed, UnconfirmedUnstamped};
        let mut actor = fixture().actor;
        let current = IpVrfTable::new();
        let key = (IFINDEX, members()[0]);
        let op = DataplaneOp::AddL3Neighbor {
            vrf_id: vrf(),
            l3vxlan_ifindex: key.0,
            next_hop: key.1,
            router_mac: router_mac(),
        };
        let mut live = crate::L3AdoptionDump::default();
        live.verified_scopes.insert(vrf(), (TABLE_ID, IFINDEX));
        live.foreign_neighbors.insert(key);
        for (error, held) in [
            (Unconfirmed(String::new()), false),
            (UnconfirmedUnstamped(String::new()), true),
        ] {
            let state = &mut actor.state;
            let prior = MacAddress::new([2, 0, 0, 0, 0, 7]);
            crate::l3_diff::record_l3_success(&mut state.l3_owned, &op);
            state.l3_owned.kernel_neighbors.get_mut(&key).unwrap().value = prior;
            assert!(state.hold_l3_op(&op, &L3FdbLookupCache::default(), &error));
            live.unstamped_neighbors.insert(key, Some(router_mac()));
            assert_eq!(actor.settle_l3(&mut live, &current).await, !held);
            let owned = &actor.state.l3_owned.kernel_neighbors;
            assert_eq!(owned.contains_key(&key), held);
            if held {
                live.unstamped_neighbors.insert(key, Some(prior));
                assert!(!actor.settle_l3(&mut live, &current).await);
                assert_eq!(actor.state.l3_owned.kernel_neighbors[&key].value, prior);
            }
            live.unstamped_neighbors.clear(); // explicit foreign stamp
            assert!(actor.settle_l3(&mut live, &current).await);
            assert!(!actor.state.l3_owned.kernel_neighbors.contains_key(&key));
        }
    }

    #[cfg(target_os = "linux")]
    mod lost_nexthop_ack {
        use super::*;

        // Separate VRFs can share the same per-VTEP objects. Use distinct
        // table and device keys so these are new groups, never replacements.
        async fn add(
            f: &mut Fixture,
            offset: u32,
            hops: &[IpAddr],
        ) -> Result<L3NhgApplyOutcome, DataplaneError> {
            let ifindex = IFINDEX + offset;
            let key = crate::group_state::L3NhgKey::new(
                IpVrfId::new(101 + offset).unwrap(),
                ifindex,
                router_mac(),
            );
            apply_install_l3_fdb_nhg(
                &mut f.actor.dataplane,
                &mut f.actor.state,
                &mut L3FdbLookupCache::default(),
                (TABLE_ID + offset, route().1),
                key,
                router_mac(),
                ifindex,
                hops,
            )
            .await
        }

        async fn lose_ack(f: &mut Fixture, hops: &[IpAddr]) -> KernelNexthop {
            let before = f.handle.nexthop_ops();
            f.handle.lose_next_nexthop_ack();
            assert!(
                matches!(add(f, 1, hops).await, Err(DataplaneError::Io(e)) if e.raw_os_error() == Some(libc::ENOBUFS))
            );
            let mut landed = f
                .handle
                .nexthop_ops()
                .into_values()
                .filter(|nh| !before.contains_key(&nh.id));
            let first = landed.next().expect("new nexthop landed before reply loss");
            assert_eq!(landed.next(), None);
            first
        }

        #[tokio::test]
        async fn group_slot_stays_reserved_until_deletion() {
            let mut f = fixture();
            let [a, b] = members();
            let c = "10.0.0.4".parse().unwrap();
            // Warm all three members so the next two adds allocate only groups.
            assert!(matches!(
                add(&mut f, 2, &[a, b, c]).await,
                Ok(L3NhgApplyOutcome::Applied)
            ));
            let first = lose_ack(&mut f, &[a, c]).await;
            assert!(is_group(&f.handle, first.id));
            let next = install(&mut f).await; // [a, b], before the pass drains GC
            let live = f.handle.nexthop_ops();
            assert_ne!(first.id, next, "reused {first:?} for {:?}", live[&next]);
            assert_eq!(live.get(&first.id), Some(&first));
        }

        #[tokio::test]
        async fn member_slot_stays_reserved_until_deletion() {
            let mut f = fixture();
            let other = "10.0.0.4".parse().unwrap();
            let first = lose_ack(&mut f, &[other, members()[1]]).await;
            assert_eq!(first.kind, KernelNexthopKind::Member { gateway: other });
            let next = install(&mut f).await;
            let live = f.handle.nexthop_ops();
            let KernelNexthopKind::Group { member_ids } = &live[&next].kind else {
                panic!("missing second group");
            };
            assert!(
                !member_ids.contains(&first.id),
                "reused {first:?} for {:?}",
                live[&first.id]
            );
            assert_eq!(live.get(&first.id), Some(&first));
        }

        #[tokio::test]
        async fn absent_adds_need_complete_gc_before_reuse() {
            for group in [false, true] {
                let mut f = fixture();
                if group {
                    f.handle.inject_add_nexthop_group_failure();
                } else {
                    f.handle.inject_failure_io(None);
                }
                assert!(add(&mut f, 0, &members()).await.is_err());
                let pending = f.actor.state.pending_deletes.clone();
                assert_eq!(pending.len(), if group { 3 } else { 1 });
                let before = f.handle.nexthop_ops();
                assert_eq!(before.len() + 1, pending.len());
                let error = DataplaneError::Other("incomplete".into());
                f.handle.inject_fdb_nexthop_references_failure(error);
                assert!(f.actor.drain_pending_deletes().await.census_failed);
                assert_eq!(f.handle.nexthop_ops(), before);
                assert_eq!(f.actor.state.pending_deletes, pending);
                assert!(f.actor.drain_pending_deletes().await.all_deleted);
                install(&mut f).await;
                f.actor.drain_pending_deletes().await;
                let after = f.handle.nexthop_ops();
                assert!(pending.keys().all(|id| after.contains_key(id)));
            }
        }

        #[tokio::test]
        async fn drift_collects_a_lost_group_without_adopting_it() {
            let mut f = fixture();
            f.actor.dataplane.lose_group_ack = true;
            let result = add(&mut f, 0, &members()).await;
            assert!(matches!(result, Err(DataplaneError::UnconfirmedNexthop(_))));
            let before = f.handle.nexthop_ops();
            let id = *before.keys().find(|id| is_group(&f.handle, **id)).unwrap();
            assert_eq!(f.actor.state.pending_deletes.len(), 3);
            let other = id + 1;
            for nh_id in [id, other] {
                if nh_id == other {
                    // This group is not itself pending, only its members are.
                    f.handle.pre_load_nexthop_op(KernelNexthop {
                        id: other,
                        kind: before[&id].kind.clone(),
                    });
                }
                f.actor
                    .reconcile_l3_nhg_drift(f.handle.nexthop_ops(), false)
                    .await;
                let mut dump = crate::L3AdoptionDump::default();
                let target = AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id };
                let vrf_id = vrf();
                let row = crate::l3_adoption::AdoptedL3VxlanFdb { vrf_id, target };
                dump.l3vxlan_fdb.insert((IFINDEX, router_mac()), row);
                f.actor
                    .adopt_l3_rows(&dump, &super::super::l3_identity_guard_tests::current());
                assert!(
                    f.actor.state.adopted_l3_fdb.is_empty(),
                    "adopted {nh_id:#x}"
                );
                assert!(f.actor.state.l3_groups.group(&key()).is_none());
                if nh_id == id {
                    f.handle.inject_del_nexthop_failure_io(id);
                    assert!(!f.actor.drain_pending_deletes().await.all_deleted);
                    assert_eq!(f.handle.nexthop_ops(), before);
                }
            }
            f.actor
                .reconcile_l3_nhg_drift(f.handle.nexthop_ops(), true)
                .await;
            assert!(f.handle.nexthop_ops().is_empty());
            assert!(f.actor.state.pending_deletes.is_empty());
            assert_eq!(install(&mut f).await, id);
        }

        #[tokio::test(start_paused = true)]
        async fn silent_member_does_not_block_the_next_l2_group() {
            use netlink_sys::{AsyncSocket, TokioSocket, protocols::NETLINK_USERSOCK};
            use rustbgpd_evpn::{EthernetSegmentIdentifier, EthernetTagId};
            let mut f = fixture();
            let mut peer = TokioSocket::new(NETLINK_USERSOCK).unwrap();
            f.actor.dataplane.member_peer = Some(peer.socket_mut().bind_auto().unwrap());
            let vni = EvpnInstanceId::new(100).unwrap();
            let esi = EthernetSegmentIdentifier::new([1; 10]);
            let alias = |n| crate::group_state::AliasGroupKey::new(vni, esi, EthernetTagId(n));
            let op = |n| DataplaneOp::InstallFdbNhg {
                vni,
                mac: MacAddress::new([n; 6]),
                vlan: None,
                group_key: alias(u32::from(n)),
                members: members().to_vec(),
                standby: None,
                convert_from_dst: false,
            };
            let mut plan = Plan::default();
            plan.ops.extend([op(2), op(4)]);
            let (empty, snapshot) = (RemoteMacTable::default(), KernelSnapshot::new());
            let (rows, keys) = (SelfOnlyRows::default(), FdbKeySet::default());
            let actor = &mut f.actor;
            let start = Instant::now();
            let (applied, failed) = actor
                .apply_plan(&plan, &empty, &snapshot, &rows, &keys)
                .await;
            assert!((2000..=2001).contains(&start.elapsed().as_millis()));
            assert_eq!((applied.len(), failed.len()), (1, 1));
            let state = &mut actor.state;
            assert!(state.pending_fdb_attempt.is_none());
            let id = *state.pending_deletes.keys().next().unwrap();
            let live = f.handle.nexthop_ops();
            assert!(!live.contains_key(&id));
            assert!(state.groups.group(&alias(4)).is_some());
            let update = DataplaneOp::UpdateFdbNhgMembers {
                group_key: alias(4),
                members: vec![members()[0], "10.0.0.4".parse().unwrap()],
                standby: None,
            };
            for attempt in [op(2), update] {
                f.handle.lose_next_nexthop_ack();
                let result = apply_nhg_op(&mut actor.dataplane, state, &attempt, false).await;
                assert!(result.is_err());
            }
            assert_eq!(state.pending_deletes.len(), 3);
            assert!(f.actor.drain_pending_deletes().await.all_deleted);
            assert_eq!(f.handle.nexthop_ops(), live);
            assert_eq!(f.actor.state.nh_id_alloc.alloc_vtep_nh().unwrap(), id);
        }
    }

    #[test]
    fn fdb_nexthop_status_counts_each_layer_separately() {
        use crate::nh_id_alloc::{L3_NHG_TAG, L3_VTEP_NH_TAG, NHG_TAG, VTEP_NH_TAG};
        let mut state = fixture().actor.state;
        let member = |id| KernelNexthop {
            id,
            kind: KernelNexthopKind::Member {
                gateway: members()[0],
            },
        };
        state.pending_deletes.extend([
            (NHG_TAG | 1, PendingDeleteState::HeldByReference),
            (L3_NHG_TAG | 1, PendingDeleteState::DeleteFailed),
            (L3_VTEP_NH_TAG | 1, PendingDeleteState::HeldByReference),
            (L3_VTEP_NH_TAG | 2, PendingDeleteState::Fresh),
        ]);
        for id in [VTEP_NH_TAG | 7, VTEP_NH_TAG | 8] {
            state.adopted_unreferenced.insert(id, member(id));
        }
        for id in [L3_VTEP_NH_TAG | 7, L3_VTEP_NH_TAG | 8, L3_VTEP_NH_TAG | 9] {
            state.adopted_l3_unreferenced.insert(id, member(id));
        }

        let status = build_fdb_nexthop_status(&state);
        assert_eq!(status.pending_delete_count, 1);
        assert_eq!(status.pending_delete_held_count, 1);
        assert_eq!(status.pending_delete_failed_count, 0);
        assert_eq!(status.l3_pending_delete_count, 3);
        assert_eq!(status.l3_pending_delete_held_count, 1);
        assert_eq!(status.l3_pending_delete_failed_count, 1);
        assert_eq!(status.orphan_nexthops_count, 2);
        assert_eq!(status.l3_orphan_nexthops_count, 3);
    }

    fn is_group(handle: &InMemoryHandle, id: u32) -> bool {
        matches!(
            handle.nexthop_ops().get(&id),
            Some(KernelNexthop {
                kind: KernelNexthopKind::Group { .. },
                ..
            })
        )
    }

    /// After the confirmed delete, the same shape must come back at
    /// the same ID (slot released) and survive both retry passes.
    async fn assert_reused_id_survives(f: &mut Fixture, id: u32) {
        assert_eq!(install(f).await, id, "released slot is reused");
        f.actor.drain_pending_deletes().await;
        let _ = f.actor.cleanup_unreferenced_l3_adoptions().await;
        assert!(
            is_group(&f.handle, id),
            "stale retry entry deleted the object that reused {id:#x}; nhs={:?}",
            f.handle.nexthop_ops()
        );
    }

    #[tokio::test]
    async fn l3_group_last_unref_clears_retry_bookkeeping() {
        let mut f = fixture();
        let id = install(&mut f).await;
        queue_pending_delete(&mut f.actor.state, id);

        apply_remove_l3_fdb_nhg(
            &mut f.actor.dataplane,
            &mut f.actor.state,
            route(),
            key(),
            &mut L3FdbLookupCache::default(),
            false,
        )
        .await
        .unwrap();

        f.actor.drain_pending_deletes().await;
        assert!(!f.handle.nexthop_ops().contains_key(&id));
        assert!(
            !f.actor.state.pending_deletes.contains_key(&id),
            "confirmed delete must leave the retry queue"
        );
        assert_reused_id_survives(&mut f, id).await;
    }

    #[tokio::test]
    async fn l3_adoption_reap_clears_retry_bookkeeping() {
        let mut f = fixture();
        // Crash-leftover shape as adoption reconstructs it: the group,
        // its members and its row exist in the kernel; the group is
        // tracked with no route refs.
        let mut member_ids = Vec::new();
        for ip in members() {
            let mid = f.actor.state.nh_id_alloc.alloc_l3_vtep_nh().unwrap();
            f.actor.dataplane.add_nexthop_member(mid, ip).await.unwrap();
            f.actor.state.l3_groups.record_member_install(ip, mid);
            member_ids.push(mid);
        }
        let id = f.actor.state.nh_id_alloc.alloc_l3_nhg().unwrap();
        f.actor
            .dataplane
            .add_nexthop_group(id, &member_ids)
            .await
            .unwrap();
        f.actor
            .dataplane
            .install_l3_fdb_nhg_row(IFINDEX, router_mac(), id)
            .await
            .unwrap();
        f.actor
            .state
            .l3_groups
            .record_group_install(key(), id, members().into_iter().collect());
        queue_pending_delete(&mut f.actor.state, id);
        f.actor.state.adopted_l3_unreferenced.insert(
            id,
            KernelNexthop {
                id,
                kind: KernelNexthopKind::Group { member_ids },
            },
        );

        f.actor
            .reap_adopted_l3_fdb_nhg(key(), &mut L3FdbLookupCache::default(), id)
            .await
            .unwrap();

        f.actor.drain_pending_deletes().await;
        assert!(
            f.handle.nexthop_ops().is_empty(),
            "{:?}",
            f.handle.nexthop_ops()
        );
        assert!(
            !f.actor.state.pending_deletes.contains_key(&id),
            "confirmed delete must leave the retry queue"
        );
        assert!(
            !f.actor.state.adopted_l3_unreferenced.contains_key(&id),
            "confirmed delete must leave the adoption set"
        );
        assert_reused_id_survives(&mut f, id).await;
    }

    /// Directly tests `drain_pending_deletes`'s own periodic re-check of a
    /// `HeldByReference` ID without invoking drift recovery: skipped at 59 s,
    /// checked and deleted at 60 s.
    #[tokio::test(start_paused = true)]
    async fn drain_pending_deletes_rechecks_held_id_without_drift_sweep() {
        let mut f = fixture();
        let id = install(&mut f).await;
        queue_pending_delete(&mut f.actor.state, id);

        // First drain sees the live L3 FDB row referencing `id` -> HeldByReference.
        let out = f.actor.drain_pending_deletes().await;
        assert!(out.census_ran);
        assert_eq!(
            f.actor.state.pending_deletes.get(&id),
            Some(&PendingDeleteState::HeldByReference)
        );

        // Remove the L3 FDB reference so `id` is now collectable.
        apply_remove_l3_fdb_nhg(
            &mut f.actor.dataplane,
            &mut f.actor.state,
            route(),
            key(),
            &mut L3FdbLookupCache::default(),
            false,
        )
        .await
        .unwrap();
        // `apply_remove_l3_fdb_nhg` re-queued `id` as Fresh; put it back to
        // HeldByReference as if an external/foreign row disappeared instead.
        f.actor
            .state
            .pending_deletes
            .insert(id, PendingDeleteState::HeldByReference);
        // Drop members so only `id` is tested here.
        f.actor.state.pending_deletes.retain(|&k, _| k == id);

        let calls_before = f.handle.fdb_nexthop_references_calls();
        tokio::time::advance(Duration::from_secs(59)).await;
        let out = f.actor.drain_pending_deletes().await;
        assert!(!out.census_ran);
        assert_eq!(f.handle.fdb_nexthop_references_calls(), calls_before);
        assert!(f.handle.nexthop_ops().contains_key(&id));

        tokio::time::advance(Duration::from_secs(1)).await;
        let out = f.actor.drain_pending_deletes().await;
        assert!(out.census_ran);
        assert_eq!(f.handle.fdb_nexthop_references_calls(), calls_before + 1);
        assert!(!f.handle.nexthop_ops().contains_key(&id));
        assert!(!f.actor.state.pending_deletes.contains_key(&id));
    }

    /// Re-queuing a previously `HeldByReference` ID must reset it to `Fresh`
    /// so the very next drain checks it immediately without waiting 60 s.
    #[tokio::test(start_paused = true)]
    async fn requeueing_held_id_resets_state_to_fresh_for_immediate_drain() {
        let mut f = fixture();
        let id = install(&mut f).await;
        queue_pending_delete(&mut f.actor.state, id);

        let _ = f.actor.drain_pending_deletes().await;
        assert_eq!(
            f.actor.state.pending_deletes.get(&id),
            Some(&PendingDeleteState::HeldByReference)
        );
        // Remove the kernel reference, then re-queue the ID as Fresh.
        f.actor
            .dataplane
            .remove_l3_fdb_nhg_row(IFINDEX, router_mac())
            .await
            .unwrap();
        queue_pending_delete(&mut f.actor.state, id);
        assert_eq!(
            f.actor.state.pending_deletes.get(&id),
            Some(&PendingDeleteState::Fresh)
        );

        let out = f.actor.drain_pending_deletes().await;
        assert!(out.census_ran);
        assert!(!f.handle.nexthop_ops().contains_key(&id));
        assert!(!f.actor.state.pending_deletes.contains_key(&id));
    }

    /// An empty `pending_deletes` queue must clear `last_held_delete_check` so
    /// a stale timestamp from an earlier held ID does not linger.
    #[tokio::test(start_paused = true)]
    async fn empty_pending_deletes_clears_last_held_delete_check() {
        let mut f = fixture();
        f.actor.state.last_held_delete_check = Some(Instant::now());
        let out = f.actor.drain_pending_deletes().await;
        assert!(!out.census_ran);
        assert!(f.actor.state.last_held_delete_check.is_none());
    }

    /// A permanent `del_nexthop` error must remove the ID from
    /// `pending_deletes` so it does not spin every pass, while keeping its
    /// allocator slot reserved.
    #[tokio::test(start_paused = true)]
    async fn permanent_delete_error_leaves_pending_deletes_and_keeps_slot_reserved() {
        let mut f = fixture();
        let id = install(&mut f).await;
        f.actor
            .dataplane
            .remove_l3_fdb_nhg_row(IFINDEX, router_mac())
            .await
            .unwrap();
        queue_pending_delete(&mut f.actor.state, id);
        f.handle.inject_del_nexthop_failure_permanent(id);

        let out = f.actor.drain_pending_deletes().await;
        assert!(out.census_ran);
        assert!(!out.all_deleted);
        assert!(
            !f.actor.state.pending_deletes.contains_key(&id),
            "permanent delete error must leave pending_deletes"
        );
        // Allocator slot must remain reserved (a fresh alloc must not hand out `id`).
        let next_id = f.actor.state.nh_id_alloc.alloc_l3_nhg().unwrap();
        assert_ne!(next_id, id, "allocator slot must stay reserved");
    }
}

#[cfg(test)]
mod l3_identity_guard_tests {
    //! #4233 reused-ifindex test gap: a census row whose owning VRF is
    //! not the receipt's original VRF sits under a *verified* original
    //! scope. No delete may be authorized for it.

    use super::*;
    use crate::l3_adoption::{
        AdoptedL3Neighbor, AdoptedL3Route, AdoptedL3VxlanFdb, AdoptedL3VxlanFdbTarget,
        L3AdoptionDump, PriorTableRoute,
    };
    use crate::l3_diff::{L3OwnedState, L3ResolutionReceipt};
    use rustbgpd_evpn::Ipv4Prefix;

    const TABLE_ID: u32 = 201;
    const IFINDEX: u32 = 42;

    fn vrf(n: u32) -> IpVrfId {
        IpVrfId::new(n).unwrap()
    }

    fn hop() -> IpAddr {
        "10.0.0.2".parse().unwrap()
    }

    fn router_mac() -> MacAddress {
        MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])
    }

    fn vrf_def(vni: u32, table_id: u32) -> IpVrf {
        IpVrf::new(
            format!("vrf{vni}"),
            vrf(vni),
            format!("65000:{vni}").parse().unwrap(),
            vec![format!("65000:{vni}").parse().unwrap()],
            "10.0.0.1".parse().unwrap(),
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x10]),
            format!("vrf{vni}"),
            format!("l3vxlan{vni}"),
            table_id,
        )
        .unwrap()
    }

    fn table_with(vni: u32, table_id: u32) -> IpVrfTable {
        let mut table = IpVrfTable::new();
        table.insert(vrf_def(vni, table_id)).unwrap();
        table
    }

    pub(super) fn current() -> IpVrfTable {
        table_with(101, TABLE_ID)
    }

    fn prefix() -> EvpnIpPrefixValue {
        EvpnIpPrefixValue::V4(Ipv4Prefix::new(
            std::net::Ipv4Addr::new(198, 51, 100, 0),
            24,
        ))
    }

    fn route_op(vrf_id: IpVrfId, table_id: u32, ifindex: u32) -> DataplaneOp {
        DataplaneOp::RemoveRemoteIpRoute {
            vrf_id,
            prefix: prefix(),
            table_id,
            l3vxlan_ifindex: ifindex,
            next_hop: hop(),
        }
    }

    fn prior_row() -> AdoptedL3Route {
        AdoptedL3Route {
            metric: 0,
            tos: 0,
            table_id: TABLE_ID,
            l3vxlan_ifindex: IFINDEX,
            next_hop: hop(),
            next_hops: vec![hop()],
        }
    }

    fn resolution_withdrawals() -> (L3OwnedState, DataplaneOp, DataplaneOp) {
        let mut owned = L3OwnedState::default();
        owned.kernel_neighbors.insert(
            (IFINDEX, hop()),
            L3ResolutionReceipt {
                vrf_id: vrf(101),
                value: router_mac(),
            },
        );
        owned.kernel_fdb.insert(
            (IFINDEX, router_mac()),
            L3ResolutionReceipt {
                vrf_id: vrf(101),
                value: hop().into(),
            },
        );
        let neighbor = DataplaneOp::RemoveL3Neighbor {
            vrf_id: vrf(101),
            l3vxlan_ifindex: IFINDEX,
            next_hop: hop(),
        };
        let fdb = DataplaneOp::RemoveL3VxlanFdb {
            vrf_id: vrf(101),
            l3vxlan_ifindex: IFINDEX,
            router_mac: router_mac(),
        };
        (owned, neighbor, fdb)
    }

    #[test]
    fn cleanup_distinguishes_written_adopted_and_group_receipts() {
        let (_, intent) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (report, _) = mpsc::channel(1);
        let mut actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            crate::in_memory::InMemoryDataplane::new(),
            intent,
            report,
            CancellationToken::new(),
        );
        let owner = vrf(101);
        let (mut written, neighbor, fdb) = resolution_withdrawals();
        let slot = (TABLE_ID, prefix());
        let next_table = TABLE_ID + 1;
        for table in [TABLE_ID, next_table] {
            written.record_install(
                (table, prefix()),
                crate::l3_diff::InstallState {
                    vrf_id: owner,
                    l3vxlan_ifindex: IFINDEX,
                    route_installed: true,
                    next_hop: hop(),
                    targets: crate::l3_diff::L3RouteTargetSet::Single { next_hop: hop() },
                    router_mac: router_mac(),
                },
            );
        }
        actor.state.l3_owned = written;
        let adopted_fdb = actor
            .state
            .l3_owned
            .kernel_fdb
            .remove(&(IFINDEX, router_mac()))
            .unwrap();
        actor.state.adopted_l3_fdb.insert(
            (IFINDEX, router_mac()),
            adopted_fdb.map(|dst| AdoptedL3VxlanFdbTarget::SingleDst { dst: Some(dst) }),
        );
        let group_key = crate::group_state::L3NhgKey::new(owner, IFINDEX, router_mac());
        actor
            .state
            .l3_groups
            .record_group_install(group_key, 42, BTreeSet::from([hop()]));
        actor.state.l3_groups.record_route_ref(group_key, slot);
        let group = DataplaneOp::RemoveL3FdbNhg {
            vrf_id: owner,
            table_id: next_table,
            prefix: prefix(),
            group_key,
            router_mac: router_mac(),
            l3vxlan_ifindex: IFINDEX,
        };
        let old_route = route_op(owner, TABLE_ID, IFINDEX);
        let new_route = route_op(owner, next_table, IFINDEX);
        let key = |op: &DataplaneOp| l3_op_key(op).unwrap();
        for op in [&old_route, &new_route, &neighbor, &fdb, &group] {
            actor
                .state
                .l3_permanent_failures
                .insert(key(op), op.clone());
        }

        // Foreign-route keys name only the current table. A matching prior
        // table admission must not authorize relinquishing that route too.
        let mut live = L3AdoptionDump::default();
        live.verified_scopes.insert(owner, (next_table, IFINDEX));
        live.verified_prior_tables.insert(TABLE_ID, owner);
        live.foreign_routes.insert((owner, prefix()));
        live.foreign_neighbors.insert((IFINDEX, hop()));
        live.foreign_fdb.insert((IFINDEX, router_mac()));
        actor.relinquish_foreign_l3(&live);
        assert_eq!(actor.state.foreign_since_report.owned_relinquished, 2);
        assert_eq!(actor.state.l3_owned.route_count_for(owner), 1);
        assert!(actor.state.l3_owned.installs.contains_key(&slot));
        assert!(actor.state.l3_owned.kernel_neighbors.is_empty());

        // With no intent the prior-table route, adopted FDB and group
        // reference still suppress retries. Only the group ignores the
        // failure's table when matching its (group, prefix) dependency.
        actor.prune_stale_l3_permanent_failures(
            &rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable::default(),
            &IpVrfTable::new(),
            &BTreeMap::new(),
        );
        assert_eq!(
            actor
                .state
                .l3_permanent_failures
                .keys()
                .copied()
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([key(&old_route), key(&fdb), key(&group)])
        );
    }

    #[test]
    fn census_drops_departed_device_after_resolution_receipts_settle() {
        let (_, intent) = watch::channel(Arc::new(DataplaneIntent::empty()));
        let (report, _) = mpsc::channel(1);
        let mut actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            crate::in_memory::InMemoryDataplane::new(),
            intent,
            report,
            CancellationToken::new(),
        );
        actor.invalidate_changed_ip_vrf_status(&Arc::new(current()));
        actor.state.l3_owned = resolution_withdrawals().0;
        let remaining = Arc::new(table_with(202, 302));
        actor.invalidate_changed_ip_vrf_status(&remaining);
        assert!(
            actor
                .state
                .l3_census
                .tables(&remaining)
                .get_by_id(vrf(101))
                .is_some()
        );

        actor.state.l3_owned.kernel_neighbors.clear();
        actor.state.l3_owned.kernel_fdb.clear();
        actor.invalidate_changed_ip_vrf_status(&remaining);
        assert_eq!(
            actor.state.l3_census.tables(&remaining).as_ref(),
            remaining.as_ref()
        );
    }

    #[test]
    fn foreign_row_owner_under_a_verified_scope_is_never_deleted() {
        let current = current();
        let departed = BTreeMap::new();

        let mut live = L3AdoptionDump::default();
        live.verified_scopes.insert(vrf(101), (TABLE_ID, IFINDEX));
        live.neighbors.insert(
            (IFINDEX, hop()),
            AdoptedL3Neighbor {
                vrf_id: vrf(202),
                router_mac: Some(router_mac()),
            },
        );
        live.l3vxlan_fdb.insert(
            (IFINDEX, router_mac()),
            AdoptedL3VxlanFdb {
                vrf_id: vrf(202),
                target: AdoptedL3VxlanFdbTarget::SingleDst {
                    dst: Some(hop().into()),
                },
            },
        );

        let (owned, neighbor, fdb) = resolution_withdrawals();

        assert_eq!(
            l3_withdrawal_revalidation(&neighbor, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Inconclusive),
            "a neighbor owned by another VRF must not be deleted under the original scope"
        );
        assert_eq!(
            l3_withdrawal_revalidation(&fdb, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Inconclusive),
            "a scalar FDB row owned by another VRF must not be deleted under the original scope"
        );

        // Controls: the same rows under the original owner are Exact,
        // so the assertions above fail only because of the owner
        // mismatch (guards at the `row.vrf_id != *vrf_id` arms).
        live.neighbors.get_mut(&(IFINDEX, hop())).unwrap().vrf_id = vrf(101);
        live.l3vxlan_fdb
            .get_mut(&(IFINDEX, router_mac()))
            .unwrap()
            .vrf_id = vrf(101);
        assert_eq!(
            l3_withdrawal_revalidation(&neighbor, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Exact)
        );
        assert_eq!(
            l3_withdrawal_revalidation(&fdb, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Exact)
        );
    }

    /// A same-VRF prior table is compared only against the admitted
    /// prior observation and by full shape, never by key alone.
    #[test]
    fn prior_table_route_requires_admission_and_full_shape() {
        let current = table_with(101, 301);
        let owned = L3OwnedState::default();
        let departed = BTreeMap::new();
        let op = route_op(vrf(101), TABLE_ID, IFINDEX);

        let mut live = L3AdoptionDump::default();
        live.verified_scopes.insert(vrf(101), (301, IFINDEX));
        live.verified_prior_tables.insert(TABLE_ID, vrf(101));

        // Missing observation in an admitted table proves absence.
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Absent)
        );

        // The exact full shape authorizes the delete.
        live.prior_table_routes
            .insert((TABLE_ID, prefix()), PriorTableRoute::Exact(prior_row()));
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Exact)
        );

        // Any shape drift is foreign, never Exact.
        let mut drifted = prior_row();
        drifted.next_hops = vec![hop(), hop()];
        live.prior_table_routes
            .insert((TABLE_ID, prefix()), PriorTableRoute::Exact(drifted));
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Foreign)
        );

        live.prior_table_routes
            .insert((TABLE_ID, prefix()), PriorTableRoute::Unusable);
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Inconclusive)
        );

        live.prior_table_routes
            .insert((TABLE_ID, prefix()), PriorTableRoute::Foreign);
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Foreign)
        );

        // Without admission the same receipt/device is unproven, and
        // no current config claims the old table.
        live.verified_prior_tables.clear();
        live.prior_table_routes.clear();
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Inconclusive)
        );

        // Same-VRF same-table stale ifindex stays inconclusive.
        live.verified_scopes.insert(vrf(101), (301, IFINDEX + 1));
        assert_eq!(
            l3_withdrawal_revalidation(
                &route_op(vrf(101), 301, IFINDEX),
                &live,
                &owned,
                &departed,
                &current,
            ),
            Some(L3Withdrawal::Inconclusive)
        );
    }

    /// A table now owned by a different configured VRF is compared
    /// against the live row under that successor's identity. Only the
    /// exact receipt shape authorizes the delete; replacements stay,
    /// and every unproven case stays inconclusive.
    #[test]
    fn rekeyed_table_owner_compares_the_successor_row() {
        let owned = L3OwnedState::default();
        let departed = BTreeMap::new();
        let op = route_op(vrf(101), TABLE_ID, IFINDEX);
        let key = (vrf(202), prefix());
        let rekeyed = table_with(202, TABLE_ID);

        let mut live = L3AdoptionDump::default();
        live.verified_scopes.insert(vrf(202), (TABLE_ID, IFINDEX));

        // No row under the successor: the old row is gone.
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Absent)
        );

        // The exact full shape authorizes deleting the old physical row.
        live.routes.insert(key, prior_row());
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Exact)
        );

        // Mixed foreign + marked evidence is inconsistent under the
        // shared guard: neither deleted nor discarded.
        live.foreign_routes.insert(key);
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Inconclusive)
        );
        live.foreign_routes.clear();

        // Any shape drift is a replacement and is never deleted.
        let mut drifted = prior_row();
        drifted.next_hops = vec![hop(), hop()];
        live.routes.insert(key, drifted);
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Foreign)
        );

        // Ambiguous / foreign evidence never authorizes a delete.
        live.routes.remove(&key);
        live.unusable_routes.insert(key);
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Inconclusive)
        );
        live.unusable_routes.clear();
        live.foreign_routes.insert(key);
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Foreign)
        );
        live.foreign_routes.clear();

        // Owner present but its verified scope names a different table
        // or device: unverified for this receipt, so keep ownership.
        live.verified_scopes.insert(vrf(202), (999, IFINDEX));
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Inconclusive)
        );
        live.verified_scopes
            .insert(vrf(202), (TABLE_ID, IFINDEX + 1));
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Inconclusive)
        );

        live.verified_scopes.clear();
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &rekeyed),
            Some(L3Withdrawal::Inconclusive)
        );

        // Same VRF owns the table: a stale receipt ifindex is never
        // relinquished from the device mismatch alone.
        let same = table_with(101, TABLE_ID);
        live.verified_scopes
            .insert(vrf(101), (TABLE_ID, IFINDEX + 1));
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &same),
            Some(L3Withdrawal::Inconclusive)
        );
    }

    /// A rekey whose resolution targets changed leaves old neighbor/FDB
    /// receipts with no replacement Add. They are compared against the
    /// live row under the successor's identity: the exact shape deletes,
    /// replacements stay, and a missing row retires as absent.
    #[test]
    fn rekeyed_resolution_compares_the_successor_row() {
        let current = table_with(202, TABLE_ID);
        let departed = BTreeMap::from([(vrf(101), vrf_def(101, TABLE_ID))]);

        let (owned, neighbor, fdb) = resolution_withdrawals();
        let check = |live: &L3AdoptionDump, expected| {
            for op in [&neighbor, &fdb] {
                assert_eq!(
                    l3_withdrawal_revalidation(op, live, &owned, &departed, &current),
                    Some(expected),
                    "{op:?}"
                );
            }
        };

        // No live rows at all: the old rows never landed under the
        // successor, so the receipts retire without a kernel write.
        let mut live = L3AdoptionDump::default();
        live.verified_scopes.insert(vrf(202), (TABLE_ID, IFINDEX));
        check(&live, L3Withdrawal::Absent);

        // The exact successor rows authorize the delete.
        live.neighbors.insert(
            (IFINDEX, hop()),
            AdoptedL3Neighbor {
                vrf_id: vrf(202),
                router_mac: Some(router_mac()),
            },
        );
        live.l3vxlan_fdb.insert(
            (IFINDEX, router_mac()),
            AdoptedL3VxlanFdb {
                vrf_id: vrf(202),
                target: AdoptedL3VxlanFdbTarget::SingleDst {
                    dst: Some(hop().into()),
                },
            },
        );
        check(&live, L3Withdrawal::Exact);

        // Mixed foreign + marked evidence is inconsistent under the
        // shared guard: neither deleted nor discarded.
        live.foreign_neighbors.insert((IFINDEX, hop()));
        live.foreign_fdb.insert((IFINDEX, router_mac()));
        check(&live, L3Withdrawal::Inconclusive);
        live.foreign_neighbors.clear();
        live.foreign_fdb.clear();

        // A marked row attributed to another owner is inconsistent
        // evidence too.
        live.neighbors.get_mut(&(IFINDEX, hop())).unwrap().vrf_id = vrf(303);
        live.l3vxlan_fdb
            .get_mut(&(IFINDEX, router_mac()))
            .unwrap()
            .vrf_id = vrf(303);
        check(&live, L3Withdrawal::Inconclusive);
        live.neighbors.get_mut(&(IFINDEX, hop())).unwrap().vrf_id = vrf(202);
        live.l3vxlan_fdb
            .get_mut(&(IFINDEX, router_mac()))
            .unwrap()
            .vrf_id = vrf(202);

        // A changed value is a replacement and is never deleted.
        live.neighbors
            .get_mut(&(IFINDEX, hop()))
            .unwrap()
            .router_mac = Some(MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]));
        live.l3vxlan_fdb
            .get_mut(&(IFINDEX, router_mac()))
            .unwrap()
            .target = AdoptedL3VxlanFdbTarget::SingleDst {
            dst: Some("10.0.0.9".parse::<IpAddr>().unwrap().into()),
        };
        check(&live, L3Withdrawal::Foreign);

        // An NHG row under the successor is a replacement too.
        live.l3vxlan_fdb
            .get_mut(&(IFINDEX, router_mac()))
            .unwrap()
            .target = AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id: 7 };
        assert_eq!(
            l3_withdrawal_revalidation(&fdb, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Foreign)
        );

        // A different verified device or table is not proof for this
        // receipt.
        for scope in [(TABLE_ID, IFINDEX + 1), (999, IFINDEX)] {
            live.verified_scopes.insert(vrf(202), scope);
            check(&live, L3Withdrawal::Inconclusive);
        }

        // Without the departed definition the old table is unknown, so
        // the device alone never authorizes a comparison.
        live.verified_scopes.insert(vrf(202), (TABLE_ID, IFINDEX));
        assert_eq!(
            l3_withdrawal_revalidation(&neighbor, &live, &owned, &BTreeMap::new(), &current),
            Some(L3Withdrawal::Inconclusive)
        );

        // Under a verified original scope, a row owned by another VRF
        // keeps the pure mismatch guard: Inconclusive, never deleted.
        live.verified_scopes.insert(vrf(101), (TABLE_ID, IFINDEX));
        assert_eq!(
            l3_withdrawal_revalidation(&neighbor, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Inconclusive)
        );
    }

    /// A complete link inventory without the receipt's output device
    /// proves the row gone; a partial or unmanaged inventory proves
    /// nothing.
    #[test]
    fn absent_receipt_device_proves_absence_only_from_a_complete_inventory() {
        let current = current();
        let departed = BTreeMap::new();
        let owned = L3OwnedState::default();
        let op = route_op(vrf(101), TABLE_ID, IFINDEX);
        let neighbor = DataplaneOp::RemoveL3Neighbor {
            vrf_id: vrf(101),
            l3vxlan_ifindex: IFINDEX,
            next_hop: hop(),
        };
        let fdb = DataplaneOp::RemoveL3VxlanFdb {
            vrf_id: vrf(101),
            l3vxlan_ifindex: IFINDEX,
            router_mac: router_mac(),
        };

        let mut live = L3AdoptionDump::default();
        // Unknown inventory: device absence proves nothing.
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Inconclusive)
        );

        // Complete inventory without the receipt device: no route,
        // neighbor or FDB row can exist on it.
        live.complete_link_ifindexes = Some(BTreeSet::from([7]));
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Absent)
        );
        assert_eq!(
            l3_withdrawal_revalidation(&neighbor, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Absent)
        );
        assert_eq!(
            l3_withdrawal_revalidation(&fdb, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Absent)
        );

        // The device exists (unmanaged or unverified): its rows are not
        // proven absent by the inventory.
        live.complete_link_ifindexes = Some(BTreeSet::from([IFINDEX]));
        assert_eq!(
            l3_withdrawal_revalidation(&op, &live, &owned, &departed, &current),
            Some(L3Withdrawal::Inconclusive)
        );
    }

    fn scoped() -> L3AdoptionDump {
        let mut live = L3AdoptionDump::default();
        live.verified_scopes.insert(vrf(101), (TABLE_ID, IFINDEX));
        live
    }

    fn receipt<T>(value: T) -> L3ResolutionReceipt<T> {
        L3ResolutionReceipt {
            vrf_id: vrf(101),
            value,
        }
    }

    #[test]
    fn adopted_route_reap_requires_the_exact_original_shape() {
        let current = current();
        let receipt = AdoptedL3RouteReceipt {
            vrf_id: vrf(101),
            l3vxlan_ifindex: IFINDEX,
            next_hop: hop(),
            next_hops: vec![hop()],
        };
        let route = |live: &L3AdoptionDump| {
            l3_adopted_route_withdrawal(&receipt, TABLE_ID, prefix(), live, &current)
        };
        let dump = |row: Option<AdoptedL3Route>| {
            let mut live = scoped();
            if let Some(row) = row {
                live.routes.insert((vrf(101), prefix()), row);
            }
            live
        };
        let other = "10.0.0.9".parse().unwrap();
        let replaced = AdoptedL3Route {
            next_hop: other,
            next_hops: vec![other],
            ..prior_row()
        };
        let moved = AdoptedL3Route {
            l3vxlan_ifindex: IFINDEX + 1,
            ..prior_row()
        };
        let cases = [
            ("exact", Some(prior_row()), L3Withdrawal::Exact),
            ("gateway replaced", Some(replaced), L3Withdrawal::Foreign),
            ("device moved", Some(moved), L3Withdrawal::Foreign),
            ("absent", None, L3Withdrawal::Absent),
        ];
        for (name, row, expected) in cases {
            assert_eq!(route(&dump(row)), expected, "{name}");
        }
        let mut unusable = scoped();
        unusable.unusable_routes.insert((vrf(101), prefix()));
        let mut ambiguous = dump(Some(prior_row()));
        ambiguous.foreign_routes.insert((vrf(101), prefix()));
        for (name, live) in [
            ("unusable", unusable),
            ("foreign collision", ambiguous),
            ("unverified", L3AdoptionDump::default()),
        ] {
            assert_eq!(route(&live), L3Withdrawal::Inconclusive, "{name}");
        }
    }

    #[test]
    fn adopted_neighbor_reap_compares_the_original_mac() {
        let current = current();
        let departed = BTreeMap::new();
        let receipt = receipt(Some(router_mac()));
        let neighbor = |r: &L3ResolutionReceipt<Option<MacAddress>>, live: &L3AdoptionDump| {
            l3_neighbor_receipt_withdrawal(r, IFINDEX, hop(), live, &departed, &current)
        };
        let dump = |mac: Option<MacAddress>| {
            let mut live = scoped();
            live.neighbors.insert(
                (IFINDEX, hop()),
                AdoptedL3Neighbor {
                    vrf_id: vrf(101),
                    router_mac: mac,
                },
            );
            live
        };
        let reused = MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]);
        for (name, live, expected) in [
            ("exact", dump(Some(router_mac())), L3Withdrawal::Exact),
            ("address reused", dump(Some(reused)), L3Withdrawal::Foreign),
            ("unreadable fresh", dump(None), L3Withdrawal::Inconclusive),
            ("absent", scoped(), L3Withdrawal::Absent),
        ] {
            assert_eq!(neighbor(&receipt, &live), expected, "{name}");
        }
        let blind = receipt.map(|_| None);
        assert_eq!(
            neighbor(&blind, &dump(Some(router_mac()))),
            L3Withdrawal::Inconclusive,
            "unreadable adopted MAC"
        );
        let mut moved = dump(Some(router_mac()));
        moved
            .verified_scopes
            .insert(vrf(101), (TABLE_ID, IFINDEX + 1));
        assert_eq!(
            neighbor(&receipt, &moved),
            L3Withdrawal::Inconclusive,
            "device moved"
        );
    }

    #[test]
    fn adopted_fdb_reap_compares_the_original_target() {
        let current = current();
        let departed = BTreeMap::new();
        let nhg = AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id: 7 };
        let receipt = receipt(nhg);
        let fdb = |r: &L3ResolutionReceipt<AdoptedL3VxlanFdbTarget>, live: &L3AdoptionDump| {
            l3_fdb_receipt_withdrawal(r, IFINDEX, router_mac(), live, &departed, &current)
        };
        let dump = |target: AdoptedL3VxlanFdbTarget| {
            let mut live = scoped();
            live.l3vxlan_fdb.insert(
                (IFINDEX, router_mac()),
                AdoptedL3VxlanFdb {
                    vrf_id: vrf(101),
                    target,
                },
            );
            live
        };
        let cases = [
            ("exact NHG", dump(nhg), L3Withdrawal::Exact),
            (
                "rebuilt NHG",
                dump(AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id: 8 }),
                L3Withdrawal::Foreign,
            ),
            ("absent", scoped(), L3Withdrawal::Absent),
        ];
        for (name, live, expected) in cases {
            assert_eq!(fdb(&receipt, &live), expected, "{name}");
        }
        let scalar = receipt.map(|_| AdoptedL3VxlanFdbTarget::SingleDst {
            dst: Some(hop().into()),
        });
        let unreadable = dump(AdoptedL3VxlanFdbTarget::SingleDst { dst: None });
        assert_eq!(
            fdb(&scalar, &unreadable),
            L3Withdrawal::Inconclusive,
            "unreadable target"
        );
    }
}

#[cfg(test)]
mod accepted_probe_tests {
    use rustbgpd_evpn::{
        BridgeVlan, EvpnInstance, EvpnInstanceId, EvpnInstanceTable, RouteDistinguisher,
        RouteTarget,
    };

    use super::*;
    use crate::KernelFdbFlags;

    fn vni(n: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(n).unwrap()
    }

    fn rd(v: u32) -> RouteDistinguisher {
        let mut bytes = [0u8; 8];
        bytes[2..4].copy_from_slice(&65_001u16.to_be_bytes());
        bytes[4..8].copy_from_slice(&v.to_be_bytes());
        RouteDistinguisher::new(bytes)
    }

    fn instance(v: u32, bridge: &str) -> EvpnInstance {
        EvpnInstance::new(
            vni(v),
            rd(v),
            vec![RouteTarget::TwoOctetAs {
                asn: 65_001,
                value: v,
            }],
            "10.0.0.1".parse().unwrap(),
            Some(bridge.to_string()),
            false,
        )
        .unwrap()
    }

    fn table(insts: impl IntoIterator<Item = EvpnInstance>) -> EvpnInstanceTable {
        let mut table = EvpnInstanceTable::new();
        for inst in insts {
            table.insert(inst).unwrap();
        }
        table
    }

    #[test]
    fn unchanged_definition_keeps_verdict_and_bridge_mac() {
        let inst = instance(100, "br100");
        let table = table([inst.clone()]);
        let mut probes = InstanceProbes::new();
        probes.insert(inst.id, InstanceProbe::Ready);
        probes.set_bridge_mac(inst.id, MacAddress::new([2, 0, 0, 0, 0, 1]));

        forget_changed_probes(&mut probes, &table, &table);
        assert!(probes.is_ready(inst.id));
        assert_eq!(
            probes.bridge_mac(inst.id),
            Some(MacAddress::new([2, 0, 0, 0, 0, 1]))
        );
    }

    #[test]
    fn edited_or_new_definition_is_not_reused() {
        let previous = table([instance(100, "br100")]);
        let edited = table([instance(100, "br200"), instance(200, "br200")]);
        let mut probes = InstanceProbes::new();
        probes.insert(vni(100), InstanceProbe::Ready);

        forget_changed_probes(&mut probes, &previous, &edited);
        assert_eq!(
            probes.get(vni(100)),
            None,
            "a verdict must not describe an unprobed bridge rename"
        );
        assert_eq!(
            probes.get(vni(200)),
            None,
            "a never-probed instance has no accepted verdict"
        );
    }

    #[test]
    fn vlan_bound_definition_is_compared_whole() {
        let previous =
            table([instance(100, "br100").with_bridge_vlan(Some(BridgeVlan::new(10).unwrap()))]);
        let edited = table([instance(100, "br100")]);
        let mut probes = InstanceProbes::new();
        probes.insert(vni(100), InstanceProbe::Ready);

        forget_changed_probes(&mut probes, &previous, &edited);
        assert_eq!(probes.get(vni(100)), None);
    }

    struct WarnCounter {
        warns: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        _second: tracing::Dispatch,
    }

    impl WarnCounter {
        /// Tests run on parallel threads. With a single registered dispatcher,
        /// tracing-core asks only the calling thread's default when it caches a
        /// callsite, so a neighbor thread without a subscriber can cache it as
        /// never-interested for everyone. A second live dispatcher makes it
        /// consult every registered one.
        fn dispatch(warns: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> tracing::Dispatch {
            tracing::Dispatch::new(Self {
                warns: warns.clone(),
                _second: tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()),
            })
        }
    }

    impl tracing::Subscriber for WarnCounter {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.warns
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[test]
    fn warn_counter_sees_a_callsite_first_hit_on_another_thread() {
        fn hit() {
            tracing::warn!("first hit without a subscriber");
        }
        let warns = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let dispatch = WarnCounter::dispatch(&warns);
        std::thread::spawn(hit).join().unwrap();
        tracing::dispatcher::with_default(&dispatch, hit);
        assert_eq!(warns.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn reconcile_l3_fdb_drift_warns_once_and_summarizes_mass_repairs() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tracing::Instrument as _;

        let vrf_id = IpVrfId::new(101).unwrap();
        let ifindex = 42u32;
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let macs = [
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x11]),
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x12]),
            MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x13]),
        ];

        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let (_intent_tx, intent_rx) =
            tokio::sync::watch::channel(std::sync::Arc::new(DataplaneIntent::empty()));
        let (report_tx, _report_rx) = tokio::sync::mpsc::channel(8);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let mut actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            dp,
            intent_rx,
            report_tx,
            shutdown,
        );
        for mac in macs {
            actor.state.l3_owned.kernel_fdb.insert(
                (ifindex, mac),
                crate::l3_diff::L3ResolutionReceipt {
                    vrf_id,
                    value: dst.into(),
                },
            );
        }

        let mut ready = BTreeMap::new();
        ready.insert(vrf_id, ifindex);
        let mut empty_live = crate::l3_adoption::L3AdoptionDump::default();
        empty_live.verified_scopes.insert(vrf_id, (101, ifindex));
        let warns = std::sync::Arc::new(AtomicUsize::new(0));
        let dispatch = WarnCounter::dispatch(&warns);
        let run_drift = |actor: &mut ReconcileActor<crate::in_memory::InMemoryDataplane>,
                         live: &crate::l3_adoption::L3AdoptionDump,
                         now_ms: u64| {
            let mut lookup_cache = L3FdbLookupCache::default();
            let mut blocked = BTreeSet::new();
            let mut had_failures = false;
            tracing::dispatcher::with_default(&dispatch, || {
                futures::executor::block_on(
                    actor
                        .reconcile_l3_fdb_drift(
                            live,
                            &ready,
                            now_ms,
                            &mut lookup_cache,
                            &mut blocked,
                            &mut had_failures,
                            &BTreeSet::new(),
                        )
                        .in_current_span(),
                );
            });
        };

        // 1. Mass repair of 3 missing rows emits ONE summary WARN, not 3.
        run_drift(&mut actor, &empty_live, 0);
        assert_eq!(actor.state.fdb_nhg_drift_since_report.l3_fdb_repaired, 3);
        assert_eq!(warns.load(Ordering::Relaxed), 1);
        assert_eq!(actor.state.warned_l3_fdb_drift.len(), 3);

        // 2. Delete all 3 again and repair again: repeat repairs emit ZERO WARNs.
        for mac in macs {
            let _ = handle.force_remove_l3_vxlan_fdb(ifindex, mac);
        }
        warns.store(0, Ordering::Relaxed);
        run_drift(&mut actor, &empty_live, 1_000);
        assert_eq!(actor.state.fdb_nhg_drift_since_report.l3_fdb_repaired, 6);
        assert_eq!(warns.load(Ordering::Relaxed), 0);

        // 3. One full healthy census clears warn-once state.
        let mut healthy_live = empty_live.clone();
        for mac in macs {
            healthy_live.l3vxlan_fdb.insert(
                (ifindex, mac),
                crate::l3_adoption::AdoptedL3VxlanFdb {
                    vrf_id,
                    target: AdoptedL3VxlanFdbTarget::SingleDst {
                        dst: Some(dst.into()),
                    },
                },
            );
        }
        run_drift(&mut actor, &healthy_live, 2_000);
        assert!(actor.state.warned_l3_fdb_drift.is_empty());

        // 4. Subsequent repair warns fresh (1 WARN).
        let _ = handle.force_remove_l3_vxlan_fdb(ifindex, macs[0]);
        healthy_live.l3vxlan_fdb.remove(&(ifindex, macs[0]));
        warns.store(0, Ordering::Relaxed);
        run_drift(&mut actor, &healthy_live, 3_000);
        assert_eq!(warns.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn tracked_self_withdrawal_conflict_warns_once_per_conflict() {
        use crate::in_memory::InMemoryDataplane;
        use crate::snapshot::{KernelFdbEntry, KernelFdbFlags, KernelSnapshot};
        use rustbgpd_evpn::RemoteMacTable;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x31]);
        let a: IpAddr = "10.0.0.2".parse().unwrap();
        let b: IpAddr = "10.0.0.9".parse().unwrap();
        let key = (vni, None, mac);
        let repaired = |dst| KernelFdbEntry {
            mac,
            vlan: None,
            dst: Some(dst),
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                noarp: true,
                self_repair: true,
                self_flag: true,
                ..Default::default()
            },
        };

        let track = |actor: &mut ReconcileActor<InMemoryDataplane>| {
            actor.state.owned.record_applied(
                vni,
                mac,
                OwnedEntry {
                    vlan: None,
                    kind: OwnedEntryKind::SingleDst {
                        dst: a,
                        mobility_seq: None,
                    },
                },
            );
            actor.state.repaired_self.insert(key);
        };

        let dp = InMemoryDataplane::new();
        let handle = dp.handle();
        let (_intent_tx, intent_rx) = tokio::sync::watch::channel(std::sync::Arc::new(
            rustbgpd_evpn::DataplaneIntent::empty(),
        ));
        let (report_tx, _report_rx) = tokio::sync::mpsc::channel(8);
        let mut actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            dp,
            intent_rx,
            report_tx,
            tokio_util::sync::CancellationToken::new(),
        );
        track(&mut actor);

        let desired = RemoteMacTable::builder().build();
        let instances = EvpnInstanceTable::new();
        let probes = InstanceProbes::new();
        let unconfirmed = BTreeSet::new();
        let warns = std::sync::Arc::new(AtomicUsize::new(0));
        let dispatch = WarnCounter::dispatch(&warns);
        let run = |actor: &mut ReconcileActor<InMemoryDataplane>| {
            let mut snapshot = KernelSnapshot::new();
            snapshot.insert_fdb(vni, repaired(a));
            tracing::dispatcher::with_default(&dispatch, || {
                futures::executor::block_on(actor.reconcile_tracked_self_legs(
                    &desired,
                    &instances,
                    &mut snapshot,
                    &probes,
                    &unconfirmed,
                ));
            });
        };

        // A transient failure first schedules a retry but does not warn.
        handle.pre_load_fdb(vni, repaired(b));
        handle.inject_failure_other(None, "boom");
        run(&mut actor);
        assert!(actor.state.retry.next_due_for((vni, mac)).is_some());
        assert_eq!(warns.load(Ordering::Relaxed), 0, "transient failure");
        tokio::time::advance(Duration::from_secs(60)).await;

        for pass in 0..3 {
            handle.pre_load_fdb(vni, repaired(b));
            run(&mut actor);
            assert!(actor.state.repaired_self.contains(&key), "pass {pass}");
            assert!(actor.state.retry.next_due_for((vni, mac)).is_some());
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        assert_eq!(warns.load(Ordering::Relaxed), 1, "three due passes");

        // The conflict clears: the leg we track comes back and is withdrawn.
        handle.force_remove_fdb(vni, None, mac);
        handle.pre_load_fdb(vni, repaired(a));
        run(&mut actor);
        assert!(!actor.state.repaired_self.contains(&key));
        assert_eq!(actor.state.retry.next_due_for((vni, mac)), None);
        assert_eq!(warns.load(Ordering::Relaxed), 1);

        // A new conflict on a fresh receipt warns again.
        handle.force_remove_fdb(vni, None, mac);
        handle.pre_load_fdb(vni, repaired(b));
        track(&mut actor);
        run(&mut actor);
        assert_eq!(warns.load(Ordering::Relaxed), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn settled_self_write_clears_the_withdrawal_conflict_warning() {
        use crate::in_memory::InMemoryDataplane;
        use crate::snapshot::{KernelFdbEntry, KernelFdbFlags, KernelSnapshot};
        use rustbgpd_evpn::RemoteMacTable;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x32]);
        let a: IpAddr = "10.0.0.2".parse().unwrap();
        let b: IpAddr = "10.0.0.9".parse().unwrap();
        let key = (vni, None, mac);
        let repaired = |dst| KernelFdbEntry {
            mac,
            vlan: None,
            dst: Some(dst),
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                noarp: true,
                self_repair: true,
                self_flag: true,
                ..Default::default()
            },
        };
        let dp = InMemoryDataplane::new();
        let handle = dp.handle();
        let (_intent_tx, intent_rx) = tokio::sync::watch::channel(std::sync::Arc::new(
            rustbgpd_evpn::DataplaneIntent::empty(),
        ));
        let (report_tx, _report_rx) = tokio::sync::mpsc::channel(8);
        let mut actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            dp,
            intent_rx,
            report_tx,
            tokio_util::sync::CancellationToken::new(),
        );
        actor
            .state
            .owned
            .record_applied(vni, mac, OwnedEntry::single_dst_in_vlan(a, None, None));
        actor.state.repaired_self.insert(key);
        let desired = RemoteMacTable::builder().build();
        let warns = std::sync::Arc::new(AtomicUsize::new(0));
        let dispatch = WarnCounter::dispatch(&warns);
        let withdraw_with_conflict = |actor: &mut ReconcileActor<InMemoryDataplane>| {
            handle.pre_load_fdb(vni, repaired(b));
            let mut snapshot = KernelSnapshot::new();
            snapshot.insert_fdb(vni, repaired(a));
            tracing::dispatcher::with_default(&dispatch, || {
                futures::executor::block_on(actor.reconcile_tracked_self_legs(
                    &desired,
                    &EvpnInstanceTable::new(),
                    &mut snapshot,
                    &InstanceProbes::new(),
                    &BTreeSet::new(),
                ));
            });
        };
        withdraw_with_conflict(&mut actor);
        assert_eq!(warns.load(Ordering::Relaxed), 1, "first conflict");
        assert!(actor.state.warned_self_conflict.contains(&key));

        // A lost reply is settled from the next snapshot as applied.
        let mut snapshot = KernelSnapshot::new();
        snapshot.insert_fdb(vni, repaired(a));
        actor.settle_pending_self_attempt(
            &snapshot,
            &desired,
            vni,
            mac,
            None,
            Some(b),
            Some(a),
            SelfReceiptAction::Keep,
        );
        assert!(actor.state.warned_self_conflict.is_empty(), "settled write");
        tokio::time::advance(Duration::from_secs(60)).await;
        withdraw_with_conflict(&mut actor);
        assert_eq!(warns.load(Ordering::Relaxed), 2, "conflict after settle");
    }

    #[tokio::test]
    async fn reconcile_l3_fdb_drift_requires_both_ready_and_verified_scope() {
        let vrf_id = IpVrfId::new(101).unwrap();
        let ifindex = 42u32;
        let mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x21]);
        let dst: IpAddr = "10.0.0.2".parse().unwrap();

        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let (_intent_tx, intent_rx) =
            tokio::sync::watch::channel(std::sync::Arc::new(DataplaneIntent::empty()));
        let (report_tx, _report_rx) = tokio::sync::mpsc::channel(8);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let mut actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            dp,
            intent_rx,
            report_tx,
            shutdown,
        );
        actor.state.l3_owned.kernel_fdb.insert(
            (ifindex, mac),
            crate::l3_diff::L3ResolutionReceipt {
                vrf_id,
                value: dst.into(),
            },
        );

        let mut blocked = BTreeSet::new();
        let mut had_failures = false;

        // (a) Scope is verified, but VRF is NOT in `ready_l3vxlan_ifindex`:
        //     must skip without issuing any lookup or repair.
        let empty_ready = BTreeMap::new();
        let mut verified_live = crate::l3_adoption::L3AdoptionDump::default();
        verified_live.verified_scopes.insert(vrf_id, (101, ifindex));
        let mut lookup_cache = L3FdbLookupCache::default();
        actor
            .reconcile_l3_fdb_drift(
                &verified_live,
                &empty_ready,
                0,
                &mut lookup_cache,
                &mut blocked,
                &mut had_failures,
                &BTreeSet::new(),
            )
            .await;
        assert_eq!(
            handle.l3_fdb_lookup_calls(),
            0,
            "missing ready_l3vxlan_ifindex must skip before keyed lookup"
        );
        assert_eq!(actor.state.fdb_nhg_drift_since_report.l3_fdb_repaired, 0);

        // (b) VRF IS in `ready_l3vxlan_ifindex`, but scope is NOT verified:
        //     must skip without issuing any lookup or repair.
        let mut ready = BTreeMap::new();
        ready.insert(vrf_id, ifindex);
        let unverified_live = crate::l3_adoption::L3AdoptionDump::default();
        actor
            .reconcile_l3_fdb_drift(
                &unverified_live,
                &ready,
                1_000,
                &mut lookup_cache,
                &mut blocked,
                &mut had_failures,
                &BTreeSet::new(),
            )
            .await;
        assert_eq!(
            handle.l3_fdb_lookup_calls(),
            0,
            "missing verified_scopes entry must skip before keyed lookup"
        );
        assert_eq!(actor.state.fdb_nhg_drift_since_report.l3_fdb_repaired, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_drain_lookup_error_keeps_unconfirmed_owned_records() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let (_intent_tx, intent_rx) = tokio::sync::watch::channel(std::sync::Arc::new(
            rustbgpd_evpn::DataplaneIntent::empty(),
        ));
        let (report_tx, _report_rx) = tokio::sync::mpsc::channel(4);
        let mut actor = ReconcileActor::new(
            ReconcileActorConfig::for_tests(),
            dp,
            intent_rx,
            report_tx,
            tokio_util::sync::CancellationToken::new(),
        );
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac1 = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let mac2 = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let dst: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        actor.state.owned.record_applied(
            vni,
            mac1,
            OwnedEntry {
                vlan: None,
                kind: OwnedEntryKind::SingleDst {
                    dst,
                    mobility_seq: None,
                },
            },
        );
        actor.state.owned.record_applied(
            vni,
            mac2,
            OwnedEntry {
                vlan: None,
                kind: OwnedEntryKind::SingleDst {
                    dst,
                    mobility_seq: None,
                },
            },
        );
        // Both rows are missing from the shutdown dump, and lookup fails.
        handle.inject_remote_fdb_lookup_failure();

        actor.drain().await;

        assert!(
            actor.state.owned.get(vni, mac1).is_some()
                && actor.state.owned.get(vni, mac2).is_some(),
            "shutdown lookup error must NOT drop unconfirmed owned records"
        );
        assert_eq!(actor.state.foreign_since_report.deletes_skipped, 0);
    }

    fn port_test_bridge_links(
        bridge: &str,
        ce_ports: Vec<u32>,
    ) -> BTreeMap<String, KernelLinkInfo> {
        let mut links = BTreeMap::new();
        links.insert(
            bridge.to_string(),
            KernelLinkInfo {
                ifindex: 5,
                up: true,
                bridge_name: bridge.to_string(),
                vlan_filtering: false,
                altnames: Vec::new(),
                vxlan: Some(crate::snapshot::KernelVxlanInfo {
                    ifindex: 6,
                    up: true,
                    vni: 100,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    learning_disabled: Some(true),
                }),
                svd_vxlan_ports: Vec::new(),
                ce_port_ifindexes: ce_ports,
                vlans: Vec::new(),
                vlan_tunnels: Vec::new(),
                port_vlan_inventory: Vec::new(),
            },
        );
        links
    }

    fn port_test_actor(
        dp: crate::in_memory::InMemoryDataplane,
        intent: DataplaneIntent,
    ) -> (
        ReconcileActor<crate::in_memory::InMemoryDataplane>,
        tokio::sync::watch::Sender<Arc<DataplaneIntent>>,
    ) {
        let (intent_tx, intent_rx) = tokio::sync::watch::channel(Arc::new(intent));
        let (report_tx, _report_rx) = tokio::sync::mpsc::channel(16);
        let mut config = ReconcileActorConfig::for_tests();
        config.apply_bum_enforcement = true;
        let actor = ReconcileActor::new(
            config,
            dp,
            intent_rx,
            report_tx,
            tokio_util::sync::CancellationToken::new(),
        );
        (actor, intent_tx)
    }

    fn bum_intent_for_bridge(bridge: &str, role: rustbgpd_evpn::DfRole) -> DataplaneIntent {
        let mut bum = rustbgpd_evpn::BumEnforcementTable::new();
        bum.insert(
            rustbgpd_evpn::EthernetSegmentIdentifier::new([1; 10]),
            EvpnInstanceId::new(100).unwrap(),
            role,
            bridge.to_string(),
        );
        let mut intent = DataplaneIntent::empty();
        intent.bum_enforcement = Arc::new(bum);
        intent
    }

    fn ac_intent_for_port(interface: &str, state: rustbgpd_evpn::AcGateState) -> DataplaneIntent {
        let mut bum = rustbgpd_evpn::BumEnforcementTable::new();
        bum.set_ac_gate(
            rustbgpd_evpn::EthernetSegmentIdentifier::new([1; 10]),
            interface.to_string(),
            state,
        );
        let mut intent = DataplaneIntent::empty();
        intent.bum_enforcement = Arc::new(bum);
        intent
    }

    struct VlanBumFixture {
        actor: ReconcileActor<crate::in_memory::InMemoryDataplane>,
        handle: crate::in_memory::InMemoryHandle,
        intent: watch::Sender<Arc<DataplaneIntent>>,
        reports: mpsc::Receiver<DataplaneReport>,
    }

    impl VlanBumFixture {
        fn mac() -> MacAddress {
            MacAddress::new([2, 0, 0, 0, 0, 1])
        }

        fn new(trunk: bool) -> Self {
            use crate::snapshot::{BumVlans, KernelBridgePortVlanInfo, KernelBridgeVlanInfo};
            use rustbgpd_evpn::{DfRole, EthernetSegmentIdentifier};

            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            let mut links = port_test_bridge_links("br100", vec![]);
            let link = links.get_mut("br100").unwrap();
            link.vlan_filtering = true;
            link.vxlan = None;
            for (ifindex, name) in [(7, "ce"), (8, "host")] {
                let vids = if ifindex == 7 && trunk {
                    vec![1, 10, 20]
                } else {
                    vec![1, 10]
                };
                link.port_vlan_inventory.push(KernelBridgePortVlanInfo {
                    ifindex,
                    name: Some(name.into()),
                    is_vxlan: false,
                    vlans: vids
                        .into_iter()
                        .map(|vid| KernelBridgeVlanInfo {
                            vid,
                            flags: crate::snapshot::KernelBridgeVlanFlags::default(),
                        })
                        .collect(),
                    vlan_tunnels: vec![],
                });
                handle.set_bridge_port(name, ifindex, Some(crate::ac_gate::BR_STATE_FORWARDING));
            }
            handle.set_links(links);
            handle.set_vlan_bum_fixture(
                "br100",
                BumVlans {
                    ports: vec![7, 8],
                    targets: BTreeMap::from([(100, (10, 6)), (200, (20, 6))]),
                    configured: BTreeSet::from([10, 20]),
                    stale: false,
                },
                Self::mac(),
            );
            let mut intent = DataplaneIntent::empty();
            intent.instances = Arc::new(table([100, 200].map(|id| {
                handle.set_probe(vni(id), InstanceProbe::Ready);
                instance(id, "br100").with_bridge_vlan(Some(BridgeVlan::new(id / 10).unwrap()))
            })));
            Arc::make_mut(&mut intent.bum_enforcement)
                .insert(
                    EthernetSegmentIdentifier::new([1; 10]),
                    vni(100),
                    DfRole::NonDf,
                    "br100".into(),
                )
                .port = Some("ce".into());
            let (intent, rx) = watch::channel(Arc::new(intent));
            let (tx, reports) = mpsc::channel(16);
            let mut config = ReconcileActorConfig::for_tests();
            config.apply_bum_enforcement = true;
            let actor = ReconcileActor::new(config, dp, rx, tx, CancellationToken::new());
            Self {
                actor,
                handle,
                intent,
                reports,
            }
        }

        async fn pass(&mut self, ready: bool) -> DataplaneReport {
            self.actor.reconcile_once_for_test().await;
            let report = self.reports.recv().await.unwrap();
            let row = &report.instance_status[0];
            assert_eq!(row.vni, vni(100));
            assert_eq!(row.state == InstanceState::Ready, ready, "{row:?}");
            // Flooding against the role never withdraws the SVI MAC.
            assert_eq!(row.bridge_mac, Some(Self::mac()));
            report
        }

        fn stale(&self, stale: bool) {
            let mut vlans = self
                .handle
                .kernel_snapshot()
                .bum_vlans
                .remove("br100")
                .unwrap();
            vlans.stale = stale;
            self.handle
                .set_vlan_bum_fixture("br100", vlans, Self::mac());
        }
    }

    async fn fixed_and_shared_flood_rows() -> VlanBumFixture {
        let mut f = VlanBumFixture::new(false);
        let mut links = f.handle.kernel_snapshot().links;
        let ports = &mut links.get_mut("br100").unwrap().svd_vxlan_ports;
        ports.push(crate::snapshot::KernelSvdVxlanInfo {
            ifindex: 9,
            up: true,
            vnifilter: true,
            local_ip: None,
            learning_disabled: Some(true),
        });
        f.handle.set_links(links);
        let mut vlans = f.handle.kernel_snapshot().bum_vlans["br100"].clone();
        vlans.targets.insert(200, (20, 9));
        f.handle
            .set_vlan_bum_fixture("br100", vlans, VlanBumFixture::mac());
        let flood = [100, 200].map(|id| (vni(id), ["10.0.0.2".parse().unwrap()].into()));
        let macs = RemoteMacTable::new().with_flood_vteps(flood.into());
        f.intent
            .send_modify(|intent| Arc::make_mut(intent).remote_macs = Arc::new(macs));
        f.run().await;
        let rows =
            |f: &VlanBumFixture| [100, 200].map(|id| f.handle.kernel_flood_dsts(vni(id)).len());
        assert_eq!(rows(&f), [1, 1]);
        f
    }

    /// Neither a missing bridge nor a partial list proves the flood rows
    /// went away. Reusing the name with a new ifindex does not keep them.
    #[tokio::test(start_paused = true)]
    async fn only_device_deletion_settles_a_missing_flood_target() {
        let mut f = fixed_and_shared_flood_rows().await;
        let mut dump = KernelSnapshot::new();
        let empty = RemoteMacTable::new();
        for (incomplete, present) in [(true, false), (false, true), (false, false)] {
            dump.link_dump_incomplete = incomplete;
            for (id, port) in [(100, 6), (200, 9)] {
                let mut device =
                    super::managed_netdev_tests::vxlan_link(&format!("vx{id}"), port, vec![], id);
                device.bridge = None;
                device.master = None;
                if id == 200 {
                    device.collect_metadata = true;
                    device.vni = None;
                }
                if !present {
                    device.ifindex += 10;
                }
                dump.insert_vxlan(device);
                f.handle.set_remote_fdb_lookup_missing_vni(vni(id), true);
            }
            f.actor.state.observe_vxlan_ports(&dump);
            for id in [100, 200] {
                assert_eq!(
                    f.actor.withdraw_instance(vni(id), true, &empty).await,
                    !incomplete && !present,
                    "VNI {id}, incomplete {incomplete}, present {present}"
                );
            }
        }
    }

    /// When only the VLAN changes, a flood row on a VXLAN port of its own stays,
    /// also next to a shared port. The shared port's rows depend on the VLAN.
    #[tokio::test(start_paused = true)]
    async fn vlan_change_keeps_the_flood_row_of_a_fixed_vni_next_to_a_shared_port() {
        let mut f = fixed_and_shared_flood_rows().await;
        let rows =
            |f: &VlanBumFixture| [100, 200].map(|id| f.handle.kernel_flood_dsts(vni(id)).len());
        f.intent.send_modify(|intent| {
            Arc::make_mut(intent).instances = Arc::new(table([100, 200].map(|id| {
                instance(id, "br100").with_bridge_vlan(Some(BridgeVlan::new(id / 10 + 1).unwrap()))
            })));
        });
        let intent = f.intent.borrow().clone();
        assert!(f.actor.withdraw_rebound_fdb(&intent).await);
        assert_eq!(rows(&f), [1, 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn vlan_bum_incomplete_reads_preserve_ready_and_refused_instances() {
        for trunk in [false, true] {
            let mut f = VlanBumFixture::new(trunk);
            let ready = !trunk;
            f.pass(ready).await;
            let initial = f.handle.bum_port_flags();
            assert_eq!(initial[&7].broadcast_flood, trunk);
            assert_eq!(initial[&8], crate::BumPortFlags::allow_all());
            let writes = f.handle.apply_count();
            f.handle.inject_probe_dump_failure();
            f.pass(ready).await;
            f.handle.inject_snapshot_dump_failure();
            f.pass(ready).await;
            f.handle.set_link_dump_incomplete(true);
            f.pass(ready).await;
            f.handle.set_link_dump_incomplete(false);
            f.stale(true);
            f.pass(ready).await;
            assert_eq!(f.handle.apply_count(), writes);
            assert_eq!(f.handle.bum_port_flags(), initial);
            f.stale(false);
            f.pass(ready).await;
        }
    }

    /// An old VLAN row leaves a port without a plan, like an incomplete link
    /// list. That says nothing about the state the port must take, so a
    /// refusal, its report and its retry stay, and the retry does not spin.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_refusal_of_a_held_port_is_kept() {
        for refusals in 1..=3 {
            let mut f = VlanBumFixture::new(false);
            for _ in 0..refusals {
                f.handle
                    .inject_failure_kernel_too_old(Some(DataplaneOp::SetBumPortFlags {
                        ifindex: 7,
                        flags: crate::BumPortFlags::suppress_all(),
                    }));
                f.pass(false).await;
                tokio::time::advance(Duration::from_secs(10)).await;
            }
            let state = &f.actor.state;
            let kept = (
                state.bum_refusals.clone(),
                state.bum_permanent_failures.clone(),
                state
                    .current_apply_failures
                    .keys()
                    .copied()
                    .collect::<Vec<_>>(),
            );
            let writes = f.handle.apply_count();
            f.stale(true);
            f.pass(false).await;
            let state = &f.actor.state;
            assert_eq!(state.bum_refusals, kept.0, "{refusals}");
            assert_eq!(state.bum_permanent_failures, kept.1, "{refusals}");
            let failures: Vec<_> = state.current_apply_failures.keys().copied().collect();
            assert_eq!(failures, kept.2, "{refusals}");
            assert_eq!(state.bum_retry.earliest_due().is_some(), refusals < 3);
            assert!(
                state
                    .bum_retry
                    .earliest_due()
                    .is_none_or(|due| due > state.now_ms())
            );
            f.stale(false);
            tokio::time::advance(Duration::from_secs(10)).await;
            f.pass(refusals < 3).await;
            assert_eq!(f.handle.apply_count(), writes + usize::from(refusals < 3));
        }
    }

    /// A port that floods again keeps its rewrite pace while it is held.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_rewrite_of_a_held_port_keeps_its_pace() {
        let mut f = VlanBumFixture::new(false);
        let flood = |f: &VlanBumFixture| {
            let flags = crate::BumPortFlags::allow_all();
            let flags = crate::bum_filter::ObservedBumPortFlags::from_flags(flags);
            f.handle.set_bridge_port_with_flags("ce", 7, Some(3), flags);
        };
        f.pass(true).await;
        flood(&f);
        f.pass(false).await;
        let due = f.actor.state.bum_rewrite.next_due_for(7).unwrap();
        flood(&f);
        f.stale(true);
        f.pass(false).await;
        assert_eq!(f.actor.state.bum_rewrite.next_due_for(7), Some(due));
        tokio::time::advance(Duration::from_secs(10)).await;
        f.pass(false).await;
        let state = &f.actor.state;
        assert!(state.bum_rewrite.next_due_for(7).unwrap() > state.now_ms());
        f.stale(false);
        tokio::time::advance(Duration::from_secs(10)).await;
        f.pass(false).await;
        let port = &f.handle.kernel_snapshot().bridge_ports["ce"];
        assert!(
            port.flood_flags
                .matches(crate::BumPortFlags::suppress_all())
        );
    }

    impl VlanBumFixture {
        fn segment(&self, seed: u8, id: u32, role: rustbgpd_evpn::DfRole, port: &str) {
            self.intent.send_modify(|intent| {
                Arc::make_mut(&mut Arc::make_mut(intent).bum_enforcement)
                    .insert(
                        rustbgpd_evpn::EthernetSegmentIdentifier::new([seed; 10]),
                        vni(id),
                        role,
                        "br100".into(),
                    )
                    .port = Some(port.into());
            });
        }

        async fn run(&mut self) -> DataplaneReport {
            self.actor.reconcile_once_for_test().await;
            self.reports.recv().await.unwrap()
        }

        fn floods(&self, port: &str) -> bool {
            self.handle.kernel_snapshot().bridge_ports[port]
                .flood_flags
                .matches(crate::BumPortFlags::allow_all())
        }

        /// Take a port out of the lists.
        fn hide(&self, name: &str, ifindex: u32) {
            let shown = self.handle.kernel_snapshot();
            self.handle.remove_bridge_port(name);
            let mut links = shown.links;
            let rows = &mut links.get_mut("br100").unwrap().port_vlan_inventory;
            rows.retain(|row| row.ifindex != ifindex);
            self.handle.set_links(links);
            let mut vlans = shown.bum_vlans["br100"].clone();
            vlans.ports.retain(|&port| port != ifindex);
            self.handle
                .set_vlan_bum_fixture("br100", vlans, Self::mac());
        }

        /// The segment of VLAN 10 names no interface: it covers both ports.
        fn unbind(&self) {
            self.intent.send_modify(|intent| {
                Arc::make_mut(&mut Arc::make_mut(intent).bum_enforcement).insert(
                    rustbgpd_evpn::EthernetSegmentIdentifier::new([1; 10]),
                    vni(100),
                    rustbgpd_evpn::DfRole::NonDf,
                    "br100".into(),
                );
            });
        }

        fn vlans(&self, port: u32, vids: &[u16]) {
            let mut links = self.handle.kernel_snapshot().links;
            let link = links.get_mut("br100").unwrap();
            for row in &mut link.port_vlan_inventory {
                if row.ifindex == port {
                    row.vlans = vids
                        .iter()
                        .map(|&vid| crate::snapshot::KernelBridgeVlanInfo {
                            vid,
                            flags: crate::snapshot::KernelBridgeVlanFlags::default(),
                        })
                        .collect();
                }
            }
            self.handle.set_links(links);
        }
    }

    /// The state of one instance. Its SVI MAC stays in any case.
    fn state_of(report: &DataplaneReport, id: u32) -> InstanceState {
        let mut rows = report.instance_status.iter();
        let row = rows.find(|row| row.vni == vni(id)).unwrap();
        assert!(row.bridge_mac.is_some(), "{row:?}");
        row.state
    }

    /// Only the service that floods against its role is at fault. The forwarder
    /// on the same trunk gets what it wants and keeps its SVI MAC.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_forwarder_on_a_split_trunk_stays_ready() {
        let mut f = VlanBumFixture::new(true);
        for incomplete in [false, true, false] {
            f.handle.set_link_dump_incomplete(incomplete);
            f.segment(1, 200, rustbgpd_evpn::DfRole::Df, "ce");
            let report = f.run().await;
            assert_eq!(state_of(&report, 100), InstanceState::NotReady);
            assert_eq!(state_of(&report, 200), InstanceState::Ready);
            assert!(f.floods("ce"));
        }
        // The vote changes, also while links keep changing. The port follows at
        // once, but only a complete list ends the failure.
        for incomplete in [false, true] {
            f.handle.set_link_dump_incomplete(incomplete);
            for (role, ready) in [
                (rustbgpd_evpn::DfRole::NonDf, true),
                (rustbgpd_evpn::DfRole::Df, false),
            ] {
                f.segment(1, 200, role, "ce");
                f.pass(ready && !incomplete).await;
                assert_eq!(f.floods("ce"), !ready);
                let state = &f.actor.state;
                assert_eq!(
                    state.inventory_retry.earliest_due().is_some(),
                    incomplete,
                    "the next read must come soon"
                );
            }
        }
    }

    /// Someone suppresses a trunk that must flood, and the repair fails. The
    /// forwarder loses frames, so it is not ready until a write succeeds.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_failed_trunk_repair_marks_the_forwarder() {
        let mut f = VlanBumFixture::new(true);
        f.segment(1, 200, rustbgpd_evpn::DfRole::Df, "ce");
        let suppress = |f: &VlanBumFixture| {
            let flags = crate::BumPortFlags::suppress_all();
            let flags = crate::bum_filter::ObservedBumPortFlags::from_flags(flags);
            f.handle.set_bridge_port_with_flags("ce", 7, Some(3), flags);
        };
        assert_eq!(state_of(&f.run().await, 200), InstanceState::Ready);
        suppress(&f);
        f.handle.inject_failure_other(
            Some(DataplaneOp::SetBumPortFlags {
                ifindex: 7,
                flags: crate::BumPortFlags::allow_all(),
            }),
            "write failed",
        );
        // The second pass waits for the retry.
        for _ in 0..2 {
            assert_eq!(state_of(&f.run().await, 200), InstanceState::NotReady);
            assert!(!f.floods("ce"));
        }
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(state_of(&f.run().await, 200), InstanceState::Ready);
        assert!(f.floods("ce"));

        // Without a conflict, the operator's flags on an allowed port stay.
        f.segment(1, 100, rustbgpd_evpn::DfRole::Df, "ce");
        assert_eq!(state_of(&f.run().await, 200), InstanceState::Ready);
        suppress(&f);
        assert_eq!(state_of(&f.run().await, 200), InstanceState::Ready);
        assert!(!f.floods("ce"));
    }

    /// A list without the bridge itself is no verdict on its services.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_hidden_bridge_keeps_the_verdict() {
        for trunk in [true, false] {
            let mut f = VlanBumFixture::new(trunk);
            f.pass(!trunk).await;
            let shown = f.handle.kernel_snapshot();
            f.handle.set_links(BTreeMap::new());
            f.handle.set_link_dump_incomplete(true);
            f.pass(!trunk).await;
            let state = &f.actor.state;
            assert!(state.inventory_retry.earliest_due().unwrap() > state.now_ms());
            f.handle.set_links(shown.links);
            f.handle.set_vlan_bum_fixture(
                "br100",
                shown.bum_vlans["br100"].clone(),
                VlanBumFixture::mac(),
            );
            f.handle.set_link_dump_incomplete(false);
            f.pass(!trunk).await;
            assert_eq!(f.actor.state.inventory_retry.earliest_due(), None);
        }
    }

    /// The list lacks the port of one segment. That keeps an earlier failure
    /// of the service, but does not hide a new one on another segment.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_hidden_segment_does_not_mask_a_known_conflict() {
        use rustbgpd_evpn::DfRole::{Df, NonDf};
        let mut f = VlanBumFixture::new(true);
        f.vlans(8, &[10]);
        f.segment(1, 200, NonDf, "ce");
        f.segment(3, 100, NonDf, "host");
        f.pass(true).await;
        let shown = f.handle.kernel_snapshot();
        f.hide("host", 8);
        f.handle.set_link_dump_incomplete(true);
        for (role, ready) in [(NonDf, true), (Df, false), (NonDf, false)] {
            f.segment(1, 200, role, "ce");
            let report = f.pass(ready).await;
            if role == Df {
                let message = report.instance_status[0].message.as_ref().unwrap();
                assert!(message.contains("VLAN 20"), "{message}");
            }
            let state = &f.actor.state;
            assert!(state.inventory_retry.earliest_due().unwrap() > state.now_ms());
            // Only the hidden port could not be blocked or checked.
            assert!(state.hidden_ports.passes.keys().eq(["host"]));
        }

        f.handle.set_links(shown.links);
        f.handle
            .set_bridge_port("host", 8, Some(crate::ac_gate::BR_STATE_FORWARDING));
        f.handle.set_vlan_bum_fixture(
            "br100",
            shown.bum_vlans["br100"].clone(),
            VlanBumFixture::mac(),
        );
        f.handle.set_link_dump_incomplete(false);
        f.pass(true).await;
        assert_eq!(f.actor.state.inventory_retry.earliest_due(), None);
    }

    /// A segment without an interface covers two ports. The list lacks the one
    /// with a conflict, and nothing in it says so.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_unbound_segment_keeps_a_failure_on_an_unseen_port() {
        let mut f = VlanBumFixture::new(true);
        f.vlans(7, &[10, 20]);
        f.vlans(8, &[10]);
        f.unbind();
        f.pass(false).await;
        f.hide("ce", 7);
        f.handle.set_link_dump_incomplete(true);
        f.pass(false).await;
        // A complete list proves that the port is gone.
        f.handle.set_link_dump_incomplete(false);
        f.pass(true).await;
        f.handle.set_link_dump_incomplete(true);
        f.pass(true).await;
    }

    /// The kernel refuses suppression for good, and then an operator turns
    /// flooding off. The instance follows the flags that the kernel shows.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_refused_port_is_ready_while_its_flags_are_right() {
        use crate::bum_filter::ObservedBumPortFlags;
        let mut f = VlanBumFixture::new(false);
        let show = |f: &VlanBumFixture, flags: ObservedBumPortFlags| {
            let forwarding = Some(crate::ac_gate::BR_STATE_FORWARDING);
            f.handle
                .set_bridge_port_with_flags("ce", 7, forwarding, flags);
        };
        let [off, on] = [
            crate::BumPortFlags::suppress_all(),
            crate::BumPortFlags::allow_all(),
        ]
        .map(ObservedBumPortFlags::from_flags);
        show(&f, on);
        f.handle
            .inject_failure_permission_denied(Some(DataplaneOp::SetBumPortFlags {
                ifindex: 7,
                flags: crate::BumPortFlags::suppress_all(),
            }));
        f.pass(false).await;
        let writes = f.handle.apply_count();
        let partly = ObservedBumPortFlags {
            broadcast_flood: None,
            ..off
        };
        // An incomplete list neither ends nor starts a failure, unless it
        // shows a wrong flag.
        let missing = ObservedBumPortFlags::default();
        for (flags, incomplete, ready) in [
            (on, false, false),
            (partly, false, false),
            (off, true, false),
            (off, false, true),
            (off, true, true),
            (missing, true, true),
            (off, false, true),
            (on, true, false),
            (off, true, false),
            (off, false, true),
            (on, false, false),
        ] {
            show(&f, flags);
            f.handle.set_link_dump_incomplete(incomplete);
            f.pass(ready).await;
        }
        assert_eq!(f.handle.apply_count(), writes, "given up");
    }

    /// Another program stops the floods of VLAN 20, which must forward, and the
    /// kernel refuses the repair. A list without VLAN 10, which must not, does
    /// not hide that the trunk is still blocked.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_blocked_trunk_stays_not_ready_without_its_other_vlan() {
        use crate::bum_filter::ObservedBumPortFlags;
        let mut f = VlanBumFixture::new(true);
        f.vlans(7, &[10, 20]);
        f.segment(2, 200, rustbgpd_evpn::DfRole::Df, "ce");
        let state = |report: DataplaneReport| {
            let row = &report.instance_status[1];
            assert_eq!(row.vni, vni(200));
            row.state
        };
        assert_eq!(state(f.run().await), InstanceState::Ready);
        f.handle.set_bridge_port_with_flags(
            "ce",
            7,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            ObservedBumPortFlags::from_flags(crate::BumPortFlags::suppress_all()),
        );
        f.handle
            .inject_failure_permission_denied(Some(DataplaneOp::SetBumPortFlags {
                ifindex: 7,
                flags: crate::BumPortFlags::allow_all(),
            }));
        assert_eq!(state(f.run().await), InstanceState::NotReady);
        let mut vlans = f.handle.kernel_snapshot().bum_vlans["br100"].clone();
        vlans.targets.remove(&100);
        f.handle
            .set_vlan_bum_fixture("br100", vlans, VlanBumFixture::mac());
        f.handle.set_link_dump_incomplete(true);
        for _ in 0..2 {
            assert_eq!(state(f.run().await), InstanceState::NotReady);
        }
        // Nor does one that lacks the flags as well.
        let missing = ObservedBumPortFlags::default();
        f.handle
            .set_bridge_port_with_flags("ce", 7, Some(3), missing);
        assert_eq!(state(f.run().await), InstanceState::NotReady);
    }

    /// The vote of VLAN 20 on one port of a segment may be hidden. A failed
    /// write on its other port is known, and so is a conflict with a VLAN that
    /// has no instance and thus no vote.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_undecided_port_does_not_mask_a_known_failure() {
        // The list may lack the flood flags of the other port.
        for (vids, flags_shown, reason) in [
            (&[10, 20][..], true, None),
            (&[10, 20], false, Some("not confirmed")),
            (&[10, 20], true, Some("not confirmed")),
            (&[1, 10], true, Some("VLAN 1 ")),
            (&[10, 20, 30], true, Some("VLAN 30 ")),
        ] {
            let mut f = VlanBumFixture::new(true);
            f.vlans(7, vids);
            f.vlans(8, &[10]);
            f.unbind();
            f.handle.set_link_dump_incomplete(true);
            let flags = crate::BumPortFlags::allow_all();
            let flags = crate::bum_filter::ObservedBumPortFlags::from_flags(flags);
            if flags_shown {
                f.handle
                    .set_bridge_port_with_flags("host", 8, Some(3), flags);
            }
            if reason == Some("not confirmed") {
                f.handle.inject_failure_other(
                    Some(DataplaneOp::SetBumPortFlags {
                        ifindex: 8,
                        flags: crate::BumPortFlags::suppress_all(),
                    }),
                    "write failed",
                );
            }
            let report = f.pass(reason.is_none()).await;
            if let Some(reason) = reason {
                let message = report.instance_status[0].message.as_ref().unwrap();
                assert!(message.contains(reason), "{message}");
            }
            let state = &f.actor.state;
            assert!(state.inventory_retry.earliest_due().unwrap() > state.now_ms());
        }
    }

    /// A port that leaves the VLAN, or a VLAN without any CE port, has nothing
    /// to suppress. The port goes back to flooding for its other VLANs.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_service_without_a_port_stays_ready() {
        for role in [rustbgpd_evpn::DfRole::Df, rustbgpd_evpn::DfRole::NonDf] {
            let mut f = VlanBumFixture::new(false);
            f.segment(1, 100, role, "ce");
            f.pass(true).await;
            f.vlans(7, &[1]);
            f.pass(true).await;
            assert!(f.floods("ce"));
            f.vlans(8, &[]);
            f.pass(true).await;
        }
    }

    /// Links that keep changing must not delay an election: a new forwarder
    /// that stays suppressed loses frames.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_role_change_applies_on_an_incomplete_link_list() {
        use rustbgpd_evpn::DfRole::{Df, NonDf};
        let mut f = VlanBumFixture::new(false);
        f.pass(true).await;
        f.handle.set_link_dump_incomplete(true);
        for (role, floods) in [(Df, true), (NonDf, false), (Df, true)] {
            f.segment(1, 100, role, "ce");
            f.pass(true).await;
            assert_eq!(f.floods("ce"), floods);
        }
        assert_eq!(f.actor.state.inventory_retry.earliest_due(), None);
    }

    /// The list lacks the VXLAN port of VLAN 20, so its vote is unknown. The
    /// trunk stays as it is, the warning names it, and another pass follows.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_hidden_vote_leaves_the_trunk_alone() {
        use rustbgpd_evpn::DfRole::{Df, NonDf};
        let mut f = VlanBumFixture::new(true);
        f.segment(1, 200, NonDf, "ce");
        f.pass(true).await;
        let shown = f.handle.kernel_snapshot().bum_vlans["br100"].clone();
        let mut hidden = shown.clone();
        hidden.targets.remove(&200);
        f.handle
            .set_vlan_bum_fixture("br100", hidden, VlanBumFixture::mac());
        f.handle.set_link_dump_incomplete(true);
        f.segment(1, 200, Df, "ce");
        f.pass(true).await;
        assert!(!f.floods("ce"));
        assert!(f.actor.state.hidden_ports.passes.contains_key("ce"));
        let state = &f.actor.state;
        assert!(state.inventory_retry.earliest_due().unwrap() > state.now_ms());
        // The vote of VLAN 10 settles it, whatever VLAN 20 wants.
        f.segment(1, 100, Df, "ce");
        f.pass(true).await;
        assert!(f.floods("ce"));
        f.handle
            .set_vlan_bum_fixture("br100", shown, VlanBumFixture::mac());
        f.handle.set_link_dump_incomplete(false);
        f.pass(true).await;
        assert_eq!(f.actor.state.inventory_retry.earliest_due(), None);
    }

    /// An old VLAN row holds the ports of its bridge for one pass, not until
    /// the periodic one.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_held_role_change_follows_soon() {
        let mut f = VlanBumFixture::new(false);
        f.pass(true).await;
        f.stale(true);
        f.segment(1, 100, rustbgpd_evpn::DfRole::Df, "ce");
        f.pass(true).await;
        assert!(!f.floods("ce"));
        f.stale(false);
        f.actor.config.skip_initial_dump = true;
        let _ = f.actor.intent_rx.borrow_and_update();
        let handle = f.handle.clone();
        let task = tokio::spawn(f.actor.run());
        tokio::time::timeout(Duration::from_secs(1), f.reports.recv())
            .await
            .expect("a pass soon after the held one")
            .unwrap();
        assert!(
            handle.kernel_snapshot().bridge_ports["ce"]
                .flood_flags
                .matches(crate::BumPortFlags::allow_all())
        );
        task.abort();
    }

    /// An incomplete list is the first to show that a suppressed port floods
    /// again, and allows no write. The daemon reads again soon, not only with
    /// the next periodic pass.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_first_failure_on_an_incomplete_list_is_read_again_soon() {
        let mut f = VlanBumFixture::new(false);
        f.pass(true).await;
        let flags = crate::BumPortFlags::allow_all();
        let flags = crate::bum_filter::ObservedBumPortFlags::from_flags(flags);
        f.handle.set_bridge_port_with_flags("ce", 7, Some(3), flags);
        f.handle.set_link_dump_incomplete(true);
        f.pass(false).await;
        let state = &f.actor.state;
        let due = state.inventory_retry.earliest_due().expect("no new read");
        assert!(due > state.now_ms());
        tokio::time::advance(Duration::from_secs(1)).await;
        f.handle.set_link_dump_incomplete(false);
        f.pass(false).await;
        assert!(!f.floods("ce"));
        assert_eq!(f.actor.state.inventory_retry.earliest_due(), None);
    }

    /// A port could not be blocked. Its segment goes and returns before the
    /// next try is due, and an incomplete list lacks the port's flags. The
    /// failure is still known, whether or not a list ever showed the flags.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_failed_block_is_still_known_to_a_returning_segment() {
        for flags_shown in [false, true] {
            let mut f = VlanBumFixture::new(false);
            if flags_shown {
                let flags = crate::BumPortFlags::allow_all();
                let flags = crate::bum_filter::ObservedBumPortFlags::from_flags(flags);
                f.handle.set_bridge_port_with_flags("ce", 7, Some(3), flags);
            }
            f.handle.inject_failure_other(
                Some(DataplaneOp::SetBumPortFlags {
                    ifindex: 7,
                    flags: crate::BumPortFlags::suppress_all(),
                }),
                "write failed",
            );
            f.pass(false).await;
            f.handle.set_bridge_port("ce", 7, Some(3));
            f.handle.set_link_dump_incomplete(true);
            let segments = f.intent.borrow().bum_enforcement.clone();
            f.intent
                .send_modify(|intent| Arc::make_mut(intent).bum_enforcement = Arc::default());
            f.pass(true).await;
            f.intent
                .send_modify(|intent| Arc::make_mut(intent).bum_enforcement = segments);
            f.pass(false).await;
        }
    }

    /// Another program keeps turning flooding on. The instance stays down
    /// instead of coming back with every rewrite or incomplete list.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_flags_that_do_not_hold_do_not_flap_the_instance() {
        let mut f = VlanBumFixture::new(false);
        f.pass(true).await;
        for i in 0..100 {
            f.handle.set_link_dump_incomplete(i % 3 == 0);
            f.handle.set_bridge_port_with_flags(
                "ce",
                7,
                Some(3),
                crate::bum_filter::ObservedBumPortFlags::from_flags(
                    crate::BumPortFlags::allow_all(),
                ),
            );
            f.pass(false).await;
            tokio::time::advance(Duration::from_millis(200)).await;
        }
        f.handle.set_link_dump_incomplete(false);
        tokio::time::advance(Duration::from_secs(10)).await;
        f.run().await;
        f.pass(true).await;
    }

    /// A port that can't suppress keeps its instance down until the role or
    /// the instance goes. No verdict outlives them.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_refused_port_recovers_with_its_role() {
        let mut f = VlanBumFixture::new(false);
        for _ in 0..3 {
            f.handle
                .inject_failure_kernel_too_old(Some(DataplaneOp::SetBumPortFlags {
                    ifindex: 7,
                    flags: crate::BumPortFlags::suppress_all(),
                }));
            f.pass(false).await;
            tokio::time::advance(Duration::from_secs(10)).await;
        }
        f.pass(false).await;
        f.intent.send_modify(|intent| {
            Arc::make_mut(intent).instances = Arc::new(table([
                instance(200, "br100").with_bridge_vlan(Some(BridgeVlan::new(20).unwrap()))
            ]));
        });
        f.run().await;
        assert!(f.actor.state.vlan_bum_failures.is_empty());
        f.intent.send_modify(|intent| {
            Arc::make_mut(intent).instances = Arc::new(table([100, 200].map(|id| {
                instance(id, "br100").with_bridge_vlan(Some(BridgeVlan::new(id / 10).unwrap()))
            })));
        });
        f.pass(false).await;
        f.segment(1, 100, rustbgpd_evpn::DfRole::Df, "ce");
        f.pass(true).await;
        f.segment(1, 100, rustbgpd_evpn::DfRole::NonDf, "ce");
        f.pass(true).await;
        assert!(!f.floods("ce"));
    }

    /// Refusing an explicit allow follows the same rule: once the VLANs agree
    /// and later disagree again, the allow is written again.
    #[tokio::test(start_paused = true)]
    async fn vlan_bum_refused_allow_starts_over_after_the_vlans_agree() {
        use rustbgpd_evpn::{DfRole, EthernetSegmentIdentifier};
        let mut f = VlanBumFixture::new(true);
        f.handle.set_bridge_port_with_flags(
            "ce",
            7,
            Some(3),
            crate::bum_filter::ObservedBumPortFlags::from_flags(crate::BumPortFlags::suppress_all()),
        );
        let allow = DataplaneOp::SetBumPortFlags {
            ifindex: 7,
            flags: crate::BumPortFlags::allow_all(),
        };
        f.handle
            .inject_failure_permission_denied(Some(allow.clone()));
        f.pass(false).await;
        assert_eq!(f.actor.state.bum_permanent_failures.get(&7), Some(&allow));
        let second = |f: &VlanBumFixture, role| {
            f.intent.send_modify(|intent| {
                Arc::make_mut(&mut Arc::make_mut(intent).bum_enforcement)
                    .insert(
                        EthernetSegmentIdentifier::new([2; 10]),
                        vni(200),
                        role,
                        "br100".into(),
                    )
                    .port = Some("ce".into());
            });
        };
        second(&f, DfRole::NonDf);
        f.pass(true).await;
        assert!(f.actor.state.bum_permanent_failures.is_empty());
        second(&f, DfRole::Df);
        f.pass(false).await;
        assert_eq!(
            f.handle.bum_port_flags()[&7],
            crate::BumPortFlags::allow_all()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn vlan_bum_bound_default_vlan_warns_once_and_failed_suppression_is_not_ready() {
        use tracing::instrument::WithSubscriber as _;
        let mut f = VlanBumFixture::new(false);
        let (sub, warnings) = WarnMessages::new();
        f.handle.inject_failure_other(
            Some(DataplaneOp::SetBumPortFlags {
                ifindex: 7,
                flags: crate::BumPortFlags::suppress_all(),
            }),
            "write failed",
        );
        async {
            let report = f.pass(false).await;
            assert!(
                report.instance_status[0]
                    .message
                    .as_ref()
                    .unwrap()
                    .contains("not confirmed")
            );
            tokio::time::advance(Duration::from_secs(1)).await;
            f.pass(true).await;
            f.pass(true).await;
        }
        .with_subscriber(sub)
        .await;
        assert_eq!(
            f.handle.bum_port_flags()[&7],
            crate::BumPortFlags::suppress_all()
        );
        assert_eq!(
            warnings
                .lock()
                .unwrap()
                .iter()
                .filter(|m| m.contains("port-wide BUM suppression"))
                .count(),
            1
        );
    }

    #[tokio::test(start_paused = true)]
    async fn vlan_bum_refused_trunk_repairs_leftover_flags_and_drift() {
        let mut f = VlanBumFixture::new(true);
        for _ in 0..2 {
            f.handle.set_bridge_port_with_flags(
                "ce",
                7,
                Some(3),
                crate::bum_filter::ObservedBumPortFlags::from_flags(
                    crate::BumPortFlags::suppress_all(),
                ),
            );
            let report = f.pass(false).await;
            assert!(
                report.instance_status[0]
                    .message
                    .as_ref()
                    .unwrap()
                    .contains("VLAN 20")
            );
            assert!(
                f.handle.kernel_snapshot().bridge_ports["ce"]
                    .flood_flags
                    .matches(crate::BumPortFlags::allow_all())
            );
        }
        // A resolved port with no instance on VLAN 1 still suppresses;
        // a configured VLAN 20 without a segment had to keep forwarding.
        f.intent.send_modify(|intent| {
            Arc::make_mut(&mut Arc::make_mut(intent).bum_enforcement)
                .insert(
                    rustbgpd_evpn::EthernetSegmentIdentifier::new([2; 10]),
                    vni(200),
                    rustbgpd_evpn::DfRole::NonDf,
                    "br100".into(),
                )
                .port = Some("ce".into());
        });
        f.pass(true).await;
        assert_eq!(
            f.handle.bum_port_flags()[&7],
            crate::BumPortFlags::suppress_all()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn vlan_bum_observe_only_and_confirmed_ac_block_keep_the_svi() {
        let mut f = VlanBumFixture::new(true);
        f.actor.config.apply_bum_enforcement = false;
        f.pass(true).await;
        assert!(f.handle.bum_port_flags().is_empty());

        for failed in [false, true] {
            let mut f = VlanBumFixture::new(true);
            f.intent.send_modify(|intent| {
                Arc::make_mut(&mut Arc::make_mut(intent).bum_enforcement).set_ac_gate(
                    rustbgpd_evpn::EthernetSegmentIdentifier::new([1; 10]),
                    "ce".into(),
                    rustbgpd_evpn::AcGateState::Blocked,
                );
            });
            if failed {
                f.handle.inject_failure_other(
                    Some(DataplaneOp::SetAcPortState {
                        ifindex: 7,
                        blocked: true,
                    }),
                    "block failed",
                );
            }
            f.pass(!failed).await;
            tokio::time::advance(Duration::from_secs(1)).await;
            f.pass(true).await;
            f.pass(true).await;
            assert_eq!(
                f.handle.kernel_snapshot().bridge_ports["ce"].state,
                Some(crate::ac_gate::BR_STATE_DISABLED)
            );
        }
    }

    /// An earlier daemon suppressed every CE-facing port of the bridge and was
    /// killed. The first pass suppresses the segment's own port alone and
    /// restores the other one. It leaves bridges without a ready row alone.
    #[tokio::test(start_paused = true)]
    async fn first_pass_restores_ports_that_an_earlier_daemon_suppressed() {
        let suppress = crate::bum_filter::BumPortFlags::suppress_all();
        let allow = crate::bum_filter::BumPortFlags::allow_all();
        for (role, bound) in [
            (rustbgpd_evpn::DfRole::NonDf, suppress),
            (rustbgpd_evpn::DfRole::Df, allow),
        ] {
            for ready in [true, false] {
                let dp = crate::in_memory::InMemoryDataplane::new();
                let handle = dp.handle();
                let mut links = port_test_bridge_links("br100", vec![10, 11]);
                if !ready {
                    // As for a bridge with several VXLAN ports.
                    links.get_mut("br100").unwrap().vxlan = None;
                }
                links.extend(port_test_bridge_links("br200", vec![12]));
                handle.set_links(links);
                for (name, ifindex) in [("eth2", 10), ("eth3", 11), ("eth4", 12)] {
                    handle.set_bridge_port_with_flags(
                        name,
                        ifindex,
                        Some(crate::ac_gate::BR_STATE_FORWARDING),
                        crate::bum_filter::ObservedBumPortFlags::from_flags(suppress),
                    );
                }
                let mut bum = rustbgpd_evpn::BumEnforcementTable::new();
                bum.insert(
                    rustbgpd_evpn::EthernetSegmentIdentifier::new([1; 10]),
                    EvpnInstanceId::new(100).unwrap(),
                    role,
                    "br100".to_string(),
                )
                .port = Some("eth2".to_string());
                let mut intent = DataplaneIntent::empty();
                intent.bum_enforcement = Arc::new(bum);
                let (mut actor, _intent_tx) = port_test_actor(dp, intent);
                actor.reconcile_once_for_test().await;
                let written: Vec<_> = handle.bum_port_flags().into_iter().collect();
                if ready {
                    assert_eq!(written, [(10, bound), (11, allow)]);
                } else {
                    assert_eq!(written, []);
                }
            }
        }
    }

    /// An interrupted link dump leaves out the port of one segment and shows
    /// the other ports of its bridge. The missing port may still be there, so
    /// no flags change until a complete dump.
    #[tokio::test(start_paused = true)]
    async fn partial_link_dump_does_not_move_suppression_to_another_port() {
        use crate::bum_filter::{BumPortFlags, ObservedBumPortFlags};
        use rustbgpd_evpn::DfRole;

        let suppress = BumPortFlags::suppress_all();
        let allow = BumPortFlags::allow_all();
        let show_ports = |handle: &crate::in_memory::InMemoryHandle, ports: &[(&str, u32)]| {
            let ifindexes = ports.iter().map(|&(_, ifindex)| ifindex).collect();
            handle.set_links(port_test_bridge_links("br100", ifindexes));
            for name in ["eth2", "eth3", "eth4"] {
                handle.remove_bridge_port(name);
            }
            let written = handle.bum_port_flags();
            for &(name, ifindex) in ports {
                handle.set_bridge_port_with_flags(
                    name,
                    ifindex,
                    Some(crate::ac_gate::BR_STATE_FORWARDING),
                    ObservedBumPortFlags::from_flags(*written.get(&ifindex).unwrap_or(&allow)),
                );
            }
        };
        let (eth2, eth3, eth4) = (("eth2", 10), ("eth3", 11), ("eth4", 12));
        // Segments by port, role and drain, the ports that the partial dump
        // shows, and the ports that every pass must suppress.
        let cases = [
            (
                vec![("eth2", DfRole::NonDf, false)],
                vec![eth3, eth4],
                vec![10],
            ),
            (
                vec![("eth2", DfRole::NonDf, true)],
                vec![eth3, eth4],
                vec![10],
            ),
            (
                vec![("eth2", DfRole::NonDf, false), ("eth3", DfRole::Df, false)],
                vec![eth3, eth4],
                vec![10],
            ),
            // The missing port belongs to a forwarder. The drained segment
            // must not give way on its own port.
            (
                vec![
                    ("eth2", DfRole::NonDf, true),
                    ("eth3", DfRole::Df, false),
                    ("eth4", DfRole::Df, false),
                ],
                vec![eth2, eth4],
                vec![10],
            ),
        ];
        for (segments, partial, suppressed) in cases {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            show_ports(&handle, &[eth2, eth3, eth4]);
            let mut bum = rustbgpd_evpn::BumEnforcementTable::new();
            for (seed, &(port, role, drained)) in (1..).zip(&segments) {
                let row = bum.insert(
                    rustbgpd_evpn::EthernetSegmentIdentifier::new([seed; 10]),
                    EvpnInstanceId::new(100).unwrap(),
                    role,
                    "br100".to_string(),
                );
                row.port = Some(port.to_string());
                row.drained = drained;
            }
            let mut intent = DataplaneIntent::empty();
            intent.bum_enforcement = Arc::new(bum);
            let (mut actor, _intent_tx) = port_test_actor(dp, intent);
            actor.reconcile_once_for_test().await;
            let expected: BTreeMap<_, _> = [10, 11, 12]
                .map(|port| {
                    let flags = if suppressed.contains(&port) {
                        suppress
                    } else {
                        allow
                    };
                    (port, flags)
                })
                .into();
            assert_eq!(handle.bum_port_flags(), expected, "{segments:?}");
            assert_eq!(actor.state.last_bum_plan, expected, "{segments:?}");
            let writes = handle.apply_count();

            show_ports(&handle, &partial);
            handle.set_link_dump_incomplete(true);
            for _ in 0..2 {
                actor.reconcile_once_for_test().await;
                assert_eq!(handle.bum_port_flags(), expected, "{segments:?}");
                assert_eq!(handle.apply_count(), writes, "{segments:?}");
                assert_eq!(actor.state.last_bum_plan, expected, "{segments:?}");
                tokio::time::advance(Duration::from_secs(1)).await;
            }

            // The kernel turned flooding on for every port meanwhile. The next
            // complete dump finds each port and writes the suppression again.
            show_ports(&handle, &[eth2, eth3, eth4]);
            report_flooding(&handle);
            handle.set_link_dump_incomplete(false);
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.bum_port_flags(), expected, "{segments:?}");
            assert_eq!(handle.apply_count(), writes + 1, "{segments:?}");
        }
    }

    /// The link list stays incomplete and never shows `eth2`, which must be
    /// blocked, nor `eth4`, which forwards. One warning names `eth2` after
    /// several passes in a row. It repeats at a limited rate and ends with a
    /// complete list, also if that one lacks the port.
    #[tokio::test(start_paused = true)]
    async fn hidden_port_that_must_be_blocked_is_warned_about_at_a_limited_rate() {
        use rustbgpd_evpn::DfRole;

        const WARNING: &str = "kernel link list stays incomplete";
        const RECOVERED: &str = "kernel link list is complete again";
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let mut bum = rustbgpd_evpn::BumEnforcementTable::new();
        for (seed, port, role) in [
            (1, "eth2", DfRole::NonDf),
            (2, "eth3", DfRole::NonDf),
            (3, "eth4", DfRole::Df),
        ] {
            bum.insert(
                rustbgpd_evpn::EthernetSegmentIdentifier::new([seed; 10]),
                EvpnInstanceId::new(100).unwrap(),
                role,
                "br100".to_string(),
            )
            .port = Some(port.to_string());
        }
        let mut intent = DataplaneIntent::empty();
        intent.bum_enforcement = Arc::new(bum);
        let show = |ports: &[(&str, u32)], incomplete| {
            let ifindexes = ports.iter().map(|&(_, ifindex)| ifindex).collect();
            handle.set_links(port_test_bridge_links("br100", ifindexes));
            handle.remove_bridge_port("eth2");
            for &(name, ifindex) in ports {
                handle.set_bridge_port(name, ifindex, Some(crate::ac_gate::BR_STATE_FORWARDING));
            }
            handle.set_link_dump_incomplete(incomplete);
        };
        let (sub, log) = WarnMessages::with_level(tracing::Level::INFO);
        let _guard = tracing::subscriber::set_default(sub);
        let lines = |text: &str| -> Vec<_> {
            let log = log.lock().unwrap();
            log.iter()
                .filter(|line| line.contains(text))
                .cloned()
                .collect()
        };
        let (mut actor, _intent_tx) = port_test_actor(dp, intent);
        let mut passes = async |count: u32| {
            for _ in 0..count {
                actor.reconcile_once_for_test().await;
                tokio::time::advance(Duration::from_secs(1)).await;
            }
            (lines(WARNING).len(), lines(RECOVERED).len())
        };

        // An incomplete list that shows the port starts the count again.
        show(&[("eth3", 11)], true);
        assert_eq!(passes(2).await, (0, 0));
        show(&[("eth2", 10), ("eth3", 11)], true);
        assert_eq!(passes(1).await, (0, 0));
        show(&[("eth3", 11)], true);
        assert_eq!(passes(2).await, (0, 0));
        assert_eq!(passes(1).await, (1, 0));
        let line = lines(WARNING).remove(0);
        assert!(line.contains("ports=[\"eth2\"]"), "{line}");

        // An incomplete list that shows the port does not end the warning.
        show(&[("eth2", 10), ("eth3", 11)], true);
        assert_eq!(passes(1).await, (1, 0));
        show(&[("eth3", 11)], true);

        // Neither more passes nor a new episode warns again before the limit.
        assert_eq!(passes(100).await, (1, 0));
        show(&[("eth2", 10), ("eth3", 11), ("eth4", 12)], false);
        assert_eq!(passes(2).await, (1, 1));
        assert_eq!(
            handle.bum_port_flags()[&10],
            crate::bum_filter::BumPortFlags::suppress_all()
        );
        show(&[("eth3", 11)], true);
        assert_eq!(passes(3).await, (1, 1));
        tokio::time::advance(Duration::from_mins(10)).await;
        assert_eq!(passes(3).await, (2, 1));
        show(&[("eth3", 11)], false);
        assert_eq!(passes(2).await, (2, 2));

        // Without an earlier warning there is nothing to end.
        show(&[("eth3", 11)], true);
        assert_eq!(passes(1).await, (2, 2));
        show(&[("eth2", 10), ("eth3", 11), ("eth4", 12)], false);
        assert_eq!(passes(1).await, (2, 2));
    }

    /// Once a complete dump lacks the segment's port, the row covers every port
    /// that is left.
    #[tokio::test(start_paused = true)]
    async fn removed_segment_port_moves_suppression_after_a_complete_dump() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10, 11]));
        handle.set_bridge_port("eth2", 10, Some(crate::ac_gate::BR_STATE_FORWARDING));
        handle.set_bridge_port("eth3", 11, Some(crate::ac_gate::BR_STATE_FORWARDING));
        let mut intent = bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf);
        let mut bum = rustbgpd_evpn::BumEnforcementTable::clone(&intent.bum_enforcement);
        let row = bum.iter().next().unwrap().clone();
        bum.insert(row.esi, row.vni, row.role, row.bridge).port = Some("eth2".to_string());
        intent.bum_enforcement = Arc::new(bum);
        let (mut actor, _intent_tx) = port_test_actor(dp, intent);
        actor.reconcile_once_for_test().await;

        handle.set_links(port_test_bridge_links("br100", vec![11]));
        handle.remove_bridge_port("eth2");
        for (incomplete, eth3) in [
            (true, crate::bum_filter::BumPortFlags::allow_all()),
            (false, crate::bum_filter::BumPortFlags::suppress_all()),
        ] {
            handle.set_link_dump_incomplete(incomplete);
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.bum_port_flags()[&11], eth3);
        }
        let ports: Vec<_> = actor.state.last_bum_plan.keys().copied().collect();
        assert_eq!(ports, [11]);
    }

    /// Sets the flood flags that the fake kernel reports for `eth2` (ifindex 10).
    fn report_flood_flags(
        handle: &crate::in_memory::InMemoryHandle,
        flags: crate::bum_filter::ObservedBumPortFlags,
    ) {
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            flags,
        );
    }

    fn report_flooding(handle: &crate::in_memory::InMemoryHandle) {
        report_flood_flags(
            handle,
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
    }

    /// `eth2` does not flood, whoever set its flags.
    fn report_suppression(handle: &crate::in_memory::InMemoryHandle) {
        report_flood_flags(
            handle,
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::suppress_all(),
            ),
        );
    }

    /// One bridge with port `eth2`, after the first pass wrote its flags.
    async fn confirmed_bum_port(
        role: rustbgpd_evpn::DfRole,
    ) -> (
        ReconcileActor<crate::in_memory::InMemoryDataplane>,
        crate::in_memory::InMemoryHandle,
    ) {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10]));
        report_flooding(&handle);
        let (mut actor, _intent_tx) = port_test_actor(dp, bum_intent_for_bridge("br100", role));
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 1);
        assert_eq!(actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        (actor, handle)
    }

    /// A confirmed port that must suppress is written again when the kernel
    /// reports any flood flag on. A port planned as `allow_all` keeps the flags
    /// that somebody else set.
    #[tokio::test(start_paused = true)]
    async fn confirmed_bum_port_with_contradicting_observed_flags_is_written_only_to_suppress() {
        use crate::bum_filter::{BumPortFlags, ObservedBumPortFlags};
        use rustbgpd_evpn::DfRole;

        let suppress = BumPortFlags::suppress_all();
        let one_on = BumPortFlags {
            broadcast_flood: true,
            ..suppress
        };
        for (role, observed, writes) in [
            (DfRole::NonDf, BumPortFlags::allow_all(), 1),
            (DfRole::NonDf, one_on, 1),
            (DfRole::NonDf, suppress, 0),
            (DfRole::Df, suppress, 0),
            (DfRole::Df, one_on, 0),
        ] {
            let case = format!("{role:?} {observed:?}");
            let (mut actor, handle) = confirmed_bum_port(role).await;
            report_flood_flags(&handle, ObservedBumPortFlags::from_flags(observed));
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), 1 + writes, "{case}");
            if writes == 1 {
                assert_eq!(handle.bum_port_flags()[&10], suppress, "{case}");
            }

            // The check after the write finds the flags in place and ends.
            tokio::time::advance(Duration::from_secs(1)).await;
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), 1 + writes, "{case}");
            assert!(actor.state.bum_rewrite.is_empty(), "{case}");
        }
    }

    /// Between two passes the port leaves its bridge and joins again under the
    /// same name and ifindex, so the kernel turns flooding on. This can happen
    /// any number of times.
    #[tokio::test(start_paused = true)]
    async fn port_that_rejoins_its_bridge_is_suppressed_again() {
        let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
        for rejoins in 1..=5 {
            handle.remove_bridge_port("eth2");
            report_flooding(&handle);
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), 1 + rejoins);
            tokio::time::advance(Duration::from_secs(1)).await;
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), 1 + rejoins);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unproven_flooding_writes_nothing_to_a_confirmed_bum_port() {
        use crate::bum_filter::{BumPortFlags, ObservedBumPortFlags};

        let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
        report_flood_flags(
            &handle,
            ObservedBumPortFlags {
                broadcast_flood: None,
                ..ObservedBumPortFlags::from_flags(BumPortFlags::allow_all())
            },
        );
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 1, "partly reported flags");

        report_flooding(&handle);
        handle.set_link_dump_incomplete(true);
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 1, "incomplete link dump");

        handle.set_link_dump_incomplete(false);
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 2);
    }

    /// Every write makes the kernel send a link event, which wakes a pass 50 ms
    /// later. If the kernel still reports flooding, the writes must back off.
    #[tokio::test(start_paused = true)]
    async fn port_that_floods_after_every_acknowledged_write_backs_off() {
        let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
        let mut writes = Vec::new();
        for _ in 0..4 {
            let before = handle.apply_count();
            for _ in 0..(30_000 / 50) {
                report_flooding(&handle);
                actor.reconcile_once_for_test().await;
                let due = actor.state.bum_rewrite.earliest_due().unwrap();
                assert!(due > actor.state.now_ms(), "the timer would spin");
                tokio::time::advance(Duration::from_millis(50)).await;
            }
            writes.push(handle.apply_count() - before);
        }
        // Doubling from 100 ms to the 5 s limit, then one write per 5 s.
        assert!((8..=14).contains(&writes[0]), "{writes:?}");
        assert!(
            writes[1..].iter().all(|n| (4..=9).contains(n)),
            "{writes:?}"
        );

        // An incomplete dump moves a deadline that has passed.
        tokio::time::advance(Duration::from_secs(10)).await;
        handle.set_link_dump_incomplete(true);
        actor.reconcile_once_for_test().await;
        assert!(actor.state.bum_rewrite.earliest_due().unwrap() > actor.state.now_ms());
    }

    fn suppress_eth2() -> DataplaneOp {
        DataplaneOp::SetBumPortFlags {
            ifindex: 10,
            flags: crate::bum_filter::BumPortFlags::suppress_all(),
        }
    }

    fn eth2_is_suppressed(handle: &crate::in_memory::InMemoryHandle) -> bool {
        handle.kernel_snapshot().bridge_ports["eth2"]
            .flood_flags
            .matches(crate::bum_filter::BumPortFlags::suppress_all())
    }

    /// The port leaves its bridge again just before the write and joins again
    /// before the next pass. The kernel rejects the write with `EOPNOTSUPP`, as
    /// it does for an unsupported flag, or with `ENODEV`. It accepted the same
    /// flags on this port before, so the rejection can pass.
    #[tokio::test(start_paused = true)]
    async fn rewrite_rejected_outside_the_bridge_is_retried() {
        for kernel_too_old in [true, false] {
            let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
            report_flooding(&handle);
            if kernel_too_old {
                handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
            } else {
                handle.inject_failure_link_not_found(suppress_eth2());
            }
            actor.reconcile_once_for_test().await;
            assert!(!eth2_is_suppressed(&handle));
            assert!(actor.state.bum_permanent_failures.is_empty());

            tokio::time::advance(Duration::from_secs(1)).await;
            actor.reconcile_once_for_test().await;
            assert!(eth2_is_suppressed(&handle));
        }
    }

    /// A failed rewrite stays reported while it waits for its deadline, and
    /// while the kernel does not show whether the port floods.
    #[tokio::test(start_paused = true)]
    async fn failed_rewrite_stays_reported_until_it_succeeds() {
        let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
        report_flooding(&handle);
        handle.inject_failure_other(Some(suppress_eth2()), "transient netlink error");
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.state.current_apply_failures.len(), 1);

        let attempts = handle.apply_count();
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), attempts, "backoff not elapsed");
        assert_eq!(actor.state.current_apply_failures.len(), 1, "waiting");

        tokio::time::advance(Duration::from_secs(1)).await;
        handle.set_link_dump_incomplete(true);
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), attempts);
        assert_eq!(actor.state.current_apply_failures.len(), 1, "no evidence");

        tokio::time::advance(Duration::from_secs(1)).await;
        handle.set_link_dump_incomplete(false);
        actor.reconcile_once_for_test().await;
        assert!(eth2_is_suppressed(&handle));
        assert!(actor.state.current_apply_failures.is_empty());
    }

    /// The fourth rewrite in a row warns once. Dumps that prove nothing in
    /// between neither hide the warning nor count as rewrites.
    #[tokio::test(start_paused = true)]
    async fn port_that_keeps_flooding_is_warned_about_once() {
        use tracing::instrument::WithSubscriber as _;

        for unproven_after in 0..=5 {
            let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
            let (sub, warns) = WarnMessages::new();
            let warned = || {
                let warns = warns.lock().unwrap();
                warns
                    .iter()
                    .filter(|m| m.contains("keeps flooding"))
                    .count()
            };
            async {
                for rewrites in 1..=8 {
                    report_flooding(&handle);
                    actor.reconcile_once_for_test().await;
                    assert_eq!(handle.apply_count(), 1 + rewrites);
                    assert_eq!(
                        warned(),
                        usize::from(rewrites >= 4),
                        "{rewrites} rewrites, unproven dumps after {unproven_after}"
                    );
                    tokio::time::advance(Duration::from_secs(10)).await;
                    if rewrites == unproven_after {
                        handle.set_link_dump_incomplete(true);
                        for _ in 0..4 {
                            actor.reconcile_once_for_test().await;
                            tokio::time::advance(Duration::from_secs(10)).await;
                        }
                        handle.set_link_dump_incomplete(false);
                    }
                }
            }
            .with_subscriber(sub)
            .await;
        }
    }

    /// Publish `intent` and run one pass over it.
    async fn pass_with(
        actor: &mut ReconcileActor<crate::in_memory::InMemoryDataplane>,
        intent: DataplaneIntent,
    ) {
        actor.intent_rx = tokio::sync::watch::channel(Arc::new(intent)).1;
        actor.reconcile_once_for_test().await;
        tokio::time::advance(Duration::from_secs(10)).await;
    }

    /// Refusals belong to the role that asked for them. The port floods again
    /// by role without a write, because the refused flags never took effect,
    /// and that change ends the count and the permanent failure all the same.
    #[tokio::test(start_paused = true)]
    async fn refused_suppression_starts_over_after_a_role_change_without_a_write() {
        for (refusals, incomplete) in [(2, true), (2, false), (3, true), (3, false)] {
            let case = format!("{refusals} refusals, incomplete: {incomplete}");
            let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::Df).await;
            let role = |role| bum_intent_for_bridge("br100", role);
            for _ in 0..refusals {
                handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
                pass_with(&mut actor, role(rustbgpd_evpn::DfRole::NonDf)).await;
            }
            let permanent = actor.state.bum_permanent_failures.contains_key(&10);
            assert_eq!(permanent, refusals == 3, "{case}");

            let writes = handle.apply_count();
            handle.set_link_dump_incomplete(incomplete);
            pass_with(&mut actor, role(rustbgpd_evpn::DfRole::Df)).await;
            handle.set_link_dump_incomplete(false);
            assert_eq!(handle.apply_count(), writes, "{case}");

            handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
            pass_with(&mut actor, role(rustbgpd_evpn::DfRole::NonDf)).await;
            assert_eq!(handle.apply_count(), writes + 1, "{case}");
            pass_with(&mut actor, role(rustbgpd_evpn::DfRole::NonDf)).await;
            assert!(eth2_is_suppressed(&handle), "{case}");
        }
    }

    /// The same for the whole-port block.
    #[tokio::test(start_paused = true)]
    async fn refused_port_block_starts_over_after_a_state_change_without_a_write() {
        use rustbgpd_evpn::AcGateState::{Blocked, Forwarding};
        for incomplete in [false, true] {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            handle.set_links(port_test_bridge_links("br100", vec![10]));
            report_flooding(&handle);
            let (mut actor, _intent_tx) = port_test_actor(dp, DataplaneIntent::empty());
            let block = DataplaneOp::SetAcPortState {
                ifindex: 10,
                blocked: true,
            };
            handle.inject_failure_permission_denied(Some(block));
            for _ in 0..2 {
                pass_with(&mut actor, ac_intent_for_port("eth2", Blocked)).await;
                assert_eq!(handle.apply_count(), 1, "{incomplete}");
            }
            handle.set_link_dump_incomplete(incomplete);
            pass_with(&mut actor, ac_intent_for_port("eth2", Forwarding)).await;
            handle.set_link_dump_incomplete(false);
            assert_eq!(handle.apply_count(), 1, "{incomplete}");
            pass_with(&mut actor, ac_intent_for_port("eth2", Blocked)).await;
            assert_eq!(handle.apply_count(), 2, "{incomplete}");
        }
    }

    /// An incomplete list that hides the port says nothing about its role.
    #[tokio::test(start_paused = true)]
    async fn refusal_for_a_hidden_port_is_kept() {
        let block = DataplaneOp::SetAcPortState {
            ifindex: 10,
            blocked: true,
        };
        for (op, intent) in [
            (
                suppress_eth2(),
                bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
            ),
            (
                block,
                ac_intent_for_port("eth2", rustbgpd_evpn::AcGateState::Blocked),
            ),
        ] {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            show_port(&handle, Some("eth2"));
            let (mut actor, _intent_tx) = port_test_actor(dp, intent);
            for _ in 0..3 {
                handle.inject_failure_kernel_too_old(Some(op.clone()));
                actor.reconcile_once_for_test().await;
                tokio::time::advance(Duration::from_secs(10)).await;
            }
            let writes = handle.apply_count();
            handle.set_link_dump_incomplete(true);
            handle.edit_next_dump(|snapshot| {
                snapshot.links.clear();
                snapshot.bridge_ports.clear();
            });
            actor.reconcile_once_for_test().await;
            handle.set_link_dump_incomplete(false);
            tokio::time::advance(Duration::from_secs(10)).await;
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), writes, "{op:?}");
        }
    }

    /// The same for a managed device that somebody else creates and removes
    /// again after the daemon was refused.
    #[tokio::test(start_paused = true)]
    async fn refused_managed_device_starts_over_after_it_existed() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let mut intent = DataplaneIntent::empty();
        intent.managed_netdevs = Arc::new(ManagedNetdevTable::from_bridge_map(
            "leaf-1".into(),
            BTreeMap::from([("br100".into(), false)]),
        ));
        let (mut actor, _intent_tx) = port_test_actor(dp, intent);
        handle.inject_failure_permission_denied(Some(DataplaneOp::CreateManagedBridge {
            name: "br100".into(),
            vlan_filtering: false,
            ownership_stamp: "rustbgpd:bridge:leaf-1:br100".into(),
        }));
        for _ in 0..2 {
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), 1);
        }
        handle.edit_next_dump(|snapshot| {
            snapshot.links = port_test_bridge_links("br100", Vec::new());
        });
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 1);
        assert!(actor.state.current_apply_failures.is_empty());
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 2);
    }

    /// Permissions rarely come back on their own: one attempt a minute.
    #[tokio::test(start_paused = true)]
    async fn rewrite_without_permission_is_repeated_once_a_minute() {
        let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
        report_flooding(&handle);
        for _ in 0..20 {
            handle.inject_failure_permission_denied(Some(suppress_eth2()));
        }
        let before = handle.apply_count();
        for pass in 0..20 {
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), before + 1 + pass / 6);
            assert!(actor.state.bum_permanent_failures.contains_key(&10));
            assert_eq!(actor.state.current_apply_failures.len(), 1);
            assert_eq!(actor.state.bum_rewrite.earliest_due(), None);
            assert_eq!(actor.state.bum_retry.earliest_due(), None);
            tokio::time::advance(Duration::from_secs(10)).await;
        }
    }

    /// Links and flood flags of a kernel whose bridge `br100` has the port
    /// `name` under ifindex 10, which floods, or no port at all.
    fn show_port(handle: &crate::in_memory::InMemoryHandle, name: Option<&str>) {
        let ports = name.map(|_| 10).into_iter().collect();
        handle.set_links(port_test_bridge_links("br100", ports));
        for gone in ["eth2", "eth9"] {
            handle.remove_bridge_port(gone);
        }
        if let Some(name) = name {
            handle.set_bridge_port_with_flags(
                name,
                10,
                Some(crate::ac_gate::BR_STATE_FORWARDING),
                crate::bum_filter::ObservedBumPortFlags::from_flags(
                    crate::bum_filter::BumPortFlags::allow_all(),
                ),
            );
        }
    }

    /// The number of writes in 15 seconds while the kernel refuses suppression
    /// for good. The passes are frequent enough to see each deadline.
    async fn refused_writes(
        actor: &mut ReconcileActor<crate::in_memory::InMemoryDataplane>,
        handle: &crate::in_memory::InMemoryHandle,
    ) -> usize {
        let before = handle.apply_count();
        for _ in 0..50 {
            handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
        }
        for _ in 0..300 {
            actor.reconcile_once_for_test().await;
            tokio::time::advance(Duration::from_millis(50)).await;
        }
        handle.clear_injected_failures();
        handle.apply_count() - before
    }

    /// A port that really cannot suppress flooding is given up after three
    /// writes and logged once, whether or not it accepted the flags before.
    #[tokio::test(start_paused = true)]
    async fn sustained_refusal_becomes_permanent_after_three_writes() {
        #[derive(Clone, Copy, Debug)]
        enum Before {
            Nothing,
            Accepted,
            LeftBridge,
            SuppressedByOthers,
        }
        for before in [
            Before::Accepted,
            Before::LeftBridge,
            Before::Nothing,
            Before::SuppressedByOthers,
        ] {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            let intent = bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf);
            let (mut actor, _intent_tx) = port_test_actor(dp, intent);
            show_port(&handle, Some("eth2"));
            if matches!(before, Before::Accepted | Before::LeftBridge) {
                actor.reconcile_once_for_test().await;
                assert!(eth2_is_suppressed(&handle), "{before:?}");
            }
            if matches!(before, Before::LeftBridge) {
                show_port(&handle, None);
                handle.set_link_names(["br100", "eth2"].map(str::to_string).into());
                actor.reconcile_once_for_test().await;
            }
            show_port(&handle, Some("eth2"));
            if matches!(before, Before::SuppressedByOthers) {
                report_suppression(&handle);
            }
            let (sub, warns) = WarnMessages::new();
            let _guard = tracing::subscriber::set_default(sub);
            assert_eq!(refused_writes(&mut actor, &handle).await, 3, "{before:?}");
            assert!(actor.state.bum_permanent_failures.contains_key(&10));
            assert_eq!(actor.state.current_apply_failures.len(), 1, "{before:?}");
            assert!(actor.state.bum_retry.is_empty() && actor.state.bum_rewrite.is_empty());
            let permanent = |line: &&String| line.contains("dataplane op failed permanently");
            // From now on there is one quiet write a minute.
            let writes = handle.apply_count();
            for _ in 0..30 {
                tokio::time::advance(Duration::from_secs(10)).await;
                handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
                actor.reconcile_once_for_test().await;
                assert!(!actor.state.current_apply_failures.is_empty());
            }
            assert_eq!(handle.apply_count() - writes, 5, "{before:?}");
            let logged = warns.lock().unwrap().iter().filter(permanent).count();
            assert_eq!(logged, 1, "{before:?}");
        }
    }

    /// Only refusals in a row count, and refusals from an incomplete list do
    /// not, because it need not show that the port is still in its bridge.
    #[tokio::test(start_paused = true)]
    async fn accepted_write_and_incomplete_list_do_not_use_up_the_attempts() {
        for incomplete in [false, true] {
            let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
            for _ in 0..4 {
                show_port(&handle, Some("eth2"));
                for _ in 0..2 {
                    if incomplete {
                        // A write that an incomplete list still allows.
                        actor.state.last_bum_plan.clear();
                        handle.set_link_dump_incomplete(true);
                    }
                    handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
                    let before = handle.apply_count();
                    actor.reconcile_once_for_test().await;
                    assert_eq!(handle.apply_count(), before + 1, "{incomplete}");
                    assert!(actor.state.bum_permanent_failures.is_empty());
                    tokio::time::advance(Duration::from_secs(10)).await;
                }
                if !incomplete {
                    actor.reconcile_once_for_test().await;
                    assert!(eth2_is_suppressed(&handle));
                    tokio::time::advance(Duration::from_secs(10)).await;
                }
            }
        }
    }

    /// A write that took effect ends the refusals in a row, also if its reply
    /// was lost and only the next list shows it.
    #[tokio::test(start_paused = true)]
    async fn lost_reply_to_an_applied_write_does_not_use_up_the_attempts() {
        let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
        show_port(&handle, Some("eth2"));
        handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
        actor.reconcile_once_for_test().await;
        tokio::time::advance(Duration::from_secs(10)).await;
        handle.inject_lost_reply(suppress_eth2(), true);
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), [10]);
        tokio::time::advance(Duration::from_secs(10)).await;
        let writes = handle.apply_count();
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), writes);
        assert!(eth2_is_suppressed(&handle));

        show_port(&handle, Some("eth2"));
        assert_eq!(refused_writes(&mut actor, &handle).await, 3);
    }

    /// Only suppression is worth repeating: a port that joins again floods.
    #[tokio::test(start_paused = true)]
    async fn refused_restore_is_not_repeated() {
        let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
        let intent = Arc::new(bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::Df));
        actor.intent_rx = tokio::sync::watch::channel(intent).1;
        let before = handle.apply_count();
        handle.inject_failure_kernel_too_old(None);
        for _ in 0..3 {
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), before + 1);
            tokio::time::advance(Duration::from_secs(10)).await;
        }
    }

    /// A pass sees suppressed port `eth2` outside its bridge. It joins again
    /// and leaves once more during the next write, so the kernel answers
    /// `EOPNOTSUPP`. It is back before the next dump.
    #[tokio::test(start_paused = true)]
    async fn port_that_leaves_its_bridge_twice_is_suppressed_again() {
        let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
        show_port(&handle, None);
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.state.last_bum_plan, BTreeMap::new());

        show_port(&handle, Some("eth2"));
        handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
        actor.reconcile_once_for_test().await;
        assert!(!eth2_is_suppressed(&handle));
        tokio::time::advance(Duration::from_secs(1)).await;
        actor.reconcile_once_for_test().await;
        assert!(eth2_is_suppressed(&handle));
    }

    /// `eth2` was refused two or three times. Another port then takes its
    /// ifindex between two passes, or `eth2` returns after a pass that saw
    /// it under another ifindex. The new port gets its own three attempts.
    #[tokio::test(start_paused = true)]
    async fn refusals_of_an_earlier_port_do_not_count_for_a_new_one() {
        for refusals in [2, 3] {
            for (accepted, joining) in [(true, "eth9"), (false, "eth9"), (true, "eth2")] {
                let case = format!("{refusals} refusals, accepted: {accepted}, then {joining}");
                let (mut actor, handle) = confirmed_bum_port(rustbgpd_evpn::DfRole::NonDf).await;
                if !accepted {
                    // A pass outside the bridge forgets the accepted write.
                    show_port(&handle, None);
                    actor.reconcile_once_for_test().await;
                }
                show_port(&handle, Some("eth2"));
                for _ in 0..refusals {
                    handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
                    actor.reconcile_once_for_test().await;
                    tokio::time::advance(Duration::from_secs(10)).await;
                }
                if joining == "eth2" {
                    // Now ifindex 20, and outside the bridge.
                    show_port(&handle, None);
                    handle.set_link_names(["br100", "eth2"].map(str::to_string).into());
                    actor.reconcile_once_for_test().await;
                }
                show_port(&handle, Some(joining));
                assert_eq!(refused_writes(&mut actor, &handle).await, 3, "{case}");
            }
        }
    }

    /// `eth9` takes the ifindex of `eth2` after a history without any accepted
    /// write. It gets its own three attempts all the same.
    #[tokio::test(start_paused = true)]
    async fn new_port_does_not_inherit_a_refusal_without_an_accepted_write() {
        #[derive(Clone, Copy, Debug)]
        enum Before {
            SuppressedByOthers,
            PermissionDenied,
            LostReply,
        }
        for before in [
            Before::SuppressedByOthers,
            Before::PermissionDenied,
            Before::LostReply,
        ] {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            let intent = bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf);
            let (mut actor, _intent_tx) = port_test_actor(dp, intent);
            show_port(&handle, Some("eth2"));
            match before {
                Before::SuppressedByOthers => {
                    assert_eq!(refused_writes(&mut actor, &handle).await, 3);
                    report_suppression(&handle);
                }
                Before::PermissionDenied => {
                    handle.inject_failure_permission_denied(Some(suppress_eth2()));
                }
                Before::LostReply => {
                    for _ in 0..2 {
                        handle.inject_failure_kernel_too_old(Some(suppress_eth2()));
                        actor.reconcile_once_for_test().await;
                        tokio::time::advance(Duration::from_secs(10)).await;
                    }
                    handle.inject_lost_reply(suppress_eth2(), false);
                }
            }
            actor.reconcile_once_for_test().await;
            tokio::time::advance(Duration::from_secs(10)).await;
            show_port(&handle, Some("eth9"));
            let writes = refused_writes(&mut actor, &handle).await;
            assert_eq!(writes, 3, "{before:?}");
        }
    }

    /// The daemon blocked `eth2` in bridge 5: its flooding, or the whole port.
    /// Once its segment is removed, the port is restored only while it is still
    /// in that bridge, whoever blocked it in between.
    #[tokio::test(start_paused = true)]
    async fn port_is_restored_only_in_the_bridge_where_it_was_blocked() {
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum End {
            Pass,
            LostReply,
            Truncated,
            Shutdown,
            Crash,
        }
        for (whole_port, now_in, end) in [false, true].into_iter().flat_map(|whole_port| {
            use End::{Crash, LostReply, Pass, Shutdown, Truncated};
            let ends = [Pass, LostReply, Truncated, Shutdown, Crash];
            [5, 9]
                .into_iter()
                .flat_map(move |bridge| ends.map(|end| (whole_port, bridge, end)))
        }) {
            let case = format!("whole port: {whole_port}, bridge {now_in}, {end:?}");
            let (mut actor, mut handle, op, mut intent) = blocking_actor(whole_port);
            show_port(&handle, Some("eth2"));
            handle.set_bridge_port_bridge("eth2", 5);
            if end == End::LostReply {
                handle.inject_lost_reply(op, true);
            }
            actor.reconcile_once_for_test().await;
            assert!(eth2_is_blocked(&handle, whole_port), "{case}");

            if end == End::Crash {
                // The new process does not know who blocked the port.
                (actor, handle, _, intent) = blocking_actor(whole_port);
            }
            intent.send_replace(Arc::new(DataplaneIntent::empty()));
            // In a new bridge, a new port starts out unblocked until another
            // program blocks it.
            handle.set_links(port_test_bridge_links("br100", vec![]));
            block_eth2(&handle, whole_port);
            handle.set_bridge_port_bridge("eth2", now_in);
            let writes = handle.apply_count();
            tokio::time::advance(Duration::from_secs(1)).await;
            match end {
                End::Pass | End::LostReply | End::Crash => actor.reconcile_once_for_test().await,
                End::Truncated => {
                    handle.set_link_dump_incomplete(true);
                    actor.reconcile_once_for_test().await;
                    assert_eq!(handle.apply_count(), writes, "{case}");
                    handle.set_link_dump_incomplete(false);
                    actor.reconcile_once_for_test().await;
                }
                End::Shutdown => {
                    actor.drain().await;
                    assert!(actor.last_drain_ports_clean(), "{case}");
                }
            }
            let restored = now_in == 5 && end != End::Crash;
            assert_eq!(eth2_is_blocked(&handle, whole_port), !restored, "{case}");
            assert_eq!(handle.apply_count(), writes + usize::from(restored));
            assert!(actor.state.last_bum_plan.is_empty(), "{case}");
            assert!(actor.state.last_bum_ports.is_empty(), "{case}");
            assert!(actor.state.last_ac_gate_managed.is_empty(), "{case}");
        }
    }

    /// The bridge is deleted and created again under its name, and `eth2` joins
    /// it. The new bridge port starts out unblocked and is blocked once more,
    /// also if the kernel refused that for good on the old one.
    #[tokio::test(start_paused = true)]
    async fn port_of_a_recreated_bridge_is_blocked_afresh() {
        for (whole_port, refused) in [(false, false), (false, true), (true, false), (true, true)] {
            let case = format!("whole port: {whole_port}, refused: {refused}");
            let (mut actor, handle, op, _intent) = blocking_actor(whole_port);
            show_port(&handle, Some("eth2"));
            handle.set_bridge_port_bridge("eth2", 5);
            if refused {
                handle.inject_failure_permission_denied(Some(op));
            }
            actor.reconcile_once_for_test().await;
            assert_eq!(eth2_is_blocked(&handle, whole_port), !refused, "{case}");
            show_port(&handle, Some("eth2"));
            handle.set_bridge_port_bridge("eth2", 9);
            let writes = handle.apply_count();
            actor.reconcile_once_for_test().await;
            assert!(eth2_is_blocked(&handle, whole_port), "{case}");
            assert_eq!(handle.apply_count(), writes + 1, "{case}");
            assert!(actor.state.current_apply_failures.is_empty(), "{case}");
        }
    }

    /// The kernel refuses for good to block `eth2`. Then the port joins a
    /// bridge anew, in ways that no complete link list shows: it leaves and
    /// rejoins its bridge between two passes, or an incomplete list is the
    /// first to show it in a recreated bridge. The daemon must try again.
    #[tokio::test(start_paused = true)]
    async fn refused_block_is_tried_again_after_an_unseen_rejoin() {
        for whole_port in [false, true] {
            for bridge in [5, 9] {
                let case = format!("whole port: {whole_port}, now in bridge {bridge}");
                let (mut actor, handle, op, _intent) = blocking_actor(whole_port);
                show_port(&handle, Some("eth2"));
                handle.set_bridge_port_bridge("eth2", 5);
                handle.inject_failure_permission_denied(Some(op));
                actor.reconcile_once_for_test().await;
                assert!(!eth2_is_blocked(&handle, whole_port), "{case}");
                show_port(&handle, Some("eth2"));
                handle.set_bridge_port_bridge("eth2", bridge);
                handle.set_link_dump_incomplete(bridge == 9);
                actor.reconcile_once_for_test().await;
                handle.set_link_dump_incomplete(false);
                tokio::time::advance(actor.config.periodic_dump).await;
                actor.reconcile_once_for_test().await;
                assert!(eth2_is_blocked(&handle, whole_port), "{case}");
                assert!(actor.state.current_apply_failures.is_empty(), "{case}");
            }
        }
    }

    /// The whole port is blocked, but the reply is lost. Before that, the port
    /// was forwarding, or it was blocked in another bridge. Once its segment is
    /// gone, the port must be opened again.
    #[tokio::test(start_paused = true)]
    async fn whole_port_block_without_a_reply_is_removed_with_its_segment() {
        for moved in [false, true] {
            let (mut actor, handle, op, intent) = blocking_actor(true);
            show_port(&handle, Some("eth2"));
            handle.set_bridge_port_bridge("eth2", 5);
            if moved {
                actor.reconcile_once_for_test().await;
                show_port(&handle, Some("eth2"));
                handle.set_bridge_port_bridge("eth2", 9);
                handle.set_link_dump_incomplete(true);
            } else {
                let blocked = intent.borrow().clone();
                let forwarding = rustbgpd_evpn::AcGateState::Forwarding;
                intent.send_replace(Arc::new(ac_intent_for_port("eth2", forwarding)));
                actor.reconcile_once_for_test().await;
                intent.send_replace(blocked);
            }
            handle.inject_lost_reply(op, true);
            actor.reconcile_once_for_test().await;
            handle.set_link_dump_incomplete(false);
            assert!(eth2_is_blocked(&handle, true), "moved: {moved}");
            assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), [10]);

            intent.send_replace(Arc::new(DataplaneIntent::empty()));
            for _ in 0..3 {
                tokio::time::advance(Duration::from_secs(10)).await;
                actor.reconcile_once_for_test().await;
            }
            assert!(!eth2_is_blocked(&handle, true), "moved: {moved}");
        }
    }

    /// Block `eth2` like another program: its flooding, or the whole port.
    fn block_eth2(handle: &crate::in_memory::InMemoryHandle, whole_port: bool) {
        if whole_port {
            handle.set_bridge_port("eth2", 10, Some(crate::ac_gate::BR_STATE_DISABLED));
        } else {
            report_suppression(handle);
        }
    }

    fn eth2_is_blocked(handle: &crate::in_memory::InMemoryHandle, whole_port: bool) -> bool {
        if whole_port {
            let state = handle.kernel_snapshot().bridge_ports["eth2"].state;
            state == Some(crate::ac_gate::BR_STATE_DISABLED)
        } else {
            eth2_is_suppressed(handle)
        }
    }

    /// An actor that must block `eth2`: its flooding, or the whole port.
    fn blocking_actor(
        whole_port: bool,
    ) -> (
        ReconcileActor<crate::in_memory::InMemoryDataplane>,
        crate::in_memory::InMemoryHandle,
        DataplaneOp,
        watch::Sender<Arc<DataplaneIntent>>,
    ) {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let (intent, op) = if whole_port {
            let op = DataplaneOp::SetAcPortState {
                ifindex: 10,
                blocked: true,
            };
            let blocked = rustbgpd_evpn::AcGateState::Blocked;
            (ac_intent_for_port("eth2", blocked), op)
        } else {
            let role = rustbgpd_evpn::DfRole::NonDf;
            (bum_intent_for_bridge("br100", role), suppress_eth2())
        };
        let (actor, intent) = port_test_actor(dp, intent);
        (actor, handle, op, intent)
    }

    /// Incomplete lists show and hide a port whose write keeps failing. The
    /// writes must not come faster than for a port that is always visible, and
    /// the deadline of the hidden port must not spin the timer.
    #[tokio::test(start_paused = true)]
    async fn port_that_incomplete_lists_hide_keeps_its_backoff() {
        for (whole_port, hidden_every) in [(false, 2), (false, 3), (true, 2), (true, 3)] {
            let (mut actor, handle, op, _intent) = blocking_actor(whole_port);
            for _ in 0..1000 {
                handle.inject_failure_other(Some(op.clone()), "transient netlink error");
            }
            for pass in 0..1000 {
                let visible = pass % hidden_every != 1;
                show_port(&handle, visible.then_some("eth2"));
                handle.set_link_dump_incomplete(!visible || pass % 4 == 0);
                actor.reconcile_once_for_test().await;
                let retry = if whole_port {
                    &actor.state.ac_gate_retry
                } else {
                    &actor.state.bum_retry
                };
                let due = retry.earliest_due().expect("no deadline");
                assert!(due > actor.state.now_ms(), "the timer would spin");
                tokio::time::advance(Duration::from_millis(10)).await;
            }
            // Doubling from 100 ms to the 5 s limit, for ten seconds.
            let writes = handle.apply_count();
            assert!((3..=8).contains(&writes), "{op:?}: {writes}");

            handle.clear_injected_failures();
            handle.set_link_dump_incomplete(false);
            show_port(&handle, Some("eth2"));
            tokio::time::advance(Duration::from_secs(10)).await;
            actor.reconcile_once_for_test().await;
            if whole_port {
                assert_eq!(handle.ac_port_states().get(&10), Some(&true));
            } else {
                assert!(eth2_is_suppressed(&handle));
            }
        }
    }

    /// An incomplete list that hides a port does not end its reported failure.
    /// The next complete list without the port does.
    #[tokio::test(start_paused = true)]
    async fn failure_of_a_hidden_port_stays_reported_until_a_complete_list() {
        for whole_port in [false, true] {
            for permanent in [false, true] {
                let case = format!("whole port: {whole_port}, permanent: {permanent}");
                let (mut actor, handle, op, _intent) = blocking_actor(whole_port);
                show_port(&handle, Some("eth2"));
                if permanent {
                    handle.inject_failure_permission_denied(Some(op));
                } else {
                    handle.inject_failure_other(Some(op), "transient netlink error");
                }
                actor.reconcile_once_for_test().await;
                assert_eq!(actor.state.current_apply_failures.len(), 1, "{case}");

                show_port(&handle, None);
                handle.set_link_dump_incomplete(true);
                for _ in 0..3 {
                    tokio::time::advance(Duration::from_secs(10)).await;
                    actor.reconcile_once_for_test().await;
                    assert_eq!(actor.state.current_apply_failures.len(), 1, "{case}");
                }
                handle.set_link_dump_incomplete(false);
                actor.reconcile_once_for_test().await;
                assert!(actor.state.current_apply_failures.is_empty(), "{case}");
                assert!(actor.state.bum_retry.is_empty(), "{case}");
                assert!(actor.state.ac_gate_retry.is_empty(), "{case}");
                assert_eq!(handle.apply_count(), 1, "{case}");
            }
        }
    }

    /// The same for the removal of a managed device: an incomplete list that
    /// hides the device ends neither the failure nor the backoff.
    #[tokio::test(start_paused = true)]
    async fn failed_removal_of_a_hidden_managed_device_is_not_forgotten() {
        for permanent in [false, true] {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            let stamp = "rustbgpd:bridge:leaf-1:br100".to_string();
            let mut links = port_test_bridge_links("br100", Vec::new());
            let link = links.get_mut("br100").unwrap();
            link.vxlan = None;
            link.altnames.push(stamp.clone());
            handle.set_links(links);
            let mut intent = DataplaneIntent::empty();
            intent.managed_netdevs = Arc::new(ManagedNetdevTable::from_bridge_map(
                "leaf-1".into(),
                BTreeMap::new(),
            ));
            let (mut actor, _intent_tx) = port_test_actor(dp, intent);
            let remove = DataplaneOp::RemoveManagedBridge {
                name: "br100".into(),
                ownership_stamp: stamp,
            };
            if permanent {
                handle.inject_failure_permission_denied(Some(remove));
            } else {
                handle.inject_failure_other(Some(remove), "transient netlink error");
            }
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), 1);

            let hide = |snapshot: &mut KernelSnapshot| {
                snapshot.links.clear();
                snapshot.link_names = Arc::default();
            };
            handle.set_link_dump_incomplete(true);
            handle.edit_next_dump(hide);
            actor.reconcile_once_for_test().await;
            assert_eq!(actor.state.current_apply_failures.len(), 1, "{permanent}");
            let due = actor.state.managed_retry.earliest_due();
            assert_eq!(due.is_none(), permanent);
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), 1, "permanent: {permanent}");

            // A deadline that passes while the device is hidden moves on.
            tokio::time::advance(Duration::from_secs(10)).await;
            handle.edit_next_dump(hide);
            actor.reconcile_once_for_test().await;
            let due = actor.state.managed_retry.earliest_due();
            assert!(due.is_none_or(|due| due > actor.state.now_ms()));

            handle.set_link_dump_incomplete(false);
            handle.edit_next_dump(hide);
            actor.reconcile_once_for_test().await;
            assert!(actor.state.current_apply_failures.is_empty());
            assert!(actor.state.managed_retry.is_empty());
            assert!(actor.state.managed_permanent_failures.is_empty());
        }
    }

    /// Another program's row on a VXLAN device stays off limits until a
    /// complete list lacks the device.
    #[tokio::test]
    async fn surrendered_row_outlives_a_list_that_hides_its_device() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let mut table = EvpnInstanceTable::new();
        table.insert(instance(100, "br100")).unwrap();
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let (mut actor, _intent_tx) = port_test_actor(dp, DataplaneIntent::empty());
        let key = (vni, None, MacAddress::new([2; 6]));
        actor.state.surrendered_pairs.insert(key);
        handle.set_remote_fdb_lookup_missing_vni(vni, true);
        for incomplete in [true, false] {
            let mut snapshot = KernelSnapshot::new();
            snapshot.link_dump_incomplete = incomplete;
            actor
                .confirm_skipped_remote_fdb(
                    &mut snapshot,
                    &RemoteMacTable::new(),
                    &table,
                    &InstanceProbes::new(),
                )
                .await;
            assert_eq!(actor.state.surrendered_pairs.contains(&key), incomplete);
        }
    }

    /// After a failed rewrite, passes that cannot tell whether the port floods
    /// keep the retry alive. It ends when a complete dump shows suppression, or
    /// when the plan or the port changes.
    #[tokio::test(start_paused = true)]
    async fn failed_rewrite_is_retried_until_the_port_is_known_to_suppress() {
        use crate::bum_filter::{BumPortFlags, ObservedBumPortFlags};

        #[derive(Clone, Copy, Debug)]
        enum Then {
            Floods,
            Suppressed,
            PlanChanges,
            PortReplaced,
        }
        for incomplete_dump in [true, false] {
            for then in [
                Then::Floods,
                Then::Suppressed,
                Then::PlanChanges,
                Then::PortReplaced,
            ] {
                let case = format!("incomplete dump: {incomplete_dump}, then {then:?}");
                let dp = crate::in_memory::InMemoryDataplane::new();
                let handle = dp.handle();
                handle.set_links(port_test_bridge_links("br100", vec![10]));
                report_flooding(&handle);
                let (mut actor, intent_tx) = port_test_actor(
                    dp,
                    bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
                );
                actor.reconcile_once_for_test().await;
                report_flooding(&handle);
                handle.inject_failure_other(Some(suppress_eth2()), "transient netlink error");
                actor.reconcile_once_for_test().await;
                let attempts = handle.apply_count();
                assert_eq!(attempts, 2, "{case}");

                if incomplete_dump {
                    handle.set_link_dump_incomplete(true);
                } else {
                    report_flood_flags(
                        &handle,
                        ObservedBumPortFlags {
                            broadcast_flood: None,
                            ..ObservedBumPortFlags::from_flags(BumPortFlags::allow_all())
                        },
                    );
                }
                for _ in 0..5 {
                    actor.reconcile_once_for_test().await;
                    assert_eq!(handle.apply_count(), attempts, "{case}");
                    let state = &actor.state;
                    let due = [&state.bum_rewrite, &state.bum_retry]
                        .iter()
                        .filter_map(|schedule| schedule.earliest_due())
                        .min();
                    let due = due.unwrap_or_else(|| panic!("no wakeup: {case}"));
                    assert!(due > actor.state.now_ms(), "the timer would spin: {case}");
                    tokio::time::advance(Duration::from_secs(10)).await;
                }

                handle.set_link_dump_incomplete(false);
                let writes = match then {
                    Then::Floods => {
                        report_flooding(&handle);
                        1
                    }
                    Then::Suppressed => {
                        report_flood_flags(
                            &handle,
                            ObservedBumPortFlags::from_flags(BumPortFlags::suppress_all()),
                        );
                        0
                    }
                    Then::PlanChanges => {
                        intent_tx
                            .send(Arc::new(bum_intent_for_bridge(
                                "br100",
                                rustbgpd_evpn::DfRole::Df,
                            )))
                            .unwrap();
                        1
                    }
                    Then::PortReplaced => {
                        handle.remove_bridge_port("eth2");
                        handle.set_bridge_port_with_flags(
                            "eth9",
                            10,
                            Some(crate::ac_gate::BR_STATE_FORWARDING),
                            ObservedBumPortFlags::from_flags(BumPortFlags::allow_all()),
                        );
                        1
                    }
                };
                actor.reconcile_once_for_test().await;
                assert_eq!(handle.apply_count(), attempts + writes, "{case}");
                tokio::time::advance(Duration::from_secs(10)).await;
                actor.reconcile_once_for_test().await;
                assert_eq!(handle.apply_count(), attempts + writes, "{case}");
                assert!(actor.state.bum_rewrite.is_empty(), "{case}");
                assert!(actor.state.bum_retry.is_empty(), "{case}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn partial_link_dump_settles_neither_unconfirmed_bum_nor_ac_port() {
        // BUM unconfirmed: interrupted dump neither settles nor drops it.
        let dp_bum = crate::in_memory::InMemoryDataplane::new();
        let h_bum = dp_bum.handle();
        h_bum.set_links(port_test_bridge_links("br100", vec![10]));
        h_bum.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        h_bum.inject_lost_reply(
            DataplaneOp::SetBumPortFlags {
                ifindex: 10,
                flags: crate::bum_filter::BumPortFlags::suppress_all(),
            },
            true,
        );
        let (mut bum_actor, _bum_tx) = port_test_actor(
            dp_bum,
            bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
        );
        bum_actor.reconcile_once_for_test().await;
        assert_eq!(bum_actor.bum_unconfirmed_ifindexes(), vec![10]);
        assert_eq!(h_bum.apply_count(), 1);

        // Partial/interrupted dump (even if port disappears in it) settles nothing.
        h_bum.set_link_dump_incomplete(true);
        tokio::time::advance(Duration::from_secs(5)).await;
        bum_actor.reconcile_once_for_test().await;
        assert_eq!(bum_actor.bum_unconfirmed_ifindexes(), vec![10]);
        assert_eq!(h_bum.apply_count(), 1);

        h_bum.remove_bridge_port("eth2");
        bum_actor.reconcile_once_for_test().await;
        assert_eq!(
            bum_actor.bum_unconfirmed_ifindexes(),
            vec![10],
            "partial dump omitting a port must not drop bum_unconfirmed"
        );
        assert_eq!(h_bum.apply_count(), 1);

        // Restoring the port and completing the dump settles it with 0 writes.
        h_bum.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::suppress_all(),
            ),
        );
        h_bum.set_link_dump_incomplete(false);
        bum_actor.reconcile_once_for_test().await;
        assert_eq!(bum_actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(h_bum.apply_count(), 1);

        // AC-gate unconfirmed: same guarantee.
        let dp_ac = crate::in_memory::InMemoryDataplane::new();
        let h_ac = dp_ac.handle();
        h_ac.set_bridge_port("eth2", 10, Some(crate::ac_gate::BR_STATE_FORWARDING));
        h_ac.inject_lost_reply(
            DataplaneOp::SetAcPortState {
                ifindex: 10,
                blocked: true,
            },
            true,
        );
        let (mut ac_actor, _ac_tx) = port_test_actor(
            dp_ac,
            ac_intent_for_port("eth2", rustbgpd_evpn::AcGateState::Blocked),
        );
        ac_actor.reconcile_once_for_test().await;
        assert_eq!(ac_actor.ac_gate_unconfirmed_ifindexes(), vec![10]);
        assert_eq!(h_ac.apply_count(), 1);

        h_ac.set_link_dump_incomplete(true);
        tokio::time::advance(Duration::from_secs(5)).await;
        ac_actor.reconcile_once_for_test().await;
        assert_eq!(ac_actor.ac_gate_unconfirmed_ifindexes(), vec![10]);
        assert_eq!(h_ac.apply_count(), 1);

        h_ac.remove_bridge_port("eth2");
        ac_actor.reconcile_once_for_test().await;
        assert_eq!(
            ac_actor.ac_gate_unconfirmed_ifindexes(),
            vec![10],
            "partial dump omitting a port must not drop ac_gate_unconfirmed"
        );
        assert!(ac_actor.state.warned_unresolved_ac_gates.is_empty());
        assert_eq!(h_ac.apply_count(), 1);

        h_ac.set_bridge_port("eth2", 10, Some(crate::ac_gate::BR_STATE_DISABLED));
        h_ac.set_link_dump_incomplete(false);
        ac_actor.reconcile_once_for_test().await;
        assert_eq!(ac_actor.ac_gate_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(h_ac.apply_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn gone_or_recreated_port_same_ifindex_drops_unconfirmed_without_carrying_over() {
        // Case A: port vanishes completely from a complete dump (BUM + AC).
        let dp_bum = crate::in_memory::InMemoryDataplane::new();
        let h_bum = dp_bum.handle();
        h_bum.set_links(port_test_bridge_links("br100", vec![10]));
        h_bum.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        h_bum.inject_lost_reply(
            DataplaneOp::SetBumPortFlags {
                ifindex: 10,
                flags: crate::bum_filter::BumPortFlags::suppress_all(),
            },
            true,
        );
        let (mut bum_actor, bum_tx) = port_test_actor(
            dp_bum,
            bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
        );
        bum_actor.reconcile_once_for_test().await;
        assert_eq!(bum_actor.bum_unconfirmed_ifindexes(), vec![10]);
        assert_eq!(h_bum.apply_count(), 1);

        // Recreate a DIFFERENT link ("eth9") under the SAME ifindex 10, with intent cleared.
        h_bum.set_links(port_test_bridge_links("br100", vec![]));
        h_bum.remove_bridge_port("eth2");
        h_bum.set_bridge_port_with_flags(
            "eth9",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::suppress_all(),
            ),
        );
        bum_tx.send(Arc::new(DataplaneIntent::empty())).unwrap();
        bum_actor.reconcile_once_for_test().await;
        assert!(
            bum_actor.bum_unconfirmed_ifindexes().is_empty(),
            "recreated port under same ifindex must drop old bum_unconfirmed"
        );
        assert_eq!(
            h_bum.apply_count(),
            1,
            "must never write to recreated port under same ifindex"
        );
        bum_actor.drain().await;
        assert!(bum_actor.last_drain_ports_clean());
        assert_eq!(h_bum.apply_count(), 1);

        // Case B: AC gate port replaced under same ifindex 10 ("eth9") with disabled state.
        let dp_ac = crate::in_memory::InMemoryDataplane::new();
        let h_ac = dp_ac.handle();
        h_ac.set_bridge_port("eth2", 10, Some(crate::ac_gate::BR_STATE_FORWARDING));
        h_ac.inject_lost_reply(
            DataplaneOp::SetAcPortState {
                ifindex: 10,
                blocked: true,
            },
            true,
        );
        let (mut ac_actor, ac_tx) = port_test_actor(
            dp_ac,
            ac_intent_for_port("eth2", rustbgpd_evpn::AcGateState::Blocked),
        );
        ac_actor.reconcile_once_for_test().await;
        assert_eq!(ac_actor.ac_gate_unconfirmed_ifindexes(), vec![10]);
        assert_eq!(h_ac.apply_count(), 1);

        h_ac.remove_bridge_port("eth2");
        h_ac.set_bridge_port("eth9", 10, Some(crate::ac_gate::BR_STATE_DISABLED));
        ac_tx.send(Arc::new(DataplaneIntent::empty())).unwrap();
        ac_actor.reconcile_once_for_test().await;
        assert_eq!(
            ac_actor.ac_gate_unconfirmed_ifindexes(),
            Vec::<u32>::new(),
            "recreated port under same ifindex must drop old ac_gate_unconfirmed"
        );
        assert_eq!(
            h_ac.apply_count(),
            1,
            "must never write to recreated AC port under same ifindex"
        );
        ac_actor.drain().await;
        assert!(ac_actor.last_drain_ports_clean());
        assert_eq!(h_ac.apply_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn vanished_unconfirmed_port_is_dropped_cleanly_on_drain() {
        let dp_gone = crate::in_memory::InMemoryDataplane::new();
        let h_gone = dp_gone.handle();
        h_gone.set_bridge_port("eth2", 10, Some(crate::ac_gate::BR_STATE_FORWARDING));
        h_gone.inject_lost_reply(
            DataplaneOp::SetAcPortState {
                ifindex: 10,
                blocked: true,
            },
            true,
        );
        let (mut gone_actor, _gone_tx) = port_test_actor(
            dp_gone,
            ac_intent_for_port("eth2", rustbgpd_evpn::AcGateState::Blocked),
        );
        gone_actor.reconcile_once_for_test().await;
        assert_eq!(gone_actor.ac_gate_unconfirmed_ifindexes(), vec![10]);
        h_gone.remove_bridge_port("eth2");
        gone_actor.drain().await;
        assert!(gone_actor.last_drain_ports_clean());
        assert_eq!(
            gone_actor.ac_gate_unconfirmed_ifindexes(),
            Vec::<u32>::new()
        );
        assert_eq!(h_gone.apply_count(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn unreported_flood_flags_on_unconfirmed_bum_port_retry_with_backoff_and_stop_after_ack()
    {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10]));
        let partial_flags = crate::bum_filter::ObservedBumPortFlags {
            unicast_flood: Some(false),
            multicast_flood: Some(false),
            broadcast_flood: None,
        };
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            partial_flags,
        );
        handle.inject_lost_reply(
            DataplaneOp::SetBumPortFlags {
                ifindex: 10,
                flags: crate::bum_filter::BumPortFlags::suppress_all(),
            },
            false,
        );
        let (mut actor, _intent_tx) = port_test_actor(
            dp,
            bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
        );

        // Pass 1: unconfirmed write enters bum_unconfirmed.
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), vec![10]);
        assert_eq!(handle.apply_count(), 1);

        // Pass 2 before backoff: unreported broadcast_flood cannot settle, and
        // backoff prevents a tight loop (0 writes).
        tokio::time::advance(Duration::from_millis(10)).await;
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), vec![10]);
        assert_eq!(handle.apply_count(), 1);

        // Pass 3 after backoff: retry gets confirmed ACK -> clears bum_unconfirmed.
        tokio::time::advance(Duration::from_secs(2)).await;
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(handle.apply_count(), 2);

        // Partly reported flags prove nothing: even if the kernel continues
        // omitting broadcast_flood on later dumps,
        // the confirmed port trusts `last_bum_plan` and emits zero rewrites.
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            partial_flags,
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        actor.reconcile_once_for_test().await;
        actor.reconcile_once_for_test().await;
        assert_eq!(actor.bum_unconfirmed_ifindexes(), Vec::<u32>::new());
        assert_eq!(handle.apply_count(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn ac_gate_failed_unblock_still_restores_disabled_port_on_shutdown() {
        for unconfirmed in [false, true] {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            handle.set_bridge_port("eth2", 10, Some(crate::ac_gate::BR_STATE_FORWARDING));
            let (mut actor, intent_tx) = port_test_actor(
                dp,
                ac_intent_for_port("eth2", rustbgpd_evpn::AcGateState::Blocked),
            );

            // Pass 1: block eth2 -> confirmed BR_STATE_DISABLED in kernel.
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.ac_port_states().get(&10), Some(&true));
            assert_eq!(handle.apply_count(), 1);

            // Pass 2: ES transitions to Forwarding while still managed, and the
            // unblock write fails (Io or Unconfirmed not-applied).
            let unblock_op = DataplaneOp::SetAcPortState {
                ifindex: 10,
                blocked: false,
            };
            if unconfirmed {
                handle.inject_lost_reply(unblock_op, false);
            } else {
                handle.inject_failure_io(Some(unblock_op));
            }
            intent_tx
                .send(Arc::new(ac_intent_for_port(
                    "eth2",
                    rustbgpd_evpn::AcGateState::Forwarding,
                )))
                .unwrap();
            actor.reconcile_once_for_test().await;
            assert_eq!(handle.apply_count(), 2);
            assert_eq!(
                handle.ac_port_states().get(&10),
                Some(&true),
                "kernel port is still BR_STATE_DISABLED after failed unblock"
            );

            // Immediate shutdown MUST restore eth2 to BR_STATE_FORWARDING.
            actor.drain().await;
            assert!(actor.last_drain_ports_clean());
            assert_eq!(
                handle.ac_port_states().get(&10),
                Some(&false),
                "shutdown drain must restore still-disabled AC port (unconfirmed={unconfirmed})"
            );
            assert_eq!(handle.apply_count(), 3);
        }
    }

    struct WarnMessages {
        messages: Arc<std::sync::Mutex<Vec<String>>>,
        /// The least severe level to keep.
        level: tracing::Level,
        /// With a single registered dispatcher, tracing-core asks only the
        /// calling thread's default when it caches a callsite. A parallel test
        /// without a subscriber could then turn a warning off for everyone.
        _second: tracing::Dispatch,
    }

    impl WarnMessages {
        fn new() -> (Self, Arc<std::sync::Mutex<Vec<String>>>) {
            Self::with_level(tracing::Level::WARN)
        }

        fn with_level(level: tracing::Level) -> (Self, Arc<std::sync::Mutex<Vec<String>>>) {
            let messages = Arc::new(std::sync::Mutex::new(Vec::new()));
            (
                Self {
                    messages: Arc::clone(&messages),
                    level,
                    _second: tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()),
                },
                messages,
            )
        }
    }

    struct MessageVisitor(String);

    impl tracing::field::Visit for MessageVisitor {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.0.push_str(value);
            }
        }
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = match field.name() {
                "message" => write!(self.0, "{value:?}"),
                name => write!(self.0, " {name}={value:?}"),
            };
        }
    }

    impl tracing::Subscriber for WarnMessages {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            if *event.metadata().level() <= self.level {
                let mut visitor = MessageVisitor(String::new());
                event.record(&mut visitor);
                self.messages.lock().unwrap().push(visitor.0);
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[test]
    fn warn_messages_sees_a_callsite_first_hit_on_another_thread() {
        fn hit() {
            tracing::warn!("first hit without a subscriber");
        }
        let (sub, warns) = WarnMessages::new();
        let dispatch = tracing::Dispatch::new(sub);
        std::thread::spawn(hit).join().unwrap();
        tracing::dispatcher::with_default(&dispatch, hit);
        assert_eq!(warns.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_never_reports_clean_on_dump_failure_or_interrupted_dump() {
        use tracing::instrument::WithSubscriber as _;

        // (a) Dump failure during drain while BUM port is unconfirmed.
        {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            handle.set_links(port_test_bridge_links("br100", vec![10]));
            handle.set_bridge_port_with_flags(
                "eth2",
                10,
                Some(crate::ac_gate::BR_STATE_FORWARDING),
                crate::bum_filter::ObservedBumPortFlags::from_flags(
                    crate::bum_filter::BumPortFlags::allow_all(),
                ),
            );
            handle.inject_lost_reply(
                DataplaneOp::SetBumPortFlags {
                    ifindex: 10,
                    flags: crate::bum_filter::BumPortFlags::suppress_all(),
                },
                true,
            );
            let (mut actor, _tx) = port_test_actor(
                dp,
                bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
            );
            actor.reconcile_once_for_test().await;
            handle.inject_snapshot_dump_failure();

            let (sub, warns) = WarnMessages::new();
            actor.drain().with_subscriber(sub).await;
            assert!(!actor.last_drain_ports_clean());
            assert_eq!(actor.bum_unconfirmed_ifindexes(), vec![10]);
            let warns = warns.lock().unwrap();
            assert!(
                warns
                    .iter()
                    .any(|m| m.contains("kernel dump failed during drain")),
                "expected dump-failure WARN, got {warns:?}"
            );
            assert!(
                warns.iter().any(|m| m.contains(
                    "shutdown left bridge-port BUM or AC-gate restore incomplete or unconfirmed"
                )),
                "expected shutdown incomplete WARN, got {warns:?}"
            );
        }

        // (b) Interrupted dump during drain while AC port is unconfirmed.
        {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            handle.set_bridge_port("eth2", 10, Some(crate::ac_gate::BR_STATE_FORWARDING));
            handle.inject_lost_reply(
                DataplaneOp::SetAcPortState {
                    ifindex: 10,
                    blocked: true,
                },
                true,
            );
            let (mut actor, _tx) = port_test_actor(
                dp,
                ac_intent_for_port("eth2", rustbgpd_evpn::AcGateState::Blocked),
            );
            actor.reconcile_once_for_test().await;
            handle.set_link_dump_incomplete(true);

            let (sub, warns) = WarnMessages::new();
            actor.drain().with_subscriber(sub).await;
            assert!(!actor.last_drain_ports_clean());
            assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), vec![10]);
            assert_eq!(
                handle.apply_count(),
                1,
                "interrupted dump must not emit restore writes to unverified ports"
            );
            let warns = warns.lock().unwrap();
            assert!(
                warns
                    .iter()
                    .any(|m| m.contains("kernel link dump was interrupted during drain")),
                "expected interrupted-dump WARN, got {warns:?}"
            );
            assert!(
                warns.iter().any(|m| m.contains(
                    "shutdown left bridge-port BUM or AC-gate restore incomplete or unconfirmed"
                )),
                "expected shutdown incomplete WARN, got {warns:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_logs_warn_and_marks_unclean_on_failed_or_unconfirmed_port_restore() {
        use tracing::instrument::WithSubscriber as _;

        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10]));
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        handle.set_bridge_port("eth3", 11, Some(crate::ac_gate::BR_STATE_FORWARDING));

        let mut bum = rustbgpd_evpn::BumEnforcementTable::new();
        bum.insert(
            rustbgpd_evpn::EthernetSegmentIdentifier::new([1; 10]),
            EvpnInstanceId::new(100).unwrap(),
            rustbgpd_evpn::DfRole::NonDf,
            "br100".to_string(),
        );
        bum.set_ac_gate(
            rustbgpd_evpn::EthernetSegmentIdentifier::new([2; 10]),
            "eth3".to_string(),
            rustbgpd_evpn::AcGateState::Blocked,
        );
        let mut intent = DataplaneIntent::empty();
        intent.bum_enforcement = Arc::new(bum);
        let (mut actor, _tx) = port_test_actor(dp, intent);
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 2);

        handle.inject_failure_io(Some(DataplaneOp::SetBumPortFlags {
            ifindex: 10,
            flags: crate::bum_filter::BumPortFlags::allow_all(),
        }));
        handle.inject_lost_reply(
            DataplaneOp::SetAcPortState {
                ifindex: 11,
                blocked: false,
            },
            false,
        );

        let (sub, warns) = WarnMessages::new();
        actor.drain().with_subscriber(sub).await;
        assert!(!actor.last_drain_ports_clean());
        assert_eq!(actor.ac_gate_unconfirmed_ifindexes(), vec![11]);
        let warns = warns.lock().unwrap();
        assert!(
            warns
                .iter()
                .any(|m| m.contains("BUM restore during drain failed")),
            "expected BUM restore failure WARN, got {warns:?}"
        );
        assert!(
            warns
                .iter()
                .any(|m| m.contains("AC-gate restore during drain failed")),
            "expected AC-gate restore failure WARN, got {warns:?}"
        );
        assert!(
            warns.iter().any(|m| m.contains(
                "shutdown left bridge-port BUM or AC-gate restore incomplete or unconfirmed"
            )),
            "expected shutdown incomplete WARN, got {warns:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_dump_confirmed_bum_port_still_restores_on_immediate_shutdown() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10]));
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        // Pass 1 sees eth2 on an interrupted link dump and confirms the suppress write.
        handle.set_link_dump_incomplete(true);
        let (mut actor, _tx) = port_test_actor(
            dp,
            bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
        );
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 1);
        assert_eq!(
            handle.bum_port_flags().get(&10),
            Some(&crate::bum_filter::BumPortFlags::suppress_all())
        );

        // Immediate shutdown on a complete dump must recognize eth2 and restore it
        // instead of dropping it as replaced and leaving it suppressed.
        handle.set_link_dump_incomplete(false);
        actor.drain().await;
        assert!(actor.last_drain_ports_clean());
        assert_eq!(handle.apply_count(), 2);
        assert_eq!(
            handle.bum_port_flags().get(&10),
            Some(&crate::bum_filter::BumPortFlags::allow_all())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn replaced_port_same_ifindex_still_planned_is_written_as_new_port() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10]));
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        let (mut actor, _tx) = port_test_actor(
            dp,
            bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
        );

        // Pass 1: eth2 (ifindex 10) is confirmed suppressed.
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 1);

        // Port eth2 is deleted and eth9 appears on br100 with the SAME ifindex 10
        // and fresh allow_all flags; desired flags are still suppress_all.
        handle.remove_bridge_port("eth2");
        handle.set_bridge_port_with_flags(
            "eth9",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        actor.reconcile_once_for_test().await;
        assert_eq!(
            handle.apply_count(),
            2,
            "new port reusing the same ifindex must receive its own SetBumPortFlags write"
        );
        assert_eq!(
            handle.bum_port_flags().get(&10),
            Some(&crate::bum_filter::BumPortFlags::suppress_all())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn vanished_port_drops_bum_and_ac_gate_permanent_failures_for_reused_ifindex() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10]));
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        let mut bum = rustbgpd_evpn::BumEnforcementTable::new();
        bum.insert(
            rustbgpd_evpn::EthernetSegmentIdentifier::new([1; 10]),
            EvpnInstanceId::new(100).unwrap(),
            rustbgpd_evpn::DfRole::NonDf,
            "br100".to_string(),
        );
        bum.set_ac_gate(
            rustbgpd_evpn::EthernetSegmentIdentifier::new([2; 10]),
            "eth2".to_string(),
            rustbgpd_evpn::AcGateState::Blocked,
        );
        let mut intent = DataplaneIntent::empty();
        intent.bum_enforcement = Arc::new(bum);
        let (mut actor, _tx) = port_test_actor(dp, intent);
        handle.inject_failure_permission_denied(Some(suppress_eth2()));
        handle.inject_failure_link_not_found(DataplaneOp::SetAcPortState {
            ifindex: 10,
            blocked: true,
        });
        actor.reconcile_once_for_test().await;
        assert!(actor.state.bum_permanent_failures.contains_key(&10));
        assert!(actor.state.ac_gate_permanent_failures.contains_key(&10));

        handle.set_links(port_test_bridge_links("br100", Vec::new()));
        handle.remove_bridge_port("eth2");
        actor.reconcile_once_for_test().await;
        assert!(
            !actor.state.bum_permanent_failures.contains_key(&10),
            "vanished port must not keep its BUM suppression for a later ifindex"
        );
        assert!(
            !actor.state.ac_gate_permanent_failures.contains_key(&10),
            "vanished port must not keep its AC-gate suppression for a later ifindex"
        );

        assert!(
            handle.bum_port_flags().is_empty() && handle.ac_port_states().is_empty(),
            "no port write may be recorded before the port returns"
        );

        handle.set_links(port_test_bridge_links("br100", vec![10]));
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        actor.reconcile_once_for_test().await;
        assert_eq!(
            handle.bum_port_flags().get(&10),
            Some(&crate::bum_filter::BumPortFlags::suppress_all())
        );
        assert_eq!(handle.ac_port_states().get(&10), Some(&true));
    }

    #[tokio::test(start_paused = true)]
    async fn observe_only_shutdown_emits_no_port_restore_warning() {
        use tracing::instrument::WithSubscriber as _;

        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10]));
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        handle.set_bridge_port("eth3", 11, Some(crate::ac_gate::BR_STATE_FORWARDING));

        let mut bum = rustbgpd_evpn::BumEnforcementTable::new();
        bum.insert(
            rustbgpd_evpn::EthernetSegmentIdentifier::new([1; 10]),
            EvpnInstanceId::new(100).unwrap(),
            rustbgpd_evpn::DfRole::NonDf,
            "br100".to_string(),
        );
        bum.set_ac_gate(
            rustbgpd_evpn::EthernetSegmentIdentifier::new([2; 10]),
            "eth3".to_string(),
            rustbgpd_evpn::AcGateState::Blocked,
        );
        let mut intent = DataplaneIntent::empty();
        intent.bum_enforcement = Arc::new(bum);

        let (_intent_tx, intent_rx) = tokio::sync::watch::channel(Arc::new(intent));
        let (report_tx, _report_rx) = tokio::sync::mpsc::channel(16);
        let mut config = ReconcileActorConfig::for_tests();
        config.apply_bum_enforcement = false;
        let mut actor = ReconcileActor::new(
            config,
            dp,
            intent_rx,
            report_tx,
            tokio_util::sync::CancellationToken::new(),
        );
        // Pass 1 populates observe-only `last_bum_plan` and `last_ac_gate_managed`
        // without touching the kernel.
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 0);

        // Give drain() an owned FDB entry so it does not short-circuit before the
        // shutdown summary check.
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x09]);
        let dst: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        handle.pre_load_fdb(
            vni,
            crate::snapshot::KernelFdbEntry {
                mac,
                vlan: None,
                dst: Some(dst),
                nh_id: None,
                protocol: None,
                flags: crate::snapshot::KernelFdbFlags {
                    extern_learn: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        actor.state.owned.record_applied(
            vni,
            mac,
            OwnedEntry {
                vlan: None,
                kind: OwnedEntryKind::SingleDst {
                    dst,
                    mobility_seq: None,
                },
            },
        );

        let (sub, warns) = WarnMessages::new();
        actor.drain().with_subscriber(sub).await;
        assert!(actor.last_drain_ports_clean());
        let warns = warns.lock().unwrap();
        assert!(
            !warns.iter().any(|m| m.contains("bridge-port")),
            "observe-only shutdown must not warn about untouched ports, got {warns:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn interrupted_dump_skips_bum_write_when_observed_port_name_differs() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", vec![10]));
        handle.set_bridge_port_with_flags(
            "eth2",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        let (mut actor, intent_tx) = port_test_actor(
            dp,
            bum_intent_for_bridge("br100", rustbgpd_evpn::DfRole::NonDf),
        );

        // Pass 1 (NonDf) -> Pass 2 (Df): eth2 is recorded as allow_all with name "eth2".
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 1);
        intent_tx
            .send(Arc::new(bum_intent_for_bridge(
                "br100",
                rustbgpd_evpn::DfRole::Df,
            )))
            .unwrap();
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 2);
        assert_eq!(
            handle.bum_port_flags().get(&10),
            Some(&crate::bum_filter::BumPortFlags::allow_all())
        );

        // eth2 is replaced by eth9 under the same ifindex 10 while role flips to NonDf,
        // and Pass 3 arrives on an interrupted link dump. The mismatched port must NOT
        // be written while the old name ("eth2") cannot be replaced.
        handle.remove_bridge_port("eth2");
        handle.set_bridge_port_with_flags(
            "eth9",
            10,
            Some(crate::ac_gate::BR_STATE_FORWARDING),
            crate::bum_filter::ObservedBumPortFlags::from_flags(
                crate::bum_filter::BumPortFlags::allow_all(),
            ),
        );
        intent_tx
            .send(Arc::new(bum_intent_for_bridge(
                "br100",
                rustbgpd_evpn::DfRole::NonDf,
            )))
            .unwrap();
        handle.set_link_dump_incomplete(true);
        actor.reconcile_once_for_test().await;
        assert_eq!(
            handle.apply_count(),
            2,
            "interrupted dump must skip BUM write when observed port name differs from recorded name"
        );
        assert_eq!(
            handle.bum_port_flags().get(&10),
            Some(&crate::bum_filter::BumPortFlags::allow_all())
        );

        // Once a complete dump arrives, eth9 is adopted, suppressed, and cleanly restored on drain.
        handle.set_link_dump_incomplete(false);
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 3);
        assert_eq!(
            handle.bum_port_flags().get(&10),
            Some(&crate::bum_filter::BumPortFlags::suppress_all())
        );
        actor.drain().await;
        assert!(actor.last_drain_ports_clean());
        assert_eq!(handle.apply_count(), 4);
        assert_eq!(
            handle.bum_port_flags().get(&10),
            Some(&crate::bum_filter::BumPortFlags::allow_all())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn unconfirmed_managed_netdev_and_fdb_pass_stop_and_next_pass_recovery() {
        // (A) Unconfirmed managed-netdev op withholds a second managed-netdev op in
        // the same pass, never enters `pending_fdb_attempt`, and both complete next pass.
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let mut intent = DataplaneIntent::empty();
        intent.managed_netdevs = Arc::new(ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br-a".to_string(), false), ("br-b".to_string(), false)]),
            BTreeMap::new(),
        ));
        let create_a = DataplaneOp::CreateManagedBridge {
            name: "br-a".to_string(),
            vlan_filtering: false,
            ownership_stamp: "rustbgpd:bridge:leaf-1:br-a".to_string(),
        };
        handle.inject_lost_reply(create_a, false);
        let (mut actor, _intent_tx) = port_test_actor(dp, intent);

        actor.reconcile_once_for_test().await;
        assert_eq!(
            handle.apply_count(),
            1,
            "second managed-netdev op must be withheld in the same pass after Unconfirmed"
        );
        assert!(
            actor.state.pending_fdb_attempt.is_none(),
            "a managed-netdev write must never enter pending_fdb_attempt"
        );

        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        actor.reconcile_once_for_test().await;
        assert_eq!(handle.apply_count(), 3);
        let snap = handle.kernel_snapshot();
        assert!(snap.links.contains_key("br-a"));
        assert!(snap.links.contains_key("br-b"));
        assert!(actor.state.pending_fdb_attempt.is_none());

        // (C) Unconfirmed device write holds back later FDB, flood and port writes in
        // `apply_plan`, and never puts the device write in `pending_fdb_attempt`.
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let vni100 = EvpnInstanceId::new(100).unwrap();
        let create_c = DataplaneOp::CreateManagedBridge {
            name: "br-c".to_string(),
            vlan_filtering: false,
            ownership_stamp: "rustbgpd:bridge:leaf-1:br-c".to_string(),
        };
        handle.inject_lost_reply(create_c.clone(), false);
        let (mut actor, _intent_tx) = port_test_actor(dp, DataplaneIntent::empty());
        let plan = Plan {
            ops: vec![
                create_c,
                DataplaneOp::AddRemoteFdb {
                    vni: vni100,
                    mac: MacAddress::new([0x02, 0, 0, 0, 0, 9]),
                    vlan: None,
                    dst: "10.0.0.2".parse().unwrap(),
                },
                DataplaneOp::SetBumPortFlags {
                    ifindex: 10,
                    flags: crate::bum_filter::BumPortFlags::suppress_all(),
                },
                DataplaneOp::SetAcPortState {
                    ifindex: 10,
                    blocked: true,
                },
            ],
            ..Default::default()
        };
        let (applied, failed) = actor
            .apply_plan(
                &plan,
                &RemoteMacTable::default(),
                &KernelSnapshot::new(),
                &SelfOnlyRows::new(),
                &FdbKeySet::new(),
            )
            .await;
        assert_eq!(applied.len(), 0);
        assert_eq!(failed.len(), 1);
        assert_eq!(
            handle.apply_count(),
            1,
            "FDB, flood and port writes after an unconfirmed device write must be withheld"
        );
        assert!(actor.state.pending_fdb_attempt.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn unconfirmed_fdb_holds_back_managed_netdev_and_next_pass_runs_both() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", Vec::new()));
        let vni100 = EvpnInstanceId::new(100).unwrap();
        handle.set_probe(vni100, InstanceProbe::Ready);
        let mut instances = EvpnInstanceTable::new();
        instances
            .insert(
                EvpnInstance::new(
                    vni100,
                    rustbgpd_evpn::RouteDistinguisher::new([0, 0, 0, 1, 0, 0, 0, 100]),
                    vec![rustbgpd_evpn::RouteTarget::TwoOctetAs {
                        asn: 65000,
                        value: 100,
                    }],
                    "10.0.0.1".parse().unwrap(),
                    Some("br100".to_string()),
                    false,
                )
                .unwrap(),
            )
            .unwrap();
        let instances = Arc::new(instances);
        let single_homed = |ip: &str| rustbgpd_evpn::RemoteMacEntry {
            remote_vtep_ip: ip.parse().unwrap(),
            mobility_sequence: None,
            alias_vtep_ips: Vec::new(),
            alias_group_key: None,
            single_active_backup_vtep_ip: None,
            source: rustbgpd_evpn::RemoteMacSource::EvpnRibBestPath,
        };
        let mut macs1 = RemoteMacTable::builder();
        macs1
            .insert(
                vni100,
                MacAddress::new([0x02, 0, 0, 0, 0, 1]),
                single_homed("10.0.0.2"),
            )
            .unwrap();
        let mut intent1 = DataplaneIntent::empty();
        intent1.instances = Arc::clone(&instances);
        intent1.remote_macs = Arc::new(macs1.build());
        intent1.managed_netdevs = Arc::new(ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br200".to_string(), false)]),
            BTreeMap::new(),
        ));
        handle.inject_lost_reply(
            DataplaneOp::AddRemoteFdb {
                vni: vni100,
                mac: MacAddress::new([0x02, 0, 0, 0, 0, 1]),
                vlan: None,
                dst: "10.0.0.2".parse().unwrap(),
            },
            true,
        );
        let (mut actor, intent_tx) = port_test_actor(dp, intent1);
        actor.reconcile_once_for_test().await;
        assert_eq!(
            handle.apply_count(),
            1,
            "unconfirmed FDB write must hold back managed-netdev op in the same pass"
        );
        assert!(actor.state.pending_fdb_attempt.is_some());
        assert!(!handle.kernel_snapshot().links.contains_key("br200"));

        // Next pass: add a second MAC; FDB settles and BOTH the new MAC and br200 proceed.
        let mut macs2 = RemoteMacTable::builder();
        macs2
            .insert(
                vni100,
                MacAddress::new([0x02, 0, 0, 0, 0, 1]),
                single_homed("10.0.0.2"),
            )
            .unwrap();
        macs2
            .insert(
                vni100,
                MacAddress::new([0x02, 0, 0, 0, 0, 2]),
                single_homed("10.0.0.2"),
            )
            .unwrap();
        let mut intent2 = DataplaneIntent::empty();
        intent2.generation = 1;
        intent2.instances = instances;
        intent2.remote_macs = Arc::new(macs2.build());
        intent2.managed_netdevs = Arc::new(ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br200".to_string(), false)]),
            BTreeMap::new(),
        ));
        intent_tx.send(Arc::new(intent2)).unwrap();
        actor.reconcile_once_for_test().await;
        assert!(actor.state.pending_fdb_attempt.is_none());
        let snap = handle.kernel_snapshot();
        assert!(snap.links.contains_key("br200"));
        assert!(
            snap.iter_fdb()
                .any(|((_, m), _)| m == MacAddress::new([0x02, 0, 0, 0, 0, 2]))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn pending_fdb_attempt_from_earlier_self_repair_holds_back_managed_netdevs() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let (mut actor, _intent_tx) = port_test_actor(dp, DataplaneIntent::empty());
        actor.state.pending_fdb_attempt = Some(PendingFdbAttempt::SelfLeg {
            vni: EvpnInstanceId::new(100).unwrap(),
            mac: MacAddress::new([0x02, 0, 0, 0, 0, 1]),
            vlan: None,
            expected: None,
            want: Some("10.0.0.2".parse().unwrap()),
            receipt: SelfReceiptAction::Own,
        });
        let plan = Plan {
            ops: vec![DataplaneOp::CreateManagedBridge {
                name: "br-self".to_string(),
                vlan_filtering: false,
                ownership_stamp: "rustbgpd:bridge:leaf-1:br-self".to_string(),
            }],
            ..Default::default()
        };
        let (applied, failed) = actor
            .apply_plan(
                &plan,
                &RemoteMacTable::default(),
                &KernelSnapshot::new(),
                &SelfOnlyRows::new(),
                &FdbKeySet::new(),
            )
            .await;
        assert_eq!(applied.len(), 0);
        assert_eq!(failed.len(), 0);
        assert_eq!(
            handle.apply_count(),
            0,
            "an earlier lost SELF repair reply in the same pass must hold back managed-netdev writes"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn vlan_read_timeout_before_fdb_write_never_sets_pending_attempt_and_retries() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_links(port_test_bridge_links("br100", Vec::new()));
        let vni100 = EvpnInstanceId::new(100).unwrap();
        handle.set_probe(vni100, InstanceProbe::Ready);
        let mut instances = EvpnInstanceTable::new();
        instances
            .insert(
                EvpnInstance::new(
                    vni100,
                    rustbgpd_evpn::RouteDistinguisher::new([0, 0, 0, 1, 0, 0, 0, 100]),
                    vec![rustbgpd_evpn::RouteTarget::TwoOctetAs {
                        asn: 65000,
                        value: 100,
                    }],
                    "10.0.0.1".parse().unwrap(),
                    Some("br100".to_string()),
                    false,
                )
                .unwrap(),
            )
            .unwrap();
        let single_homed = |ip: &str| rustbgpd_evpn::RemoteMacEntry {
            remote_vtep_ip: ip.parse().unwrap(),
            mobility_sequence: None,
            alias_vtep_ips: Vec::new(),
            alias_group_key: None,
            single_active_backup_vtep_ip: None,
            source: rustbgpd_evpn::RemoteMacSource::EvpnRibBestPath,
        };
        let mac1 = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
        let mac2 = MacAddress::new([0x02, 0, 0, 0, 0, 2]);
        let mut remote_table = RemoteMacTable::builder();
        remote_table
            .insert(vni100, mac1, single_homed("10.0.0.2"))
            .unwrap();
        remote_table
            .insert(vni100, mac2, single_homed("10.0.0.2"))
            .unwrap();
        let mut intent = DataplaneIntent::empty();
        intent.instances = Arc::new(instances);
        intent.remote_macs = Arc::new(remote_table.build());
        intent.managed_netdevs = Arc::new(ManagedNetdevTable::from_maps(
            "leaf-1".to_string(),
            BTreeMap::from([("br200".to_string(), false)]),
            BTreeMap::new(),
        ));

        // Drive the real `run_port_vlan_dump` timeout that FDB pre-write guards
        // (`read_guard_rows` / `confirm_fdb_vxlan_target`) propagate before any
        // FDB write is sent.
        let timeout_err = crate::linux::run_port_vlan_dump(
            crate::linux::LOOKUP_TIMEOUT,
            1,
            6,
            std::future::ready(Ok(())),
            std::future::pending,
        )
        .await
        .expect_err("silent port VLAN dump must time out");
        let add_mac1 = DataplaneOp::AddRemoteFdb {
            vni: vni100,
            mac: mac1,
            vlan: None,
            dst: "10.0.0.2".parse().unwrap(),
        };
        match &timeout_err {
            DataplaneError::Unanswered(msg) => {
                handle.inject_failure_unanswered(Some(add_mac1), msg);
            }
            DataplaneError::Unconfirmed(_) => {
                handle.inject_lost_reply(add_mac1, false);
            }
            other => panic!("unexpected VLAN timeout error: {other:?}"),
        }

        let (mut actor, _intent_tx) = port_test_actor(dp, intent);
        actor.reconcile_once_for_test().await;

        assert!(
            actor.state.pending_fdb_attempt.is_none(),
            "VLAN read timeout before an FDB write must never record pending_fdb_attempt"
        );
        assert_eq!(
            handle.apply_count(),
            1,
            "VLAN read timeout must stop the pass before mac2 or br200"
        );
        let snap = handle.kernel_snapshot();
        assert!(
            !snap.iter_fdb().any(|((_, m), _)| m == mac1 || m == mac2),
            "nothing may be written to the kernel when pre-write VLAN read times out"
        );
        assert!(!snap.links.contains_key("br200"));

        // Next pass after FDB retry backoff installs both MACs and br200.
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        actor.reconcile_once_for_test().await;
        assert!(actor.state.pending_fdb_attempt.is_none());
        let snap = handle.kernel_snapshot();
        assert!(snap.iter_fdb().any(|((_, m), _)| m == mac1));
        assert!(snap.iter_fdb().any(|((_, m), _)| m == mac2));
        assert!(snap.links.contains_key("br200"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn post_write_svd_vlan_read_timeout_maps_to_unconfirmed_and_stops_pass() {
        let mut eexist = netlink_packet_core::ErrorMessage::default();
        eexist.code = std::num::NonZeroI32::new(-libc::EEXIST);
        let binding = rustbgpd_evpn::ManagedSvdVxlanBinding {
            bridge_vlan: 100,
            vni: 10100,
        };
        let post_write_err = crate::linux::settle_svd_tunnel_add(
            Err(rtnetlink::Error::NetlinkError(eexist)),
            binding,
            || {
                crate::linux::run_port_vlan_dump(
                    crate::linux::LOOKUP_TIMEOUT,
                    1,
                    11,
                    std::future::ready(Ok(())),
                    std::future::pending,
                )
            },
        )
        .await
        .expect_err("timed-out post-write SVD VLAN check must fail");
        assert!(
            matches!(post_write_err, DataplaneError::Unconfirmed(_)),
            "post-write SVD VLAN read timeout must report Unconfirmed: {post_write_err:?}"
        );

        // Feed that Unconfirmed outcome through `apply_plan` alongside a later
        // managed-device write and an FDB write: both later writes are withheld,
        // `pending_fdb_attempt` stays empty, and the next pass converges.
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        let svd_spec = rustbgpd_evpn::ManagedSvdVxlanNetdevSpec {
            bridge: "br-svd".to_string(),
            local_ip: Some("10.0.0.1".parse().unwrap()),
            dstport: 4789,
            bindings: vec![binding],
        };
        let create_svd = DataplaneOp::CreateManagedSvdVxlan {
            name: "vxlan-svd".to_string(),
            spec: svd_spec,
            ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxlan-svd".to_string(),
        };
        handle.inject_lost_reply(create_svd.clone(), false);
        let (mut actor, _intent_tx) = port_test_actor(dp, DataplaneIntent::empty());
        let plan = Plan {
            ops: vec![
                create_svd,
                DataplaneOp::CreateManagedBridge {
                    name: "br-after".to_string(),
                    vlan_filtering: false,
                    ownership_stamp: "rustbgpd:bridge:leaf-1:br-after".to_string(),
                },
                DataplaneOp::AddRemoteFdb {
                    vni: EvpnInstanceId::new(100).unwrap(),
                    mac: MacAddress::new([0x02, 0, 0, 0, 0, 9]),
                    vlan: None,
                    dst: "10.0.0.2".parse().unwrap(),
                },
            ],
            ..Default::default()
        };
        let (applied, failed) = actor
            .apply_plan(
                &plan,
                &RemoteMacTable::default(),
                &KernelSnapshot::new(),
                &SelfOnlyRows::new(),
                &FdbKeySet::new(),
            )
            .await;
        assert_eq!(applied.len(), 0);
        assert_eq!(failed.len(), 1);
        assert_eq!(
            handle.apply_count(),
            1,
            "Unconfirmed post-write SVD check must withhold later managed and FDB writes"
        );
        assert!(actor.state.pending_fdb_attempt.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn managed_netdev_lost_reply_converges_on_next_complete_dump() {
        for applied in [true, false] {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            let create_br = DataplaneOp::CreateManagedBridge {
                name: "br-conv".to_string(),
                vlan_filtering: true,
                ownership_stamp: "rustbgpd:bridge:leaf-1:br-conv".to_string(),
            };
            let mut intent = DataplaneIntent::empty();
            intent.managed_netdevs = Arc::new(ManagedNetdevTable::from_maps(
                "leaf-1".to_string(),
                BTreeMap::from([("br-conv".to_string(), true)]),
                BTreeMap::new(),
            ));
            handle.inject_lost_reply(create_br, applied);
            let (mut actor, intent_tx) = port_test_actor(dp, intent);

            // Pass 1: create reply lost.
            actor.reconcile_once_for_test().await;
            assert!(actor.state.pending_fdb_attempt.is_none());
            tokio::time::advance(std::time::Duration::from_secs(30)).await;
            actor.reconcile_once_for_test().await;
            assert!(
                handle.kernel_snapshot().links.contains_key("br-conv"),
                "CreateManagedBridge (applied={applied}) did not converge"
            );

            // Remove bridge with lost reply (applied and not applied).
            let remove_br = DataplaneOp::RemoveManagedBridge {
                name: "br-conv".to_string(),
                ownership_stamp: "rustbgpd:bridge:leaf-1:br-conv".to_string(),
            };
            handle.inject_lost_reply(remove_br, applied);
            let mut empty_intent = DataplaneIntent::empty();
            empty_intent.generation = 1;
            empty_intent.managed_netdevs = Arc::new(ManagedNetdevTable::from_maps(
                "leaf-1".to_string(),
                BTreeMap::new(),
                BTreeMap::new(),
            ));
            intent_tx.send(Arc::new(empty_intent)).unwrap();
            actor.reconcile_once_for_test().await;
            assert!(actor.state.pending_fdb_attempt.is_none());
            tokio::time::advance(std::time::Duration::from_secs(30)).await;
            actor.reconcile_once_for_test().await;
            assert!(
                !handle.kernel_snapshot().links.contains_key("br-conv"),
                "RemoveManagedBridge (applied={applied}) did not converge"
            );
        }

        // SVD VXLAN create lost reply (applied and not applied) converges on next dump.
        for applied in [true, false] {
            let dp = crate::in_memory::InMemoryDataplane::new();
            let handle = dp.handle();
            let svd_spec = rustbgpd_evpn::ManagedSvdVxlanNetdevSpec {
                bridge: "br-svd".to_string(),
                local_ip: Some("10.0.0.1".parse().unwrap()),
                dstport: 4789,
                bindings: vec![rustbgpd_evpn::ManagedSvdVxlanBinding {
                    bridge_vlan: 100,
                    vni: 10100,
                }],
            };
            let netdevs = ManagedNetdevTable::from_all_maps_with_svd(
                "leaf-1".to_string(),
                BTreeMap::from([("br-svd".to_string(), true)]),
                BTreeMap::new(),
                BTreeMap::from([("vxlan-svd".to_string(), svd_spec.clone())]),
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeMap::new(),
            );
            let mut intent = DataplaneIntent::empty();
            intent.managed_netdevs = Arc::new(netdevs);
            let (mut actor, _intent_tx) = port_test_actor(dp, intent);

            // Pass 1 creates the parent bridge; inject lost reply on SVD create.
            handle.inject_lost_reply(
                DataplaneOp::CreateManagedSvdVxlan {
                    name: "vxlan-svd".to_string(),
                    spec: svd_spec,
                    ownership_stamp: "rustbgpd:svd-vxlan:leaf-1:vxlan-svd".to_string(),
                },
                applied,
            );
            actor.reconcile_once_for_test().await;
            assert!(actor.state.pending_fdb_attempt.is_none());
            tokio::time::advance(std::time::Duration::from_secs(30)).await;
            actor.reconcile_once_for_test().await;
            assert!(
                handle.kernel_snapshot().vxlans.contains_key("vxlan-svd"),
                "CreateManagedSvdVxlan (applied={applied}) did not converge"
            );
        }
    }

    fn flood_test_actor(
        dp: crate::in_memory::InMemoryDataplane,
    ) -> (
        ReconcileActor<crate::in_memory::InMemoryDataplane>,
        tokio::sync::mpsc::Receiver<DataplaneReport>,
        tokio::sync::watch::Sender<std::sync::Arc<DataplaneIntent>>,
    ) {
        let (intent_tx, intent_rx) =
            tokio::sync::watch::channel(std::sync::Arc::new(DataplaneIntent::empty()));
        let (report_tx, report_rx) = tokio::sync::mpsc::channel(64);
        let mut config = ReconcileActorConfig::for_tests();
        config.apply_bum_enforcement = true;
        let actor = ReconcileActor::new(
            config,
            dp,
            intent_rx,
            report_tx,
            tokio_util::sync::CancellationToken::new(),
        );
        (actor, report_rx, intent_tx)
    }

    fn flood_intent_with_instance(
        intent_tx: &tokio::sync::watch::Sender<std::sync::Arc<DataplaneIntent>>,
        present: bool,
        generation: u64,
    ) {
        let mut intent = DataplaneIntent::empty();
        intent.generation = generation;
        if present {
            intent.instances = Arc::new(table([instance(100, "br100")]));
        }
        intent_tx.send_replace(Arc::new(intent));
    }
    fn startup_intent(groups: u8) -> DataplaneIntent {
        use rustbgpd_evpn::{
            EthernetSegmentIdentifier, EthernetTagId, RemoteMacEntry, RemoteMacSource,
        };
        let mut intent = DataplaneIntent::empty();
        intent.generation = 1;
        intent.instances = Arc::new(table([instance(100, "br100")]));
        let mut macs = RemoteMacTable::builder();
        for n in 0..=groups {
            macs.insert(
                vni(100),
                MacAddress::new([2, 0, 0, 0, 0, n]),
                RemoteMacEntry {
                    remote_vtep_ip: "10.0.0.2".parse().unwrap(),
                    mobility_sequence: None,
                    alias_vtep_ips: vec![],
                    alias_group_key: (n != 0)
                        .then_some((EthernetSegmentIdentifier::new([n; 10]), EthernetTagId(0))),
                    single_active_backup_vtep_ip: (n != 0).then(|| "10.0.0.3".parse().unwrap()),
                    source: RemoteMacSource::EvpnRibBestPath,
                },
            )
            .unwrap();
        }
        intent.remote_macs = Arc::new(macs.build());
        intent
    }

    #[cfg(target_os = "linux")]
    async fn startup_retry(replace: bool) {
        use crate::dataplane::KernelNexthopKind;
        let mut dp = crate::in_memory::InMemoryDataplane::new();
        dp.lose_group_ack = true;
        let h = dp.handle();
        h.set_probe(vni(100), InstanceProbe::Ready);
        let (mut actor, mut reports, tx) = flood_test_actor(dp);
        tx.send_replace(Arc::new(startup_intent(2)));
        actor.reconcile_once_for_test().await;
        assert_eq!(reports.try_recv().unwrap().failed.len(), 1);
        assert!(!actor.state.adoption_done);
        let (key, id) = {
            let (key, g) = actor.state.groups.iter_groups().next().unwrap();
            (*key, g.id)
        };
        let active = "10.0.0.2".parse().unwrap();
        let standby = "10.0.0.3".parse().unwrap();
        let held = if replace { active } else { standby };
        let held_id = actor.state.groups.vtep_nh(&held).unwrap().id;
        if replace {
            actor.dataplane.lose_group_ack = true;
            let res = apply_update_fdb_nhg_members(
                &mut actor.dataplane,
                &mut actor.state,
                key,
                &[standby],
                None,
            )
            .await;
            assert!(matches!(res, Err(DataplaneError::UnconfirmedNexthop(_))));
        }
        let before = h.nexthop_ops();
        assert!(
            matches!(&before[&id].kind,KernelNexthopKind::Group {member_ids} if !member_ids.contains(&held_id))
        );
        // The failed add is still backing off. A clean pass runs startup cleanup.
        actor.reconcile_once_for_test().await;
        assert!(actor.state.adoption_done);
        assert_eq!(actor.state.groups.vtep_nh(&held).unwrap().id, held_id);
        assert_eq!(h.nexthop_ops().get(&held_id), Some(&before[&held_id]));
        assert!(!actor.state.adopted_unreferenced.contains_key(&id));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn nexthop_startup_retry_preserves_standby() {
        startup_retry(false).await;
    }
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn nexthop_startup_retry_preserves_detached_member_after_lost_replace() {
        startup_retry(true).await;
    }

    /// The check creates the lost group but gets no answer. The next pass
    /// installs the refused MAC all the same.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn refused_mac_returns_after_an_unconfirmed_group_repair() {
        let dp = crate::in_memory::InMemoryDataplane::new();
        let h = dp.handle();
        h.set_probe(vni(100), InstanceProbe::Ready);
        let (mut actor, mut reports, tx) = flood_test_actor(dp);
        tx.send_replace(Arc::new(startup_intent(1)));
        actor.reconcile_once_for_test().await;
        assert!(actor.state.adoption_done);
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let id = h.kernel_fdb_nh_id(vni(100), mac).unwrap();
        h.force_remove_fdb(vni(100), None, mac);
        h.force_remove_nexthop_op(id).unwrap();
        while reports.try_recv().is_ok() {}
        actor.reconcile_once_for_test().await;
        assert_eq!(reports.try_recv().unwrap().failed.len(), 1);

        tokio::time::advance(actor.config.periodic_dump).await;
        actor.dataplane.lose_group_ack = true;
        actor.reconcile_once_for_test().await;
        assert!(!actor.dataplane.lose_group_ack, "no group was written");
        assert!(h.nexthop_ops().contains_key(&id));
        assert_eq!(h.kernel_fdb_nh_id(vni(100), mac), None);
        assert_eq!(actor.state.nhg_refusals_due, Some(Instant::now()));
        actor.reconcile_once_for_test().await;
        assert_eq!(h.kernel_fdb_nh_id(vni(100), mac), Some(id));
    }

    async fn missing_nexthop_inventory(l3: bool) {
        use crate::dataplane::{KernelNexthop, KernelNexthopKind};
        use crate::nh_id_alloc::{L3_VTEP_NH_TAG, VTEP_NH_TAG};
        use rustbgpd_evpn::ip_vrf::{RemoteIpPrefixEntry, RemoteIpPrefixTable};
        let mut dp = crate::in_memory::InMemoryDataplane::new();
        let h = dp.handle();
        let vrf = IpVrfId::new(101).unwrap();
        let rmac = MacAddress::new([2, 0, 0, 0, 0, 9]);
        h.set_probe(vni(100), InstanceProbe::Ready);
        h.set_ip_vrf_status(
            vrf,
            IpVrfStatus::Ready {
                vrf_ifindex: 41,
                l3vxlan_ifindex: 42,
                table_id: 201,
                local_vtep_ip: "10.0.0.1".parse().unwrap(),
                router_mac: MacAddress::new([2, 0, 0, 0, 0, 16]),
            },
        );
        h.set_l3vxlan_ifindex(vrf, 42);
        let mut intent = startup_intent(1);
        intent.ip_vrfs = Arc::new(super::l3_identity_guard_tests::current());
        let prefix = EvpnIpPrefixValue::V4(rustbgpd_evpn::Ipv4Prefix::new(
            std::net::Ipv4Addr::new(198, 51, 100, 0),
            24,
        ));
        let mut routes = RemoteIpPrefixTable::new();
        routes.insert_resolved(
            vrf,
            RemoteIpPrefixEntry::all_active(
                prefix,
                vec!["10.0.0.2".parse().unwrap(), "10.0.0.3".parse().unwrap()],
                101,
                rmac,
            )
            .unwrap(),
        );
        intent.remote_ip_prefixes = Arc::new(routes);
        // L2 allocates two members and a group first, then L3.
        let id = if l3 {
            L3_VTEP_NH_TAG | 4
        } else {
            VTEP_NH_TAG | 1
        };
        let old = KernelNexthop {
            id,
            kind: KernelNexthopKind::Member {
                gateway: "10.0.0.99".parse().unwrap(),
            },
        };
        h.pre_load_nexthop_op(old.clone());
        if l3 {
            dp.reject_l3_inventory = true;
        } else {
            h.inject_failure_kernel_too_old(None);
        }
        let (mut actor, _reports, tx) = flood_test_actor(dp);
        tx.send_replace(Arc::new(intent));
        actor.reconcile_once_for_test().await;
        assert_eq!(h.nexthop_ops().get(&id), Some(&old));
        assert!(h.kernel_has_fdb(vni(100), MacAddress::new([2, 0, 0, 0, 0, 0])));
        let group = || h.kernel_fdb_nh_id(vni(100), MacAddress::new([2, 0, 0, 0, 0, 1]));
        assert_eq!(group().is_some(), l3);
        assert_eq!(h.kernel_has_l3_route(201, prefix), !l3);
        let read = if l3 {
            InventoryRead::L3Nexthops
        } else {
            InventoryRead::L2Nexthops
        };
        assert!(actor.state.inventory_retry.next_due_for(read).is_some());
        tokio::time::advance(std::time::Duration::from_secs(10)).await;
        actor.reconcile_once_for_test().await;
        assert!(actor.state.inventory_retry.next_due_for(read).is_none());
        assert!(group().is_some());
        assert!(h.kernel_has_l3_route(201, prefix));
        assert!(h.kernel_l3_vxlan_fdb_nh_id(42, rmac).is_some());
        assert!(h.nexthop_ops().get(&id).is_none_or(|nh| nh == &old));
    }
    #[tokio::test(start_paused = true)]
    async fn nexthop_startup_l2_rejection_blocks_only_l2_allocations() {
        missing_nexthop_inventory(false).await;
    }
    #[tokio::test(start_paused = true)]
    async fn nexthop_startup_l3_rejection_blocks_only_l3_allocations() {
        missing_nexthop_inventory(true).await;
    }

    #[tokio::test(start_paused = true)]
    async fn l3_nhg_restart_inventory_recovers_after_adoption_window() {
        use crate::dataplane::{KernelNexthop, KernelNexthopKind};
        use crate::nh_id_alloc::{L3_NHG_TAG, L3_VTEP_NH_TAG};
        let dp = crate::in_memory::InMemoryDataplane::new();
        let h = dp.handle();
        let vrf = IpVrfId::new(101).unwrap();
        let rmac = MacAddress::new([2, 0, 0, 0, 0, 9]);
        h.set_ip_vrf_status(
            vrf,
            IpVrfStatus::Ready {
                vrf_ifindex: 41,
                l3vxlan_ifindex: 42,
                table_id: 201,
                local_vtep_ip: "10.0.0.1".parse().unwrap(),
                router_mac: MacAddress::new([2, 0, 0, 0, 0, 16]),
            },
        );
        h.set_l3vxlan_ifindex(vrf, 42);
        let group = L3_NHG_TAG | 3;
        let members = [L3_VTEP_NH_TAG | 1, L3_VTEP_NH_TAG | 2];
        for (id, addr) in members.into_iter().zip(["10.0.0.2", "10.0.0.3"]) {
            h.pre_load_nexthop_op(KernelNexthop {
                id,
                kind: KernelNexthopKind::Member {
                    gateway: addr.parse().unwrap(),
                },
            });
        }
        h.pre_load_nexthop_op(KernelNexthop {
            id: group,
            kind: KernelNexthopKind::Group {
                member_ids: members.to_vec(),
            },
        });
        h.pre_load_l3_vxlan_fdb_nhg(42, rmac, group, true);
        let (mut actor, mut reports, tx) = flood_test_actor(dp);
        let mut intent = DataplaneIntent::empty();
        intent.ip_vrfs = Arc::new(super::l3_identity_guard_tests::current());
        tx.send_replace(Arc::new(intent));
        let window = actor.config.l3_adoption_reap_deferral;
        let scalar = MacAddress::new([2, 0, 0, 0, 0, 10]);
        h.pre_load_l3_vxlan_fdb(42, scalar, "10.0.0.4".parse::<IpAddr>().unwrap(), true);
        for first in [true, false] {
            actor.dataplane.reject_l3_inventory = true;
            actor.reconcile_once_for_test().await;
            let counts = reports.try_recv().unwrap().l3_adoption_counters;
            assert_eq!(counts.l3vxlan_fdb_adopted, u64::from(first));
            assert_eq!(counts.l3vxlan_fdb_reaped, u64::from(!first));
            assert_eq!(h.kernel_has_l3_vxlan_fdb(42, scalar), first);
            assert_eq!(h.kernel_l3_vxlan_fdb_nh_id(42, rmac), Some(group));
            assert_eq!(h.nexthop_ops().len(), 3);
            tokio::time::advance(window + std::time::Duration::from_secs(1)).await;
        }
        // A late scalar marker must not get a new window with the group.
        h.pre_load_l3_vxlan_fdb(42, scalar, "10.0.0.5".parse::<IpAddr>().unwrap(), true);
        actor.reconcile_once_for_test().await;
        let recovered = reports.try_recv().unwrap().l3_adoption_counters;
        assert_eq!(recovered.l3vxlan_fdb_adopted, 1);
        assert_eq!(
            actor
                .state
                .l3_groups
                .group(&crate::group_state::L3NhgKey::new(vrf, 42, rmac))
                .unwrap()
                .id,
            group
        );
        tokio::time::advance(window).await;
        actor.reconcile_once_for_test().await;
        assert_eq!(
            reports
                .try_recv()
                .unwrap()
                .l3_adoption_counters
                .l3vxlan_fdb_reaped,
            1
        );
        assert_eq!(h.kernel_l3_vxlan_fdb_nh_id(42, rmac), None);
        assert!(h.nexthop_ops().is_empty());
        assert!(h.kernel_has_l3_vxlan_fdb(42, scalar));
    }

    #[tokio::test(start_paused = true)]
    async fn missing_vxlan_target_is_attempted_and_warned_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let vni = EvpnInstanceId::new(100).unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let op = DataplaneOp::RemoveFloodFdb { vni, dst };
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_probe(
            vni,
            InstanceProbe::NotReady {
                reason: "bridge missing".into(),
            },
        );
        handle.set_probe_target_resolved(vni, false);
        let (mut actor, mut report_rx, intent_tx) = flood_test_actor(dp);
        flood_intent_with_instance(&intent_tx, true, 1);
        actor.state.owned.record_flood_applied(vni, dst);
        handle.inject_failure_link_not_found(op);

        let warns = std::sync::Arc::new(AtomicUsize::new(0));
        let dispatch = WarnCounter::dispatch(&warns);
        let mut failed_reports = 0;
        for pass in 0..20 {
            tracing::dispatcher::with_default(&dispatch, || {
                futures::executor::block_on(actor.reconcile_once_for_test());
            });
            while let Ok(report) = report_rx.try_recv() {
                if !report.failed.is_empty() {
                    failed_reports += 1;
                }
            }
            assert_eq!(
                handle.apply_count(),
                1,
                "pass {pass}: missing target must be attempted once"
            );
        }
        assert_eq!(warns.load(Ordering::Relaxed), 1, "one warning");
        assert_eq!(failed_reports, 1, "one failed report");
        assert_eq!(
            actor.state.flood_retry.next_due_for((vni, dst)),
            None,
            "no retry work for a permanent missing-target failure"
        );
        assert_eq!(actor.state.flood_permanent_failures.len(), 1);
        assert!(actor.state.waiting_for_vxlan_target.contains(&vni));
    }

    #[tokio::test(start_paused = true)]
    async fn other_permanent_failure_stays_suppressed_when_target_changes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let vni = EvpnInstanceId::new(100).unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let op = DataplaneOp::RemoveFloodFdb { vni, dst };
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_probe(vni, InstanceProbe::Ready);
        handle.set_probe_target_resolved(vni, true);
        let (mut actor, mut report_rx, intent_tx) = flood_test_actor(dp);
        flood_intent_with_instance(&intent_tx, true, 1);
        actor.state.owned.record_flood_applied(vni, dst);
        handle.inject_failure_permission_denied(Some(op));

        let warns = std::sync::Arc::new(AtomicUsize::new(0));
        let dispatch = WarnCounter::dispatch(&warns);
        for _ in 0..5 {
            tracing::dispatcher::with_default(&dispatch, || {
                futures::executor::block_on(actor.reconcile_once_for_test());
            });
            while report_rx.try_recv().is_ok() {}
            assert_eq!(
                handle.apply_count(),
                1,
                "same target keeps the unrelated refusal suppressed"
            );
        }
        assert_eq!(warns.load(Ordering::Relaxed), 1);
        assert_eq!(actor.state.flood_permanent_failures.len(), 1);
        assert!(!actor.state.waiting_for_vxlan_target.contains(&vni));

        handle.set_probe_target_resolved(vni, false);
        tracing::dispatcher::with_default(&dispatch, || {
            futures::executor::block_on(actor.reconcile_once_for_test());
        });
        handle.set_probe_target_resolved(vni, true);
        tracing::dispatcher::with_default(&dispatch, || {
            futures::executor::block_on(actor.reconcile_once_for_test());
        });
        while report_rx.try_recv().is_ok() {}
        assert_eq!(
            handle.apply_count(),
            1,
            "permission refusal stays remembered across target changes"
        );
        assert_eq!(actor.state.flood_permanent_failures.len(), 1);
        assert_eq!(warns.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn failure_between_identical_probes_retries_when_target_is_resolved() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let op = DataplaneOp::RemoveFloodFdb { vni, dst };
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_probe(vni, InstanceProbe::Ready);
        handle.set_probe_target_resolved(vni, true);
        let (mut actor, mut report_rx, intent_tx) = flood_test_actor(dp);
        flood_intent_with_instance(&intent_tx, true, 1);
        actor.state.owned.record_flood_applied(vni, dst);
        handle.inject_failure_link_not_found(op);

        actor.reconcile_once_for_test().await;
        while report_rx.try_recv().is_ok() {}
        assert_eq!(handle.apply_count(), 1);
        assert!(actor.state.waiting_for_vxlan_target.contains(&vni));
        assert_eq!(actor.state.flood_permanent_failures.len(), 1);

        // The next probe looks exactly like the first: ready, same target
        // resolved. The failed write itself recorded the missing target.
        actor.reconcile_once_for_test().await;
        while report_rx.try_recv().is_ok() {}
        assert_eq!(handle.apply_count(), 2);
        assert!(!actor.state.owned.owns_flood(vni, dst));
        assert!(actor.state.waiting_for_vxlan_target.is_empty());
        assert!(actor.state.flood_permanent_failures.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn target_back_while_not_ready_clears_waiting_failure() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let op = DataplaneOp::RemoveFloodFdb { vni, dst };
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_probe(
            vni,
            InstanceProbe::NotReady {
                reason: "bridge down".into(),
            },
        );
        handle.set_probe_target_resolved(vni, false);
        let (mut actor, mut report_rx, intent_tx) = flood_test_actor(dp);
        flood_intent_with_instance(&intent_tx, true, 1);
        actor.state.owned.record_flood_applied(vni, dst);
        handle.inject_failure_link_not_found(op);

        actor.reconcile_once_for_test().await;
        while report_rx.try_recv().is_ok() {}
        assert_eq!(handle.apply_count(), 1);
        assert!(actor.state.waiting_for_vxlan_target.contains(&vni));
        assert_eq!(actor.state.flood_permanent_failures.len(), 1);

        // Resolvable target while the instance is still NotReady.
        handle.set_probe_target_resolved(vni, true);
        actor.reconcile_once_for_test().await;
        while report_rx.try_recv().is_ok() {}
        assert_eq!(handle.apply_count(), 2);
        assert!(!actor.state.owned.owns_flood(vni, dst));
        assert!(actor.state.waiting_for_vxlan_target.is_empty());
        assert!(actor.state.flood_permanent_failures.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn removing_and_restoring_instance_keeps_failed_withdrawal_waiting() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let op = DataplaneOp::RemoveFloodFdb { vni, dst };
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_probe(vni, InstanceProbe::Ready);
        handle.set_probe_target_resolved(vni, false);
        let (mut actor, mut report_rx, intent_tx) = flood_test_actor(dp);
        flood_intent_with_instance(&intent_tx, true, 1);
        actor.state.owned.record_flood_applied(vni, dst);
        handle.inject_failure_link_not_found(op);

        actor.reconcile_once_for_test().await;
        while report_rx.try_recv().is_ok() {}
        assert_eq!(handle.apply_count(), 1);
        assert!(actor.state.waiting_for_vxlan_target.contains(&vni));
        assert_eq!(actor.state.flood_permanent_failures.len(), 1);

        flood_intent_with_instance(&intent_tx, false, 2);
        for pass in 0..3 {
            actor.reconcile_once_for_test().await;
            while report_rx.try_recv().is_ok() {}
            assert_eq!(
                handle.apply_count(),
                1,
                "pass {pass}: removed instance keeps the remembered failure suppressed"
            );
            assert_eq!(actor.state.flood_permanent_failures.len(), 1);
        }

        handle.set_probe_target_resolved(vni, true);
        flood_intent_with_instance(&intent_tx, true, 3);
        actor.reconcile_once_for_test().await;
        while report_rx.try_recv().is_ok() {}
        assert_eq!(
            handle.apply_count(),
            2,
            "restored instance with a resolved target retries the withdrawal"
        );
        assert!(!actor.state.owned.owns_flood(vni, dst));
        assert!(actor.state.waiting_for_vxlan_target.is_empty());
        assert!(actor.state.flood_permanent_failures.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn missing_vxlan_target_waits_for_remote_mac_failure_too() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let op = DataplaneOp::RemoveRemoteFdb {
            vni,
            mac,
            vlan: None,
            dst: Some(dst),
            nh_id: None,
        };
        let dp = crate::in_memory::InMemoryDataplane::new();
        let handle = dp.handle();
        handle.set_probe(vni, InstanceProbe::Ready);
        handle.set_probe_target_resolved(vni, false);
        let (mut actor, mut report_rx, intent_tx) = flood_test_actor(dp);
        let mut intent = DataplaneIntent::empty();
        intent.instances = Arc::new(table([instance(100, "br100")]));
        intent_tx.send_replace(Arc::new(intent));
        handle.pre_load_fdb(
            vni,
            KernelFdbEntry {
                mac,
                vlan: None,
                dst: Some(dst),
                nh_id: None,
                protocol: None,
                flags: KernelFdbFlags {
                    extern_learn: true,
                    master: true,
                    ..Default::default()
                },
            },
        );
        actor.state.owned.record_applied(
            vni,
            mac,
            OwnedEntry {
                vlan: None,
                kind: OwnedEntryKind::SingleDst {
                    dst,
                    mobility_seq: None,
                },
            },
        );
        handle.inject_failure_link_not_found(op);

        actor.reconcile_once_for_test().await;
        while report_rx.try_recv().is_ok() {}
        assert_eq!(handle.apply_count(), 1);
        assert!(actor.state.waiting_for_vxlan_target.contains(&vni));
        assert!(actor.state.permanent_failures.contains_key(&(vni, mac)));

        handle.set_probe_target_resolved(vni, true);
        actor.reconcile_once_for_test().await;
        while report_rx.try_recv().is_ok() {}
        assert_eq!(handle.apply_count(), 2);
        assert!(actor.state.waiting_for_vxlan_target.is_empty());
        assert!(actor.state.permanent_failures.is_empty());
    }

    #[test]
    fn resolved_target_clears_flood_and_mac_failures_for_that_vni_only() {
        let v100 = EvpnInstanceId::new(100).unwrap();
        let v200 = EvpnInstanceId::new(200).unwrap();
        let dst: IpAddr = "10.0.0.2".parse().unwrap();
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let flood_op = DataplaneOp::AddFloodFdb { vni: v100, dst };
        let mac_op = DataplaneOp::AddRemoteFdb {
            vni: v100,
            mac,
            vlan: None,
            dst,
        };
        let v300 = EvpnInstanceId::new(300).unwrap();
        let mut flood = BTreeMap::from([
            ((v100, dst), flood_op.clone()),
            ((v200, dst), DataplaneOp::AddFloodFdb { vni: v200, dst }),
            ((v300, dst), DataplaneOp::AddFloodFdb { vni: v300, dst }),
        ]);
        let mut macs = BTreeMap::from([
            ((v100, mac), mac_op.clone()),
            (
                (v200, mac),
                DataplaneOp::AddRemoteFdb {
                    vni: v200,
                    mac,
                    vlan: None,
                    dst,
                },
            ),
            (
                (v300, mac),
                DataplaneOp::AddRemoteFdb {
                    vni: v300,
                    mac,
                    vlan: None,
                    dst,
                },
            ),
        ]);
        let v400 = EvpnInstanceId::new(400).unwrap();
        let mut waiting = BTreeSet::from([v100, v200, v300, v400]);
        let mut current = InstanceProbes::new();
        current.insert(
            v100,
            InstanceProbe::NotReady {
                reason: "target back, instance down".into(),
            },
        );
        current.set_target_resolved(v100, true);
        current.insert(
            v200,
            InstanceProbe::NotReady {
                reason: "target still missing".into(),
            },
        );
        current.set_target_resolved(v200, false);
        // v300 is absent from the current probe: its instance was removed.

        assert_eq!(
            forget_resolved_vxlan_target_failures(&mut waiting, &mut flood, &mut macs, &current),
            2
        );
        assert_eq!(
            waiting,
            BTreeSet::from([v200, v300]),
            "v300 has no probe so it counts as unresolved; v400 has no failure left"
        );
        assert_eq!(
            flood.keys().copied().collect::<Vec<_>>(),
            vec![(v200, dst), (v300, dst)]
        );
        assert_eq!(
            macs.keys().copied().collect::<Vec<_>>(),
            vec![(v200, mac), (v300, mac)]
        );
        assert_eq!(
            forget_resolved_vxlan_target_failures(&mut waiting, &mut flood, &mut macs, &current),
            0
        );
    }
}
