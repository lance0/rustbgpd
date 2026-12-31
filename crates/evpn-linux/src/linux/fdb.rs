//! Bridge FDB program / withdraw / dump via netlink `RTM_NEWNEIGH` /
//! `RTM_DELNEIGH` / `RTM_GETNEIGH`.
//!
//! ## Wire shape
//!
//! Linux EVPN remote MACs are programmed with the
//! `bridge fdb add MAC dev vxlanX master dst REMOTE_VTEP` shape on
//! the wire — i.e., the netlink message's `ifindex` field is the
//! **VXLAN port** ifindex (not the bridge), and the entry carries
//! `NTF_MASTER` so the bridge owns the entry. We program with
//! `NTF_EXT_LEARNED | NTF_MASTER` and `NUD_NOARP` so kernel-learned
//! entries (which lack `NTF_EXT_LEARNED`) remain visible to the diff
//! loop as foreign and never deleted by mistake.
//!
//! ## Self-only repair
//!
//! [`apply_op`] writes both legs from one `NTF_SELF | NTF_MASTER`
//! message. When only the VXLAN encap leg is missing while the
//! bridge-master row remains — a row whose ownership this daemon
//! cannot prove — [`apply_remote_self`] writes or withdraws `NTF_SELF`
//! alone, leaving the master row untouched, and marks the leg
//! `NUD_NOARP` without `NUD_PERMANENT`. That shape dumps as
//! `self extern_learn static` instead of `permanent`, which lets the
//! snapshot veto combined ownership of the pair across fresh dumps and
//! restarts.
//!
//! ## VNI resolution on dump
//!
//! Bridge FDB messages identify their holding port in `header.ifindex`.
//! For traditional VXLAN devices, the link-cache's
//! `vxlan_ifindex_to_vni` map turns that back into an `EvpnInstanceId`.
//! Collect-metadata / SVD VXLAN devices can carry many VNIs on one
//! ifindex, so rows on an observed SVD ifindex must include an explicit
//! VNI attribute (`NDA_SRC_VNI` or `NDA_VNI`) before they enter the
//! snapshot. Unmarked static master rows on local ports use the existing
//! bridge-port VNI/VLAN attribution to protect foreign rows at shared
//! bridge FDB keys. Entries whose ifindex can't be attributed are silently
//! dropped from the snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::IpAddr;

use netlink_packet_core::Nla;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::route::{RouteProtocol, RouteType};
use rustbgpd_evpn::{EvpnInstanceId, MacAddress};
use tokio::time::Instant;

use crate::dataplane::{
    DataplaneOp, SelfLegAction, SelfTarget, bridge_row_blocks_self, plan_self_leg,
};
use crate::error::DataplaneError;
use crate::snapshot::{ForeignFdbEntries, KernelFdbEntry, KernelFdbFlags, RTPROT_BGP, ZERO_MAC};

use super::links::{
    FdbVxlanTarget, LinkCache, matching_svd_vxlan_ports, unique_fdb_vxlan_target_for_vni,
};
use super::request::{self, DUMP_TIMEOUT, FdbRequest, FdbWrite, LOOKUP_TIMEOUT};

/// `NDA_NH_ID` neighbour attribute (kind = 13). Not exposed as a typed
/// variant by `netlink-packet-route 0.32.1`; we read it via the
/// `Nla` trait's `kind()` accessor on the `Other(DefaultNla)` escape
/// hatch.
const NDA_NH_ID: u16 = 13;

/// `NUD_NOARP` (no-arp) — neighbor entries in this state do not
/// participate in ARP resolution.
const NUD_NOARP: u16 = 0x40;
/// `NUD_PERMANENT` — entry never auto-ages.
const NUD_PERMANENT: u16 = 0x80;
/// `NUD_NOARP | NUD_PERMANENT` — the entry-state bitmask Linux uses
/// for non-expiring control-plane-owned FDB entries (matching what
/// iproute2's `bridge fdb add ... extern_learn` sends on the wire).
/// Centralized here so both [`apply_op`] and the dump-side decoder
/// use the same constant.
pub(super) const NUD_NOARP_PERMANENT: u16 = NUD_NOARP | NUD_PERMANENT;

/// Dump every bridge FDB entry in the kernel and key them by
/// `(EvpnInstanceId, Option<VLAN>, MacAddress)`.
///
/// Each FDB entry's `header.ifindex` identifies its bridge port.
/// We map traditional VXLAN rows via the
/// link cache's `vxlan_ifindex_to_vni` table. Rows on known
/// collect-metadata / SVD ports must carry explicit VNI metadata,
/// because their ifindex no longer identifies a single VNI.
/// Unmarked static master rows on attributable local ports are also
/// retained: a remote FDB replace can overwrite these bridge-wide keys.
/// Dynamic local learns remain outside this remote-programming snapshot.
///
/// ## Multi-row merge
///
/// A single rustbgpd-programmed `(VNI, MAC)` produces *two* rows on
/// the kernel side: a `NTF_SELF` row carrying `dst` (the VXLAN-encap
/// entry on vxlanX), and a `NTF_MASTER` row carrying no `dst` (the
/// bridge-FDB entry on br100). Both rows have `header.ifindex ==
/// vxlan_ifindex` and `LinkLayerAddress == MAC`, so they collide on
/// the same map key. If we let the second row overwrite the first
/// blindly, whichever leg the kernel emits last wins — and if it's
/// the master leg, [`KernelFdbEntry::dst`] becomes `None` and the
/// next [`crate::compute_diff`] pass would emit a redundant
/// `UpdateRemoteFdb` (because `desired.dst != None != kernel.dst`)
/// every reconcile. [`merge_fdb_rows`] folds the two rows into one:
/// `dst` is preserved if any contributing row had it, flags OR
/// together, and the state bitmask covers all observed NUD bits.
///
/// ## Zero-MAC flood rows
///
/// All-zero-MAC rows on a VXLAN port are the ingress-replication flood
/// list: one entry per VNI holding many destinations, each dumped as its
/// own `NTF_SELF` row. They go to [`FdbDump::flood`] instead of the
/// `(VNI, VLAN, MAC)` map, which would collapse them into one row.
/// The accumulator is local, so a dump that never reaches a clean
/// `NLMSG_DONE` cannot escape as a partial or empty snapshot.
///
/// An incomplete dump (timeout, closed reply stream, or `NLM_F_DUMP_INTR` /
/// `NLMSG_OVERRUN`, surfaced as `DumpError::Incomplete`) returns
/// [`DataplaneError::Unanswered`] so FDB guard callers pause the pass instead
/// of repeating full dumps against a silent or churning table; a kernel NACK
/// stays [`DataplaneError::Other`].
pub(crate) async fn dump_fdb(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
) -> Result<FdbDump, DataplaneError> {
    let mut rows = DumpRows::new(cache);
    dump_bridge_rows(fdb_request, &mut rows, |msg, rows| rows.absorb(msg)).await?;
    Ok(rows.finish())
}

/// Run one complete bridge FDB dump, passing every row to `ingest`.
pub(super) async fn dump_bridge_rows<T>(
    fdb_request: &mut FdbRequest,
    out: &mut T,
    mut ingest: impl FnMut(&NeighbourMessage, &mut T),
) -> Result<(), DataplaneError> {
    fdb_request
        .dump(
            "FDB",
            request::neighbour_dump(AddressFamily::Bridge),
            |row| matches!(row, RouteNetlinkMessage::NewNeighbour(_)),
            Instant::now() + DUMP_TIMEOUT,
            out,
            |message, out| {
                if let RouteNetlinkMessage::NewNeighbour(msg) = message {
                    ingest(msg, out);
                }
            },
        )
        .await
        .map_err(|err| match err {
            DataplaneError::Unconfirmed(detail) => {
                DataplaneError::Unanswered(format!("FDB dump: {detail}"))
            }
            other => DataplaneError::Other(format!("FDB dump: {other}")),
        })
}

/// Lookup body for one local host key on the bridge `ifindex`.
pub(super) fn host_lookup(ifindex: u32, mac: MacAddress, vlan: Option<u16>) -> NeighbourMessage {
    bridge_lookup_message(GuardRoot::Bridge(ifindex), mac, vlan)
}

/// Dump every `AF_INET` or `AF_INET6` neighbor row within `deadline`.
pub(super) async fn dump_ip_rows<T>(
    fdb_request: &mut FdbRequest,
    family: AddressFamily,
    deadline: tokio::time::Instant,
    out: &mut T,
    mut ingest: impl FnMut(&NeighbourMessage, &mut T),
) -> Result<(), DataplaneError> {
    fdb_request
        .dump(
            "neighbor",
            request::neighbour_dump(family),
            |row| matches!(row, RouteNetlinkMessage::NewNeighbour(_)),
            deadline,
            out,
            |message, out| {
                if let RouteNetlinkMessage::NewNeighbour(msg) = message {
                    ingest(msg, out);
                }
            },
        )
        .await
        .map_err(|err| DataplaneError::Other(format!("neighbor dump: {err}")))
}

/// Exact single-entry `RTM_GETNEIGH` lookup body for `(ifindex, ip)` (Linux >= 5.0).
pub(super) fn ip_neighbour_lookup(ifindex: u32, ip: IpAddr) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = match ip {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    };
    msg.header.ifindex = ifindex;
    msg.attributes
        .push(NeighbourAttribute::Destination(match ip {
            IpAddr::V4(v4) => NeighbourAddress::Inet(v4),
            IpAddr::V6(v6) => NeighbourAddress::Inet6(v6),
        }));
    msg
}

/// Accumulated rows for one bridge FDB dump.
///
/// The legacy-copy pass can only classify a row after the whole dump, so
/// the accumulators live outside [`FdbDump`] and [`finish`](Self::finish)
/// publishes them in one step: a dump that never reaches a clean
/// `NLMSG_DONE` cannot escape as a partial or empty snapshot.
struct DumpRows<'a> {
    cache: &'a LinkCache,
    unicast: UnicastRows,
    flood: Vec<(EvpnInstanceId, IpAddr, bool)>,
    local: BTreeMap<(EvpnInstanceId, Option<u16>, MacAddress), (u32, KernelFdbEntry)>,
    legacy: LegacyMasterCopies<'a>,
    fixed_self_vlans: HashMap<u32, Option<u16>>,
}

impl<'a> DumpRows<'a> {
    fn new(cache: &'a LinkCache) -> Self {
        Self {
            cache,
            unicast: UnicastRows::new(),
            flood: Vec::new(),
            local: BTreeMap::new(),
            legacy: LegacyMasterCopies::new(cache),
            fixed_self_vlans: fixed_self_vlans(cache),
        }
    }

    /// Rows for one guard read. Only the port the mutation writes
    /// through can contribute a legacy VLAN copy or a VLAN-joined
    /// self leg, so the pass-wide bridges/bindings scans are skipped.
    fn for_guard(cache: &'a LinkCache, port: u32) -> Self {
        Self {
            cache,
            unicast: UnicastRows::new(),
            flood: Vec::new(),
            local: BTreeMap::new(),
            legacy: LegacyMasterCopies::for_port(cache, port),
            fixed_self_vlans: fixed_self_vlan(cache, port).into_iter().collect(),
        }
    }

    fn absorb(&mut self, msg: &NeighbourMessage) {
        let cache = self.cache;
        let Some((mut key, mut entry)) = parse_fdb_entry(msg, cache) else {
            return;
        };
        if !cache.vxlan_ifindex_to_vni.contains_key(&msg.header.ifindex)
            && !cache.svd_vxlan_ifindexes.contains(&msg.header.ifindex)
        {
            self.local.insert(key, (msg.header.ifindex, entry.clone()));
            // Ordinary remote mobility may replace a dynamic local learn; only
            // foreign static locals participate in its existing conflict gate.
            if entry.flags.extern_learn || !(entry.flags.permanent || entry.flags.noarp) {
                return;
            }
        }
        if entry.mac == ZERO_MAC {
            if let Some(dst) = entry.dst {
                self.flood.push((key.0, dst, entry.is_extern_learned()));
            }
            return;
        }
        // Fixed-VNI VXLAN dumps the self leg without NDA_VLAN even when the
        // write was VLAN-scoped. Join it to the explicitly bound bridge VLAN
        // on this port, never to a VLAN selected from another MAC or port.
        if entry.vlan.is_none()
            && entry.flags.self_flag
            && (entry.dst.is_some() || entry.nh_id.is_some())
            && let Some(&Some(vlan)) = self.fixed_self_vlans.get(&msg.header.ifindex)
        {
            key.1 = Some(vlan);
            entry.vlan = Some(vlan);
        }
        if self.legacy.is_candidate(msg.header.ifindex, &entry) {
            self.legacy.copies.push((msg.header.ifindex, (key, entry)));
        } else {
            insert_fdb_row(&mut self.unicast, (key, entry));
        }
    }

    /// Let the live unscoped guard classify this port's VLAN copies
    /// against the VLANs it just read from the kernel.
    fn set_live_port_vlans(&mut self, ifindex: u32, vlans: BTreeSet<u16>) {
        self.legacy.set_live_vlans(ifindex, vlans);
    }

    fn finish(self) -> FdbDump {
        let Self {
            mut unicast,
            flood,
            local,
            legacy,
            ..
        } = self;
        let vlan_copies = legacy.finish(&mut unicast);
        FdbDump {
            local,
            unicast,
            vlan_copies,
            flood,
        }
    }
}

/// Result of one bridge FDB dump.
#[derive(Debug)]
pub(crate) struct FdbDump {
    pub(crate) local: BTreeMap<(EvpnInstanceId, Option<u16>, MacAddress), (u32, KernelFdbEntry)>,
    /// Per-MAC rows keyed by `(VNI, VLAN, MAC)`.
    pub(crate) unicast: HashMap<(EvpnInstanceId, Option<u16>, MacAddress), KernelFdbEntry>,
    /// See [`KernelSnapshot::vlan_copies`](crate::KernelSnapshot::vlan_copies).
    pub(crate) vlan_copies: BTreeSet<(EvpnInstanceId, MacAddress, u16)>,
    /// Zero-MAC flood rows as `(VNI, dst, ownership marker)`.
    pub(crate) flood: Vec<(EvpnInstanceId, IpAddr, bool)>,
}

/// Where the guard reads the bridge key from.
#[derive(Debug, Clone, Copy)]
enum GuardRoot {
    /// `NDA_MASTER`: the bridge's FDB hash, wherever the row lives.
    Bridge(u32),
    /// `ndm_ifindex` + `NTF_MASTER`: the kernel resolves the port's live
    /// master, for a caller that programs through a bridge port.
    Port(u32),
}

/// Which bridge keys one mutation can touch.
#[derive(Debug, Clone, Copy)]
enum GuardScope {
    /// One key: `None` is the native (VLAN 0) key, `Some(vlan)` a VLAN key.
    Exact(Option<u16>),
    /// Every key the unscoped guard checks: the native key plus each
    /// live VLAN on the bridge's member ports. The write visits only its
    /// own port's VLANs; the historical veto covered the rest.
    PortVlans,
}

fn guard_scope(vlan: Option<u16>) -> GuardScope {
    match vlan {
        Some(_) => GuardScope::Exact(vlan),
        None => GuardScope::PortVlans,
    }
}

/// One bridge-FDB key lookup body (`bridge fdb get ... master`). A
/// bridge root is an `NDA_MASTER` attribute; a port root makes the kernel
/// resolve that port's current master, so the read follows a live
/// enslavement instead of a cached one.
fn bridge_lookup_message(root: GuardRoot, mac: MacAddress, vlan: Option<u16>) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Bridge;
    match root {
        GuardRoot::Bridge(ifindex) => {
            msg.attributes.push(NeighbourAttribute::Controller(ifindex));
        }
        GuardRoot::Port(ifindex) => {
            msg.header.ifindex = ifindex;
            msg.header.flags = NeighbourFlags::Controller;
        }
    }
    msg.attributes
        .push(NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec()));
    if let Some(vlan) = vlan {
        msg.attributes.push(NeighbourAttribute::Vlan(vlan));
    }
    msg
}

/// One VXLAN self-leg lookup body (`bridge fdb get ... self`). The VXLAN
/// FDB hash is keyed by `(MAC, VNI)`, so a foreign leg in another VNI on a
/// shared collect-metadata port is not part of this scope.
fn self_lookup_message(ifindex: u32, mac: MacAddress, vni: EvpnInstanceId) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Bridge;
    msg.header.ifindex = ifindex;
    msg.header.flags = NeighbourFlags::Own;
    msg.attributes
        .push(NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec()));
    // `vxlan_fdb_get` hashes this destination VNI; a fixed-VNI port ignores
    // it and uses the device's own VNI.
    msg.attributes.push(NeighbourAttribute::Vni(vni.as_u32()));
    msg
}

/// Cached member ports of the guard's bridge, plus the write port.
///
/// The unscoped write's own key set is the write port's live VLANs, but
/// the guard's historical veto also covered foreign rows at any VID a
/// bridge port carries for the VNI, so every cached member is read. A
/// port the cached inventory never saw cannot attribute a row to the VNI
/// either: `parse_fdb_entry` resolves attribution through the same
/// inventory.
fn guard_bridge_ports(cache: &LinkCache, bridge_ifindex: u32, write_port: u32) -> BTreeSet<u32> {
    let mut ports = BTreeSet::from([write_port]);
    if let Some(bridge) = cache
        .bridges
        .values()
        .find(|bridge| bridge.ifindex == bridge_ifindex)
    {
        ports.extend(bridge.ce_port_ifindexes.iter().copied());
        ports.extend(bridge.port_vlan_inventory.iter().map(|row| row.ifindex));
        ports.extend(bridge.vxlan_ports.iter().map(|vxlan| vxlan.ifindex));
        ports.extend(bridge.svd_vxlan_ports.iter().map(|vxlan| vxlan.ifindex));
        if let Some(vxlan) = bridge.vxlan.as_ref() {
            ports.insert(vxlan.ifindex);
        }
    }
    ports
}

/// Read exactly the rows one mutation can affect, from the kernel, at
/// request time.
///
/// This replaces the former whole-host FDB dump per operation. `Exact`
/// reads one bridge key plus the VXLAN self leg for `vni`. `PortVlans`
/// reads the live bridge VLAN database for every port of the bridge whose
/// rows can be attributed to the VNI, then reads each bridge key: an
/// omitted `NDA_VLAN` visits the write port's VLANs, but the foreign
/// guard's historical scope also vetoed rows at any other VID a bridge
/// port carries for that VNI, so a cached link inventory is not enough.
/// Unsupported scoped requests use a fresh complete FDB dump instead.
/// Any other read error refuses the operation.
struct GuardRead {
    root: GuardRoot,
    bridge_ifindex: u32,
    write_port: u32,
    self_leg: Option<(u32, EvpnInstanceId)>,
    mac: MacAddress,
    scope: GuardScope,
}

impl GuardRead {
    /// One remote pair programmed through `target`.
    fn pair(
        target: &FdbVxlanTarget,
        vni: EvpnInstanceId,
        mac: MacAddress,
        scope: GuardScope,
    ) -> Self {
        Self {
            root: GuardRoot::Bridge(target.bridge_ifindex),
            bridge_ifindex: target.bridge_ifindex,
            write_port: target.ifindex,
            self_leg: Some((target.ifindex, vni)),
            mac,
            scope,
        }
    }

    /// One local row programmed through the bridge port `ifindex`.
    fn local_port(bridge_ifindex: u32, ifindex: u32, mac: MacAddress, scope: GuardScope) -> Self {
        Self {
            root: GuardRoot::Port(ifindex),
            bridge_ifindex,
            write_port: ifindex,
            self_leg: None,
            mac,
            scope,
        }
    }
}

async fn load_guard_dump(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    read: GuardRead,
) -> Result<FdbDump, DataplaneError> {
    let guarded = async {
        let scoped = read_guard_rows(fdb_request, cache, read)
            .await
            .map(|(dump, _)| dump);
        guard_or_legacy_dump(scoped, dump_fdb(fdb_request, cache)).await
    };
    let Ok(result) = tokio::time::timeout(DUMP_TIMEOUT, guarded).await else {
        fdb_request.retire().await;
        return Err(DataplaneError::Unanswered(format!(
            "FDB guard reads exceeded {DUMP_TIMEOUT:?}"
        )));
    };
    result
}

/// Pre-4.20 kernels lack per-key bridge FDB reads; pre-5.6 kernels lack
/// VLAN database reads. Only a kernel rejection of that request form
/// permits switching to the old complete-dump guard. Discard partial
/// scoped reads; neither path can authorize a write from missing evidence.
async fn guard_or_legacy_dump(
    scoped: Result<FdbDump, DataplaneError>,
    full: impl Future<Output = Result<FdbDump, DataplaneError>>,
) -> Result<FdbDump, DataplaneError> {
    match scoped {
        Err(error) if error.is_unsupported_read() => full.await,
        result => result,
    }
}

async fn read_guard_rows(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    read: GuardRead,
) -> Result<(FdbDump, usize), DataplaneError> {
    let GuardRead {
        root,
        bridge_ifindex,
        write_port,
        self_leg,
        mac,
        scope,
    } = read;
    let (vids, write_port_vlans): (Vec<Option<u16>>, Option<BTreeSet<u16>>) = match scope {
        GuardScope::Exact(vlan) => (vec![vlan], None),
        GuardScope::PortVlans => {
            let mut union = BTreeSet::new();
            let mut write_port_vlans = BTreeSet::new();
            for port in guard_bridge_ports(cache, bridge_ifindex, write_port) {
                #[cfg(debug_assertions)]
                fdb_request.note_vlan_scan();
                for entry in super::vlan_tunnel::dump_port_vlans(port).await? {
                    let range = entry.vid_start..=entry.vid_end;
                    if port == write_port {
                        write_port_vlans.extend(range.clone());
                    }
                    union.extend(range);
                }
            }
            let mut vids = vec![None];
            vids.extend(union.iter().map(|vid| Some(*vid)));
            (vids, Some(write_port_vlans))
        }
    };
    let mut rows = DumpRows::for_guard(cache, self_leg.map_or(write_port, |(port, _)| port));
    if let Some(live) = write_port_vlans {
        rows.set_live_port_vlans(write_port, live);
    }
    // Only two negative answers prove vacancy. A returned leg can be
    // filtered out by the parser or attributed to a different port.
    let mut found = 0;
    for vlan in vids {
        if let Some(row) = fdb_request
            .lookup_neighbour(
                "bridge FDB",
                bridge_lookup_message(root, mac, vlan),
                Instant::now() + LOOKUP_TIMEOUT,
            )
            .await?
        {
            found += 1;
            rows.absorb(&row);
        }
    }
    if let Some((ifindex, vni)) = self_leg
        && let Some(row) = fdb_request
            .lookup_neighbour(
                "VXLAN self FDB",
                self_lookup_message(ifindex, mac, vni),
                Instant::now() + LOOKUP_TIMEOUT,
            )
            .await?
    {
        found += 1;
        rows.absorb(&row);
    }
    Ok((rows.finish(), found))
}

/// Confirm one L2 remote FDB entry `(vni, vlan, mac)` via two keyed
/// `RTM_GETNEIGH` lookups (`bridge` master leg + VXLAN `self` leg) folded
/// through the same [`DumpRows`] parser as a full dump. Does not fall back
/// to a full dump, because a full dump can omit the live row being confirmed.
pub(crate) async fn lookup_remote_fdb(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    vni: EvpnInstanceId,
    mac: MacAddress,
    vlan: Option<u16>,
    surrendered: bool,
) -> Result<Option<crate::snapshot::KernelFdbEntry>, DataplaneError> {
    let target = unique_fdb_vxlan_target_for_vni(cache, vni)?;
    if mac == ZERO_MAC {
        let request = self_lookup_message(target.ifindex, mac, vni);
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        let answer = fdb_request.lookup_neighbour("VXLAN flood FDB", request, deadline);
        let Some(row) = answer.await? else {
            return Ok(None);
        };
        let row = parse_fdb_entry(&row, cache)
            .filter(|((row_vni, ..), entry)| *row_vni == vni && entry.dst.is_some());
        return row.map(|(_, entry)| Some(entry)).ok_or_else(|| {
            DataplaneError::Other(format!(
                "flood entry lookup for VNI {vni:?} named another row"
            ))
        });
    }
    let read = GuardRead::pair(&target, vni, mac, GuardScope::Exact(vlan));
    let Ok(result) =
        tokio::time::timeout(DUMP_TIMEOUT, read_guard_rows(fdb_request, cache, read)).await
    else {
        fdb_request.retire().await;
        return Err(DataplaneError::Unanswered(format!(
            "remote FDB keyed lookup exceeded {DUMP_TIMEOUT:?}"
        )));
    };
    let (mut dump, found) = result?;
    let key = (vni, vlan, mac);
    let entry = dump.unicast.remove(&key);
    // Ordinary mobility may replace a dynamic local learn, but that answer
    // is not vacancy. It must not mask a second, unassignable SELF reply.
    if entry.is_none() && found != 0 {
        if !surrendered
            && found == 1
            && dump
                .local
                .get(&key)
                .is_some_and(|(_, row)| row.is_kernel_learned_local())
        {
            return Ok(None);
        }
        return Err(DataplaneError::InvalidArgument(format!(
            "FDB lookup for {mac} in VNI {vni} returned an occupied or unassignable key"
        )));
    }
    Ok(entry)
}

/// Recheck every foreign row in the mutation's scope before writing.
///
/// The bridge key is shared across ports, so the exact lookup returns a
/// foreign master or dynamic row even when it lives on another port; the
/// self-leg lookup covers the VXLAN encap leg for this VNI. Returns the
/// rows it read.
pub(crate) async fn guard_foreign_fdb(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    target: &FdbVxlanTarget,
    vni: EvpnInstanceId,
    mac: MacAddress,
    vlan: Option<u16>,
) -> Result<FdbDump, DataplaneError> {
    let dump = load_guard_dump(
        fdb_request,
        cache,
        GuardRead::pair(target, vni, mac, guard_scope(vlan)),
    )
    .await?;
    check_foreign(&dump, vni, mac, vlan)?;
    Ok(dump)
}

fn check_foreign(
    dump: &FdbDump,
    vni: EvpnInstanceId,
    mac: MacAddress,
    vlan: Option<u16>,
) -> Result<(), DataplaneError> {
    // shortcut: AF_BRIDGE has no atomic owner comparison, revisit when the kernel supports it.
    let foreign = ForeignFdbEntries::new(
        dump.unicast
            .iter()
            .map(|(&(vni, _, mac), row)| ((vni, mac), row)),
    );
    if foreign.contains(vni, mac, vlan) {
        return Err(DataplaneError::LocalMacConflict { vni, mac });
    }
    Ok(())
}

/// Fold `incoming` into `existing` for the same `(VNI, MAC)` key.
///
/// `dst`, `nh_id`, `protocol`, and the shape flags are unioned across
/// the rows: the VXLAN-self row carries `dst`, the bridge-master row
/// doesn't, and either may carry a stamp. Ownership evidence is not
/// unioned but intersected per physical leg, because the kernel keeps
/// the marker on the row, not the MAC: one unmarked leg (dynamic
/// learn, operator static, or a marker cleared by
/// `bridge fdb replace ... self dst R`) or one foreign
/// `NDA_PROTOCOL` stamp keeps the combined row foreign. A
/// repair-only SELF leg unions [`KernelFdbFlags::self_repair`], which
/// vetoes combined ownership in [`KernelFdbEntry::is_owned_remote`].
fn merge_fdb_rows(existing: &mut KernelFdbEntry, incoming: &KernelFdbEntry) {
    // Read both legs' evidence before merging either one's fields, then
    // intersect it. Conjoining `existing` also means a leg that already
    // lost the marker cannot regain it from a later row.
    existing.flags.extern_learn = existing.is_extern_learned() && incoming.is_extern_learned();
    if existing.dst.is_none() && incoming.dst.is_some() {
        existing.dst = incoming.dst;
    }
    // Preserve NDA_NH_ID across the self/master split. Kernel
    // currently emits the nh_id only on the self row (the VXLAN-encap
    // entry); if a future kernel emits it on either or both, the
    // merge stays correct.
    if existing.nh_id.is_none() && incoming.nh_id.is_some() {
        existing.nh_id = incoming.nh_id;
    }
    // Same shape for the ADR-0082 NDA_PROTOCOL stamp: mainline kernels
    // never emit it for FDB rows, and a future kernel that does may
    // emit it on either leg.
    if existing.protocol.is_none() && incoming.protocol.is_some() {
        existing.protocol = incoming.protocol;
    }
    existing.flags.permanent |= incoming.flags.permanent;
    existing.flags.noarp |= incoming.flags.noarp;
    existing.flags.master |= incoming.flags.master;
    existing.flags.self_flag |= incoming.flags.self_flag;
    existing.flags.self_repair |= incoming.flags.self_repair;
}

type FdbSnapshotRow = ((EvpnInstanceId, Option<u16>, MacAddress), KernelFdbEntry);

type UnicastRows = HashMap<(EvpnInstanceId, Option<u16>, MacAddress), KernelFdbEntry>;

fn insert_fdb_row(rows: &mut UnicastRows, (key, entry): FdbSnapshotRow) {
    match rows.entry(key) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(entry);
        }
        std::collections::hash_map::Entry::Occupied(mut slot) => {
            merge_fdb_rows(slot.get_mut(), &entry);
        }
    }
}

fn fixed_self_vlans(cache: &LinkCache) -> HashMap<u32, Option<u16>> {
    let mut vlans = HashMap::new();
    for (&(port, vlan), vni) in &cache.vxlan_port_vlan_to_vni {
        if cache.vxlan_ifindex_to_vni.get(&port) == Some(vni) {
            // Each (port, VLAN) is unique. A second match means the self leg
            // cannot distinguish the two bindings; leave it unscoped.
            vlans
                .entry(port)
                .and_modify(|binding| *binding = None)
                .or_insert(Some(vlan));
        }
    }
    vlans
}

/// [`fixed_self_vlans`] for one port only, for a guard read.
fn fixed_self_vlan(cache: &LinkCache, port: u32) -> Option<(u32, Option<u16>)> {
    let vni = *cache.vxlan_ifindex_to_vni.get(&port)?;
    let mut found: Option<u16> = None;
    for (&(bound_port, vlan), bound_vni) in &cache.vxlan_port_vlan_to_vni {
        if bound_port != port || *bound_vni != vni {
            continue;
        }
        match found {
            None => found = Some(vlan),
            Some(existing) if existing == vlan => {}
            // Two bindings on one port: the self leg cannot distinguish
            // them, so it stays unscoped.
            Some(_) => return Some((port, None)),
        }
    }
    found.map(|vlan| (port, Some(vlan)))
}

/// An unscoped MASTER write also installs a master row for each bridge-port
/// VLAN membership. On a VLAN-unaware fixed-VNI bridge these are copies of
/// the native master, not independent remote MACs. Fold them whenever the
/// unscoped externally learned master leg was seen, even if a full dump
/// skipped the VXLAN `self` leg.
#[derive(Default)]
struct LegacyMasterCopies<'a> {
    port_vlans: HashMap<u32, &'a [crate::snapshot::KernelBridgeVlanInfo]>,
    /// Live VLAN membership read at guard time, for a port whose cached
    /// inventory is stale. `None` falls back to [`Self::port_vlans`].
    live_vlans: HashMap<u32, BTreeSet<u16>>,
    native_masters: BTreeSet<(u32, MacAddress)>,
    copies: Vec<(u32, FdbSnapshotRow)>,
}

impl<'a> LegacyMasterCopies<'a> {
    /// Legacy copy tracking for the single port a guard read writes
    /// through. Non-VXLAN ports never carry these copies.
    fn for_port(cache: &'a LinkCache, port: u32) -> Self {
        let mut this = Self::default();
        for bridge in cache
            .bridges
            .values()
            .filter(|bridge| !bridge.vlan_filtering)
        {
            let Some(vxlan) = bridge.vxlan.as_ref() else {
                continue;
            };
            if vxlan.ifindex != port {
                continue;
            }
            if let Some(inventory) = bridge
                .port_vlan_inventory
                .iter()
                .find(|row| row.ifindex == port)
            {
                this.port_vlans.insert(port, inventory.vlans.as_slice());
            }
            break;
        }
        this
    }

    fn new(cache: &'a LinkCache) -> Self {
        let port_vlans = cache
            .bridges
            .values()
            .filter(|bridge| !bridge.vlan_filtering)
            .filter_map(|bridge| {
                let ifindex = bridge.vxlan.as_ref()?.ifindex;
                let port = bridge
                    .port_vlan_inventory
                    .iter()
                    .find(|port| port.ifindex == ifindex)?;
                Some((ifindex, port.vlans.as_slice()))
            })
            .collect();
        Self {
            port_vlans,
            ..Self::default()
        }
    }

    /// Replace one port's cached VLAN membership with the live set read
    /// for the current guard. An unscoped write created its VLAN copies
    /// from that live set, so the copies must classify against it even
    /// when the pass's link inventory predates a VLAN change.
    fn set_live_vlans(&mut self, ifindex: u32, vlans: BTreeSet<u16>) {
        if self.port_vlans.contains_key(&ifindex) {
            self.live_vlans.insert(ifindex, vlans);
        }
    }

    fn port_has_vlan(&self, ifindex: u32, vlan: u16) -> bool {
        if let Some(live) = self.live_vlans.get(&ifindex) {
            return live.contains(&vlan);
        }
        self.port_vlans
            .get(&ifindex)
            .is_some_and(|rows| crate::snapshot::vlan_rows_contain(rows, vlan))
    }

    fn is_candidate(&mut self, ifindex: u32, row: &KernelFdbEntry) -> bool {
        if !self.port_vlans.contains_key(&ifindex) {
            return false;
        }
        if !row.is_extern_learned() {
            return false;
        }
        let master =
            row.flags.master && !row.flags.self_flag && row.dst.is_none() && row.nh_id.is_none();
        if let Some(vlan) = row.vlan {
            return master && self.port_has_vlan(ifindex, vlan);
        }
        if master {
            self.native_masters.insert((ifindex, row.mac));
        }
        false
    }

    /// Add the copies whose native master was not seen, and return their keys.
    fn finish(self, rows: &mut UnicastRows) -> BTreeSet<(EvpnInstanceId, MacAddress, u16)> {
        let mut alone = BTreeSet::new();
        for (ifindex, (key, row)) in self.copies {
            // Linux never makes these copies static: another writer pinned
            // this one, and it blocks a MAC that has only bridge rows. Next
            // to a VXLAN row it must not, or our own pair would stay behind
            // after its withdrawal.
            let pinned = row.flags.is_static_or_permanent()
                && rows
                    .get(&(key.0, None, row.mac))
                    .is_some_and(|native| native.self_target().is_none());
            if self.native_masters.contains(&(ifindex, row.mac)) && !pinned {
                continue;
            }
            alone.extend(row.vlan.map(|vlan| (key.0, row.mac, vlan)));
            insert_fdb_row(rows, (key, row));
        }
        alone
    }
}

#[cfg(feature = "fuzz-support")]
pub(super) fn fuzz_ingest_fdb(msgs: &[NeighbourMessage], cache: &LinkCache) {
    let mut rows_a = DumpRows::new(cache);
    let mut rows_b = DumpRows::new(cache);
    for msg in msgs {
        let p1 = parse_fdb_entry(msg, cache);
        let p2 = parse_fdb_entry(msg, cache);
        assert_eq!(p1, p2, "parse_fdb_entry non-deterministic");
        if let Some((_, entry)) = &p1
            && entry.flags.self_repair
        {
            assert!(
                entry.flags.self_flag
                    && entry.flags.extern_learn
                    && entry.flags.noarp
                    && !entry.flags.permanent
                    && entry.protocol.is_none_or(|p| p == RTPROT_BGP),
                "self_repair invariant violated: {entry:?}"
            );
        }
        rows_a.absorb(msg);
        rows_b.absorb(msg);
    }
    let d1 = rows_a.finish();
    let d2 = rows_b.finish();
    assert_eq!(d1.unicast, d2.unicast);
    assert_eq!(d1.flood, d2.flood);
    assert_eq!(d1.local, d2.local);
    assert_eq!(d1.vlan_copies, d2.vlan_copies);
}

fn parse_fdb_entry(msg: &NeighbourMessage, cache: &LinkCache) -> Option<FdbSnapshotRow> {
    if msg.header.family != AddressFamily::Bridge {
        return None;
    }
    // Bridge-family FDB header.ifindex identifies the port holding
    // the row; the bridge master key is shared across all its ports.
    let port_ifindex = msg.header.ifindex;

    let mut mac: Option<MacAddress> = None;
    let mut dst: Option<std::net::IpAddr> = None;
    let mut nh_id: Option<u32> = None;
    let mut protocol: Option<u8> = None;
    let mut vlan: Option<u16> = None;
    let set_vni = |slot: &mut Option<u32>, v| (*slot.get_or_insert(v) == v).then_some(());
    let mut source_vni = None;
    let mut destination_vni = None;
    let mut master = false;
    for attr in &msg.attributes {
        match attr {
            NeighbourAttribute::LinkLayerAddress(bytes) if bytes.len() == 6 => {
                let mut arr = [0u8; 6];
                arr.copy_from_slice(bytes);
                mac = Some(MacAddress::new(arr));
            }
            NeighbourAttribute::Destination(addr) => dst = neighbour_address_ip(addr),
            // NDA_NH_ID (kind = 13) — `netlink-packet-route 0.32.1` doesn't
            // expose a typed variant, so the kernel sends it through the
            // `Other` escape hatch with a 4-byte native-endian payload.
            // `DefaultNla` keeps its fields private; we read via the
            // `Nla` trait's `kind()` + `emit_value()` accessors.
            NeighbourAttribute::Other(default_nla)
                if Nla::kind(default_nla) == NDA_NH_ID && Nla::value_len(default_nla) == 4 =>
            {
                let mut bytes = [0u8; 4];
                Nla::emit_value(default_nla, &mut bytes);
                nh_id = Some(u32::from_ne_bytes(bytes));
            }
            // NDA_PROTOCOL (ADR-0082 ownership stamp). Mainline
            // AF_BRIDGE never returns it today; parsed so the
            // prefer-mode ownership check engages automatically once
            // kernel FDB support lands. Stored as the raw
            // `rtm_protocol` byte — the snapshot types are
            // platform-independent and don't see netlink enums.
            NeighbourAttribute::Protocol(p) => protocol = Some(u8::from(*p)),
            NeighbourAttribute::Vlan(v) => vlan = Some(*v),
            NeighbourAttribute::Controller(_) => master = true,
            NeighbourAttribute::SourceVni(v) => set_vni(&mut source_vni, *v)?,
            NeighbourAttribute::Vni(v) => set_vni(&mut destination_vni, *v)?,
            _ => {}
        }
    }
    let mac = mac?;
    let mut flags = KernelFdbFlags::default();
    let hf = msg.header.flags;
    flags.extern_learn = hf.contains(NeighbourFlags::ExtLearned);
    flags.self_flag = hf.contains(NeighbourFlags::Own);
    // Controller is the netlink-packet-route spelling for NTF_MASTER.
    flags.master = master || hf.contains(NeighbourFlags::Controller);
    decode_state(msg.header.state, &mut flags);
    // The repair-only SELF shape: `extern_learn` with `NUD_NOARP` and no
    // `NUD_PERMANENT`, which Linux stores for a `self`-only write and
    // dumps as `static`. The full-pair write's self leg carries
    // `NUD_NOARP | NUD_PERMANENT`, so the two stay apart. A foreign
    // `NDA_PROTOCOL` stamp keeps the row out of the repair path too.
    flags.self_repair = flags.self_flag
        && flags.extern_learn
        && flags.noarp
        && !flags.permanent
        && protocol.is_none_or(|stamp| stamp == RTPROT_BGP);

    let explicit_vni = source_vni.or(destination_vni);
    let from_svd;
    let vni_raw = if let Some(vni) = cache.vxlan_ifindex_to_vni.get(&port_ifindex) {
        if let Some(explicit) = source_vni
            && explicit != *vni
        {
            return None;
        }
        from_svd = false;
        *vni
    } else if cache.svd_vxlan_ifindexes.contains(&port_ifindex) {
        from_svd = true;
        match explicit_vni {
            Some(vni) => vni,
            // Linux dumps the bridge-master leg of an SVD remote entry
            // without `NDA_SRC_VNI`: the shared ifindex names no VNI, and
            // only the bridge port's VLAN binding does. A VXLAN-self row
            // still requires the explicit attribute. The link and FDB
            // dumps are separate snapshots, so a binding remap in between
            // can label this leg with the old VNI; apply rechecks the live
            // binding and rejects a remap it observes, and one after that
            // check can still race the write.
            None if flags.master && !flags.self_flag => svd_master_vni(cache, port_ifindex, vlan?)?,
            None => return None,
        }
    } else if flags.master {
        // A local interface MAC or operator static row is foreign to
        // our programmer even when a remote Type 2 names the same MAC.
        // Reuse local-port attribution, including its VLAN ambiguity gate.
        from_svd = false;
        let vni = cache.bridge_port_vni(port_ifindex, vlan)?;
        if explicit_vni.is_some_and(|explicit| explicit != vni) {
            return None;
        }
        vni
    } else {
        return None;
    };
    // NDA_VNI changes encapsulation, not the local key. We never write
    // translated destinations, so even a marked one belongs to someone else.
    if destination_vni.is_some_and(|dst_vni| dst_vni != vni_raw) {
        flags.extern_learn = false;
        flags.self_repair = false;
    }
    if from_svd && vlan.is_none() {
        vlan = infer_svd_bridge_vlan(cache, port_ifindex, vni_raw);
    }
    let vni = EvpnInstanceId::new(vni_raw).ok()?;

    Some((
        (vni, vlan, mac),
        KernelFdbEntry {
            mac,
            vlan,
            dst,
            nh_id,
            protocol,
            flags,
        },
    ))
}

/// `NDA_DST` as an IP address. `netlink-packet-route` decodes the
/// attribute by the message's address family, and an `AF_BRIDGE` FDB
/// dump is neither `Inet` nor `Inet6`, so a real kernel row arrives as
/// raw `Other` bytes: 4 octets for an IPv4 VTEP, 16 for IPv6.
pub(super) fn neighbour_address_ip(addr: &NeighbourAddress) -> Option<IpAddr> {
    match addr {
        NeighbourAddress::Inet(v4) => Some(IpAddr::V4(*v4)),
        NeighbourAddress::Inet6(v6) => Some(IpAddr::V6(*v6)),
        NeighbourAddress::Other(bytes) => match bytes.len() {
            4 => <[u8; 4]>::try_from(bytes.as_slice()).ok().map(IpAddr::from),
            16 => <[u8; 16]>::try_from(bytes.as_slice())
                .ok()
                .map(IpAddr::from),
            _ => None,
        },
        _ => None,
    }
}

/// VNI of an SVD bridge-master row that the kernel dumps without
/// `NDA_SRC_VNI`. The row names the VXLAN port and its bridge VLAN, so a
/// configured `(bridge, VLAN) -> VNI` binding attributes it only when its
/// VLAN tunnel inventory places this exact port in that VLAN. A missing
/// VLAN, an unbound VLAN, or competing bindings fail closed: a foreign or
/// ambiguous master row must never reach the repair path.
fn svd_master_vni(cache: &LinkCache, port_ifindex: u32, vlan: u16) -> Option<u32> {
    let mut found = None;
    for ((bridge_name, bridge_vlan), bound_vni) in &cache.local_mac_vlan_bindings {
        if *bridge_vlan != vlan {
            continue;
        }
        let Some(vni) = *bound_vni else {
            continue;
        };
        let Some(bridge) = cache.bridges.get(bridge_name) else {
            continue;
        };
        if !matching_svd_vxlan_ports(bridge, *bridge_vlan, vni)
            .iter()
            .any(|svd| svd.ifindex == port_ifindex)
        {
            continue;
        }
        match found {
            None => found = Some(vni),
            Some(existing) if existing == vni => {}
            Some(_) => return None,
        }
    }
    found
}

fn infer_svd_bridge_vlan(cache: &LinkCache, ifindex: u32, vni: u32) -> Option<u16> {
    let mut found = None;
    for ((bridge_name, bridge_vlan), bound_vni) in &cache.local_mac_vlan_bindings {
        if *bound_vni != Some(vni) {
            continue;
        }
        let Some(bridge) = cache.bridges.get(bridge_name) else {
            continue;
        };
        if !matching_svd_vxlan_ports(bridge, *bridge_vlan, vni)
            .iter()
            .any(|svd| svd.ifindex == ifindex)
        {
            continue;
        }
        match found {
            None => found = Some(*bridge_vlan),
            Some(existing) if existing == *bridge_vlan => {}
            Some(_) => return None,
        }
    }
    found
}

/// True when an `ndm_state` value carries the `NUD_PERMANENT` (`0x80`) bit,
/// including combined bitmasks such as `NUD_NOARP | NUD_PERMANENT` (`0xc0`).
pub(super) fn is_nud_permanent(state: NeighbourState) -> bool {
    match state {
        NeighbourState::Permanent => true,
        NeighbourState::Other(bits) => bits & NUD_PERMANENT != 0,
        _ => false,
    }
}

/// Decode an `ndm_state` value into the flag fields we care about.
///
/// The crate's [`NeighbourState`] enum has separate `Noarp` and
/// `Permanent` variants, but iproute2 sends the combined bitmask
/// `NUD_NOARP | NUD_PERMANENT` for control-plane-owned entries
/// (which is what we send too — see [`apply_op`]). Newer kernels
/// also emit the same combined state in dump replies. We use the
/// `Other(bits)` escape hatch to capture both bits in one pass so a
/// "permanent `extern_learn`" entry surfaces with both
/// [`KernelFdbFlags::permanent`] and [`KernelFdbFlags::noarp`] set.
fn decode_state(state: NeighbourState, flags: &mut KernelFdbFlags) {
    if is_nud_permanent(state) {
        flags.permanent = true;
    }
    match state {
        NeighbourState::Noarp => flags.noarp = true,
        NeighbourState::Other(bits) if bits & NUD_NOARP != 0 => {
            flags.noarp = true;
        }
        _ => {}
    }
}

/// Build the `RTM_NEWNEIGH` message for a single-dst remote-MAC FDB
/// row — the `bridge fdb add MAC dev vxlanX master dst R self
/// extern_learn` wire shape:
///
/// - `NTF_SELF` + `NDA_DST` → VXLAN-self encap row on vxlanX (gives
///   the VXLAN driver the tunnel target),
/// - `NTF_MASTER` → bridge-FDB row on br100 (the MAC is reachable
///   via vxlanX),
/// - `NTF_EXT_LEARNED` → distinguishes our entries from
///   kernel-learned ones at FDB dump time.
///
/// `ndm_state` must carry both `NUD_NOARP` and `NUD_PERMANENT` so the
/// entry is non-expiring. The crate's `NeighbourState` enum doesn't
/// represent the combined bitmask, so we use the `Other` escape hatch
/// with the shared `NUD_NOARP_PERMANENT` constant.
///
/// The message also carries the ADR-0082 `NDA_PROTOCOL = RTPROT_BGP`
/// ownership stamp. Mainline `AF_BRIDGE` silently drops the attribute
/// (`rtnl_fdb_add` parses with a NULL policy — it never errors and
/// never round-trips in dumps), so this is a forward-compatible no-op
/// on current kernels, exactly FRR's posture: when bridge/vxlan
/// support merges, already-deployed daemons start writing effective
/// stamps with no upgrade.
fn build_remote_fdb_message(
    vxlan_ifindex: u32,
    mac: MacAddress,
    dst: IpAddr,
    vlan: Option<u16>,
    source_vni: Option<EvpnInstanceId>,
) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Bridge;
    msg.header.ifindex = vxlan_ifindex;
    msg.header.state = NeighbourState::Other(NUD_NOARP_PERMANENT);
    msg.header.flags =
        NeighbourFlags::Own | NeighbourFlags::Controller | NeighbourFlags::ExtLearned;
    msg.header.kind = RouteType::Unspec;
    msg.attributes
        .push(NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec()));
    msg.attributes
        .push(NeighbourAttribute::Destination(match dst {
            IpAddr::V4(v4) => NeighbourAddress::Inet(v4),
            IpAddr::V6(v6) => NeighbourAddress::Inet6(v6),
        }));
    if let Some(vlan) = vlan {
        msg.attributes.push(NeighbourAttribute::Vlan(vlan));
    }
    if let Some(vni) = source_vni {
        msg.attributes
            .push(NeighbourAttribute::SourceVni(vni.as_u32()));
    }
    msg.attributes
        .push(NeighbourAttribute::Protocol(RouteProtocol::Bgp));
    msg
}

/// Local peer-sync forwarding has no VXLAN self/encapsulation leg.
fn build_peer_sync_fdb_message(
    ifindex: u32,
    mac: MacAddress,
    vlan: Option<u16>,
) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Bridge;
    msg.header.ifindex = ifindex;
    msg.header.state = NeighbourState::Noarp;
    msg.header.flags = NeighbourFlags::Controller | NeighbourFlags::ExtLearned;
    msg.attributes
        .push(NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec()));
    msg.attributes
        .push(NeighbourAttribute::Protocol(RouteProtocol::Bgp));
    if let Some(vlan) = vlan {
        msg.attributes.push(NeighbourAttribute::Vlan(vlan));
    }
    msg
}

pub(crate) async fn apply_peer_sync_op(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    op: &DataplaneOp,
) -> Result<(), DataplaneError> {
    let (vni, mac, vlan, ifindex, add) = match *op {
        DataplaneOp::AddPeerSyncFdb {
            vni,
            mac,
            vlan,
            ifindex,
        } => (vni, mac, vlan, ifindex, true),
        DataplaneOp::RemovePeerSyncFdb {
            vni,
            mac,
            vlan,
            ifindex,
        } => (vni, mac, vlan, ifindex, false),
        _ => unreachable!("peer-sync FDB operation"),
    };
    if add
        && super::notify::resolve_bridge_port_observation_vni(cache, ifindex, vlan)
            != Some(vni.as_u32())
    {
        return Err(DataplaneError::Other(format!(
            "peer-sync port {ifindex} does not map to VNI {vni} VLAN {vlan:?}"
        )));
    }
    let key = (vni, vlan, mac);
    let owns = |dump: &FdbDump| {
        dump.local
            .get(&key)
            .is_some_and(|(port, row)| *port == ifindex && row.is_extern_learned())
    };
    // shortcut: AF_BRIDGE lacks atomic owner comparison, revisit when the kernel supports it.
    // The bridge key is shared across ports, so each exact read also sees a
    // remote pair for the same `(VNI, MAC)` on the VXLAN port. An unscoped
    // delete visits every VLAN currently configured on this port, so that
    // scope is read live from the port's VLAN database rather than the
    // pass's cached link inventory.
    let bridge_ifindex = cache.bridge_for_port(ifindex).ok_or_else(|| {
        DataplaneError::Other(format!(
            "peer-sync port {ifindex} is not a member of a cached bridge"
        ))
    })?;
    let mut read = GuardRead::local_port(bridge_ifindex, ifindex, mac, guard_scope(vlan));
    if add {
        // A VXLAN self leg has no bridge-master key when its master leg
        // is absent. It still vetoes a competing local peer-sync add.
        match unique_fdb_vxlan_target_for_vni(cache, vni) {
            Ok(target) => read.self_leg = Some((target.ifindex, vni)),
            Err(DataplaneError::LinkNotFound { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    let current = load_guard_dump(fdb_request, cache, read).await?;
    if add {
        if owns(&current) {
            return Ok(());
        }
        let affected =
            |&(row_vni, row_vlan, row_mac): &(EvpnInstanceId, Option<u16>, MacAddress)| {
                row_vni == vni && row_mac == mac && (vlan.is_none() || row_vlan == vlan)
            };
        if current.local.keys().any(affected) || current.unicast.keys().any(affected) {
            return Err(DataplaneError::LocalMacConflict { vni, mac });
        }
        // Linux's ExtLearned path ignores EXCL; the fresh read above is the
        // available ownership check, not an atomic compare-and-insert.
        let msg = build_peer_sync_fdb_message(ifindex, mac, vlan);
        fdb_request.write_neighbour(FdbWrite::Add, msg).await?;
        let verified = load_guard_dump(
            fdb_request,
            cache,
            GuardRead::local_port(bridge_ifindex, ifindex, mac, guard_scope(vlan)),
        )
        .await
        .map_err(|err| {
            DataplaneError::Unconfirmed(format!(
                "peer-sync add acknowledged but not verified: {err}"
            ))
        })?;
        if !owns(&verified) {
            return Err(DataplaneError::LocalMacConflict { vni, mac });
        }
    } else if owns(&current) {
        // VLAN 0 delete also visits every VLAN configured on the port.
        if vlan.is_none()
            && current.local.iter().any(|(&(v, _, m), (port, row))| {
                v == vni && m == mac && *port == ifindex && !row.is_extern_learned()
            })
        {
            return Err(DataplaneError::LocalMacConflict { vni, mac });
        }
        let msg = build_peer_sync_fdb_message(ifindex, mac, vlan);
        fdb_request.write_neighbour(FdbWrite::Delete, msg).await?;
    }
    Ok(())
}

/// Apply one [`DataplaneOp`] against the kernel.
///
/// Mirrors the iproute2 `bridge fdb add MAC dev vxlanX master dst
/// REMOTE self extern_learn` shape, verified via `strace` on
/// iproute2 itself. iproute2 sends a single `RTM_NEWNEIGH`
/// carrying `NTF_SELF | NTF_MASTER | NTF_EXT_LEARNED` flags +
/// `NDA_DST` + `ndm_state = NUD_NOARP | NUD_PERMANENT`; the kernel
/// programs both rows from that one message:
///
/// 1. The **VXLAN-self+dst row** on the VXLAN port — tells the
///    VXLAN driver "for this MAC, tunnel to REMOTE". Without this
///    row the data plane can't encap; the bridge would forward the
///    frame to vxlanX but vxlanX wouldn't know where to send it.
/// 2. The **bridge-master row** on br100 — tells the bridge "this
///    MAC is reachable via vxlanX". Without this row the bridge
///    forwards by flood instead of direct unicast through the
///    tunnel.
///
/// `NTF_EXT_LEARNED` distinguishes rustbgpd-programmed entries
/// from kernel-learned and operator-static ones at dump time;
/// `NUD_NOARP | NUD_PERMANENT` keeps the entry from auto-aging.
/// `.replace()` makes Add/Update idempotent.
///
/// `Remove` symmetrically sends one `RTM_DELNEIGH` with
/// `NTF_SELF | NTF_MASTER`; the kernel cleans up both rows.
pub(crate) async fn apply_op(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    op: &DataplaneOp,
) -> Result<crate::FdbApplyOutcome, DataplaneError> {
    let (vni, mac) = match op {
        DataplaneOp::AddRemoteFdb { vni, mac, .. }
        | DataplaneOp::UpdateRemoteFdb { vni, mac, .. }
        | DataplaneOp::RemoveRemoteFdb { vni, mac, .. } => (*vni, *mac),
        DataplaneOp::AddPeerSyncFdb { .. }
        | DataplaneOp::RemovePeerSyncFdb { .. }
        | DataplaneOp::AddFloodFdb { .. }
        | DataplaneOp::RemoveFloodFdb { .. }
        | DataplaneOp::SetBumPortFlags { .. }
        | DataplaneOp::SetAcPortState { .. }
        | DataplaneOp::AddRemoteIpRoute { .. }
        | DataplaneOp::RemoveRemoteIpRoute { .. }
        | DataplaneOp::AddRemoteIpRouteEcmp { .. }
        | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
        | DataplaneOp::AddL3Neighbor { .. }
        | DataplaneOp::RemoveL3Neighbor { .. }
        | DataplaneOp::AddL3VxlanFdb { .. }
        | DataplaneOp::RemoveL3VxlanFdb { .. }
        | DataplaneOp::InstallFdbNhg { .. }
        | DataplaneOp::UpdateFdbNhgMembers { .. }
        | DataplaneOp::RemoveFdbNhg { .. }
        | DataplaneOp::InstallL3FdbNhg { .. }
        | DataplaneOp::RemoveL3FdbNhg { .. }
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
        | DataplaneOp::RemoveManagedVlanUpper { .. } => {
            // BUM port-flag ops are routed through `linux::bum_filter`,
            // AC-gate ops through `linux::ac_gate`, L3 ops through
            // `linux::l3`, managed-netdev ops through
            // `linux::managed_netdev`, and ADR-0059 FDB-NHG ops through
            // the reconcile actor's coordinator (which calls `NexthopOps`
            // and `linux::fdb_nhg` directly). They never reach this
            // single-dst FDB helper.
            unreachable!("non-single-dst-FDB op routed to FDB apply helper")
        }
    };

    let target = unique_fdb_vxlan_target_for_vni(cache, vni)?;
    fdb_request.confirm_target(target, vni).await?;

    match op {
        DataplaneOp::AddRemoteFdb { dst, vlan, .. }
        | DataplaneOp::UpdateRemoteFdb { dst, vlan, .. } => {
            guard_foreign_fdb(fdb_request, cache, &target, vni, mac, *vlan).await?;
            // Single message matching what iproute2 sends for
            // `bridge fdb add MAC dev vxlanX master dst R self
            // extern_learn` (verified via strace on FRR's exact wire
            // shape) — see [`build_remote_fdb_message`] for the
            // field-by-field rationale. The kernel programs both the
            // VXLAN-self encap row and the bridge-master row from
            // this one RTM_NEWNEIGH. The message shape lives in the
            // pure function so it unit-tests without a netlink socket.
            let msg = build_remote_fdb_message(target.ifindex, mac, *dst, *vlan, target.source_vni);
            fdb_request.write_neighbour(FdbWrite::Replace, msg).await?;
            Ok(crate::FdbApplyOutcome::Applied)
        }
        DataplaneOp::RemoveRemoteFdb {
            vlan, dst, nh_id, ..
        } => remove_remote_fdb(fdb_request, cache, &target, vni, mac, *vlan, (*dst, *nh_id)).await,
        DataplaneOp::AddPeerSyncFdb { .. }
        | DataplaneOp::RemovePeerSyncFdb { .. }
        | DataplaneOp::AddFloodFdb { .. }
        | DataplaneOp::RemoveFloodFdb { .. }
        | DataplaneOp::SetBumPortFlags { .. }
        | DataplaneOp::SetAcPortState { .. }
        | DataplaneOp::AddRemoteIpRoute { .. }
        | DataplaneOp::RemoveRemoteIpRoute { .. }
        | DataplaneOp::AddRemoteIpRouteEcmp { .. }
        | DataplaneOp::RemoveRemoteIpRouteEcmp { .. }
        | DataplaneOp::AddL3Neighbor { .. }
        | DataplaneOp::RemoveL3Neighbor { .. }
        | DataplaneOp::AddL3VxlanFdb { .. }
        | DataplaneOp::RemoveL3VxlanFdb { .. }
        | DataplaneOp::InstallFdbNhg { .. }
        | DataplaneOp::UpdateFdbNhgMembers { .. }
        | DataplaneOp::RemoveFdbNhg { .. }
        | DataplaneOp::InstallL3FdbNhg { .. }
        | DataplaneOp::RemoveL3FdbNhg { .. }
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
        | DataplaneOp::RemoveManagedVlanUpper { .. } => {
            // Unreachable: the early-return at the top of `apply_op`
            // already handled non-single-dst-FDB ops. Arms exist so
            // the compiler can prove exhaustiveness.
            unreachable!("non-single-dst-FDB op handled at function entry")
        }
    }
}

/// Repair, retarget, or withdraw the VXLAN `NTF_SELF` leg of one
/// remote-MAC pair, leaving the bridge-master leg untouched.
///
/// [`apply_op`] programs both legs from one message; this path only ever
/// writes or removes the encap leg, for a pair whose bridge-master row
/// survives with unproven ownership. Every mode reads the exact
/// `(VNI, VLAN, MAC)` row from the kernel on the replaceable request
/// socket; a withdrawal also reads every bridge key the target port can
/// re-key the leg to. [`plan_self_leg`] holds the guard.
pub(crate) async fn apply_remote_self(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    vni: EvpnInstanceId,
    mac: MacAddress,
    vlan: Option<u16>,
    expected: Option<SelfTarget>,
    desired: Option<SelfTarget>,
) -> Result<(), DataplaneError> {
    let target = if matches!(desired, Some(SelfTarget::Group(_))) {
        super::fdb_nhg::check_cve_guard_and_get_target(cache, vni)?
    } else {
        unique_fdb_vxlan_target_for_vni(cache, vni)?
    };
    fdb_request.confirm_target(target, vni).await?;
    // shortcut: AF_BRIDGE has no atomic owner comparison, revisit when the kernel supports it.
    // A withdrawal additionally checks every VLAN the leg could have been
    // re-keyed to; a create/replace only needs its own key.
    let scope = if desired.is_none() {
        GuardScope::PortVlans
    } else {
        guard_scope(vlan)
    };
    let current = load_guard_dump(
        fdb_request,
        cache,
        GuardRead::pair(&target, vni, mac, scope),
    )
    .await?;
    let observed = current.unicast.get(&(vni, vlan, mac));
    match plan_self_leg(vni, mac, observed, expected, desired)? {
        SelfLegAction::Done => {
            // A VLAN re-attribution can re-key our leg; never report a
            // withdrawal while it still forwards.
            let moved = desired.is_none()
                && current.unicast.iter().any(|(&(row_vni, _, row_mac), row)| {
                    row_vni == vni
                        && row_mac == mac
                        && row.self_target() == expected
                        && row.is_repaired_self()
                });
            if moved {
                return Err(DataplaneError::LocalMacConflict { vni, mac });
            }
            Ok(())
        }
        SelfLegAction::Create(to) => {
            let rows = current.unicast.iter();
            let rows = rows.filter(|&(&(row_vni, _, row_mac), _)| (row_vni, row_mac) == (vni, mac));
            if bridge_row_blocks_self(rows.map(|(_, row)| row), vlan) {
                return Err(DataplaneError::LocalMacConflict { vni, mac });
            }
            let msg = build_self_message(&target, mac, vlan, to);
            fdb_request
                .write_neighbour_with(FdbWrite::Add, msg, |err| self_create_error(vni, mac, err))
                .await
        }
        SelfLegAction::Replace(to) => {
            let msg = build_self_message(&target, mac, vlan, to);
            fdb_request.write_neighbour(FdbWrite::Replace, msg).await
        }
        SelfLegAction::Delete(from) => {
            let dst = match from {
                SelfTarget::Vtep(dst) => Some(dst),
                SelfTarget::Group(_) => None,
            };
            let msg = build_remove_fdb_message(
                target.ifindex,
                mac,
                vlan,
                target.source_vni,
                NeighbourFlags::Own,
                dst,
            );
            fdb_request.write_neighbour(FdbWrite::Delete, msg).await
        }
    }
}

fn self_create_error(
    vni: EvpnInstanceId,
    mac: MacAddress,
    err: &rtnetlink::Error,
) -> DataplaneError {
    if matches!(err, rtnetlink::Error::NetlinkError(e) if e.raw_code() == -libc::EEXIST) {
        return DataplaneError::Other(format!(
            "VXLAN self leg for {mac} in VNI {vni}: a self leg appeared \
             during the repair; retrying after the next dump"
        ));
    }
    classify_apply_error(err)
}

fn build_self_message(
    port: &FdbVxlanTarget,
    mac: MacAddress,
    vlan: Option<u16>,
    target: SelfTarget,
) -> NeighbourMessage {
    let mut msg = match target {
        SelfTarget::Vtep(dst) => {
            build_remote_fdb_message(port.ifindex, mac, dst, vlan, port.source_vni)
        }
        SelfTarget::Group(nh_id) => {
            super::fdb_nhg::build_fdb_nhg_message(port.ifindex, mac, vlan, nh_id, port.source_vni)
        }
    };
    scoped_self_message(&mut msg);
    msg
}

/// Turn a full-pair message into the SELF-only repair shape.
///
/// Drops `NTF_MASTER` so the bridge-master row is untouched and drops
/// the ownership stamp so this leg is never read as proof that the pair
/// is ours. `NUD_NOARP` without `NUD_PERMANENT` dumps as
/// `self extern_learn static`, which the snapshot turns into
/// [`KernelFdbFlags::self_repair`] and vetoes from combined ownership.
fn scoped_self_message(msg: &mut NeighbourMessage) {
    msg.header.flags = NeighbourFlags::Own | NeighbourFlags::ExtLearned;
    // `bridge fdb add ... self extern_learn static`: the VXLAN driver
    // requires REACHABLE or PERMANENT; NOARP alone is rejected with EINVAL.
    msg.header.state = NeighbourState::Other(NUD_NOARP | u16::from(NeighbourState::Reachable));
    msg.attributes
        .retain(|attr| !matches!(attr, NeighbourAttribute::Protocol(_)));
}

/// Read the live remote-MAC row and remove only what this writer may
/// have programmed. A marked row pointing at another VTEP is another
/// controller's replacement and stays; a row whose bridge leg is gone
/// (a detached VXLAN device) is removed with the SELF flag alone.
async fn remove_remote_fdb(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    target: &FdbVxlanTarget,
    vni: EvpnInstanceId,
    mac: MacAddress,
    vlan: Option<u16>,
    (dst, nh_id): (Option<IpAddr>, Option<u32>),
) -> Result<crate::FdbApplyOutcome, DataplaneError> {
    let dump = guard_foreign_fdb(fdb_request, cache, target, vni, mac, vlan).await?;
    let rows = remove_fdb_rows(&dump, vni, mac, vlan);
    if !rows.iter().all(|row| row.matches_removal(dst, nh_id)) {
        tracing::warn!(
            ?vni,
            %mac,
            ?vlan,
            ?dst,
            ?nh_id,
            "FDB row belongs to another writer; delete skipped (row preserved)"
        );
        return Ok(crate::FdbApplyOutcome::Preserved);
    }
    let Some(flags) = remove_fdb_flags(rows.iter().copied()) else {
        return Ok(crate::FdbApplyOutcome::Applied);
    };
    let msg = build_remove_fdb_message(target.ifindex, mac, vlan, target.source_vni, flags, dst);
    fdb_request.write_neighbour(FdbWrite::Delete, msg).await?;
    Ok(crate::FdbApplyOutcome::Applied)
}

/// Rows a withdrawal may touch. An unscoped delete visits the native
/// bridge row, its per-VLAN copies, and the VXLAN leg; a scoped delete
/// visits only that VLAN key.
fn remove_fdb_rows(
    dump: &FdbDump,
    vni: EvpnInstanceId,
    mac: MacAddress,
    vlan: Option<u16>,
) -> Vec<&KernelFdbEntry> {
    match vlan {
        Some(vlan) => dump
            .unicast
            .get(&(vni, Some(vlan), mac))
            .into_iter()
            .collect(),
        None => dump
            .unicast
            .iter()
            .filter(|((row_vni, _, row_mac), _)| *row_vni == vni && *row_mac == mac)
            .map(|(_, row)| row)
            .collect(),
    }
}

/// Flags for every leg the live rows actually have. A bridge-only
/// leftover names only the bridge leg; naming SELF too would delete the
/// bridge row and then fail on the absent VXLAN row.
fn remove_fdb_flags<'a>(
    rows: impl IntoIterator<Item = &'a KernelFdbEntry>,
) -> Option<NeighbourFlags> {
    let mut flags = NeighbourFlags::empty();
    for row in rows {
        if row.flags.self_flag {
            flags |= NeighbourFlags::Own;
        }
        if row.flags.master {
            flags |= NeighbourFlags::Controller;
        }
    }
    (!flags.is_empty()).then_some(flags)
}

/// Build the `RTM_DELNEIGH` message for the row [`build_remote_fdb_message`]
/// programs: a single `NTF_SELF | NTF_MASTER` message on the VXLAN port,
/// from which the kernel removes both the bridge-FDB row and the
/// VXLAN-encap row.
fn build_remove_fdb_message(
    vxlan_ifindex: u32,
    mac: MacAddress,
    vlan: Option<u16>,
    source_vni: Option<EvpnInstanceId>,
    flags: NeighbourFlags,
    dst: Option<IpAddr>,
) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Bridge;
    msg.header.ifindex = vxlan_ifindex;
    msg.header.kind = RouteType::Unspec;
    msg.header.flags = flags;
    msg.attributes
        .push(NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec()));
    if let Some(vlan) = vlan {
        msg.attributes.push(NeighbourAttribute::Vlan(vlan));
    }
    if let Some(vni) = source_vni {
        msg.attributes
            .push(NeighbourAttribute::SourceVni(vni.as_u32()));
    }
    if let Some(dst) = dst {
        msg.attributes
            .push(NeighbourAttribute::Destination(match dst {
                IpAddr::V4(v4) => NeighbourAddress::Inet(v4),
                IpAddr::V6(v6) => NeighbourAddress::Inet6(v6),
            }));
    }
    msg
}

/// Reap one adopted row only when a fresh read still shows its adopted
/// shape. Not atomic: a concurrent writer can still win between the read
/// and the delete.
pub(crate) async fn reap_remote_fdb(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    vni: EvpnInstanceId,
    vlan: Option<u16>,
    mac: MacAddress,
    dst: Option<IpAddr>,
    current: impl FnOnce() -> bool + Send,
) -> Result<crate::dataplane::ReapOutcome, DataplaneError> {
    use crate::dataplane::ReapOutcome;
    let target = unique_fdb_vxlan_target_for_vni(cache, vni)?;
    fdb_request.confirm_target(target, vni).await?;
    let dump = load_guard_dump(
        fdb_request,
        cache,
        GuardRead::pair(&target, vni, mac, guard_scope(vlan)),
    )
    .await?;
    let Some(row) = dump
        .unicast
        .get(&(vni, vlan, mac))
        .filter(|row| row.matches_adopted(dst) && dst.is_none_or(|_| row.flags.self_flag))
    else {
        return Ok(ReapOutcome::Replaced);
    };
    check_foreign(&dump, vni, mac, vlan)?;
    // A `dst`-less row is the bridge-master-only leg: the kernel keys it
    // by port and VLAN and cannot match it with `NDA_SRC_VNI`, which
    // scopes VXLAN-self rows.
    let source_vni = if dst.is_some() {
        target.source_vni
    } else {
        None
    };
    let Some(flags) = remove_fdb_flags(std::iter::once(row)) else {
        return Ok(ReapOutcome::Replaced);
    };
    let msg = build_remove_fdb_message(target.ifindex, mac, vlan, source_vni, flags, dst);
    if !current() {
        return Ok(ReapOutcome::Deferred);
    }
    fdb_request.write_neighbour(FdbWrite::Delete, msg).await?;
    Ok(ReapOutcome::Removed)
}

/// Build the `RTM_NEWNEIGH` / `RTM_DELNEIGH` message for one zero-MAC
/// ingress-replication row: `bridge fdb append 00:00:00:00:00:00 dev
/// vxlanX dst REMOTE self extern_learn permanent`, plus `src_vni` on an
/// SVD port. `NTF_SELF` only: the zero MAC is VXLAN-driver state, never
/// a bridge FDB entry. No `NDA_VLAN`: the VXLAN driver neither stores
/// nor echoes it on self rows; SVD rows are scoped by `NDA_SRC_VNI`.
/// Carries the same `NTF_EXT_LEARNED` and ADR-0082 `NDA_PROTOCOL`
/// ownership stamps as unicast rows.
fn build_flood_fdb_message(
    vxlan_ifindex: u32,
    dst: IpAddr,
    source_vni: Option<EvpnInstanceId>,
) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Bridge;
    msg.header.ifindex = vxlan_ifindex;
    msg.header.state = NeighbourState::Other(NUD_NOARP_PERMANENT);
    msg.header.flags = NeighbourFlags::Own | NeighbourFlags::ExtLearned;
    msg.header.kind = RouteType::Unspec;
    msg.attributes.push(NeighbourAttribute::LinkLayerAddress(
        ZERO_MAC.octets().to_vec(),
    ));
    msg.attributes
        .push(NeighbourAttribute::Destination(match dst {
            IpAddr::V4(v4) => NeighbourAddress::Inet(v4),
            IpAddr::V6(v6) => NeighbourAddress::Inet6(v6),
        }));
    if let Some(vni) = source_vni {
        msg.attributes
            .push(NeighbourAttribute::SourceVni(vni.as_u32()));
    }
    msg.attributes
        .push(NeighbourAttribute::Protocol(RouteProtocol::Bgp));
    msg
}

/// Append (`add = true`) or remove one remote VTEP in the instance's
/// zero-MAC flood entry. The append uses `NLM_F_CREATE | NLM_F_APPEND`,
/// which adds a destination to the entry (idempotent when present)
/// instead of replacing the entry's destination list. A removal names
/// the destination, so the kernel drops only that remote; a missing row
/// is success.
pub(crate) async fn apply_flood_op(
    fdb_request: &mut FdbRequest,
    cache: &LinkCache,
    vni: EvpnInstanceId,
    dst: IpAddr,
    add: bool,
) -> Result<(), DataplaneError> {
    let target = unique_fdb_vxlan_target_for_vni(cache, vni)?;
    fdb_request.confirm_target(target, vni).await?;
    let msg = build_flood_fdb_message(target.ifindex, dst, target.source_vni);
    let mode = if add {
        FdbWrite::Append
    } else {
        FdbWrite::Delete
    };
    fdb_request.write_neighbour(mode, msg).await
}

#[cfg(test)]
fn vxlan_ifindex_for_vni(cache: &LinkCache, vni: EvpnInstanceId) -> Result<u32, DataplaneError> {
    unique_fdb_vxlan_target_for_vni(cache, vni).map(|target| target.ifindex)
}

/// Classify a netlink error into the right [`DataplaneError`] variant.
///
/// Reads the `ErrorMessage::raw_code()` (an errno-style negative
/// integer) and delegates to [`errno_to_dataplane_error`] for the
/// per-errno mapping.
pub(super) fn classify_apply_error(err: &rtnetlink::Error) -> DataplaneError {
    if let rtnetlink::Error::NetlinkError(msg) = err {
        // raw_code() is the errno-style integer the kernel sent
        // back, negative-encoded per netlink convention. Take the
        // absolute value to get the standard errno.
        let errno = i32::try_from(msg.raw_code().unsigned_abs()).unwrap_or(0);
        let detail = msg.to_io().to_string();
        return errno_to_dataplane_error(errno, &detail);
    }
    if matches!(err, rtnetlink::Error::RequestFailed) {
        return DataplaneError::Io(io::Error::other("rtnetlink request failed"));
    }
    DataplaneError::Other(format!("rtnetlink: {err:?}"))
}

/// `true` when the netlink error is the kernel's reply `errno`.
/// Used by the L3 neighbor install path's ADR-0082 stamp check
/// (a strict-validation kernel without the `NDA_PROTOCOL` neighbor
/// attribute rejects the stamped message with `EINVAL`).
pub(super) fn is_errno(err: &rtnetlink::Error, errno: i32) -> bool {
    matches!(err, rtnetlink::Error::NetlinkError(msg) if msg.raw_code() == -errno)
}

/// Variant of [`classify_apply_error`] for **remove** ops:
/// `ENOENT` and `ESRCH` are idempotent success. Linux route deletion
/// reports `ESRCH` when the matching route or FIB table is absent.
///
/// Remove ops have a post-condition of "the kernel row is absent
/// when this returns Ok". If the row was already absent — manual
/// `ip route del`, prior partial drain, kernel cleanup, foreign
/// removal — the desired state already holds, so surfacing either errno
/// as an error would wedge `L3OwnedState` convergence: the actor
/// would never call `record_l3_success`, the owned row would stay
/// indefinitely, and every reconcile pass would re-emit the same
/// failing remove. Mapping absence to Ok(()) lets owned state
/// advance and matches the "idempotent delete" semantic operators
/// expect.
///
/// All other errno values route through `classify_apply_error`
/// unchanged.
pub(super) fn classify_remove_apply_error(err: &rtnetlink::Error) -> Result<(), DataplaneError> {
    if let rtnetlink::Error::NetlinkError(msg) = err {
        let errno = i32::try_from(msg.raw_code().unsigned_abs()).unwrap_or(0);
        let detail = msg.to_io().to_string();
        return errno_to_remove_apply_result(errno, &detail);
    }
    Err(classify_apply_error(err))
}

pub(super) fn errno_to_remove_apply_result(errno: i32, detail: &str) -> Result<(), DataplaneError> {
    if errno == libc::ENOENT || errno == libc::ESRCH {
        return Ok(());
    }
    Err(errno_to_dataplane_error(errno, detail))
}

/// Pure-function map from a positive errno to a [`DataplaneError`].
///
/// Shared by add/remove error handling and the per-errno regression tests.
///
/// - `EPERM` / `EACCES` → [`DataplaneError::PermissionDenied`]
///   (Permanent — retrying without privilege change can't help).
/// - `EOPNOTSUPP` → [`DataplaneError::KernelTooOld`] (Permanent —
///   kernel doesn't support the flag/feature).
/// - `EINVAL` → [`DataplaneError::InvalidArgument`] (Permanent — our
///   message shape is wrong; retrying same shape just retries the
///   error).
/// - Anything else → [`DataplaneError::Other`] (Transient — backoff
///   schedule retries).
pub(super) fn errno_to_dataplane_error(errno: i32, detail: &str) -> DataplaneError {
    match errno {
        libc::EPERM | libc::EACCES => DataplaneError::PermissionDenied(detail.to_owned()),
        libc::EOPNOTSUPP => DataplaneError::KernelTooOld {
            feature:
                "bridge/VXLAN externally learned FDB programming (NTF_EXT_LEARNED, Linux ≥4.12)"
                    .to_string(),
        },
        libc::EINVAL => DataplaneError::InvalidArgument(detail.to_owned()),
        _ => DataplaneError::Other(format!("netlink errno {errno}: {detail}")),
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::FailureClass;
    use crate::linux::links::BridgeLink;
    use crate::snapshot::{
        KernelBridgePortVlanInfo, KernelBridgeVlanFlags, KernelBridgeVlanInfo,
        KernelBridgeVlanTunnelInfo, KernelSvdVxlanInfo, KernelVxlanInfo,
    };

    fn ipa(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn unsupported_guard_reads_still_veto_foreign_rows_from_the_full_dump() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let mut cache = LinkCache::default();
        cache.vxlan_ifindex_to_vni.insert(11, vni.as_u32());
        let mut foreign = build_remote_fdb_message(11, mac, ipa("10.0.0.2"), None, None);
        foreign.header.flags = NeighbourFlags::Own;
        foreign
            .attributes
            .retain(|attr| !matches!(attr, NeighbourAttribute::Protocol(_)));
        let nack = |errno| Err(DataplaneError::Io(std::io::Error::from_raw_os_error(errno)));
        for errno in [libc::EOPNOTSUPP, libc::EINVAL] {
            let dump = guard_or_legacy_dump(nack(errno), async {
                let mut rows = DumpRows::new(&cache);
                rows.absorb(&foreign);
                Ok(rows.finish())
            })
            .await
            .unwrap();
            assert!(matches!(
                check_foreign(&dump, vni, mac, None),
                Err(DataplaneError::LocalMacConflict { .. })
            ));
        }
        for errno in [libc::ENOENT, libc::ENODEV, libc::EPERM, libc::EINTR] {
            let err = guard_or_legacy_dump(nack(errno), async {
                panic!("unexpected fallback for errno {errno}");
            })
            .await
            .unwrap_err();
            assert!(matches!(err, DataplaneError::Io(e) if e.raw_os_error() == Some(errno)));
        }
        let err = guard_or_legacy_dump(nack(libc::EOPNOTSUPP), async { nack(libc::EIO) })
            .await
            .unwrap_err();
        assert!(matches!(err, DataplaneError::Io(e) if e.raw_os_error() == Some(libc::EIO)));
    }

    #[test]
    fn self_create_reports_a_racing_leg_without_hiding_other_rejections() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let nack = |errno: i32| {
            let mut msg = netlink_packet_core::ErrorMessage::default();
            msg.code = std::num::NonZeroI32::new(-errno);
            rtnetlink::Error::NetlinkError(msg)
        };
        let err = self_create_error(vni, mac, &nack(libc::EEXIST));
        assert!(
            matches!(err, DataplaneError::Other(s) if s.contains(&format!("{mac} in VNI {vni}")) && s.contains("a self leg appeared during the repair"))
        );
        assert!(matches!(
            self_create_error(vni, mac, &nack(libc::EPERM)),
            DataplaneError::PermissionDenied(_)
        ));
    }

    fn vlan_row(vid: u16) -> KernelBridgeVlanInfo {
        KernelBridgeVlanInfo {
            vid,
            flags: KernelBridgeVlanFlags::default(),
        }
    }

    fn svd_cache_with_binding(raw_vni: u32, bridge_vlan: u16) -> LinkCache {
        let mut cache = LinkCache::default();
        cache.svd_vxlan_ifindexes.insert(11);
        cache
            .local_mac_vlan_bindings
            .insert(("br100".to_string(), bridge_vlan), Some(raw_vni));
        cache.bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                up: true,
                vlan_filtering: true,
                svd_vxlan_ports: vec![KernelSvdVxlanInfo {
                    ifindex: 11,
                    up: true,
                    vnifilter: true,
                    local_ip: None,
                    learning_disabled: Some(true),
                }],
                vxlan_attach_count: 1,
                vlans: vec![vlan_row(bridge_vlan)],
                port_vlan_inventory: vec![KernelBridgePortVlanInfo {
                    ifindex: 11,
                    name: Some("vxlan-svd".to_string()),
                    is_vxlan: true,
                    vlans: vec![vlan_row(bridge_vlan)],
                    vlan_tunnels: vec![KernelBridgeVlanTunnelInfo {
                        tunnel_id: Some(raw_vni),
                        vid: Some(bridge_vlan),
                        flags: KernelBridgeVlanFlags::default(),
                    }],
                }],
                ..BridgeLink::default()
            },
        );
        cache
    }

    /// Bit-flag bundle used by the merge tests. Centralizes the
    /// "permanent + noarp share the NUD bitmask" relationship so
    /// each test reads as one assertion rather than four bool
    /// fields.
    #[allow(
        clippy::struct_excessive_bools,
        reason = "netlink FDB flags are independent kernel bits, not a state enum"
    )]
    #[derive(Debug, Clone, Copy, Default)]
    struct FlagSet {
        extern_learn: bool,
        master: bool,
        self_flag: bool,
        permanent: bool,
        /// Repair-only SELF leg: `extern_learn` with `NUD_NOARP` and
        /// without `NUD_PERMANENT` (see
        /// [`KernelFdbFlags::self_repair`]).
        self_repair: bool,
    }

    fn flags(set: FlagSet) -> KernelFdbFlags {
        KernelFdbFlags {
            extern_learn: set.extern_learn,
            master: set.master,
            self_flag: set.self_flag,
            permanent: set.permanent,
            // NOARP is shared by the permanent shape and the
            // repair-only self shape; PERMANENT is what tells them
            // apart.
            noarp: set.permanent || set.self_repair,
            self_repair: set.self_repair,
        }
    }

    fn fdb_row(dst: Option<&str>, f: KernelFdbFlags) -> KernelFdbEntry {
        KernelFdbEntry {
            mac: rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]),
            vlan: None,
            dst: dst.map(ipa),
            nh_id: None,
            protocol: None,
            flags: f,
        }
    }

    // ── merge_fdb_rows: kernel emits both rows for one (VNI, MAC) ──

    #[test]
    fn merge_self_then_master_keeps_dst_and_ors_flags() {
        // First seen: NTF_SELF + dst (VXLAN-encap row).
        let mut acc = fdb_row(
            Some("10.0.0.2"),
            flags(FlagSet {
                extern_learn: true,
                self_flag: true,
                permanent: true,
                ..FlagSet::default()
            }),
        );
        // Then seen: NTF_MASTER, no dst (bridge-FDB row).
        let master_row = fdb_row(
            None,
            flags(FlagSet {
                extern_learn: true,
                master: true,
                permanent: true,
                ..FlagSet::default()
            }),
        );
        merge_fdb_rows(&mut acc, &master_row);

        assert_eq!(
            acc.dst,
            Some(ipa("10.0.0.2")),
            "dst from self row preserved"
        );
        assert!(acc.flags.master, "master OR'd in");
        assert!(acc.flags.self_flag, "self_flag preserved");
        assert!(acc.flags.extern_learn);
        assert!(acc.flags.permanent);
        assert!(acc.flags.noarp);

        let mut noarp_master = master_row;
        noarp_master.flags.extern_learn = false;
        noarp_master.flags.permanent = false;
        merge_fdb_rows(&mut acc, &noarp_master);
        assert!(!acc.flags.extern_learn);
    }

    #[test]
    fn merge_master_then_self_still_recovers_dst() {
        // Reverse arrival order — the bug we're fixing. Without the
        // merge helper, the master-row insert overwrites the
        // self+dst row and `dst` collapses to None, which would make
        // compute_diff emit redundant UpdateRemoteFdb every reconcile.
        let mut acc = fdb_row(
            None,
            flags(FlagSet {
                extern_learn: true,
                master: true,
                permanent: true,
                ..FlagSet::default()
            }),
        );
        let mut foreign_master = acc.clone();
        foreign_master.flags.extern_learn = false;
        let self_row = fdb_row(
            Some("10.0.0.2"),
            flags(FlagSet {
                extern_learn: true,
                self_flag: true,
                permanent: true,
                ..FlagSet::default()
            }),
        );
        merge_fdb_rows(&mut acc, &self_row);

        assert_eq!(
            acc.dst,
            Some(ipa("10.0.0.2")),
            "dst recovered from later self row"
        );
        assert!(acc.flags.master);
        assert!(acc.flags.self_flag);
        merge_fdb_rows(&mut foreign_master, &self_row);
        assert!(!foreign_master.flags.extern_learn);
        assert_eq!(foreign_master.dst, Some(ipa("10.0.0.2")));
    }

    #[test]
    fn merge_unmarked_self_row_with_dst_reads_foreign() {
        // `bridge fdb replace MAC dev vxlanX self dst R` drops the marker
        // from the VXLAN self row only; our master row keeps it.
        let marked_master = fdb_row(
            None,
            flags(FlagSet {
                extern_learn: true,
                master: true,
                ..FlagSet::default()
            }),
        );
        let operator_self = fdb_row(
            Some("10.0.0.9"),
            flags(FlagSet {
                self_flag: true,
                permanent: true,
                ..FlagSet::default()
            }),
        );
        for (first, second) in [
            (&marked_master, &operator_self),
            (&operator_self, &marked_master),
        ] {
            let mut acc = first.clone();
            merge_fdb_rows(&mut acc, second);
            assert!(!acc.flags.extern_learn);
            assert_eq!(acc.dst, Some(ipa("10.0.0.9")));
        }
    }

    #[test]
    fn merge_intersects_per_leg_ownership_evidence() {
        // Each physical leg carries only part of the entry: the self
        // leg has dst, the master leg none; either may carry the
        // NDA_PROTOCOL stamp. Shape is unioned, ownership evidence is
        // intersected, so both arrival orders must agree.
        fn row(dst: Option<&str>, marked: bool, protocol: Option<u8>) -> KernelFdbEntry {
            let mut row = fdb_row(
                dst,
                flags(FlagSet {
                    extern_learn: marked,
                    master: dst.is_none(),
                    self_flag: dst.is_some(),
                    permanent: marked,
                    ..FlagSet::default()
                }),
            );
            row.protocol = protocol;
            row
        }

        let marked_self = row(Some("10.0.0.2"), true, None);
        let marked_master = row(None, true, None);
        let bgp_self = row(Some("10.0.0.2"), true, Some(186));
        let bgp_master = row(None, true, Some(186));
        let foreign_self = row(Some("10.0.0.2"), true, Some(11));
        let foreign_master = row(None, true, Some(11));
        let dynamic_self = row(Some("10.0.0.2"), false, None);
        let dynamic_master = row(None, false, None);

        let cases = [
            ("both unstamped", &marked_self, &marked_master, true),
            ("BGP self", &bgp_self, &marked_master, true),
            ("BGP master", &marked_self, &bgp_master, true),
            ("dynamic self", &dynamic_self, &marked_master, false),
            ("dynamic master", &marked_self, &dynamic_master, false),
            ("foreign self", &foreign_self, &marked_master, false),
            ("foreign master", &marked_self, &foreign_master, false),
            ("BGP then foreign", &bgp_self, &foreign_master, false),
            ("foreign then BGP", &foreign_self, &bgp_master, false),
        ];
        for (name, a, b, expected) in cases {
            for (first, second) in [(a, b), (b, a)] {
                let mut acc = first.clone();
                merge_fdb_rows(&mut acc, second);
                assert_eq!(acc.is_extern_learned(), expected, "{name}");
                assert_eq!(acc.dst, Some(ipa("10.0.0.2")), "{name}");
                // A later marked row cannot restore evidence an
                // unmarked or foreign leg already cleared.
                merge_fdb_rows(&mut acc, &marked_self);
                assert_eq!(
                    acc.is_extern_learned(),
                    expected,
                    "{name} after a later marked row"
                );
            }
        }
    }

    #[test]
    fn merge_vetoes_combined_ownership_for_a_repair_self_in_both_orders() {
        // A repair-only SELF leg (`NUD_NOARP` without `NUD_PERMANENT`)
        // over a marked master must never read as one owned entry, in
        // either dump order: adoption and reaping key off
        // `is_owned_remote`.
        let master = fdb_row(
            None,
            flags(FlagSet {
                extern_learn: true,
                master: true,
                permanent: true,
                ..FlagSet::default()
            }),
        );
        let repaired = fdb_row(
            Some("10.0.0.2"),
            flags(FlagSet {
                extern_learn: true,
                self_flag: true,
                self_repair: true,
                ..FlagSet::default()
            }),
        );
        for (name, mut acc, second) in [
            ("master then self", master.clone(), &repaired),
            ("self then master", repaired.clone(), &master),
        ] {
            merge_fdb_rows(&mut acc, second);
            assert!(acc.flags.self_repair, "{name}");
            assert!(acc.flags.master, "{name}");
            assert_eq!(acc.dst, Some(ipa("10.0.0.2")), "{name}");
            assert!(acc.is_repaired_self(), "{name}");
            assert!(!acc.is_owned_remote(), "{name}: repair pair was owned");
        }
    }

    #[test]
    fn merge_preserves_nh_id_across_self_master_split() {
        // Kernel emits the FDB-NHG row only on the self leg with
        // NDA_NH_ID; the master leg has neither dst nor nh_id. The
        // merge must surface nh_id on the combined entry.
        let one = FlagSet {
            extern_learn: true,
            self_flag: true,
            permanent: true,
            ..FlagSet::default()
        };
        // Both physical legs of an owned entry carry the marker; only
        // the self leg additionally carries NDA_NH_ID.
        let two = FlagSet {
            extern_learn: true,
            master: true,
            ..FlagSet::default()
        };
        let mut acc = KernelFdbEntry {
            mac: rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]),
            vlan: None,
            dst: None,
            nh_id: None,
            protocol: None,
            flags: flags(two),
        };
        let nhg_row = KernelFdbEntry {
            mac: rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]),
            vlan: None,
            dst: None,
            nh_id: Some(0x4000_0001),
            protocol: None,
            flags: flags(one),
        };
        merge_fdb_rows(&mut acc, &nhg_row);
        assert_eq!(acc.nh_id, Some(0x4000_0001));
        assert!(acc.flags.extern_learn);
        assert!(acc.flags.master);
    }

    #[test]
    fn merge_does_not_overwrite_dst_when_already_present() {
        // Two self+dst rows with different dst (shouldn't happen in
        // practice, but we don't want a silent dst flip): the merge
        // keeps the first one. compute_diff handles real changes via
        // UpdateRemoteFdb on the *next* reconcile, after our owned
        // set updates.
        let one = FlagSet {
            extern_learn: true,
            self_flag: true,
            permanent: true,
            ..FlagSet::default()
        };
        let mut acc = fdb_row(Some("10.0.0.2"), flags(one));
        let other = fdb_row(Some("10.0.0.3"), flags(one));
        merge_fdb_rows(&mut acc, &other);
        assert_eq!(acc.dst, Some(ipa("10.0.0.2")));
    }

    #[test]
    fn merge_preserves_protocol_across_self_master_split() {
        // A future FDB-storing kernel may echo NDA_PROTOCOL on either
        // leg; the merge must surface it on the combined entry just
        // like dst / nh_id.
        let one = FlagSet {
            extern_learn: true,
            self_flag: true,
            permanent: true,
            ..FlagSet::default()
        };
        let mut acc = fdb_row(None, flags(one));
        let mut stamped = fdb_row(
            Some("10.0.0.2"),
            flags(FlagSet {
                extern_learn: true,
                master: true,
                permanent: true,
                ..FlagSet::default()
            }),
        );
        stamped.protocol = Some(186);
        merge_fdb_rows(&mut acc, &stamped);
        assert_eq!(acc.protocol, Some(186));
    }

    // ── decode_state: combined NUD bitmask ──

    #[test]
    fn decode_state_handles_combined_noarp_permanent_bitmask() {
        let mut f = KernelFdbFlags::default();
        decode_state(NeighbourState::Other(NUD_NOARP_PERMANENT), &mut f);
        assert!(f.permanent, "NUD_PERMANENT bit decoded");
        assert!(f.noarp, "NUD_NOARP bit decoded");
    }

    #[test]
    fn decode_state_individual_variants_still_work() {
        let mut f = KernelFdbFlags::default();
        decode_state(NeighbourState::Permanent, &mut f);
        assert!(f.permanent && !f.noarp);

        let mut f = KernelFdbFlags::default();
        decode_state(NeighbourState::Noarp, &mut f);
        assert!(f.noarp && !f.permanent);
    }

    #[test]
    fn decode_state_other_with_irrelevant_bits_is_noop() {
        let mut f = KernelFdbFlags::default();
        decode_state(NeighbourState::Other(0x01), &mut f); // NUD_INCOMPLETE
        assert!(!f.permanent);
        assert!(!f.noarp);
    }

    // ── encode/parse: ADR-0082 ownership stamp ──

    #[test]
    fn build_remote_fdb_message_shape_includes_ownership_stamp() {
        let mac = rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]);
        let msg = build_remote_fdb_message(11, mac, ipa("10.0.0.2"), None, None);
        assert_eq!(msg.header.family, AddressFamily::Bridge);
        assert_eq!(msg.header.ifindex, 11);
        assert_eq!(msg.header.state, NeighbourState::Other(NUD_NOARP_PERMANENT));
        assert_eq!(
            msg.header.flags,
            NeighbourFlags::Own | NeighbourFlags::Controller | NeighbourFlags::ExtLearned
        );
        assert!(
            msg.attributes
                .contains(&NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec()))
        );
        assert!(
            msg.attributes
                .contains(&NeighbourAttribute::Destination(NeighbourAddress::Inet(
                    "10.0.0.2".parse().unwrap()
                )))
        );
        // ADR-0082: stamped unconditionally; mainline AF_BRIDGE drops
        // it silently, so the encode side must always carry it for
        // the stamp to become effective when kernel support lands.
        assert!(
            msg.attributes
                .contains(&NeighbourAttribute::Protocol(RouteProtocol::Bgp))
        );
        assert!(
            !msg.attributes
                .iter()
                .any(|attr| matches!(attr, NeighbourAttribute::Vlan(_)))
        );
    }

    #[test]
    fn build_remote_fdb_message_carries_vlan_when_scoped() {
        let mac = rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]);
        let msg = build_remote_fdb_message(11, mac, ipa("10.0.0.2"), Some(10), None);
        assert!(msg.attributes.contains(&NeighbourAttribute::Vlan(10)));
    }

    #[test]
    fn build_remote_fdb_message_carries_source_vni_for_svd_shape() {
        let mac = rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]);
        let vni = EvpnInstanceId::new(100).unwrap();
        let msg = build_remote_fdb_message(11, mac, ipa("10.0.0.2"), Some(10), Some(vni));
        assert!(msg.attributes.contains(&NeighbourAttribute::Vlan(10)));
        assert!(
            msg.attributes
                .contains(&NeighbourAttribute::SourceVni(vni.as_u32()))
        );
    }

    #[test]
    fn build_flood_fdb_message_is_a_self_only_zero_mac_row_with_ownership_stamps() {
        let msg = build_flood_fdb_message(11, ipa("10.0.0.2"), None);
        assert_eq!(msg.header.ifindex, 11);
        assert_eq!(msg.header.state, NeighbourState::Other(NUD_NOARP_PERMANENT));
        assert_eq!(
            msg.header.flags,
            NeighbourFlags::Own | NeighbourFlags::ExtLearned,
            "no NTF_MASTER: the zero MAC is VXLAN-driver state, not a bridge FDB row"
        );
        assert!(
            msg.attributes
                .contains(&NeighbourAttribute::LinkLayerAddress(vec![0; 6]))
        );
        assert!(
            msg.attributes
                .contains(&NeighbourAttribute::Protocol(RouteProtocol::Bgp))
        );
        assert!(
            !msg.attributes
                .iter()
                .any(|attr| matches!(attr, NeighbourAttribute::SourceVni(_)))
        );

        let vni = EvpnInstanceId::new(100).unwrap();
        let svd = build_flood_fdb_message(11, ipa("10.0.0.2"), Some(vni));
        assert!(
            svd.attributes
                .contains(&NeighbourAttribute::SourceVni(vni.as_u32()))
        );
    }

    #[test]
    fn vxlan_ifindex_lookup_supports_multi_vxlan_vlan_aware_bridge() {
        let mut cache = LinkCache::default();
        cache.vxlan_ifindex_to_vni.insert(11, 100);
        cache.vxlan_ifindex_to_vni.insert(22, 200);
        cache.bridges.insert(
            "br-tenant".to_string(),
            BridgeLink {
                ifindex: 7,
                up: true,
                vlan_filtering: true,
                vxlan: None,
                vxlan_ports: vec![
                    KernelVxlanInfo {
                        ifindex: 11,
                        up: true,
                        vni: 100,
                        local_ip: ipa("10.0.0.1"),
                        learning_disabled: Some(true),
                    },
                    KernelVxlanInfo {
                        ifindex: 22,
                        up: true,
                        vni: 200,
                        local_ip: ipa("10.0.0.1"),
                        learning_disabled: Some(true),
                    },
                ],
                vxlan_attach_count: 2,
                ..BridgeLink::default()
            },
        );

        assert_eq!(
            vxlan_ifindex_for_vni(&cache, EvpnInstanceId::new(100).unwrap()).unwrap(),
            11
        );
        assert_eq!(
            vxlan_ifindex_for_vni(&cache, EvpnInstanceId::new(200).unwrap()).unwrap(),
            22
        );
    }

    #[test]
    fn vxlan_ifindex_lookup_rejects_duplicate_vni_topology() {
        let mut cache = LinkCache::default();
        cache.bridges.insert(
            "br-tenant".to_string(),
            BridgeLink {
                ifindex: 7,
                up: true,
                vlan_filtering: true,
                vxlan: None,
                vxlan_ports: vec![
                    KernelVxlanInfo {
                        ifindex: 11,
                        up: true,
                        vni: 100,
                        local_ip: ipa("10.0.0.1"),
                        learning_disabled: Some(true),
                    },
                    KernelVxlanInfo {
                        ifindex: 22,
                        up: true,
                        vni: 100,
                        local_ip: ipa("10.0.0.1"),
                        learning_disabled: Some(true),
                    },
                ],
                vxlan_attach_count: 2,
                ..BridgeLink::default()
            },
        );

        let err = vxlan_ifindex_for_vni(&cache, EvpnInstanceId::new(100).unwrap()).unwrap_err();
        assert!(
            matches!(err, DataplaneError::InvalidArgument(_)),
            "duplicate-VNI topology must fail closed instead of picking an arbitrary ifindex: {err:?}"
        );
    }

    #[test]
    fn local_static_master_rows_block_remote_install_but_dynamic_rows_do_not() {
        use crate::group_state::GroupOwnedMap;
        use crate::snapshot::{InstanceProbe, InstanceProbes, KernelSnapshot, OwnedSet};
        use rustbgpd_evpn::{EvpnInstanceTable, RemoteMacEntry, RemoteMacSource, RemoteMacTable};

        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([2, 3, 4, 5, 6, 7]);
        let mut cache = LinkCache::default();
        cache.bridge_port_to_vni.insert(12, 100);
        for (state, blocked) in [
            (NeighbourState::Permanent, true),
            (NeighbourState::Noarp, true),
            (NeighbourState::Reachable, false),
        ] {
            let mut msg = NeighbourMessage::default();
            msg.header.family = AddressFamily::Bridge;
            msg.header.ifindex = 12;
            msg.header.state = state;
            msg.attributes = vec![
                NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec()),
                NeighbourAttribute::Controller(10),
            ];
            let mut snapshot = KernelSnapshot::new();
            if let Some((_, row)) = parse_fdb_entry(&msg, &cache)
                && (row.flags.permanent || row.flags.noarp)
            {
                snapshot.insert_fdb(vni, row);
            }
            let mut desired = RemoteMacTable::builder();
            desired
                .insert(
                    vni,
                    mac,
                    RemoteMacEntry {
                        remote_vtep_ip: ipa("10.0.0.2"),
                        mobility_sequence: None,
                        alias_vtep_ips: Vec::new(),
                        alias_group_key: None,
                        single_active_backup_vtep_ip: None,
                        source: RemoteMacSource::EvpnRibBestPath,
                    },
                )
                .unwrap();
            let mut probes = InstanceProbes::new();
            probes.insert(vni, InstanceProbe::Ready);
            let plan = crate::compute_diff(
                &desired.build(),
                &snapshot,
                &OwnedSet::new(),
                &probes,
                &GroupOwnedMap::new(),
                &EvpnInstanceTable::new(),
            );
            assert_eq!(
                plan.foreign_blocked_keys.contains(&(vni, mac)),
                blocked,
                "{state:?}"
            );
            if blocked {
                assert!(
                    plan.is_noop(),
                    "foreign local static row must survive: {state:?}"
                );
            } else {
                assert_eq!(
                    plan.ops,
                    vec![DataplaneOp::AddRemoteFdb {
                        vni,
                        mac,
                        vlan: None,
                        dst: ipa("10.0.0.2"),
                    }]
                );
            }
        }
    }

    #[test]
    fn local_static_master_rows_require_matching_bridge_vlan_attribution() {
        let mut cache = LinkCache::default();
        cache.bridge_port_to_vni.insert(12, 200);
        cache.bridge_ports_requiring_vlan_attribution.insert(12);
        cache.bridge_port_vlan_to_vni.insert((12, 10), 100);
        for (port, vlan, explicit_vni, expected_vni) in [
            (12, Some(10), None, Some(100)),
            (12, Some(10), Some(100), Some(100)),
            (12, Some(10), Some(200), None),
            (12, Some(20), None, None),
            (12, None, None, None),
            (13, Some(10), None, None),
        ] {
            let mut msg = NeighbourMessage::default();
            msg.header.family = AddressFamily::Bridge;
            msg.header.ifindex = port;
            msg.header.state = NeighbourState::Permanent;
            msg.attributes = vec![
                NeighbourAttribute::LinkLayerAddress(vec![2, 3, 4, 5, 6, 7]),
                NeighbourAttribute::Controller(10),
            ];
            if let Some(vid) = vlan {
                msg.attributes.push(NeighbourAttribute::Vlan(vid));
            }
            if let Some(vni) = explicit_vni {
                msg.attributes.push(NeighbourAttribute::Vni(vni));
            }
            let row = parse_fdb_entry(&msg, &cache);
            assert_eq!(
                row.as_ref().map(|(key, _)| key.0.as_u32()),
                expected_vni,
                "port={port}, vlan={vlan:?}, explicit_vni={explicit_vni:?}"
            );
            if let Some((key, entry)) = row {
                assert_eq!(key.1, vlan);
                assert!(entry.flags.master && entry.flags.permanent);
                assert!(!entry.is_extern_learned());
            }
        }
    }

    #[test]
    fn peer_sync_message_is_master_only_and_vlan_attributed() {
        let mut cache = LinkCache::default();
        cache.bridge_ports_requiring_vlan_attribution.insert(12);
        cache.bridge_port_vlan_to_vni.insert((12, 10), 100);
        let m = MacAddress::new([2; 6]);
        let msg = build_peer_sync_fdb_message(12, m, Some(10));
        assert_eq!(
            msg.header.flags,
            NeighbourFlags::Controller | NeighbourFlags::ExtLearned
        );
        assert_eq!(msg.header.state, NeighbourState::Noarp);
        let (key, row) = parse_fdb_entry(&msg, &cache).unwrap();
        assert_eq!(key, (EvpnInstanceId::new(100).unwrap(), Some(10), m));
        assert!(row.is_extern_learned());
        assert!(row.dst.is_none() && row.nh_id.is_none() && !row.flags.self_flag);
        assert!(
            super::super::notify::classify_neigh(
                super::super::notify::NeighEventKind::New,
                &msg,
                &cache
            )
            .is_none()
        );
    }

    #[test]
    fn parse_fdb_entry_extracts_protocol_when_kernel_echoes_it() {
        let mut cache = LinkCache::default();
        cache.vxlan_ifindex_to_vni.insert(11, 100);
        // Round-trip our own encode shape through the parser, as a
        // future FDB-storing kernel would echo it back.
        let mac = rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]);
        let msg = build_remote_fdb_message(11, mac, ipa("10.0.0.2"), None, None);
        let (_, entry) = parse_fdb_entry(&msg, &cache).unwrap();
        assert_eq!(entry.protocol, Some(186));
        assert!(entry.is_extern_learned());

        // Current kernels return no protocol attribute at all.
        let mut unstamped = build_remote_fdb_message(11, mac, ipa("10.0.0.2"), None, None);
        unstamped.header.flags.remove(NeighbourFlags::Controller);
        unstamped.attributes.push(NeighbourAttribute::Controller(7));
        unstamped
            .attributes
            .retain(|a| !matches!(a, NeighbourAttribute::Protocol(_)));
        let (_, entry) = parse_fdb_entry(&unstamped, &cache).unwrap();
        assert_eq!(entry.protocol, None);
        assert!(entry.is_extern_learned());
        assert!(entry.flags.master);
    }

    #[test]
    fn parse_fdb_entry_uses_source_vni_for_svd_ifindex() {
        let mut cache = LinkCache::default();
        cache.svd_vxlan_ifindexes.insert(11);
        let mac = rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]);
        let msg = build_remote_fdb_message(
            11,
            mac,
            ipa("10.0.0.2"),
            Some(10),
            Some(EvpnInstanceId::new(200).unwrap()),
        );
        let (key, entry) = parse_fdb_entry(&msg, &cache).unwrap();

        assert_eq!(key.0, EvpnInstanceId::new(200).unwrap());
        assert_eq!(key.1, Some(10));
        assert_eq!(entry.vlan, Some(10));
    }

    /// Round-trip through the wire codec the way a kernel dump arrives:
    /// an `AF_BRIDGE` message decodes `NDA_DST` as raw bytes, not `Inet`.
    fn reparse(msg: &NeighbourMessage) -> NeighbourMessage {
        use netlink_packet_core::{Emitable, Parseable};
        let mut buf = vec![0; msg.buffer_len()];
        msg.emit(&mut buf);
        NeighbourMessage::parse(buf.as_slice()).unwrap()
    }

    #[test]
    fn parse_fdb_entry_reads_bridge_family_dst_from_the_wire() {
        let mut cache = LinkCache::default();
        cache.vxlan_ifindex_to_vni.insert(11, 100);
        let mac = rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]);
        for dst in [ipa("10.0.0.2"), ipa("2001:db8::2")] {
            let wire = reparse(&build_remote_fdb_message(11, mac, dst, None, None));
            assert!(
                wire.attributes.iter().any(|attr| matches!(
                    attr,
                    NeighbourAttribute::Destination(NeighbourAddress::Other(_))
                )),
                "the codec decodes AF_BRIDGE NDA_DST as raw bytes"
            );
            let (_, entry) = parse_fdb_entry(&wire, &cache).unwrap();
            assert_eq!(entry.dst, Some(dst));
        }
        let flood = reparse(&build_flood_fdb_message(11, ipa("10.0.0.3"), None));
        let (_, entry) = parse_fdb_entry(&flood, &cache).unwrap();
        assert_eq!(entry.mac, ZERO_MAC);
        assert_eq!(entry.dst, Some(ipa("10.0.0.3")));
        assert!(entry.is_extern_learned());
    }

    #[test]
    fn destination_vni_override_blocks_remote_write_on_local_key() {
        let vni = EvpnInstanceId::new(200).unwrap();
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let mut fixed = LinkCache::default();
        fixed.vxlan_ifindex_to_vni.insert(11, 200);
        let svd = svd_cache_with_binding(200, 10);
        for (cache, source, vlan) in [(&fixed, None, None), (&svd, Some(vni), Some(10))] {
            let mut msg = build_remote_fdb_message(11, mac, ipa("10.0.0.2"), None, source);
            msg.header.flags = NeighbourFlags::Own;
            msg.attributes
                .retain(|a| !matches!(a, NeighbourAttribute::Protocol(_)));
            msg.attributes.push(NeighbourAttribute::Vni(201));
            for marked in [false, true] {
                msg.header.flags.set(NeighbourFlags::ExtLearned, marked);
                for mut rows in [DumpRows::new(cache), DumpRows::for_guard(cache, 11)] {
                    rows.absorb(&msg);
                    assert!(matches!(
                        check_foreign(&rows.finish(), vni, mac, vlan),
                        Err(DataplaneError::LocalMacConflict { .. })
                    ));
                }
            }
        }
    }

    #[test]
    fn parse_fdb_entry_infers_configured_vlan_for_svd_row_when_kernel_omits_vlan() {
        let cache = svd_cache_with_binding(200, 10);
        let mac = rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]);
        let msg = build_remote_fdb_message(
            11,
            mac,
            ipa("10.0.0.2"),
            None,
            Some(EvpnInstanceId::new(200).unwrap()),
        );

        let (key, entry) = parse_fdb_entry(&msg, &cache).unwrap();
        assert_eq!(key.0, EvpnInstanceId::new(200).unwrap());
        assert_eq!(key.1, Some(10));
        assert_eq!(entry.vlan, Some(10));
    }

    #[test]
    fn parse_fdb_entry_drops_svd_row_without_explicit_vni() {
        let mut cache = LinkCache::default();
        cache.svd_vxlan_ifindexes.insert(11);
        let mac = rustbgpd_evpn::MacAddress::new([1, 2, 3, 4, 5, 6]);
        let msg = build_remote_fdb_message(11, mac, ipa("10.0.0.2"), Some(10), None);

        assert!(
            parse_fdb_entry(&msg, &cache).is_none(),
            "SVD ifindexes must not be attributed without explicit VNI metadata"
        );
    }

    /// The bridge-master leg Linux dumps for an SVD remote entry: same
    /// VXLAN ifindex, VLAN, no `NDA_SRC_VNI`, no `NDA_DST`.
    fn svd_master_message(vlan: u16) -> NeighbourMessage {
        let mut msg = NeighbourMessage::default();
        msg.header.family = AddressFamily::Bridge;
        msg.header.ifindex = 11;
        msg.header.state = NeighbourState::Other(NUD_NOARP_PERMANENT);
        msg.header.flags = NeighbourFlags::Controller | NeighbourFlags::ExtLearned;
        msg.header.kind = RouteType::Unspec;
        msg.attributes
            .push(NeighbourAttribute::LinkLayerAddress(vec![1, 2, 3, 4, 5, 6]));
        msg.attributes.push(NeighbourAttribute::Vlan(vlan));
        msg
    }

    #[test]
    fn parse_fdb_entry_attributes_svd_master_row_and_fails_closed_on_ambiguity() {
        let cache = svd_cache_with_binding(200, 10);
        let (key, entry) = parse_fdb_entry(&svd_master_message(10), &cache)
            .expect("bridge-master leg must be attributed");
        assert_eq!(key.0, EvpnInstanceId::new(200).unwrap());
        assert_eq!(key.1, Some(10));
        assert_eq!(entry.dst, None);
        assert!(entry.flags.master && !entry.flags.self_flag && entry.is_extern_learned());

        let mut cache = svd_cache_with_binding(200, 10);
        let mut other = cache.bridges["br100"].clone();
        other.ifindex = 12;
        other.port_vlan_inventory[0].vlan_tunnels[0].tunnel_id = Some(100);
        cache.bridges.insert("br200".to_string(), other);
        cache
            .local_mac_vlan_bindings
            .insert(("br200".to_string(), 10), Some(100));

        assert!(
            parse_fdb_entry(&svd_master_message(10), &cache).is_none(),
            "two bindings naming different VNIs for one port/VLAN must fail closed"
        );
    }

    // ── errno classification ──

    #[test]
    fn errno_eperm_is_permission_denied_permanent() {
        let dp_err = errno_to_dataplane_error(libc::EPERM, "Operation not permitted (os error 1)");
        assert!(
            matches!(dp_err, DataplaneError::PermissionDenied(_)),
            "got {dp_err:?}"
        );
        assert_eq!(dp_err.class(), FailureClass::Permanent);
    }

    #[test]
    fn errno_eacces_is_permission_denied_permanent() {
        let dp_err = errno_to_dataplane_error(libc::EACCES, "Permission denied");
        assert!(matches!(dp_err, DataplaneError::PermissionDenied(_)));
        assert_eq!(dp_err.class(), FailureClass::Permanent);
    }

    #[test]
    fn errno_einval_is_invalid_argument_permanent() {
        let dp_err = errno_to_dataplane_error(libc::EINVAL, "Invalid argument");
        assert!(matches!(dp_err, DataplaneError::InvalidArgument(_)));
        assert_eq!(dp_err.class(), FailureClass::Permanent);
    }

    #[test]
    fn remove_errno_enoent_is_idempotent_success() {
        assert!(errno_to_remove_apply_result(libc::ENOENT, "No such file or directory").is_ok());
    }

    #[test]
    fn remove_errno_esrch_is_idempotent_success() {
        assert!(errno_to_remove_apply_result(libc::ESRCH, "No such process").is_ok());
        let add_error = errno_to_dataplane_error(libc::ESRCH, "No such process");
        assert!(matches!(add_error, DataplaneError::Other(_)));
        assert_eq!(add_error.class(), FailureClass::Transient);
    }

    #[test]
    fn remove_errno_permission_errors_stay_permanent() {
        for errno in [libc::EPERM, libc::EACCES] {
            let error = errno_to_remove_apply_result(errno, "Permission denied").unwrap_err();
            assert!(matches!(error, DataplaneError::PermissionDenied(_)));
            assert_eq!(error.class(), FailureClass::Permanent);
        }
    }

    #[test]
    fn remove_errno_einval_stays_invalid_argument() {
        let dp_err = errno_to_remove_apply_result(libc::EINVAL, "Invalid argument").unwrap_err();
        assert!(matches!(dp_err, DataplaneError::InvalidArgument(_)));
        assert_eq!(dp_err.class(), FailureClass::Permanent);
    }

    #[test]
    fn errno_eopnotsupp_is_kernel_too_old_permanent() {
        let dp_err = errno_to_dataplane_error(libc::EOPNOTSUPP, "Operation not supported");
        assert!(matches!(dp_err, DataplaneError::KernelTooOld { .. }));
        if let DataplaneError::KernelTooOld { ref feature } = dp_err {
            assert_eq!(
                feature,
                "bridge/VXLAN externally learned FDB programming (NTF_EXT_LEARNED, Linux ≥4.12)"
            );
        }
        assert_eq!(dp_err.class(), FailureClass::Permanent);
    }

    #[test]
    fn errno_unknown_stays_transient() {
        let dp_err = errno_to_dataplane_error(libc::ENOSPC, "No space left on device");
        assert!(matches!(dp_err, DataplaneError::Other(_)));
        assert_eq!(dp_err.class(), FailureClass::Transient);
    }

    fn has_attr(msg: &NeighbourMessage, want: &NeighbourAttribute) -> bool {
        msg.attributes.contains(want)
    }

    #[test]
    fn bridge_key_lookup_names_the_bridge_or_port_and_never_a_vlan_zero() {
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let bridge = bridge_lookup_message(GuardRoot::Bridge(10), mac, Some(7));
        assert_eq!(bridge.header.family, AddressFamily::Bridge);
        assert_eq!(bridge.header.ifindex, 0);
        assert_eq!(bridge.header.flags, NeighbourFlags::empty());
        assert!(has_attr(&bridge, &NeighbourAttribute::Controller(10)));
        assert!(has_attr(&bridge, &NeighbourAttribute::Vlan(7)));
        assert!(has_attr(
            &bridge,
            &NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec())
        ));

        // The native key is expressed by omitting NDA_VLAN; the kernel
        // rejects an explicit VLAN 0 (`fdb_vid_parse`).
        let native = bridge_lookup_message(GuardRoot::Bridge(10), mac, None);
        assert!(
            !native
                .attributes
                .iter()
                .any(|attr| matches!(attr, NeighbourAttribute::Vlan(_)))
        );

        let port = bridge_lookup_message(GuardRoot::Port(11), mac, Some(7));
        assert_eq!(port.header.ifindex, 11);
        assert_eq!(port.header.flags, NeighbourFlags::Controller);
        assert!(
            !port
                .attributes
                .iter()
                .any(|attr| matches!(attr, NeighbourAttribute::Controller(_)))
        );
    }

    #[test]
    fn self_lookup_is_vni_scoped_and_self_only() {
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        let vni = EvpnInstanceId::new(100).unwrap();
        let msg = self_lookup_message(11, mac, vni);
        assert_eq!(msg.header.family, AddressFamily::Bridge);
        assert_eq!(msg.header.ifindex, 11);
        assert_eq!(msg.header.flags, NeighbourFlags::Own);
        assert!(has_attr(&msg, &NeighbourAttribute::Vni(100)));
        assert!(
            !msg.attributes
                .iter()
                .any(|attr| matches!(attr, NeighbourAttribute::Controller(_)))
        );
    }

    #[test]
    fn guard_scope_reads_port_vlans_only_for_an_unscoped_write() {
        assert!(matches!(guard_scope(Some(10)), GuardScope::Exact(Some(10))));
        assert!(matches!(guard_scope(None), GuardScope::PortVlans));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of legacy copy shapes keeps the shared cache setup visible"
    )]
    fn legacy_master_copy_folds_without_encap_leg_and_preserves_foreign_vlan1_rows() {
        use crate::linux::links::BridgeLink;
        use crate::snapshot::{
            ForeignFdbEntries, KernelBridgePortVlanInfo, KernelFdbFlags, KernelVxlanInfo,
        };

        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x11]);
        let vxlan_ifindex = 20u32;

        let mut cache = LinkCache::default();
        cache.bridges.insert(
            "br100".to_string(),
            BridgeLink {
                ifindex: 10,
                vlan_filtering: false,
                vxlan: Some(KernelVxlanInfo {
                    ifindex: vxlan_ifindex,
                    vni: 100,
                    up: true,
                    local_ip: "10.0.0.1".parse().unwrap(),
                    learning_disabled: Some(true),
                }),
                port_vlan_inventory: vec![KernelBridgePortVlanInfo {
                    ifindex: vxlan_ifindex,
                    name: Some("vxlan100".to_string()),
                    is_vxlan: true,
                    vlans: vec![vlan_row(1)],
                    vlan_tunnels: vec![],
                }],
                ..BridgeLink::default()
            },
        );

        // Linux ignores the state of an externally learned write: such rows
        // are not static.
        let master_row =
            |vlan: Option<u16>, extern_learn: bool, protocol: Option<u8>| KernelFdbEntry {
                mac,
                vlan,
                dst: None,
                nh_id: None,
                protocol,
                flags: KernelFdbFlags {
                    extern_learn,
                    master: true,
                    noarp: !extern_learn,
                    ..Default::default()
                },
            };

        let run_case_with = |dst: Option<IpAddr>, vlan1_row: KernelFdbEntry| {
            let mut rows: UnicastRows = HashMap::new();
            let mut legacy = LegacyMasterCopies::new(&cache);
            let native = master_row(None, true, None);
            assert!(!legacy.is_candidate(vxlan_ifindex, &native));
            let native = KernelFdbEntry { dst, ..native };
            insert_fdb_row(&mut rows, ((vni, None, mac), native));
            if legacy.is_candidate(vxlan_ifindex, &vlan1_row) {
                legacy
                    .copies
                    .push((vxlan_ifindex, ((vni, vlan1_row.vlan, mac), vlan1_row)));
            } else {
                insert_fdb_row(&mut rows, ((vni, vlan1_row.vlan, mac), vlan1_row));
            }
            legacy.finish(&mut rows);
            rows
        };
        let run_case = |vlan1_row| run_case_with(None, vlan1_row);

        // 1. Skipped VXLAN SELF leg: kernel VLAN 1 mirror of our unscoped
        //    extern_learn master row folds away instead of creating a foreign
        //    Some(1) entry. The surviving None row still has !is_owned_remote()
        //    so a genuinely foreign lone master row stays foreign.
        let folded = run_case(master_row(Some(1), true, None));
        assert!(!folded.contains_key(&(vni, Some(1), mac)));
        let surviving = &folded[&(vni, None, mac)];
        assert!(!surviving.is_owned_remote());

        // 2. Foreign static VLAN 1 row (!extern_learn) is NOT folded even when
        //    our native extern_learn master row exists.
        let static_v1 = run_case(master_row(Some(1), false, None));
        assert!(static_v1.contains_key(&(vni, Some(1), mac)));
        let foreign =
            ForeignFdbEntries::new(static_v1.iter().map(|(&(v, _, m), row)| ((v, m), row)));
        assert!(foreign.contains(vni, mac, None));

        // 3. Foreign other-controller VLAN 1 row (protocol != RTPROT_BGP) is
        //    NOT folded.
        let other_proto = run_case(master_row(Some(1), true, Some(11)));
        assert!(other_proto.contains_key(&(vni, Some(1), mac)));

        // 4. Foreign other-destination VLAN 1 row (self_flag + dst) is NOT
        //    folded.
        let other_dst = run_case(KernelFdbEntry {
            mac,
            vlan: Some(1),
            dst: Some("10.9.9.9".parse().unwrap()),
            nh_id: None,
            protocol: None,
            flags: KernelFdbFlags {
                extern_learn: true,
                self_flag: true,
                ..Default::default()
            },
        });
        assert!(other_dst.contains_key(&(vni, Some(1), mac)));

        // 5. A copy that another writer made static is kept next to a lone
        //    native row, and folds next to a VXLAN row.
        let mut pinned = master_row(Some(1), true, None);
        pinned.flags.noarp = true;
        assert!(run_case(pinned.clone()).contains_key(&(vni, Some(1), mac)));
        let pair = run_case_with(Some("10.0.0.2".parse().unwrap()), pinned);
        assert!(!pair.contains_key(&(vni, Some(1), mac)));

        // 6. A VLAN 1 row without our main row is NOT folded, even when it
        //    looks exactly like a kernel copy.
        let mut rows: UnicastRows = HashMap::new();
        let mut legacy = LegacyMasterCopies::new(&cache);
        let lone = master_row(Some(1), true, None);
        assert!(legacy.is_candidate(vxlan_ifindex, &lone));
        legacy
            .copies
            .push((vxlan_ifindex, ((vni, Some(1), mac), lone)));
        legacy.finish(&mut rows);
        assert!(rows.contains_key(&(vni, Some(1), mac)));

        // 7. A VLAN copy on another port is not this port's copy.
        let mut legacy = LegacyMasterCopies::new(&cache);
        assert!(!legacy.is_candidate(vxlan_ifindex + 1, &master_row(Some(1), true, None)));

        // 8. An encapsulation leg without a native master row is foreign.
        let mut legacy = LegacyMasterCopies::new(&cache);
        let encap = KernelFdbEntry {
            dst: Some("10.0.0.2".parse().unwrap()),
            ..master_row(Some(1), true, None)
        };
        assert!(!legacy.is_candidate(vxlan_ifindex, &encap));

        // 9. A VLAN-aware bridge is not the legacy copy path.
        let mut filtered = cache.clone();
        filtered.bridges.get_mut("br100").unwrap().vlan_filtering = true;
        let mut legacy = LegacyMasterCopies::new(&filtered);
        assert!(!legacy.is_candidate(vxlan_ifindex, &master_row(Some(1), true, None)));

        // 10. A fixed-VNI self leg takes its bound bridge VLAN; without that
        //     binding the unscoped key stays unscoped.
        cache.vxlan_ifindex_to_vni.insert(vxlan_ifindex, 100);
        cache
            .vxlan_port_vlan_to_vni
            .insert((vxlan_ifindex, 10), 100);
        assert_eq!(
            fixed_self_vlans(&cache).get(&vxlan_ifindex),
            Some(&Some(10))
        );
        assert_eq!(
            fixed_self_vlan(&cache, vxlan_ifindex),
            Some((vxlan_ifindex, Some(10)))
        );
        let mut unscoped = cache.clone();
        unscoped.vxlan_port_vlan_to_vni.clear();
        assert_eq!(fixed_self_vlans(&unscoped).get(&vxlan_ifindex), None);
        assert_eq!(fixed_self_vlan(&unscoped, vxlan_ifindex), None);
    }

    type ScriptedAnswer = std::sync::Arc<
        dyn Fn(&crate::linux::scripted_socket::Message) -> Vec<crate::linux::scripted_socket::Reply>
            + Send
            + Sync,
    >;

    /// Test dataplane that delegates probes/snapshots/nexthops to
    /// `InMemoryDataplane` and routes FDB/flood writes through the real Linux
    /// `fdb`/`fdb_nhg` code against a `scripted_socket`.
    struct ScriptedFdbDataplane {
        inner: crate::InMemoryDataplane,
        cache: LinkCache,
        answer: ScriptedAnswer,
        /// When true, `apply` succeeds via `inner` after the scripted check
        /// succeeds (for recovery testing).
        record_in_inner: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl ScriptedFdbDataplane {
        fn make_request(&self) -> FdbRequest {
            let answer = std::sync::Arc::clone(&self.answer);
            FdbRequest::from_handle(crate::linux::scripted_socket::handle(move |msg| {
                answer(msg)
            }))
        }
    }

    impl crate::Dataplane for ScriptedFdbDataplane {
        async fn probe(
            &mut self,
            instances: &rustbgpd_evpn::EvpnInstanceTable,
        ) -> Result<crate::InstanceProbes, crate::ProbeError> {
            self.inner.probe(instances).await
        }

        async fn dump_snapshot(&mut self) -> Result<crate::KernelSnapshot, DataplaneError> {
            self.inner.dump_snapshot().await
        }

        async fn apply(&mut self, op: &DataplaneOp) -> Result<(), DataplaneError> {
            let mut req = self.make_request();
            let res = match op {
                DataplaneOp::AddRemoteFdb { .. }
                | DataplaneOp::UpdateRemoteFdb { .. }
                | DataplaneOp::RemoveRemoteFdb { .. } => {
                    apply_op(&mut req, &self.cache, op).await.map(|_| ())
                }
                DataplaneOp::AddFloodFdb { vni, dst } => {
                    apply_flood_op(&mut req, &self.cache, *vni, *dst, true).await
                }
                DataplaneOp::RemoveFloodFdb { vni, dst } => {
                    apply_flood_op(&mut req, &self.cache, *vni, *dst, false).await
                }
                _ => return self.inner.apply(op).await,
            };
            if res.is_ok()
                && self
                    .record_in_inner
                    .load(std::sync::atomic::Ordering::Relaxed)
            {
                self.inner.apply(op).await?;
            }
            res
        }

        async fn reap_remote_fdb(
            &mut self,
            vni: EvpnInstanceId,
            vlan: Option<u16>,
            mac: MacAddress,
            dst: Option<IpAddr>,
            current: impl FnOnce() -> bool + Send,
        ) -> Result<crate::ReapOutcome, DataplaneError> {
            let mut req = self.make_request();
            reap_remote_fdb(&mut req, &self.cache, vni, vlan, mac, dst, current).await
        }

        async fn apply_remote_self(
            &mut self,
            vni: EvpnInstanceId,
            mac: MacAddress,
            vlan: Option<u16>,
            expected: Option<crate::dataplane::SelfTarget>,
            desired: Option<crate::dataplane::SelfTarget>,
        ) -> Result<(), DataplaneError> {
            let mut req = self.make_request();
            apply_remote_self(&mut req, &self.cache, vni, mac, vlan, expected, desired).await
        }

        async fn next_event(&mut self) -> Option<crate::KernelEvent> {
            std::future::pending().await
        }

        async fn lookup_ip_vrf_route(
            &mut self,
            vrf_ifindex: u32,
            l3vxlan_ifindex: u32,
            table_id: u32,
            prefix: rustbgpd_evpn::EvpnIpPrefixValue,
        ) -> crate::RoutePresence {
            self.inner
                .lookup_ip_vrf_route(vrf_ifindex, l3vxlan_ifindex, table_id, prefix)
                .await
        }

        async fn lookup_remote_fdb(
            &mut self,
            vni: EvpnInstanceId,
            mac: MacAddress,
            vlan: Option<u16>,
        ) -> Result<Option<crate::snapshot::KernelFdbEntry>, DataplaneError> {
            let mut req = self.make_request();
            lookup_remote_fdb(&mut req, &self.cache, vni, mac, vlan, false).await
        }

        async fn add_missing_ip_route(
            &mut self,
            op: &crate::DataplaneOp,
        ) -> Result<bool, DataplaneError> {
            self.inner.add_missing_ip_route(op).await
        }

        async fn lookup_l3_row(
            &mut self,
            vrf_id: rustbgpd_evpn::IpVrfId,
            row: crate::l3_adoption::L3RowKey,
            live: &mut crate::l3_adoption::L3AdoptionDump,
        ) -> Result<bool, DataplaneError> {
            self.inner.lookup_l3_row(vrf_id, row, live).await
        }

        async fn lookup_l3_vxlan_fdb(
            &mut self,
            vrf_id: rustbgpd_evpn::IpVrfId,
            l3vxlan_ifindex: u32,
            router_mac: MacAddress,
        ) -> Result<crate::L3VxlanFdbLookup, DataplaneError> {
            self.inner
                .lookup_l3_vxlan_fdb(vrf_id, l3vxlan_ifindex, router_mac)
                .await
        }
    }

    impl crate::dataplane::NexthopOps for ScriptedFdbDataplane {
        async fn add_nexthop_member(&mut self, id: u32, gw: IpAddr) -> Result<(), DataplaneError> {
            self.inner.add_nexthop_member(id, gw).await
        }

        async fn add_nexthop_group(
            &mut self,
            id: u32,
            members: &[u32],
        ) -> Result<(), DataplaneError> {
            self.inner.add_nexthop_group(id, members).await
        }

        async fn del_nexthop(&mut self, id: u32) -> Result<(), DataplaneError> {
            self.inner.del_nexthop(id).await
        }

        async fn install_fdb_nhg_row(
            &mut self,
            vni: EvpnInstanceId,
            mac: MacAddress,
            vlan: Option<u16>,
            nh_id: u32,
        ) -> Result<(), DataplaneError> {
            let mut req = self.make_request();
            crate::linux::fdb_nhg::apply_install_fdb_nhg_row(
                &mut req,
                &self.cache,
                vni,
                mac,
                vlan,
                nh_id,
            )
            .await
        }

        async fn remove_fdb_nhg_row(
            &mut self,
            vni: EvpnInstanceId,
            mac: MacAddress,
            vlan: Option<u16>,
            nh_id: Option<u32>,
        ) -> Result<crate::FdbApplyOutcome, DataplaneError> {
            let mut req = self.make_request();
            crate::linux::fdb_nhg::apply_remove_fdb_nhg_row(
                &mut req,
                &self.cache,
                vni,
                mac,
                vlan,
                nh_id,
            )
            .await
        }

        async fn dump_owned_nexthops(
            &mut self,
        ) -> Result<Vec<crate::dataplane::KernelNexthop>, DataplaneError> {
            self.inner.dump_owned_nexthops().await
        }

        async fn install_l3_fdb_nhg_row(
            &mut self,
            l3vxlan_ifindex: u32,
            router_mac: MacAddress,
            nh_id: u32,
        ) -> Result<(), DataplaneError> {
            self.inner
                .install_l3_fdb_nhg_row(l3vxlan_ifindex, router_mac, nh_id)
                .await
        }

        async fn remove_l3_fdb_nhg_row(
            &mut self,
            l3vxlan_ifindex: u32,
            router_mac: MacAddress,
        ) -> Result<(), DataplaneError> {
            self.inner
                .remove_l3_fdb_nhg_row(l3vxlan_ifindex, router_mac)
                .await
        }

        async fn fdb_nexthop_references(
            &mut self,
        ) -> Result<crate::dataplane::FdbNexthopReferences, DataplaneError> {
            self.inner.fdb_nexthop_references().await
        }
    }

    fn vxlan_link_reply(
        ifindex: u32,
        bridge_ifindex: u32,
        vni: u32,
    ) -> crate::linux::scripted_socket::Reply {
        use netlink_packet_core::NetlinkPayload;
        use netlink_packet_route::link::{
            InfoData, InfoKind, InfoVxlan, LinkAttribute, LinkInfo, LinkMessage,
        };
        let mut msg = LinkMessage::default();
        msg.header.index = ifindex;
        msg.attributes
            .push(LinkAttribute::IfName(format!("vxlan{vni}")));
        msg.attributes
            .push(LinkAttribute::Controller(bridge_ifindex));
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Vxlan),
            LinkInfo::Data(InfoData::Vxlan(vec![
                InfoVxlan::Id(vni),
                InfoVxlan::Learning(false),
            ])),
        ]));
        (
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(msg)),
            0,
        )
    }

    fn netlink_errno_reply(errno: i32) -> crate::linux::scripted_socket::Reply {
        use netlink_packet_core::{ErrorMessage, NetlinkPayload};
        let mut err = ErrorMessage::default();
        err.code = std::num::NonZeroI32::new(-errno);
        (NetlinkPayload::Error(err), 0)
    }

    fn netlink_ack_reply() -> crate::linux::scripted_socket::Reply {
        use netlink_packet_core::{ErrorMessage, NetlinkPayload};
        (NetlinkPayload::Error(ErrorMessage::default()), 0)
    }

    fn test_link_cache_for_vnis(vnis: &[(u32, u32, u32)]) -> LinkCache {
        use crate::linux::links::BridgeLink;
        use crate::snapshot::KernelVxlanInfo;
        let mut cache = LinkCache::default();
        for &(vni, bridge_ifindex, vxlan_ifindex) in vnis {
            cache.bridges.insert(
                format!("br{vni}"),
                BridgeLink {
                    ifindex: bridge_ifindex,
                    vlan_filtering: false,
                    vxlan: Some(KernelVxlanInfo {
                        ifindex: vxlan_ifindex,
                        vni,
                        up: true,
                        local_ip: "10.0.0.1".parse().unwrap(),
                        learning_disabled: Some(true),
                    }),
                    port_vlan_inventory: Vec::new(),
                    ce_port_ifindexes: Vec::new(),
                    mac: None,
                    ..BridgeLink::default()
                },
            );
            cache.vxlan_ifindex_to_vni.insert(vxlan_ifindex, vni);
        }
        cache
    }

    fn test_intent(vnis: &[u32], macs_per_vni: usize) -> rustbgpd_evpn::DataplaneIntent {
        use rustbgpd_evpn::{
            DataplaneIntent, EvpnInstance, EvpnInstanceTable, RemoteMacEntry, RemoteMacSource,
            RemoteMacTable, RouteDistinguisher, RouteTarget,
        };
        let mut instances = EvpnInstanceTable::new();
        let mut remote_macs = RemoteMacTable::builder();
        for &v in vnis {
            let vni = EvpnInstanceId::new(v).unwrap();
            let v_u8 = u8::try_from(v).unwrap();
            instances
                .insert(
                    EvpnInstance::new(
                        vni,
                        RouteDistinguisher::new([0, 0, 0, 1, 0, 0, 0, v_u8]),
                        vec![RouteTarget::TwoOctetAs {
                            asn: 65001,
                            value: v,
                        }],
                        "10.0.0.1".parse().unwrap(),
                        Some(format!("br{v}")),
                        false,
                    )
                    .unwrap()
                    .with_bridge_vlan(Some(rustbgpd_evpn::BridgeVlan::new(10).unwrap())),
                )
                .unwrap();
            for i in 0..macs_per_vni {
                let b = u16::try_from(i + 1).unwrap().to_be_bytes();
                remote_macs
                    .insert(
                        vni,
                        MacAddress::new([0x02, v_u8, 0, 0, b[0], b[1]]),
                        RemoteMacEntry {
                            remote_vtep_ip: "10.0.0.2".parse().unwrap(),
                            mobility_sequence: None,
                            alias_vtep_ips: Vec::new(),
                            alias_group_key: None,
                            single_active_backup_vtep_ip: None,
                            source: RemoteMacSource::EvpnRibBestPath,
                        },
                    )
                    .unwrap();
            }
        }
        let mut intent = DataplaneIntent::empty();
        intent.instances = std::sync::Arc::new(instances);
        intent.remote_macs = std::sync::Arc::new(remote_macs.build());
        intent
    }

    /// Run one reconcile pass with a silent socket and return the number of
    /// check requests issued to the socket, then recover the socket and verify
    /// all MACs succeed on the next pass.
    async fn run_silent_pass(mac_count: usize, silent_on_guard_lookup: bool) -> usize {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::{mpsc, watch};
        use tokio_util::sync::CancellationToken;

        let waits = Arc::new(AtomicUsize::new(0));
        let silent = Arc::new(AtomicBool::new(true));
        let waits_cb = Arc::clone(&waits);
        let silent_cb = Arc::clone(&silent);
        let inner = crate::InMemoryDataplane::new();
        let handle = inner.handle();
        handle.set_probe(
            EvpnInstanceId::new(100).unwrap(),
            crate::InstanceProbe::Ready,
        );
        let dp = ScriptedFdbDataplane {
            inner,
            cache: test_link_cache_for_vnis(&[(100, 10, 11)]),
            answer: Arc::new(move |msg| {
                let is_silent = silent_cb.load(Ordering::Relaxed);
                match &msg.payload {
                    netlink_packet_core::NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::GetLink(_),
                    ) => {
                        if !is_silent || silent_on_guard_lookup {
                            vec![vxlan_link_reply(11, 10, 100)]
                        } else {
                            waits_cb.fetch_add(1, Ordering::Relaxed);
                            Vec::new()
                        }
                    }
                    netlink_packet_core::NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::GetNeighbour(_),
                    ) => {
                        if is_silent {
                            waits_cb.fetch_add(1, Ordering::Relaxed);
                            Vec::new()
                        } else {
                            vec![netlink_errno_reply(libc::ENOENT)]
                        }
                    }
                    netlink_packet_core::NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::NewNeighbour(_) | RouteNetlinkMessage::DelNeighbour(_),
                    ) => vec![netlink_ack_reply()],
                    _ => Vec::new(),
                }
            }),
            record_in_inner: Arc::new(AtomicBool::new(true)),
        };

        let intent = Arc::new(test_intent(&[100], mac_count));
        let (_intent_tx, intent_rx) = watch::channel(intent);
        let (report_tx, mut report_rx) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let config = crate::ReconcileActorConfig {
            coalesce_window: std::time::Duration::ZERO,
            periodic_dump: std::time::Duration::from_secs(3600),
            drain_timeout: std::time::Duration::from_secs(120),
            ..crate::ReconcileActorConfig::for_tests()
        };
        let mut actor = crate::ReconcileActor::new(config, dp, intent_rx, report_tx, shutdown);
        actor.reconcile_once_for_test().await;
        let report1 = report_rx.try_recv().expect("first pass report");
        let count = waits.load(Ordering::Relaxed);
        assert_eq!(report1.applied.len(), 0, "silent pass must apply nothing");
        assert_eq!(report1.failed.len(), 1, "only the timed-out check fails");

        // Recover the socket and advance past the first MAC's retry backoff:
        // every MAC (both the timed-out one and the skipped ones) succeeds.
        silent.store(false, Ordering::Relaxed);
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        actor.reconcile_once_for_test().await;
        let report2 = report_rx.try_recv().expect("recovery pass report");
        assert_eq!(
            report2.applied.len(),
            mac_count,
            "all {mac_count} MACs must be tried again and succeed after recovery"
        );
        assert!(report2.failed.is_empty(), "{:?}", report2.failed);
        count
    }

    /// A delete names only the legs the live row has.
    #[test]
    fn remove_flags_follow_the_legs_present() {
        let row = |self_flag: bool, master: bool| crate::snapshot::KernelFdbEntry {
            mac: MacAddress::new([0x02, 0, 0, 0, 0, 1]),
            vlan: Some(10),
            dst: self_flag.then(|| "10.0.0.2".parse().unwrap()),
            nh_id: None,
            protocol: None,
            flags: crate::snapshot::KernelFdbFlags {
                master,
                self_flag,
                ..Default::default()
            },
        };
        assert_eq!(
            remove_fdb_flags([&row(true, true)]),
            Some(NeighbourFlags::Own | NeighbourFlags::Controller)
        );
        assert_eq!(
            remove_fdb_flags([&row(true, false)]),
            Some(NeighbourFlags::Own)
        );
        assert_eq!(
            remove_fdb_flags([&row(false, true)]),
            Some(NeighbourFlags::Controller)
        );
        assert_eq!(remove_fdb_flags([&row(false, false)]), None);

        let msg = build_remove_fdb_message(
            11,
            row(true, true).mac,
            Some(10),
            None,
            NeighbourFlags::Own | NeighbourFlags::Controller,
            Some("10.0.0.2".parse().unwrap()),
        );
        assert!(
            msg.attributes.iter().any(|attr| matches!(
                attr,
                NeighbourAttribute::Destination(NeighbourAddress::Inet(dst))
                    if *dst == "10.0.0.2".parse::<std::net::Ipv4Addr>().unwrap()
            )),
            "{msg:?}"
        );
    }

    /// An unscoped withdrawal includes per-VLAN bridge copies when the
    /// native bridge row is missing, so neither leftover case is skipped.
    #[test]
    fn unscoped_remove_reads_native_and_vlan_copy_rows() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
        let flags = |self_flag, master| crate::snapshot::KernelFdbFlags {
            master,
            self_flag,
            ..Default::default()
        };
        let self_row = crate::snapshot::KernelFdbEntry {
            mac,
            vlan: None,
            dst: Some("10.0.0.2".parse().unwrap()),
            nh_id: None,
            protocol: None,
            flags: flags(true, false),
        };
        let copy = crate::snapshot::KernelFdbEntry {
            mac,
            vlan: Some(10),
            dst: None,
            nh_id: None,
            protocol: None,
            flags: flags(false, true),
        };
        let mut dump = FdbDump {
            local: BTreeMap::new(),
            unicast: HashMap::new(),
            vlan_copies: BTreeSet::new(),
            flood: Vec::new(),
        };
        dump.unicast.insert((vni, None, mac), self_row);
        dump.unicast.insert((vni, Some(10), mac), copy);
        let rows = remove_fdb_rows(&dump, vni, mac, None);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            remove_fdb_flags(rows.iter().copied()),
            Some(NeighbourFlags::Own | NeighbourFlags::Controller)
        );

        dump.unicast.remove(&(vni, None, mac));
        let rows = remove_fdb_rows(&dump, vni, mac, None);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            remove_fdb_flags(rows.iter().copied()),
            Some(NeighbourFlags::Controller)
        );
    }

    /// One withdrawal reads its bridge key and VXLAN self leg once each;
    /// the destination check reuses that read instead of adding another.
    #[tokio::test(start_paused = true)]
    async fn withdrawing_one_mac_reads_its_row_once() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let lookups = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&lookups);
        let cache = test_link_cache_for_vnis(&[(100, 10, 11)]);
        let mut request =
            FdbRequest::from_handle(crate::linux::scripted_socket::handle(move |msg| match &msg
                .payload
            {
                netlink_packet_core::NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::GetLink(_),
                ) => vec![vxlan_link_reply(11, 10, 100)],
                netlink_packet_core::NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::GetNeighbour(_),
                ) => {
                    count.fetch_add(1, Ordering::Relaxed);
                    vec![netlink_errno_reply(libc::ENOENT)]
                }
                netlink_packet_core::NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::DelNeighbour(_),
                ) => vec![netlink_ack_reply()],
                _ => Vec::new(),
            }));
        let mac = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
        apply_op(
            &mut request,
            &cache,
            &DataplaneOp::RemoveRemoteFdb {
                vni: EvpnInstanceId::new(100).unwrap(),
                mac,
                vlan: Some(10),
                dst: Some("10.0.0.2".parse().unwrap()),
                nh_id: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(lookups.load(Ordering::Relaxed), 2, "bridge + self read");
    }

    #[tokio::test(start_paused = true)]
    async fn silent_check_socket_waits_the_same_for_one_and_one_hundred_macs() {
        for silent_on_guard_lookup in [false, true] {
            let one = run_silent_pass(1, silent_on_guard_lookup).await;
            let hundred = run_silent_pass(100, silent_on_guard_lookup).await;
            assert_eq!(one, 1, "silent_on_guard_lookup={silent_on_guard_lookup}");
            assert_eq!(
                hundred, one,
                "silent_on_guard_lookup={silent_on_guard_lookup}: 100 MACs must wait no more than 1 MAC"
            );
        }
    }

    /// A missing VXLAN device (`ENODEV`) on one VNI is an ordinary per-op
    /// error (`Other`, not `Unanswered`) and must not stop writes for other
    /// VNIs in the same pass.
    #[tokio::test(start_paused = true)]
    async fn missing_device_error_for_one_vni_does_not_stop_others() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use tokio::sync::{mpsc, watch};
        use tokio_util::sync::CancellationToken;

        let inner = crate::InMemoryDataplane::new();
        let handle = inner.handle();
        handle.set_probe(
            EvpnInstanceId::new(100).unwrap(),
            crate::InstanceProbe::Ready,
        );
        handle.set_probe(
            EvpnInstanceId::new(200).unwrap(),
            crate::InstanceProbe::Ready,
        );
        let dp = ScriptedFdbDataplane {
            inner,
            cache: test_link_cache_for_vnis(&[(100, 10, 11), (200, 20, 21)]),
            answer: Arc::new(move |msg| match &msg.payload {
                netlink_packet_core::NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::GetLink(link),
                ) => {
                    if link.header.index == 11 {
                        vec![netlink_errno_reply(libc::ENODEV)]
                    } else {
                        vec![vxlan_link_reply(21, 20, 200)]
                    }
                }
                netlink_packet_core::NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::GetNeighbour(_),
                ) => vec![netlink_errno_reply(libc::ENOENT)],
                netlink_packet_core::NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::NewNeighbour(_),
                ) => vec![netlink_ack_reply()],
                _ => Vec::new(),
            }),
            record_in_inner: Arc::new(AtomicBool::new(true)),
        };

        let intent = Arc::new(test_intent(&[100, 200], 3));
        let (_intent_tx, intent_rx) = watch::channel(intent);
        let (report_tx, mut report_rx) = mpsc::channel(8);
        let mut actor = crate::ReconcileActor::new(
            crate::ReconcileActorConfig::for_tests(),
            dp,
            intent_rx,
            report_tx,
            CancellationToken::new(),
        );
        actor.reconcile_once_for_test().await;
        let report = report_rx.try_recv().expect("pass report");
        assert_eq!(
            report.failed.len(),
            3,
            "all 3 VNI 100 MACs report missing link"
        );
        assert_eq!(
            report.applied.len(),
            3,
            "missing device on VNI 100 must not stop VNI 200 MACs"
        );
    }

    /// Shutdown cleanup (`drain`) must also stop FDB removals after the first
    /// unanswered pre-write check instead of waiting per owned MAC.
    #[tokio::test(start_paused = true)]
    async fn silent_check_socket_stops_shutdown_drain_after_first_wait() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::{mpsc, watch};
        use tokio_util::sync::CancellationToken;

        let silent = Arc::new(AtomicBool::new(false));
        let drain_waits = Arc::new(AtomicUsize::new(0));
        let silent_cb = Arc::clone(&silent);
        let drain_waits_cb = Arc::clone(&drain_waits);
        let inner = crate::InMemoryDataplane::new();
        let handle = inner.handle();
        handle.set_probe(
            EvpnInstanceId::new(100).unwrap(),
            crate::InstanceProbe::Ready,
        );
        let dp = ScriptedFdbDataplane {
            inner,
            cache: test_link_cache_for_vnis(&[(100, 10, 11)]),
            answer: Arc::new(move |msg| {
                if silent_cb.load(Ordering::Relaxed) {
                    if matches!(
                        &msg.payload,
                        netlink_packet_core::NetlinkPayload::InnerMessage(
                            RouteNetlinkMessage::GetLink(_)
                        )
                    ) {
                        drain_waits_cb.fetch_add(1, Ordering::Relaxed);
                    }
                    return Vec::new();
                }
                match &msg.payload {
                    netlink_packet_core::NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::GetLink(_),
                    ) => vec![vxlan_link_reply(11, 10, 100)],
                    netlink_packet_core::NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::GetNeighbour(_),
                    ) => vec![netlink_errno_reply(libc::ENOENT)],
                    netlink_packet_core::NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::NewNeighbour(_) | RouteNetlinkMessage::DelNeighbour(_),
                    ) => vec![netlink_ack_reply()],
                    _ => Vec::new(),
                }
            }),
            record_in_inner: Arc::new(AtomicBool::new(true)),
        };

        let intent = Arc::new(test_intent(&[100], 20));
        let (_intent_tx, intent_rx) = watch::channel(intent);
        let (report_tx, mut report_rx) = mpsc::channel(8);
        let config = crate::ReconcileActorConfig {
            drain_timeout: std::time::Duration::from_secs(600),
            ..crate::ReconcileActorConfig::for_tests()
        };
        let mut actor =
            crate::ReconcileActor::new(config, dp, intent_rx, report_tx, CancellationToken::new());
        actor.reconcile_once_for_test().await;
        let report = report_rx.try_recv().expect("install pass report");
        assert_eq!(report.applied.len(), 20);

        silent.store(true, Ordering::Relaxed);
        actor.drain_for_test().await;
        assert_eq!(
            drain_waits.load(Ordering::Relaxed),
            1,
            "shutdown drain must stop FDB removals after the first unanswered check"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn confirm_target_keeps_enodev_and_timeout_apart() {
        let vni = EvpnInstanceId::new(100).unwrap();
        let target = crate::linux::links::FdbVxlanTarget {
            ifindex: 11,
            bridge_ifindex: 10,
            source_vni: None,
            learning_disabled: Some(true),
            svd_binding: None,
        };
        let mut gone = FdbRequest::from_handle(crate::linux::scripted_socket::handle(|_| {
            vec![netlink_errno_reply(libc::ENODEV)]
        }));
        let gone_err = gone.confirm_target(target, vni).await.unwrap_err();
        assert!(matches!(gone_err, DataplaneError::Other(_)), "{gone_err:?}");
        assert!(!gone_err.stops_fdb_pass());

        let mut silent =
            FdbRequest::from_handle(crate::linux::scripted_socket::handle(|_| Vec::new()));
        let timeout_err = silent.confirm_target(target, vni).await.unwrap_err();
        assert!(
            matches!(timeout_err, DataplaneError::Unanswered(_)),
            "{timeout_err:?}"
        );
        assert!(timeout_err.stops_fdb_pass());
    }

    /// Run one actor over VNIs 100 and 200 with three MACs each. `silent`
    /// decides which requests stay unanswered, given the number of silent
    /// requests so far. Returns that number once every MAC that `wanted`
    /// accepts is installed, or `None` when ten waits weren't enough. The last
    /// counted request is the one that the same pass waits for afterward.
    async fn waits_until_installed(
        silent: impl Fn(&RouteNetlinkMessage, usize) -> bool + Send + Sync + 'static,
        wanted: impl Fn(u32, MacAddress) -> bool,
    ) -> Option<usize> {
        use netlink_packet_core::NetlinkPayload::InnerMessage;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::{mpsc, watch};

        let inner = crate::InMemoryDataplane::new();
        let handle = inner.handle();
        for vni in [100, 200] {
            handle.set_probe(
                EvpnInstanceId::new(vni).unwrap(),
                crate::InstanceProbe::Ready,
            );
        }
        let waits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&waits);
        let dp = ScriptedFdbDataplane {
            inner,
            cache: test_link_cache_for_vnis(&[(100, 10, 11), (200, 20, 21)]),
            answer: Arc::new(move |msg| {
                let InnerMessage(request) = &msg.payload else {
                    return Vec::new();
                };
                if silent(request, counter.load(Ordering::Relaxed)) {
                    counter.fetch_add(1, Ordering::Relaxed);
                    return Vec::new();
                }
                match request {
                    RouteNetlinkMessage::GetLink(link) if link.header.index == 11 => {
                        vec![vxlan_link_reply(11, 10, 100)]
                    }
                    RouteNetlinkMessage::GetLink(_) => vec![vxlan_link_reply(21, 20, 200)],
                    RouteNetlinkMessage::GetNeighbour(_) => {
                        vec![netlink_errno_reply(libc::ENOENT)]
                    }
                    _ => vec![netlink_ack_reply()],
                }
            }),
            record_in_inner: Arc::new(AtomicBool::new(true)),
        };
        let intent = test_intent(&[100, 200], 3);
        let wanted: Vec<_> = intent
            .remote_macs
            .iter()
            .map(|(&(vni, mac), _)| (vni, mac))
            .filter(|&(vni, mac)| wanted(vni.as_u32(), mac))
            .collect();
        let (_intent_tx, intent_rx) = watch::channel(Arc::new(intent));
        let (report_tx, mut report_rx) = mpsc::channel(16);
        let reports = tokio::spawn(async move { while report_rx.recv().await.is_some() {} });
        let stop = tokio_util::sync::CancellationToken::new();
        let actor = crate::ReconcileActor::new(
            crate::ReconcileActorConfig::for_tests(),
            dp,
            intent_rx,
            report_tx,
            stop.clone(),
        );
        let task = tokio::spawn(actor.run());

        let mut installed_after = None;
        while installed_after.is_none() && waits.load(Ordering::Relaxed) <= 10 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let kernel = handle.kernel_snapshot();
            if wanted
                .iter()
                .all(|&(vni, mac)| kernel.find_fdb_in_vlan(vni, mac, Some(10)).is_some())
            {
                installed_after = Some(waits.load(Ordering::Relaxed));
            }
        }
        stop.cancel();
        task.await.unwrap();
        reports.await.unwrap();
        installed_after
    }

    fn checks_link(request: &RouteNetlinkMessage, ifindex: u32) -> bool {
        matches!(request, RouteNetlinkMessage::GetLink(link) if link.header.index == ifindex)
    }

    /// A device or MAC that never answers costs the healthy MACs one wait, no
    /// matter how many of its MACs are still to be written.
    #[tokio::test(start_paused = true)]
    async fn healthy_macs_wait_once_for_a_silent_device_or_mac() {
        let device =
            waits_until_installed(|request, _| checks_link(request, 11), |vni, _| vni == 200);
        assert_eq!(device.await, Some(2), "silent device");

        let silent_mac = MacAddress::new([0x02, 100, 0, 0, 0, 1]);
        let one_mac = waits_until_installed(
            move |request, _| {
                matches!(request, RouteNetlinkMessage::GetNeighbour(row)
                if row.attributes.contains(&NeighbourAttribute::LinkLayerAddress(
                    silent_mac.octets().to_vec(),
                )))
            },
            move |_, mac| mac != silent_mac,
        );
        assert_eq!(one_mac.await, Some(2), "silent MAC");
    }

    /// The checks on the first device are answered, but its writes never are.
    /// That must not stop every pass ahead of the other device either.
    #[tokio::test(start_paused = true)]
    async fn healthy_macs_wait_once_for_a_device_with_unanswered_writes() {
        let waits = waits_until_installed(
            |request, _| {
                matches!(request, RouteNetlinkMessage::NewNeighbour(row)
                if row.header.ifindex == 11)
            },
            |vni, _| vni == 200,
        );
        assert_eq!(waits.await, Some(2));
    }

    /// Both devices are silent once, then only the first one stays silent. It
    /// must not run ahead of the recovered one in every later pass.
    #[tokio::test(start_paused = true)]
    async fn recovered_device_gets_its_turn_while_another_stays_silent() {
        let waits = waits_until_installed(
            |request, waits| checks_link(request, 11) || waits < 2 && checks_link(request, 21),
            |vni, _| vni == 200,
        );
        // One failure each, then device 100 again, whose failure is older.
        assert_eq!(waits.await, Some(4));
    }

    /// Guard dump (`load_guard_dump`) and keyed lookup (`lookup_remote_fdb`)
    /// timeouts return `Unanswered` (and stop the pass), while a kernel NACK
    /// on `dump_fdb` remains `Other` (the kernel did answer).
    #[tokio::test(start_paused = true)]
    async fn guard_dump_and_keyed_lookup_timeouts_return_unanswered_while_kernel_nack_stays_other()
    {
        let cache = test_link_cache_for_vnis(&[(100, 10, 11)]);
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 100, 0, 0, 0, 1]);

        // 1. Keyed lookup timeout (`lookup_remote_fdb`) -> Unanswered.
        let mut silent_lookup =
            FdbRequest::from_handle(crate::linux::scripted_socket::handle(|_| Vec::new()));
        let lookup_err = lookup_remote_fdb(&mut silent_lookup, &cache, vni, mac, Some(10), false)
            .await
            .unwrap_err();
        assert!(
            matches!(lookup_err, DataplaneError::Unanswered(_)),
            "silent keyed lookup: {lookup_err:?}"
        );
        assert!(lookup_err.stops_fdb_pass());

        // 2. Fallback guard dump timeout (`load_guard_dump` after EOPNOTSUPP
        //    on the single-row lookup) -> Unanswered.
        let mut silent_dump =
            FdbRequest::from_handle(crate::linux::scripted_socket::handle(|msg| {
                match &msg.payload {
                    netlink_packet_core::NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::GetNeighbour(_),
                    ) if msg.header.flags & netlink_packet_core::NLM_F_DUMP == 0 => {
                        vec![netlink_errno_reply(libc::EOPNOTSUPP)]
                    }
                    _ => Vec::new(),
                }
            }));
        let target = crate::linux::links::FdbVxlanTarget {
            ifindex: 11,
            bridge_ifindex: 10,
            source_vni: None,
            learning_disabled: Some(true),
            svd_binding: None,
        };
        let guard_err = load_guard_dump(
            &mut silent_dump,
            &cache,
            GuardRead::pair(&target, vni, mac, GuardScope::Exact(Some(10))),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(guard_err, DataplaneError::Unanswered(_)),
            "silent guard dump fallback: {guard_err:?}"
        );
        assert!(guard_err.stops_fdb_pass());

        // 3. Kernel NACK on `dump_fdb` -> Other (the kernel answered; not Unanswered).
        let mut nack_dump = FdbRequest::from_handle(crate::linux::scripted_socket::handle(|_| {
            vec![netlink_errno_reply(libc::EPERM)]
        }));
        let nack_err = dump_fdb(&mut nack_dump, &cache).await.unwrap_err();
        assert!(
            matches!(nack_err, DataplaneError::Other(_)),
            "kernel NACK on dump_fdb should stay Other: {nack_err:?}"
        );
        assert!(!nack_err.stops_fdb_pass());
    }

    /// A dynamic local learn answers the bridge key, but it is not a leg of
    /// the remote pair. The keyed lookup reports the pair absent so ordinary
    /// mobility can replace the learn, while an answer of neither leg nor a
    /// known local row stays unconfirmed.
    #[tokio::test(start_paused = true)]
    async fn keyed_lookup_tells_a_local_learn_apart_from_an_unassignable_row() {
        use netlink_packet_core::NetlinkPayload;

        let cache = {
            let mut cache = test_link_cache_for_vnis(&[(100, 10, 11)]);
            cache.bridge_port_to_vni.insert(12, 100);
            cache
        };
        let vni = EvpnInstanceId::new(100).unwrap();
        let mac = MacAddress::new([0x02, 0, 0, 0, 0, 1]);
        let local_learn = || {
            let mut msg = NeighbourMessage::default();
            msg.header.family = AddressFamily::Bridge;
            msg.header.ifindex = 12;
            msg.header.state = NeighbourState::Reachable;
            msg.attributes = vec![
                NeighbourAttribute::LinkLayerAddress(mac.octets().to_vec()),
                NeighbourAttribute::Controller(10),
            ];
            msg
        };
        for (answer, surrendered, unassignable) in [
            (local_learn(), false, false),
            (local_learn(), true, true),
            // No MAC attribute: the parser drops the row entirely.
            (
                {
                    let mut msg = local_learn();
                    msg.attributes = vec![NeighbourAttribute::Controller(10)];
                    msg
                },
                false,
                true,
            ),
        ] {
            let mut request = FdbRequest::from_handle(crate::linux::scripted_socket::handle(
                move |msg| match &msg.payload {
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetNeighbour(row))
                        if !row.header.flags.contains(NeighbourFlags::Own) =>
                    {
                        vec![(
                            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(
                                answer.clone(),
                            )),
                            0,
                        )]
                    }
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetNeighbour(_)) => {
                        vec![netlink_errno_reply(libc::ENOENT)]
                    }
                    _ => Vec::new(),
                },
            ));
            let result = lookup_remote_fdb(&mut request, &cache, vni, mac, None, surrendered).await;
            if unassignable {
                assert!(
                    matches!(result, Err(DataplaneError::InvalidArgument(_))),
                    "unassignable answer must stay unconfirmed: {result:?}"
                );
            } else {
                assert_eq!(
                    result.unwrap(),
                    None,
                    "a known local learn is not a pair leg"
                );
            }
        }
    }
}
