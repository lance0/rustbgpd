//! ADR-0079 L3 adoption-candidate dump — the read side of the
//! crash-restart sweep for Gate 9 symmetric-IRB kernel state.
//!
//! Walks three kernel surfaces for rows carrying our ownership
//! markers (written by `super::l3`, see the ADR-0079 marker table):
//!
//! 1. **VRF routes** — `RTM_GETROUTE` walk (IPv4 + IPv6) keeping rows
//!    whose table is a configured `[[evpn_ip_vrfs]]` `table_id` AND
//!    proto is `RTPROT_BGP` AND the onlink flag is set. Note the
//!    slice-6a observation classifier (`super::routes::classify`)
//!    deliberately *drops* `RTPROT_BGP` rows — that path feeds
//!    local-route origination and must never re-originate our own
//!    installs. Adoption wants exactly the rows origination rejects,
//!    so this is a separate walk with its own classifier, not a new
//!    arm on `classify`.
//! 2. **L3 neighbors** — `RTM_GETNEIGH` per address family (Inet,
//!    Inet6), keeping rows on managed L3VXLAN ifindexes whose state
//!    has `NUD_PERMANENT` and whose flags carry `NTF_EXT_LEARNED`,
//!    and whose `NDA_PROTOCOL` is `RTPROT_BGP` (the ADR-0082
//!    ownership stamp; required unconditionally — the stamp-or-
//!    legacy migration window closed at v0.38.0).
//! 3. **L3VXLAN FDB rows** — `AF_BRIDGE` `RTM_GETNEIGH`, keeping
//!    `extern_learn` + permanent-state rows on managed L3VXLAN
//!    ifindexes. The existing bridge-FDB snapshot (`super::fdb`)
//!    keys by VNI through bridge-enslaved VXLAN ports; L3VXLANs are
//!    enslaved to a VRF, not a bridge, so they never appear in that
//!    cache — this filter keys by ifindex instead.
//!
//! Each row→candidate decision is a pure function over the netlink
//! message plus the configured-table / managed-ifindex maps, so the
//! marker matching unit-tests without a netns — same split
//! `super::routes` uses for its `classify`.
//!
//! Any sub-dump failure returns `None`: the reconcile actor must
//! retry on a later pass rather than latch its one-shot sweep onto a
//! partial kernel view (a missing sub-dump would silently shrink the
//! adopted set and strand the unseen rows forever).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use netlink_packet_core::Nla;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RouteNextHopFlags, RouteProtocol,
};
use rtnetlink::IpVersion;
use tokio::time::Instant;

use rustbgpd_evpn::ip_vrf::{IpVrfId, IpVrfTable};
use rustbgpd_evpn::{EvpnIpPrefixValue, MacAddress};

use crate::error::DataplaneError;
use crate::l3_adoption::{
    AdoptedL3Neighbor, AdoptedL3Route, AdoptedL3VxlanFdb, AdoptedL3VxlanFdbTarget, L3AdoptionDump,
    L3FdbDst, L3RowKey, PriorTableRoute,
};

use super::ip_vrf;
use super::request::{
    DUMP_TIMEOUT, FdbRequest, LOOKUP_TIMEOUT, SKIPPED_L3_ROW_TIMEOUT, neighbour_dump,
};
use super::routes::{
    IpVrfRoutingResolution, RouteAnswer, extract_output_ifindex, extract_prefix, extract_table_id,
    find_route,
};

/// `NUD_PERMANENT` — non-aging neighbor entry. Mirrors the private
/// constant in `super::l3` (the write side); both halves of the
/// marker must read the same bit.
const NUD_PERMANENT: u16 = 0x80;
/// `NUD_NOARP` — programmed pseudo-state, never subject to
/// reachability probing. Read alongside `NUD_PERMANENT` by the
/// LAN-283 foreign-neighbor classifier.
const NUD_NOARP: u16 = 0x40;
/// `NDA_NH_ID` (kind = 13). `netlink-packet-route 0.32.1` exposes it
/// through `NeighbourAttribute::Other(DefaultNla)`.
const NDA_NH_ID: u16 = 13;

/// Verdict for one kernel route row against the ADR-0079 VRF-route
/// marker (`RTPROT_BGP` + onlink, in a configured `table_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RouteAdoptionVerdict {
    /// Not in a configured IP-VRF table, or missing the marker pair —
    /// foreign state, never touched.
    NotOurs,
    /// Marker matched but the row lacks a gateway, output ifindex, or
    /// parseable destination — we cannot construct the symmetric
    /// `RemoveRemoteIpRoute` op, so the caller debug-logs and skips
    /// (our write side always emits all three, so this shape is
    /// kernel/parser drift, not a row we produced).
    MarkedButUnusable,
    /// Adoptable crash leftover.
    Candidate {
        vrf_id: IpVrfId,
        prefix: EvpnIpPrefixValue,
        route: AdoptedL3Route,
    },
}

/// Pure route-row classifier. The dump loop translates each
/// `RouteMessage` through here; unit tests drive it directly against
/// synthesized messages.
#[must_use]
pub(crate) fn classify_adoption_route(
    msg: &RouteMessage,
    tables: &HashMap<u32, IpVrfId>,
) -> RouteAdoptionVerdict {
    let table_id = extract_table_id(msg);
    let Some(vrf_id) = tables.get(&table_id).copied() else {
        return RouteAdoptionVerdict::NotOurs; // not a configured IP-VRF table
    };
    if !has_route_marker(msg) {
        // The marker is the *pair*: proto bgp alone could be a
        // co-resident daemon's route (an unsupported deployment, but
        // fail safe); onlink alone is any operator onlink route.
        return RouteAdoptionVerdict::NotOurs;
    }
    let Some(prefix) = extract_prefix(msg) else {
        return RouteAdoptionVerdict::MarkedButUnusable;
    };
    let Some((next_hops, l3vxlan_ifindex)) = extract_route_targets(msg) else {
        return RouteAdoptionVerdict::MarkedButUnusable;
    };
    let next_hop = next_hops[0];
    RouteAdoptionVerdict::Candidate {
        vrf_id,
        prefix,
        route: AdoptedL3Route {
            metric: route_metric(msg),
            tos: msg.header.tos,
            table_id,
            l3vxlan_ifindex,
            next_hop,
            next_hops,
        },
    }
}

pub(super) fn route_metric(msg: &RouteMessage) -> u32 {
    msg.attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Priority(metric) => Some(*metric),
            _ => None,
        })
        .unwrap_or(match msg.header.address_family {
            AddressFamily::Inet6 => 1024,
            _ => 0,
        })
}

/// ADR-0079 route marker: `RTPROT_BGP` and `RTNH_F_ONLINK` together.
///
/// For an IPv6 multipath route the kernel sets `onlink` only on the paths.
/// For IPv4 it sets the flag of our routes on the route as well; a route with
/// flags on the paths alone is another program's.
/// A route via a nexthop object is never ours: our routes name their
/// gateways. The kernel deletes such an IPv6 route whatever gateway the
/// request names.
fn has_route_marker(msg: &RouteMessage) -> bool {
    msg.header.protocol == RouteProtocol::Bgp
        && (msg.header.flags.contains(RouteFlags::Onlink)
            || msg.header.address_family == AddressFamily::Inet6
                && msg.attributes.iter().any(|attribute| {
                    matches!(attribute, RouteAttribute::MultiPath(paths) if paths
                        .iter()
                        .all(|path| path.flags.contains(RouteNextHopFlags::Onlink)))
                }))
        && !msg
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, RouteAttribute::NhId(_)))
}

fn extract_route_targets(msg: &RouteMessage) -> Option<(Vec<IpAddr>, u32)> {
    if let (Some(next_hop), Some(l3vxlan_ifindex)) = (
        super::routes::extract_gateway(msg),
        extract_output_ifindex(msg),
    ) {
        return Some((vec![next_hop], l3vxlan_ifindex));
    }
    let mut out = Vec::new();
    let mut ifindex = None;
    for attr in &msg.attributes {
        let RouteAttribute::MultiPath(hops) = attr else {
            continue;
        };
        for hop in hops {
            if !hop.flags.contains(RouteNextHopFlags::Onlink) {
                return None;
            }
            match ifindex {
                Some(existing) if existing != hop.interface_index => return None,
                Some(_) => {}
                None => ifindex = Some(hop.interface_index),
            }
            let next_hop = hop.attributes.iter().find_map(|attr| match attr {
                RouteAttribute::Gateway(RouteAddress::Inet(v4)) => Some(IpAddr::V4(*v4)),
                RouteAttribute::Gateway(RouteAddress::Inet6(v6)) => Some(IpAddr::V6(*v6)),
                _ => None,
            })?;
            out.push(next_hop);
        }
    }
    out.sort();
    out.dedup();
    if out.len() < 2 {
        return None;
    }
    Some((out, ifindex?))
}

/// LAN-283 foreign-route classifier: a row in a *configured* IP-VRF
/// table that fails the ADR-0079 marker pair (`RTPROT_BGP` + onlink)
/// is another writer's state at a key we could be asked to program —
/// surface its `(vrf_id, prefix)` so the reconcile actor can fail
/// closed instead of `RTM_NEWROUTE`-replacing or deleting it.
/// Marker-matching rows (including `MarkedButUnusable`) are never
/// foreign; rows without a parseable destination cannot be keyed and
/// are skipped.
#[must_use]
pub(crate) fn classify_foreign_route(
    msg: &RouteMessage,
    tables: &HashMap<u32, IpVrfId>,
) -> Option<(IpVrfId, EvpnIpPrefixValue)> {
    let table_id = extract_table_id(msg);
    let vrf_id = tables.get(&table_id).copied()?;
    if has_route_marker(msg) {
        return None; // marker pair — ours (or marked-but-unusable)
    }
    let prefix = extract_prefix(msg)?;
    Some((vrf_id, prefix))
}

/// Pure L3-neighbor classifier: keep rows on a managed L3VXLAN
/// ifindex whose state carries `NUD_PERMANENT` and whose flags carry
/// `NTF_EXT_LEARNED` — exactly what `super::l3::apply_add_l3_neighbor`
/// writes — and whose `NDA_PROTOCOL` is `RTPROT_BGP` (the ADR-0082
/// ownership stamp the same write side emits). A row stamped with any
/// other protocol value is provably another controller's (zebra
/// stamps `RTPROT_ZEBRA`) and is never adopted. A stamp-less row is
/// not adopted either: the ADR-0082 decision 4 stamp-or-legacy
/// migration window closed once v0.38.0 shipped stamping on every
/// install site, so absence means "not ours".
/// Keeps the observed router MAC if present; adoption eligibility does
/// not depend on the presence of a link-layer address.
#[must_use]
pub(crate) fn classify_adoption_neighbor(
    msg: &NeighbourMessage,
    managed_l3vxlan: &HashMap<u32, IpVrfId>,
) -> Option<((u32, IpAddr), AdoptedL3Neighbor)> {
    let ifindex = msg.header.ifindex;
    let vrf_id = managed_l3vxlan.get(&ifindex).copied()?;
    if !state_has_permanent(msg.header.state)
        || !msg.header.flags.contains(NeighbourFlags::ExtLearned)
    {
        return None;
    }
    // Stamp rule: `RTPROT_BGP` is ours; any other stamp is provably
    // another controller's; absence is a pre-stamp row we no longer
    // claim (migration window closed at v0.38.0).
    if extract_protocol(msg) != Some(RouteProtocol::Bgp) {
        return None;
    }
    let next_hop = msg.attributes.iter().find_map(|attr| match attr {
        NeighbourAttribute::Destination(NeighbourAddress::Inet(v4)) => Some(IpAddr::V4(*v4)),
        NeighbourAttribute::Destination(NeighbourAddress::Inet6(v6)) => Some(IpAddr::V6(*v6)),
        _ => None,
    })?;
    Some((
        (ifindex, next_hop),
        AdoptedL3Neighbor {
            vrf_id,
            router_mac: super::notify::extract_mac(msg),
        },
    ))
}

/// LAN-283 foreign-neighbor classifier: a row on a managed L3VXLAN
/// ifindex that is *programmed state* (permanent / noarp) or carries
/// a non-BGP `NDA_PROTOCOL` stamp, but is not marker-matching ours —
/// another agent's entry at a key our `AddL3Neighbor` replace would
/// clobber. Transient kernel-dynamic cache entries (REACHABLE /
/// STALE / ...) are not foreign: replacing a volatile ARP/ND cache
/// row with control-plane state is normal operation, and blocking on
/// it would flap.
///
/// Call only for rows [`classify_adoption_neighbor`] rejected — this
/// function does not re-check ours-ness beyond the marker halves.
#[must_use]
pub(crate) fn classify_foreign_neighbor(
    msg: &NeighbourMessage,
    managed_l3vxlan: &HashMap<u32, IpVrfId>,
) -> Option<(u32, IpAddr)> {
    let ifindex = msg.header.ifindex;
    managed_l3vxlan.get(&ifindex)?;
    let programmed = state_has_permanent(msg.header.state) || state_has_noarp(msg.header.state);
    let foreign_stamp = extract_protocol(msg).is_some_and(|p| p != RouteProtocol::Bgp);
    if !programmed && !foreign_stamp {
        return None;
    }
    let next_hop = msg.attributes.iter().find_map(|attr| match attr {
        NeighbourAttribute::Destination(NeighbourAddress::Inet(v4)) => Some(IpAddr::V4(*v4)),
        NeighbourAttribute::Destination(NeighbourAddress::Inet6(v6)) => Some(IpAddr::V6(*v6)),
        _ => None,
    })?;
    Some((ifindex, next_hop))
}

/// LAN-283 foreign L3VXLAN-FDB classifier: any `AF_BRIDGE` row on a
/// managed L3VXLAN ifindex that [`classify_adoption_l3vxlan_fdb`]
/// rejected. Managed L3VXLANs run `nolearning`, so every row in
/// their FDB was programmed by someone — a non-marker row is another
/// agent's state at a key our FDB replace / delete would clobber.
///
/// Call only for rows [`classify_adoption_l3vxlan_fdb`] rejected.
#[must_use]
pub(crate) fn classify_foreign_l3vxlan_fdb(
    msg: &NeighbourMessage,
    managed_l3vxlan: &HashMap<u32, IpVrfId>,
) -> Option<(u32, MacAddress)> {
    if msg.header.family != AddressFamily::Bridge {
        return None;
    }
    let ifindex = msg.header.ifindex;
    managed_l3vxlan.get(&ifindex)?;
    let router_mac = msg.attributes.iter().find_map(|attr| match attr {
        NeighbourAttribute::LinkLayerAddress(bytes) if bytes.len() == 6 => {
            let mut arr = [0u8; 6];
            arr.copy_from_slice(bytes);
            Some(MacAddress::new(arr))
        }
        _ => None,
    })?;
    Some((ifindex, router_mac))
}

/// Pure L3VXLAN-FDB classifier: keep `AF_BRIDGE` rows on a managed
/// L3VXLAN ifindex with the `extern_learn` flag and permanent state —
/// what `super::l3::apply_add_l3vxlan_fdb` writes
/// (`NUD_NOARP | NUD_PERMANENT`, `NTF_SELF | NTF_EXT_LEARNED`). The
/// `NTF_SELF` bit is not re-checked here: an L3VXLAN has no bridge
/// master, so every row in its own FDB dump is a self row by
/// construction, and `extern_learn` is the discriminating half of the
/// marker.
///
/// The ADR-0082 protocol check runs in *prefer* mode only: mainline
/// `AF_BRIDGE` never stores `NDA_PROTOCOL`, so requiring the stamp
/// would make FDB adoption permanently empty. If a future kernel
/// returns the attribute, a value ≠ `RTPROT_BGP` disqualifies the row
/// (provably another controller's); absence keeps today's flag-based
/// rule — zero behavior change on current kernels.
#[must_use]
pub(crate) fn classify_adoption_l3vxlan_fdb(
    msg: &NeighbourMessage,
    managed_l3vxlan: &HashMap<u32, IpVrfId>,
) -> Option<((u32, MacAddress), AdoptedL3VxlanFdb)> {
    if msg.header.family != AddressFamily::Bridge {
        return None;
    }
    let ifindex = msg.header.ifindex;
    let vrf_id = managed_l3vxlan.get(&ifindex).copied()?;
    if extract_protocol(msg).is_some_and(|p| p != RouteProtocol::Bgp) {
        return None;
    }
    let router_mac = super::notify::extract_mac(msg)?;
    let target = if let Some(nh_id) = extract_nh_id(msg) {
        if !crate::nh_id_alloc::NhIdAllocator::is_l3_nhg(nh_id) {
            return None;
        }
        AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id }
    } else {
        if !state_has_permanent(msg.header.state)
            || !msg.header.flags.contains(NeighbourFlags::ExtLearned)
        {
            return None;
        }
        let vtep = msg.attributes.iter().find_map(|attr| match attr {
            NeighbourAttribute::Destination(addr) => super::fdb::neighbour_address_ip(addr),
            _ => None,
        });
        // The kernel leaves NDA_VNI out if it is the VNI of the device.
        let vni = msg.attributes.iter().find_map(|attr| match attr {
            NeighbourAttribute::Vni(vni) => Some(*vni),
            _ => None,
        });
        let dst = vtep.map(|vtep| L3FdbDst { vtep, vni });
        AdoptedL3VxlanFdbTarget::SingleDst { dst }
    };
    Some(((ifindex, router_mac), AdoptedL3VxlanFdb { vrf_id, target }))
}

/// `NDA_PROTOCOL` value from the dumped neighbour message, if the
/// kernel returned one. IP neighbors store and echo it since Linux
/// 5.0; `AF_BRIDGE` FDB rows never carry it on mainline kernels.
fn extract_protocol(msg: &NeighbourMessage) -> Option<RouteProtocol> {
    msg.attributes.iter().find_map(|attr| match attr {
        NeighbourAttribute::Protocol(p) => Some(*p),
        _ => None,
    })
}

/// `NDA_NH_ID` from an L3VXLAN FDB row, if present.
fn extract_nh_id(msg: &NeighbourMessage) -> Option<u32> {
    msg.attributes.iter().find_map(|attr| match attr {
        NeighbourAttribute::Other(default_nla)
            if Nla::kind(default_nla) == NDA_NH_ID && Nla::value_len(default_nla) == 4 =>
        {
            let mut bytes = [0u8; 4];
            Nla::emit_value(default_nla, &mut bytes);
            Some(u32::from_ne_bytes(bytes))
        }
        _ => None,
    })
}

/// `true` when the `ndm_state` bitmask includes `NUD_PERMANENT`.
/// Mirrors `super::fdb::decode_state`'s handling of the combined
/// `NUD_NOARP | NUD_PERMANENT` shape iproute2 (and we) write — the
/// crate's enum only represents single-bit states, so the combined
/// mask arrives through the `Other` escape hatch.
fn state_has_permanent(state: NeighbourState) -> bool {
    match state {
        NeighbourState::Permanent => true,
        NeighbourState::Other(bits) => bits & NUD_PERMANENT != 0,
        _ => false,
    }
}

/// `true` when the `ndm_state` bitmask includes `NUD_NOARP` — the
/// other "programmed, never aged" state bit (`ip neigh add ...
/// nud noarp`, and half of the combined `NUD_NOARP | NUD_PERMANENT`
/// FDB shape).
fn state_has_noarp(state: NeighbourState) -> bool {
    match state {
        NeighbourState::Noarp => true,
        NeighbourState::Other(bits) => bits & NUD_NOARP != 0,
        _ => false,
    }
}

/// Confirm one L3VXLAN Router-MAC FDB row via a keyed `RTM_GETNEIGH` lookup
/// (`bridge fdb get <router_mac> dev <l3vxlan> self`).
pub(crate) async fn lookup_l3_vxlan_fdb(
    request: &mut FdbRequest,
    vrf_id: IpVrfId,
    l3vxlan_ifindex: u32,
    router_mac: MacAddress,
) -> Result<crate::dataplane::L3VxlanFdbLookup, DataplaneError> {
    let msg = l3_vxlan_fdb_lookup(l3vxlan_ifindex, router_mac);
    let Some(row) = request
        .lookup_neighbour("L3VXLAN FDB", msg, Instant::now() + LOOKUP_TIMEOUT)
        .await?
    else {
        return Ok(crate::dataplane::L3VxlanFdbLookup::Absent);
    };
    let managed = HashMap::from([(l3vxlan_ifindex, vrf_id)]);
    if let Some((_, adopted)) = classify_adoption_l3vxlan_fdb(&row, &managed) {
        Ok(crate::dataplane::L3VxlanFdbLookup::Owned(adopted.target))
    } else {
        Ok(crate::dataplane::L3VxlanFdbLookup::Foreign)
    }
}

/// Ask the kernel for one row that a full read left out. A row it finds is
/// added to `live` as the read would have added it.
///
/// `Ok(false)`: the kernel's answer settles nothing. Another route hides
/// this one, or no VRF device reaches its table.
pub(crate) async fn lookup_l3_row(
    request: &mut FdbRequest,
    unreachable_means_gone: &mut [Option<bool>; 2],
    vrf_id: IpVrfId,
    row: L3RowKey,
    live: &mut L3AdoptionDump,
) -> Result<bool, DataplaneError> {
    let mut msg = NeighbourMessage::default();
    match row {
        L3RowKey::Route((table_id, prefix)) => {
            let Some(&vrf_ifindex) = live.vrf_ifindexes.get(&table_id) else {
                return Ok(false);
            };
            let answer = find_route(
                request,
                unreachable_means_gone,
                vrf_ifindex,
                table_id,
                prefix,
            )
            .await?;
            return Ok(match answer {
                // Ours can stand behind another program's route with a
                // better metric.
                RouteAnswer::Route(route) if route.header.source_prefix_length != 0 => false,
                RouteAnswer::Route(route) if !has_route_marker(&route) => {
                    live.foreign_in_lookup.insert(row);
                    false
                }
                RouteAnswer::Route(route) => {
                    ingest_route(&route, &HashMap::from([(table_id, vrf_id)]), live);
                    true
                }
                RouteAnswer::Gone => true,
                RouteAnswer::Unproven => false,
            });
        }
        L3RowKey::Neighbor((ifindex, next_hop)) => {
            msg.header.ifindex = ifindex;
            let (family, address) = match next_hop {
                IpAddr::V4(v4) => (AddressFamily::Inet, NeighbourAddress::Inet(v4)),
                IpAddr::V6(v6) => (AddressFamily::Inet6, NeighbourAddress::Inet6(v6)),
            };
            msg.header.family = family;
            msg.attributes
                .push(NeighbourAttribute::Destination(address));
        }
        L3RowKey::Fdb((ifindex, router_mac)) => msg = l3_vxlan_fdb_lookup(ifindex, router_mac),
    }
    let (family, ifindex) = (msg.header.family, msg.header.ifindex);
    let deadline = Instant::now() + SKIPPED_L3_ROW_TIMEOUT;
    if let Some(found) = request.lookup_neighbour("L3 row", msg, deadline).await? {
        ingest_neighbor(&found, family, &HashMap::from([(ifindex, vrf_id)]), live);
    }
    Ok(true)
}

fn l3_vxlan_fdb_lookup(l3vxlan_ifindex: u32, router_mac: MacAddress) -> NeighbourMessage {
    let mut msg = NeighbourMessage::default();
    msg.header.family = AddressFamily::Bridge;
    msg.header.ifindex = l3vxlan_ifindex;
    msg.header.flags = NeighbourFlags::Own;
    msg.attributes.push(NeighbourAttribute::LinkLayerAddress(
        router_mac.octets().to_vec(),
    ));
    msg
}

/// Walk all three kernel surfaces and collect marker-matching rows.
///
/// Returns `Some(empty)` immediately when neither IP-VRFs nor prior
/// tables are supplied (the zero-cost RR-only / L2-only path — same
/// short-circuit as `dump_ip_vrf_routes`). Returns `None` when *any*
/// sub-dump fails so the caller never acts on a partial kernel view;
/// failures are logged here with the failing surface named.
///
/// The link inventory, both route families and the neighbor / FDB
/// dumps share one deadline and the replaceable request socket, so a
/// wedged or silent kernel reply cannot stall the census and is never
/// published as an empty or partial view.
pub(crate) async fn dump_l3_adoption_candidates(
    request: &mut FdbRequest,
    ip_vrfs: &IpVrfTable,
    prior_tables: &BTreeMap<u32, IpVrfId>,
) -> Option<L3AdoptionDump> {
    if ip_vrfs.is_empty() && prior_tables.is_empty() {
        return Some(L3AdoptionDump::default());
    }
    // One read budget for the whole census. A dump that outlives it
    // retires the request connection and fails this pass.
    let deadline = Instant::now() + DUMP_TIMEOUT;
    // Resolve table_id → vrf and vrf → L3VXLAN ifindex through the
    // same link-dump + name-resolution pass the slice-6a route
    // observation uses, so "managed device" means the same thing on
    // both paths. A VRF whose L3VXLAN device is currently absent
    // simply contributes no managed ifindex — its neighbor / FDB rows
    // are invisible this pass and a later pass (or the reap's
    // re-dump) picks them up once the device returns.
    let mut observations = match ip_vrf::dump_ip_vrf_observations(request, deadline).await {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = %e, "L3 adoption: ip-vrf link dump failed");
            return None;
        }
    };
    let resolution =
        IpVrfRoutingResolution::from_table(ip_vrfs, &observations.vxlan_name_to_ifindex());
    let managed_l3vxlan: HashMap<u32, IpVrfId> = resolution
        .l3vxlan_ifindexes
        .iter()
        .map(|(vrf_id, ifindex)| (*ifindex, *vrf_id))
        .collect();

    let mut out = L3AdoptionDump::default();
    // Record only an identity this link dump proved: the named VRF
    // device is bound to the configured table, the named L3VXLAN
    // carries the configured VNI and is enslaved to that VRF, giving
    // the ifindex a delete can address. Forwarding values (router MAC,
    // local VTEP) are deliberately excluded: an operator may edit them
    // while the kernel still carries the previous ones, and that must
    // not unverify cleanup of the rows this daemon installed.
    // Readiness remains `probe` under the current definition.
    for vrf in ip_vrfs.iter() {
        let scope = observations.snapshot_for(&vrf.vrf_device, &vrf.l3vxlan_device);
        if let Some(identity) = crate::l3_adoption::cleanup_scope(vrf, &scope) {
            out.verified_scopes.insert(vrf.id, identity);
            if let Some(device) = scope.vrf {
                out.vrf_ifindexes.insert(device.table_id, device.ifindex);
            }
        }
    }
    // Same-VRF table migration: a prior table is read only when no
    // current definition or observed kernel VRF device claims it and
    // the VRF's current definition has a verified cleanup identity in
    // this dump. No extra netlink read — these rows ride the same
    // route-family dumps.
    out.admit_prior_tables(
        prior_tables,
        |table| ip_vrfs.get_by_table_id(table).is_some(),
        |table| observations.binds_table(table),
    );
    // The link dump returned successfully, so its ifindex set is a
    // complete inventory. Move it rather than copying: the census
    // uses it to prove a receipt device no longer exists at all.
    out.complete_link_ifindexes = Some(std::mem::take(&mut observations.link_ifindexes));
    for version in [IpVersion::V4, IpVersion::V6] {
        if let Err(e) =
            super::routes::dump_route_family(request, version, deadline, &mut out, |row, out| {
                ingest_route(row, &resolution.tables, out);
            })
            .await
        {
            tracing::warn!(error = %e, "L3 adoption: route dump failed");
            return None;
        }
    }
    if !managed_l3vxlan.is_empty() {
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            if let Err(e) = dump_neighbor_family(
                request,
                family,
                "L3 adoption neighbors",
                &managed_l3vxlan,
                deadline,
                &mut out,
            )
            .await
            {
                tracing::warn!(error = %e, "L3 adoption: neighbor dump failed");
                return None;
            }
        }
        if let Err(e) = dump_neighbor_family(
            request,
            AddressFamily::Bridge,
            "L3 adoption L3VXLAN FDB",
            &managed_l3vxlan,
            deadline,
            &mut out,
        )
        .await
        {
            tracing::warn!(error = %e, "L3 adoption: L3VXLAN FDB dump failed");
            return None;
        }
    }
    Some(out)
}

fn ingest_route(
    route_msg: &RouteMessage,
    tables: &HashMap<u32, IpVrfId>,
    out: &mut L3AdoptionDump,
) {
    // EVPN writes no source selector. Leave a dump miss for the normal
    // lookup rather than projecting a source-specific route onto that slot.
    if route_msg.header.source_prefix_length != 0 {
        return;
    }
    if !out.verified_prior_tables.is_empty() {
        let table_id = extract_table_id(route_msg);
        if let Some(&vrf_id) = out.verified_prior_tables.get(&table_id) {
            ingest_prior_route(route_msg, table_id, vrf_id, out);
            return;
        }
    }
    match classify_adoption_route(route_msg, tables) {
        RouteAdoptionVerdict::Candidate {
            vrf_id,
            prefix,
            route,
        } => {
            if out.routes.insert((vrf_id, prefix), route).is_some() {
                // Multiple priorities can share this prefix. One value
                // cannot identify which row a withdrawal would remove.
                out.unusable_routes.insert((vrf_id, prefix));
            }
        }
        RouteAdoptionVerdict::MarkedButUnusable => {
            let vrf = tables[&extract_table_id(route_msg)];
            if let Some(prefix) = extract_prefix(route_msg) {
                out.unusable_routes.insert((vrf, prefix));
            } else {
                // No key: this census cannot prove absence within the VRF.
                out.verified_scopes.remove(&vrf);
            }
            tracing::debug!(
                table_id = extract_table_id(route_msg),
                "L3 adoption: marker route missing gateway/oif/dst; skipping"
            );
        }
        RouteAdoptionVerdict::NotOurs => {
            // LAN-283: surface foreign same-table route keys so
            // the reconcile actor can fail closed on exact-key
            // collisions instead of replacing / deleting them.
            if let Some(key) = classify_foreign_route(route_msg, tables) {
                out.check_foreign_slot(
                    extract_table_id(route_msg),
                    key.1,
                    route_metric(route_msg),
                    route_msg.header.tos,
                );
                out.foreign_routes.insert(key);
            }
        }
    }
}

/// Collect one row that lives in an admitted same-VRF prior table.
///
/// Stored table-qualified, so a prefix present on both the old and
/// current tables cannot collide with `routes`. A marker row without
/// a parseable prefix removes the table's absence proof.
fn ingest_prior_route(
    route_msg: &RouteMessage,
    table_id: u32,
    vrf_id: IpVrfId,
    out: &mut L3AdoptionDump,
) {
    let marked = has_route_marker(route_msg);
    let Some(prefix) = extract_prefix(route_msg) else {
        if marked {
            out.verified_prior_tables.remove(&table_id);
        }
        return;
    };
    let observation = if !marked {
        out.check_foreign_slot(
            table_id,
            prefix,
            route_metric(route_msg),
            route_msg.header.tos,
        );
        PriorTableRoute::Foreign
    } else if let Some((next_hops, l3vxlan_ifindex)) = extract_route_targets(route_msg) {
        PriorTableRoute::Exact(AdoptedL3Route {
            metric: route_metric(route_msg),
            tos: route_msg.header.tos,
            table_id,
            l3vxlan_ifindex,
            next_hop: next_hops[0],
            next_hops,
        })
    } else {
        PriorTableRoute::Unusable
    };
    let key = (table_id, prefix);
    // A backup at a different priority or TOS cannot mask the marker.
    if out.unconfirmed.contains(&L3RowKey::Route(key)) {
        match (out.prior_table_routes.get(&key), &observation) {
            (Some(PriorTableRoute::Exact(_)), PriorTableRoute::Foreign) => return,
            (Some(PriorTableRoute::Foreign), PriorTableRoute::Exact(_)) => {
                out.prior_table_routes.remove(&key);
            }
            _ => {}
        }
    }
    if out.prior_table_routes.insert(key, observation).is_some() {
        out.prior_table_routes
            .insert(key, PriorTableRoute::Unusable);
    }
    tracing::debug!(
        table_id,
        vrf_id = vrf_id.as_u32(),
        %prefix,
        "L3 adoption: prior-table route recorded"
    );
}

async fn dump_neighbor_family(
    request: &mut FdbRequest,
    family: AddressFamily,
    label: &str,
    managed_l3vxlan: &HashMap<u32, IpVrfId>,
    deadline: Instant,
    out: &mut L3AdoptionDump,
) -> Result<(), DataplaneError> {
    request
        .dump(
            label,
            neighbour_dump(family),
            |row| matches!(row, RouteNetlinkMessage::NewNeighbour(_)),
            deadline,
            out,
            |row, out| {
                if let RouteNetlinkMessage::NewNeighbour(msg) = row {
                    ingest_neighbor(msg, family, managed_l3vxlan, out);
                }
            },
        )
        .await
}

fn ingest_neighbor(
    msg: &NeighbourMessage,
    family: AddressFamily,
    managed_l3vxlan: &HashMap<u32, IpVrfId>,
    out: &mut L3AdoptionDump,
) {
    if family == AddressFamily::Bridge {
        if let Some((key, row)) = classify_adoption_l3vxlan_fdb(msg, managed_l3vxlan) {
            out.l3vxlan_fdb.insert(key, row);
        } else if let Some(key) = classify_foreign_l3vxlan_fdb(msg, managed_l3vxlan) {
            out.foreign_fdb.insert(key);
        }
    } else if let Some((key, row)) = classify_adoption_neighbor(msg, managed_l3vxlan) {
        out.neighbors.insert(key, row);
    } else if let Some(key) = classify_foreign_neighbor(msg, managed_l3vxlan) {
        out.foreign_neighbors.insert(key);
        if extract_protocol(msg).is_none() && state_has_permanent(msg.header.state) {
            out.unstamped_neighbors
                .insert(key, super::notify::extract_mac(msg));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_core::DefaultNla;
    use netlink_packet_route::route::{
        RouteAddress, RouteAttribute, RouteHeader, RouteNextHop, RouteProtocol, RouteScope,
        RouteType,
    };
    use rustbgpd_evpn::Ipv4Prefix;
    use std::net::Ipv4Addr;

    #[tokio::test(start_paused = true)]
    async fn one_silent_row_lookup_takes_a_second() {
        let neighbor = L3RowKey::Neighbor((42, Ipv4Addr::new(10, 0, 0, 2).into()));
        let router_mac = L3RowKey::Fdb((42, MacAddress::new([2, 0, 0, 0, 0, 1])));
        for row in [neighbor, router_mac] {
            let mut request =
                FdbRequest::from_handle(super::super::scripted_socket::handle(|_| vec![]));
            let started = Instant::now();
            let mut live = L3AdoptionDump::default();
            lookup_l3_row(&mut request, &mut [None; 2], vrf_id(1), row, &mut live)
                .await
                .unwrap_err();
            let took = started.elapsed();
            assert!(took < std::time::Duration::from_millis(1_100), "{took:?}");
        }
    }

    fn vrf_id(n: u32) -> IpVrfId {
        IpVrfId::new(n).unwrap()
    }

    fn tables(entries: &[(u32, u32)]) -> HashMap<u32, IpVrfId> {
        entries.iter().map(|(t, v)| (*t, vrf_id(*v))).collect()
    }

    fn managed(entries: &[(u32, u32)]) -> HashMap<u32, IpVrfId> {
        entries.iter().map(|(i, v)| (*i, vrf_id(*v))).collect()
    }

    fn adopted_fdb(vrf: u32, target: AdoptedL3VxlanFdbTarget) -> AdoptedL3VxlanFdb {
        AdoptedL3VxlanFdb {
            vrf_id: vrf_id(vrf),
            target,
        }
    }

    /// Marker-shaped route message — proto bgp + onlink in `table`,
    /// with destination / gateway / oif present unless suppressed.
    fn route_msg(
        table: u32,
        proto: RouteProtocol,
        onlink: bool,
        dest: Option<Ipv4Addr>,
        gateway: Option<Ipv4Addr>,
        oif: Option<u32>,
    ) -> RouteMessage {
        let mut msg = RouteMessage::default();
        msg.header = RouteHeader {
            address_family: AddressFamily::Inet,
            destination_prefix_length: if dest.is_some() { 24 } else { 0 },
            source_prefix_length: 0,
            tos: 0,
            table: u8::try_from(table.min(252)).unwrap_or(252),
            protocol: proto,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            flags: if onlink {
                RouteFlags::Onlink
            } else {
                RouteFlags::empty()
            },
        };
        msg.attributes.push(RouteAttribute::Table(table));
        if let Some(d) = dest {
            msg.attributes
                .push(RouteAttribute::Destination(RouteAddress::Inet(d)));
        }
        if let Some(g) = gateway {
            msg.attributes
                .push(RouteAttribute::Gateway(RouteAddress::Inet(g)));
        }
        if let Some(idx) = oif {
            msg.attributes.push(RouteAttribute::Oif(idx));
        }
        msg
    }

    fn ecmp_route_msg(table: u32, dest: Ipv4Addr, oif: u32, gateways: &[Ipv4Addr]) -> RouteMessage {
        let mut msg = route_msg(table, RouteProtocol::Bgp, true, Some(dest), None, None);
        let hops = gateways
            .iter()
            .map(|gateway| {
                let mut hop = RouteNextHop::default();
                hop.flags = RouteNextHopFlags::Onlink;
                hop.interface_index = oif;
                hop.attributes
                    .push(RouteAttribute::Gateway(RouteAddress::Inet(*gateway)));
                hop
            })
            .collect();
        msg.attributes.push(RouteAttribute::MultiPath(hops));
        msg
    }

    fn neigh_msg(
        family: AddressFamily,
        ifindex: u32,
        state: NeighbourState,
        flags: NeighbourFlags,
        dest: Option<Ipv4Addr>,
        lladdr: Option<[u8; 6]>,
    ) -> NeighbourMessage {
        let mut msg = NeighbourMessage::default();
        msg.header.family = family;
        msg.header.ifindex = ifindex;
        msg.header.state = state;
        msg.header.flags = flags;
        if let Some(d) = dest {
            msg.attributes
                .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(d)));
        }
        if let Some(bytes) = lladdr {
            msg.attributes
                .push(NeighbourAttribute::LinkLayerAddress(bytes.to_vec()));
        }
        msg
    }

    // ── route classifier ──

    #[test]
    fn marker_route_in_configured_table_is_candidate() {
        let msg = route_msg(
            201,
            RouteProtocol::Bgp,
            true,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some(42),
        );
        let verdict = classify_adoption_route(&msg, &tables(&[(201, 101)]));
        assert_eq!(
            verdict,
            RouteAdoptionVerdict::Candidate {
                vrf_id: vrf_id(101),
                prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
                route: AdoptedL3Route {
                    metric: 0,
                    tos: 0,
                    table_id: 201,
                    l3vxlan_ifindex: 42,
                    next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    next_hops: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
                },
            },
        );
    }

    #[test]
    fn marker_ecmp_route_in_configured_table_is_candidate() {
        let msg = ecmp_route_msg(
            201,
            Ipv4Addr::new(198, 51, 100, 0),
            42,
            &[Ipv4Addr::new(10, 0, 0, 3), Ipv4Addr::new(10, 0, 0, 2)],
        );
        let verdict = classify_adoption_route(&msg, &tables(&[(201, 101)]));
        assert_eq!(
            verdict,
            RouteAdoptionVerdict::Candidate {
                vrf_id: vrf_id(101),
                prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
                route: AdoptedL3Route {
                    metric: 0,
                    tos: 0,
                    table_id: 201,
                    l3vxlan_ifindex: 42,
                    next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    next_hops: vec![
                        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
                    ],
                },
            },
        );
    }

    #[test]
    fn route_outside_configured_tables_is_not_ours() {
        let msg = route_msg(
            999,
            RouteProtocol::Bgp,
            true,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some(42),
        );
        assert_eq!(
            classify_adoption_route(&msg, &tables(&[(201, 101)])),
            RouteAdoptionVerdict::NotOurs,
        );
    }

    #[test]
    fn route_without_onlink_or_without_proto_bgp_is_not_ours() {
        // The marker is the pair — each half alone is foreign.
        let no_onlink = route_msg(
            201,
            RouteProtocol::Bgp,
            false,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some(42),
        );
        assert_eq!(
            classify_adoption_route(&no_onlink, &tables(&[(201, 101)])),
            RouteAdoptionVerdict::NotOurs,
        );
        let not_bgp = route_msg(
            201,
            RouteProtocol::Static,
            true,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some(42),
        );
        assert_eq!(
            classify_adoption_route(&not_bgp, &tables(&[(201, 101)])),
            RouteAdoptionVerdict::NotOurs,
        );
    }

    // ── LAN-283 foreign classifiers ──

    /// Recorded from an IPv6 route with two paths: no `onlink` in the header.
    #[test]
    fn ipv6_multipath_route_with_onlink_paths_is_ours() {
        let path = |last: u16, onlink| {
            let mut path = RouteNextHop::default();
            path.interface_index = 7;
            if onlink {
                path.flags = RouteNextHopFlags::Onlink;
            }
            path.attributes
                .push(RouteAttribute::Gateway(RouteAddress::Inet6(
                    std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, last),
                )));
            path
        };
        for (onlink, marked) in [(true, true), (false, false)] {
            let mut msg = route_msg(200, RouteProtocol::Bgp, false, None, None, None);
            msg.header.address_family = AddressFamily::Inet6;
            msg.attributes.push(RouteAttribute::MultiPath(vec![
                path(2, true),
                path(9, onlink),
            ]));
            assert_eq!(has_route_marker(&msg), marked);
            // Our IPv4 routes have the flag in the header.
            msg.header.address_family = AddressFamily::Inet;
            assert!(!has_route_marker(&msg));
        }
    }

    #[test]
    fn route_via_a_nexthop_object_is_foreign() {
        let mut msg = route_msg(
            200,
            RouteProtocol::Bgp,
            true,
            Some(Ipv4Addr::new(203, 0, 113, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some(7),
        );
        assert!(has_route_marker(&msg));
        msg.attributes.push(RouteAttribute::NhId(20));
        assert!(!has_route_marker(&msg));
        assert!(classify_foreign_route(&msg, &tables(&[(200, 100)])).is_some());
    }

    #[test]
    fn foreign_route_in_configured_table_is_keyed() {
        let msg = route_msg(
            201,
            RouteProtocol::Static,
            false,
            Some(Ipv4Addr::new(203, 0, 113, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 99)),
            Some(42),
        );
        assert_eq!(
            classify_foreign_route(&msg, &tables(&[(201, 101)])),
            Some((
                vrf_id(101),
                EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            )),
        );
    }

    #[test]
    fn marker_route_is_never_foreign() {
        let msg = route_msg(
            201,
            RouteProtocol::Bgp,
            true,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some(42),
        );
        assert_eq!(classify_foreign_route(&msg, &tables(&[(201, 101)])), None);
    }

    #[test]
    fn foreign_route_outside_configured_tables_is_skipped() {
        let msg = route_msg(
            999,
            RouteProtocol::Static,
            false,
            Some(Ipv4Addr::new(203, 0, 113, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 99)),
            Some(42),
        );
        assert_eq!(classify_foreign_route(&msg, &tables(&[(201, 101)])), None);
    }

    #[test]
    fn foreign_neighbor_permanent_without_our_markers_is_keyed() {
        // Operator `ip neigh add ... nud permanent` — no extern_learn.
        let msg = neigh_msg(
            AddressFamily::Inet,
            42,
            NeighbourState::Permanent,
            NeighbourFlags::empty(),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
        );
        assert_eq!(
            classify_foreign_neighbor(&msg, &managed(&[(42, 101)])),
            Some((42, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))),
        );
    }

    #[test]
    fn foreign_neighbor_with_zebra_stamp_is_keyed() {
        let msg = with_protocol(
            neigh_msg(
                AddressFamily::Inet,
                42,
                NeighbourState::Reachable,
                NeighbourFlags::empty(),
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
            ),
            RouteProtocol::Zebra,
        );
        assert_eq!(
            classify_foreign_neighbor(&msg, &managed(&[(42, 101)])),
            Some((42, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))),
        );
    }

    #[test]
    fn dynamic_kernel_neighbor_is_not_foreign() {
        // A volatile kernel ARP/ND cache row must not block installs.
        let msg = neigh_msg(
            AddressFamily::Inet,
            42,
            NeighbourState::Reachable,
            NeighbourFlags::empty(),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
        );
        assert_eq!(
            classify_foreign_neighbor(&msg, &managed(&[(42, 101)])),
            None
        );
    }

    #[test]
    fn foreign_neighbor_on_unmanaged_ifindex_is_skipped() {
        let msg = neigh_msg(
            AddressFamily::Inet,
            7,
            NeighbourState::Permanent,
            NeighbourFlags::empty(),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
        );
        assert_eq!(
            classify_foreign_neighbor(&msg, &managed(&[(42, 101)])),
            None
        );
    }

    #[test]
    fn foreign_l3vxlan_fdb_row_is_keyed() {
        // `bridge fdb add ... self permanent` without extern_learn.
        let msg = neigh_msg(
            AddressFamily::Bridge,
            42,
            NeighbourState::Permanent,
            NeighbourFlags::empty(),
            Some(Ipv4Addr::new(10, 0, 0, 99)),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        );
        assert_eq!(
            classify_foreign_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            Some((42, MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]))),
        );
    }

    #[test]
    fn foreign_l3vxlan_fdb_on_unmanaged_ifindex_is_skipped() {
        let msg = neigh_msg(
            AddressFamily::Bridge,
            7,
            NeighbourState::Permanent,
            NeighbourFlags::empty(),
            Some(Ipv4Addr::new(10, 0, 0, 99)),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        );
        assert_eq!(
            classify_foreign_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            None,
        );
    }

    #[test]
    fn marker_route_missing_gateway_or_oif_is_unusable_not_foreign() {
        let no_gateway = route_msg(
            201,
            RouteProtocol::Bgp,
            true,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            None,
            Some(42),
        );
        assert_eq!(
            classify_adoption_route(&no_gateway, &tables(&[(201, 101)])),
            RouteAdoptionVerdict::MarkedButUnusable,
        );
        let no_oif = route_msg(
            201,
            RouteProtocol::Bgp,
            true,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            None,
        );
        assert_eq!(
            classify_adoption_route(&no_oif, &tables(&[(201, 101)])),
            RouteAdoptionVerdict::MarkedButUnusable,
        );
        let tables = tables(&[(201, 101)]);
        let mut census = L3AdoptionDump::default();
        ingest_route(&no_gateway, &tables, &mut census);
        let key = (vrf_id(101), extract_prefix(&no_gateway).unwrap());
        assert!(census.unusable_routes.contains(&key));
        assert!(!census.foreign_routes.contains(&key));
        assert!(!census.routes.contains_key(&key));
    }

    #[test]
    fn ambiguous_marked_route_cannot_authorize_cleanup() {
        let tables = tables(&[(201, 101)]);
        let mut census = L3AdoptionDump::default();
        let mut row = route_msg(
            201,
            RouteProtocol::Bgp,
            true,
            Some([198, 51, 100, 0].into()),
            Some([10, 0, 0, 2].into()),
            Some(42),
        );
        let vrf = vrf_id(101);
        let key = (vrf, extract_prefix(&row).unwrap());
        census.verified_scopes.insert(vrf, (201, 42));
        ingest_route(&row, &tables, &mut census);
        assert!(!census.unusable_routes.contains(&key));
        row.attributes.push(RouteAttribute::Priority(100));
        ingest_route(&row, &tables, &mut census);
        assert!(census.unusable_routes.contains(&key));
        row.header.destination_prefix_length = 33;
        ingest_route(&row, &tables, &mut census);
        assert!(!census.verified_scopes.contains_key(&vrf));
    }

    #[test]
    fn observation_distinguishes_neighbor_mac_at_the_same_key() {
        let observed = |mac| {
            let msg = with_protocol(
                neigh_msg(
                    AddressFamily::Inet,
                    42,
                    NeighbourState::Permanent,
                    NeighbourFlags::ExtLearned,
                    Some(Ipv4Addr::new(10, 0, 0, 2)),
                    Some(mac),
                ),
                RouteProtocol::Bgp,
            );
            classify_adoption_neighbor(&msg, &managed(&[(42, 101)])).unwrap()
        };
        assert_ne!(observed([2, 0, 0, 0, 0, 1]), observed([2, 0, 0, 0, 0, 2]));
        assert_eq!(
            observed([2, 0, 0, 0, 0, 1]).1.router_mac,
            Some(MacAddress::new([2, 0, 0, 0, 0, 1]))
        );
    }

    #[test]
    fn observation_distinguishes_fdb_destination_at_the_same_key() {
        let observed = |dst: &[u8]| {
            let mut msg = neigh_msg(
                AddressFamily::Bridge,
                42,
                NeighbourState::Permanent,
                NeighbourFlags::Own | NeighbourFlags::ExtLearned,
                None,
                Some([2, 0, 0, 0, 0, 1]),
            );
            // AF_BRIDGE dumps decode NDA_DST as raw IPv4 or IPv6 octets.
            msg.attributes
                .push(NeighbourAttribute::Destination(NeighbourAddress::Other(
                    dst.to_vec(),
                )));
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])).unwrap()
        };
        assert_ne!(observed(&[192, 0, 2, 1]), observed(&[192, 0, 2, 2]));
        for ip in [IpAddr::from([192, 0, 2, 1]), IpAddr::from([0xab; 16])] {
            let row = match ip {
                IpAddr::V4(v4) => observed(&v4.octets()),
                IpAddr::V6(v6) => observed(&v6.octets()),
            };
            assert_eq!(
                row.1.target,
                AdoptedL3VxlanFdbTarget::SingleDst {
                    dst: Some(ip.into())
                }
            );
        }
        assert_eq!(
            observed(&[0; 5]).1.target,
            AdoptedL3VxlanFdbTarget::SingleDst { dst: None }
        );
    }

    /// The reader finds the destination that the writer put into the row.
    #[test]
    fn observation_reads_back_the_written_fdb_vni() {
        let vtep = IpAddr::from([192, 0, 2, 1]);
        let mac = MacAddress::new([2, 0, 0, 0, 0, 1]);
        for vni in [None, Some(100)] {
            let dst = L3FdbDst { vtep, vni };
            let mut msg = super::super::l3::build_l3vxlan_fdb_message(42, mac, dst);
            msg.header.state = NeighbourState::Permanent;
            let (_, row) = classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])).unwrap();
            assert_eq!(
                row.target,
                AdoptedL3VxlanFdbTarget::SingleDst { dst: Some(dst) }
            );
        }
    }

    // ── neighbor classifier ──

    #[test]
    fn neighbor_on_unmanaged_ifindex_is_skipped() {
        let msg = with_protocol(
            neigh_msg(
                AddressFamily::Inet,
                7,
                NeighbourState::Permanent,
                NeighbourFlags::ExtLearned,
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                None,
            ),
            RouteProtocol::Bgp,
        );
        assert_eq!(
            classify_adoption_neighbor(&msg, &managed(&[(42, 101)])),
            None
        );
    }

    #[test]
    fn neighbor_missing_either_marker_half_is_skipped() {
        // ext_learn without permanent: kernel-learned-then-flagged
        // shapes are not ours — even with our own stamp on the row.
        let not_permanent = with_protocol(
            neigh_msg(
                AddressFamily::Inet,
                42,
                NeighbourState::Reachable,
                NeighbourFlags::ExtLearned,
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                None,
            ),
            RouteProtocol::Bgp,
        );
        assert_eq!(
            classify_adoption_neighbor(&not_permanent, &managed(&[(42, 101)])),
            None,
        );
        // permanent without ext_learn: operator `ip neigh add ...
        // nud permanent` — foreign, preserved.
        let not_ext_learned = with_protocol(
            neigh_msg(
                AddressFamily::Inet,
                42,
                NeighbourState::Permanent,
                NeighbourFlags::empty(),
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                None,
            ),
            RouteProtocol::Bgp,
        );
        assert_eq!(
            classify_adoption_neighbor(&not_ext_learned, &managed(&[(42, 101)])),
            None,
        );
    }

    // ── ADR-0082 NDA_PROTOCOL ownership stamp (neighbor) ──

    fn with_protocol(mut msg: NeighbourMessage, proto: RouteProtocol) -> NeighbourMessage {
        msg.attributes.push(NeighbourAttribute::Protocol(proto));
        msg
    }

    fn with_nh_id(mut msg: NeighbourMessage, nh_id: u32) -> NeighbourMessage {
        msg.attributes
            .push(NeighbourAttribute::Other(DefaultNla::new(
                NDA_NH_ID,
                nh_id.to_ne_bytes().to_vec(),
            )));
        msg
    }

    #[test]
    fn neighbor_with_bgp_protocol_stamp_is_adopted() {
        // A v0.38.0+ install: the stamp matches our RTPROT_BGP
        // identity, so the row is a candidate.
        let msg = with_protocol(
            neigh_msg(
                AddressFamily::Inet,
                42,
                NeighbourState::Permanent,
                NeighbourFlags::ExtLearned,
                Some(Ipv4Addr::new(10, 0, 0, 2)),
                None,
            ),
            RouteProtocol::Bgp,
        );
        assert_eq!(
            classify_adoption_neighbor(&msg, &managed(&[(42, 101)])),
            Some((
                (42, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
                AdoptedL3Neighbor {
                    vrf_id: vrf_id(101),
                    router_mac: None
                },
            )),
        );
    }

    #[test]
    fn neighbor_with_foreign_protocol_stamp_is_never_adopted() {
        // Flags match ours exactly, but the stamp proves another
        // controller wrote the row (zebra stamps RTPROT_ZEBRA = 11).
        // Same verdict for an arbitrary unassigned protocol value.
        for proto in [RouteProtocol::Zebra, RouteProtocol::Other(150)] {
            let msg = with_protocol(
                neigh_msg(
                    AddressFamily::Inet,
                    42,
                    NeighbourState::Permanent,
                    NeighbourFlags::ExtLearned,
                    Some(Ipv4Addr::new(10, 0, 0, 2)),
                    None,
                ),
                proto,
            );
            assert_eq!(
                classify_adoption_neighbor(&msg, &managed(&[(42, 101)])),
                None,
                "protocol {proto:?} must disqualify the row",
            );
        }
    }

    #[test]
    fn neighbor_without_protocol_stamp_is_rejected() {
        // The ADR-0082 decision 4 migration window closed: every
        // install site has stamped since v0.38.0, so a stamp-less
        // row is not provably ours and is classified NotOurs (never
        // adopted, never reaped).
        let msg = neigh_msg(
            AddressFamily::Inet,
            42,
            NeighbourState::Permanent,
            NeighbourFlags::ExtLearned,
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some([2; 6]),
        );
        assert_eq!(
            classify_adoption_neighbor(&msg, &managed(&[(42, 101)])),
            None
        );
        let mut live = L3AdoptionDump::default();
        ingest_neighbor(&msg, AddressFamily::Inet, &managed(&[(42, 101)]), &mut live);
        let key = (42, Ipv4Addr::new(10, 0, 0, 2).into());
        assert!(live.foreign_neighbors.contains(&key));
        assert_eq!(
            live.unstamped_neighbors[&key],
            Some(MacAddress::new([2; 6]))
        );
    }

    // ── L3VXLAN FDB classifier ──

    #[test]
    fn ext_learned_permanent_fdb_row_on_managed_ifindex_is_adopted() {
        // The write side sends the combined NUD_NOARP | NUD_PERMANENT
        // bitmask through the `Other` escape hatch — the decode must
        // see the permanent bit inside it.
        let msg = neigh_msg(
            AddressFamily::Bridge,
            42,
            NeighbourState::Other(0xc0), // NUD_NOARP | NUD_PERMANENT
            NeighbourFlags::Own | NeighbourFlags::ExtLearned,
            None,
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            Some((
                (42, MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])),
                adopted_fdb(101, AdoptedL3VxlanFdbTarget::SingleDst { dst: None }),
            )),
        );
    }

    #[test]
    fn fdb_row_with_nhid_records_nexthop_group_target() {
        let msg = with_nh_id(
            neigh_msg(
                AddressFamily::Bridge,
                42,
                NeighbourState::Other(0xc0),
                NeighbourFlags::Own | NeighbourFlags::ExtLearned,
                None,
                Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
            ),
            0x6000_0007,
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            Some((
                (42, MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])),
                adopted_fdb(
                    101,
                    AdoptedL3VxlanFdbTarget::NexthopGroup { nh_id: 0x6000_0007 },
                ),
            )),
        );
    }

    #[test]
    fn fdb_nhid_row_uses_l3_nhid_marker_even_when_kernel_drops_flags() {
        let msg = with_nh_id(
            neigh_msg(
                AddressFamily::Bridge,
                42,
                NeighbourState::Other(0),
                NeighbourFlags::Own,
                None,
                Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
            ),
            crate::nh_id_alloc::L3_NHG_TAG | 7,
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            Some((
                (42, MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])),
                adopted_fdb(
                    101,
                    AdoptedL3VxlanFdbTarget::NexthopGroup {
                        nh_id: crate::nh_id_alloc::L3_NHG_TAG | 7
                    },
                ),
            )),
        );
    }

    #[test]
    fn fdb_nhid_row_with_non_l3_nhid_is_foreign() {
        let msg = with_nh_id(
            neigh_msg(
                AddressFamily::Bridge,
                42,
                NeighbourState::Other(0xc0),
                NeighbourFlags::Own | NeighbourFlags::ExtLearned,
                None,
                Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
            ),
            crate::nh_id_alloc::NHG_TAG | 7,
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            None
        );
    }

    #[test]
    fn fdb_row_without_ext_learn_is_foreign() {
        // Operator `bridge fdb add ... self permanent` — no
        // extern_learn, never adopted.
        let msg = neigh_msg(
            AddressFamily::Bridge,
            42,
            NeighbourState::Other(0xc0),
            NeighbourFlags::Own,
            None,
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            None
        );
    }

    #[test]
    fn fdb_row_on_unmanaged_ifindex_is_skipped() {
        // An L2 VXLAN's extern_learn rows share the marker bits but
        // live on a bridge-enslaved ifindex outside the managed
        // L3VXLAN set — they belong to the slice-2 sweep.
        let msg = neigh_msg(
            AddressFamily::Bridge,
            7,
            NeighbourState::Other(0xc0),
            NeighbourFlags::Own | NeighbourFlags::ExtLearned,
            None,
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            None
        );
    }

    #[test]
    fn non_bridge_family_message_is_never_an_fdb_row() {
        let msg = neigh_msg(
            AddressFamily::Inet,
            42,
            NeighbourState::Other(0xc0),
            NeighbourFlags::Own | NeighbourFlags::ExtLearned,
            None,
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            None
        );
    }

    // ── ADR-0082 NDA_PROTOCOL prefer mode (L3VXLAN FDB) ──

    #[test]
    fn fdb_row_with_bgp_protocol_stamp_is_adopted() {
        // Prefer mode: if a future FDB-storing kernel echoes our own
        // stamp back, the row stays a candidate.
        let msg = with_protocol(
            neigh_msg(
                AddressFamily::Bridge,
                42,
                NeighbourState::Other(0xc0),
                NeighbourFlags::Own | NeighbourFlags::ExtLearned,
                None,
                Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
            ),
            RouteProtocol::Bgp,
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            Some((
                (42, MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])),
                adopted_fdb(101, AdoptedL3VxlanFdbTarget::SingleDst { dst: None }),
            )),
        );
    }

    #[test]
    fn fdb_row_with_foreign_protocol_stamp_is_foreign() {
        // A stamped value ≠ RTPROT_BGP is provably another
        // controller's row, flags notwithstanding.
        for proto in [RouteProtocol::Zebra, RouteProtocol::Other(150)] {
            let msg = with_protocol(
                neigh_msg(
                    AddressFamily::Bridge,
                    42,
                    NeighbourState::Other(0xc0),
                    NeighbourFlags::Own | NeighbourFlags::ExtLearned,
                    None,
                    Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
                ),
                proto,
            );
            assert_eq!(
                classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
                None,
                "protocol {proto:?} must disqualify the row",
            );
        }
    }

    #[test]
    fn fdb_row_without_protocol_stamp_keeps_flag_based_rule() {
        // Mainline AF_BRIDGE never returns the attribute — the
        // flag-based rule is the only effective one today, so
        // absence must keep adopting (zero behavior change on
        // current kernels).
        let msg = neigh_msg(
            AddressFamily::Bridge,
            42,
            NeighbourState::Other(0xc0),
            NeighbourFlags::Own | NeighbourFlags::ExtLearned,
            None,
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]),
        );
        assert_eq!(
            classify_adoption_l3vxlan_fdb(&msg, &managed(&[(42, 101)])),
            Some((
                (42, MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01])),
                adopted_fdb(101, AdoptedL3VxlanFdbTarget::SingleDst { dst: None }),
            )),
        );
    }

    // ── same-VRF prior-table routes ──

    fn v4_prefix() -> EvpnIpPrefixValue {
        EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24))
    }

    fn prior_dump(table: u32) -> L3AdoptionDump {
        let mut out = L3AdoptionDump::default();
        out.verified_prior_tables.insert(table, vrf_id(101));
        out
    }

    fn marker_prior_msg(table: u32) -> RouteMessage {
        route_msg(
            table,
            RouteProtocol::Bgp,
            true,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some(42),
        )
    }

    #[test]
    fn l3_foreign_backup_does_not_hide_a_marked_prior_route() {
        let own = marker_prior_msg(201);
        let mut backup = own.clone();
        backup.header.protocol = RouteProtocol::Static;
        backup.attributes.push(RouteAttribute::Priority(17));
        for rows in [[&own, &backup], [&backup, &own]] {
            let mut out = prior_dump(201);
            for row in rows {
                ingest_route(row, &tables(&[(301, 101)]), &mut out);
            }
            assert!(matches!(
                out.prior_table_routes[&(201, v4_prefix())],
                PriorTableRoute::Exact(_)
            ));
        }
    }

    #[test]
    fn l3_foreign_dump_only_confirms_the_written_slot() {
        let mut seen = vec![];
        for prior in [false, true] {
            for (metric, tos) in [(0, 0), (42, 0), (0, 8)] {
                let mut out = if prior {
                    prior_dump(201)
                } else {
                    L3AdoptionDump::default()
                };
                let mut msg = marker_prior_msg(201);
                msg.header.protocol = RouteProtocol::Static;
                msg.header.tos = tos;
                msg.attributes.push(RouteAttribute::Priority(metric));
                ingest_route(&msg, &tables(&[(201, 101)]), &mut out);
                assert!(
                    out.foreign_routes.contains(&(vrf_id(101), v4_prefix()))
                        || out.prior_table_routes.get(&(201, v4_prefix()))
                            == Some(&PriorTableRoute::Foreign)
                );
                seen.push(
                    out.unconfirmed
                        .contains(&L3RowKey::Route((201, v4_prefix()))),
                );
            }
        }
        assert_eq!(seen, [false, true, true, false, true, true]);
    }

    #[tokio::test(start_paused = true)]
    async fn l3_source_specific_route_cannot_confirm_destination_write() {
        let mut msg = route_msg(201, RouteProtocol::Bgp, true, None, None, Some(42));
        msg.header.address_family = AddressFamily::Inet6;
        msg.header.source_prefix_length = 64;
        msg.attributes
            .push(RouteAttribute::Source(RouteAddress::Inet6(
                "2001:db8::".parse().unwrap(),
            )));
        msg.attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet6(
                "fd00::2".parse().unwrap(),
            )));
        let owner = vrf_id(101);
        let row = L3RowKey::Route((201, extract_prefix(&msg).unwrap()));
        let mut prior = prior_dump(201);
        let mut current = L3AdoptionDump::default();
        for out in [&mut prior, &mut current] {
            ingest_route(&msg, &tables(&[(201, 101)]), out);
        }
        let mut live = L3AdoptionDump::default();
        live.vrf_ifindexes.insert(201, 41);
        let mut request =
            FdbRequest::from_handle(super::super::scripted_socket::handle(move |_| {
                vec![(
                    netlink_packet_core::NetlinkPayload::InnerMessage(
                        RouteNetlinkMessage::NewRoute(msg.clone()),
                    ),
                    0,
                )]
            }));
        let confirmed = lookup_l3_row(&mut request, &mut [None; 2], owner, row, &mut live)
            .await
            .unwrap();
        assert_eq!(
            (
                current.saw(owner, row),
                prior.prior_table_routes.len(),
                confirmed
            ),
            (false, 0, false)
        );
    }

    #[test]
    fn prior_ipv6_route_keeps_kernel_priority_and_tos() {
        let mut msg = route_msg(201, RouteProtocol::Bgp, true, None, None, Some(42));
        msg.header.address_family = AddressFamily::Inet6;
        msg.header.tos = 8;
        msg.attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet6(
                "fd00::2".parse().unwrap(),
            )));
        for metric in [1024, 17] {
            let mut out = prior_dump(201);
            ingest_route(&msg, &tables(&[(301, 101)]), &mut out);
            let Some(PriorTableRoute::Exact(row)) = out.prior_table_routes.values().next() else {
                panic!("{out:?}")
            };
            assert_eq!((row.metric, row.tos), (metric, 8));
            msg.attributes.push(RouteAttribute::Priority(17));
        }
    }

    #[test]
    fn prior_marker_route_records_exact_table_qualified_row() {
        let mut out = prior_dump(201);
        ingest_route(&marker_prior_msg(201), &tables(&[(301, 101)]), &mut out);
        assert!(out.routes.is_empty(), "prior rows never enter routes");
        assert_eq!(
            out.prior_table_routes.get(&(201, v4_prefix())),
            Some(&PriorTableRoute::Exact(AdoptedL3Route {
                metric: 0,
                tos: 0,
                table_id: 201,
                l3vxlan_ifindex: 42,
                next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                next_hops: vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))],
            })),
        );
    }

    #[test]
    fn same_prefix_on_prior_and_current_tables_stays_distinct() {
        let mut out = prior_dump(201);
        ingest_route(&marker_prior_msg(201), &tables(&[(301, 101)]), &mut out);
        ingest_route(&marker_prior_msg(301), &tables(&[(301, 101)]), &mut out);

        assert_eq!(out.routes[&(vrf_id(101), v4_prefix())].table_id, 301);
        assert!(matches!(
            out.prior_table_routes.get(&(201, v4_prefix())),
            Some(PriorTableRoute::Exact(row)) if row.table_id == 201
        ));
    }

    #[test]
    fn prior_non_marker_row_is_foreign_evidence() {
        let mut out = prior_dump(201);
        let msg = route_msg(
            201,
            RouteProtocol::Static,
            false,
            Some(Ipv4Addr::new(198, 51, 100, 0)),
            Some(Ipv4Addr::new(10, 0, 0, 2)),
            Some(42),
        );
        ingest_route(&msg, &tables(&[(301, 101)]), &mut out);
        assert_eq!(
            out.prior_table_routes.get(&(201, v4_prefix())),
            Some(&PriorTableRoute::Foreign),
        );
    }

    #[test]
    fn prior_duplicate_key_is_unusable() {
        let mut out = prior_dump(201);
        let msg = marker_prior_msg(201);
        ingest_route(&msg, &tables(&[(301, 101)]), &mut out);
        ingest_route(&msg, &tables(&[(301, 101)]), &mut out);
        assert_eq!(
            out.prior_table_routes.get(&(201, v4_prefix())),
            Some(&PriorTableRoute::Unusable),
        );
    }

    #[test]
    fn prior_marker_row_without_prefix_revokes_absence_proof() {
        let mut out = prior_dump(201);
        let mut msg = marker_prior_msg(201);
        // An unrepresentable prefix length: the row exists but cannot
        // be keyed, so this table can no longer prove any prefix absent.
        msg.header.destination_prefix_length = 33;
        ingest_route(&msg, &tables(&[(301, 101)]), &mut out);
        assert!(out.verified_prior_tables.is_empty());
        assert!(out.prior_table_routes.is_empty());
    }
}
