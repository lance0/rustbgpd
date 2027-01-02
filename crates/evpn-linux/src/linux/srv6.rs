//! One-SID VPN routes. No ownership database: the caller supplies the exact
//! previous row for replacement or withdrawal. Linux has no compare-and-swap
//! for routes. Serialize other writers to the same table/prefix/metric between
//! a preflight and its write; identical rows have no distinguishable owner.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::ops::RangeInclusive;

use netlink_packet_core::{
    Emitable, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkBuffer, NetlinkMessage, NetlinkPayload, NlasIterator, Parseable,
};
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use netlink_packet_route::link::LinkMessage;
use netlink_packet_route::route::RouteFlags;
use netlink_packet_route::route::{
    RouteAttribute as Attr, RouteHeader, RouteLwEnCapType as Kind, RouteLwTunnelEncap as Tunnel,
    RouteMessage, RoutePreference, RouteProtocol, RouteScope, RouteSeg6IpTunnel as Seg6,
    RouteSeg6LocalTunnel as Local, RouteType, Seg6Header, Seg6LocalAction as Action, Seg6Mode,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{
    AsyncSocket, AsyncSocketExt, SocketAddr, TokioSocket,
    protocols::{NETLINK_GENERIC, NETLINK_ROUTE},
};
use rustbgpd_evpn::EvpnIpPrefixValue;
use tokio::time::Instant;

use super::admin_link::{AdminLinkState, parse_link};
use super::fdb::classify_apply_error;
use super::ip_vrf::{IpVrfObservations, dump_ip_vrf_observations, ingest_link_message};
use super::netlink_request::{dump_terminal, netlink_errno};
use super::request::{DUMP_TIMEOUT, FdbRequest, LOOKUP_TIMEOUT};
use super::routes::{extract_prefix, extract_table_id};
use crate::error::DataplaneError as Error;

// Zebra reaps RTPROT_BGP on startup, including routes installed by other
// writers. Reserve a distinct protocol for both local and encap routes.
pub(super) const SRV6_PROTOCOL: RouteProtocol = RouteProtocol::Other(197);
const MAIN: u32 = RouteHeader::RT_TABLE_MAIN as u32;
// Linux RT_TABLE_LOCAL: the rule with priority 0 runs before the main table.
const LOCAL_TABLE: u32 = 255;
// Linux UAPI SEG6_IPTUN_MODE_ENCAP_RED has no named variant in packet-route 0.34.
const RED: Seg6Mode = Seg6Mode::Other(3);

/// Terminal actions with a VRF lookup, not a plain table lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behavior {
    Dt4,
    Dt6,
    Dt46,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Encap,
    EncapRed,
}

/// State of one desired local SID route in the main table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalState {
    /// No row and no local address for the SID.
    Missing,
    /// One live, exact owned row and no conflict.
    Exact,
    /// One exact owned row, but its flags or SID device are down.
    Offline,
    /// A foreign or ambiguous row, or a local address shadows the SID.
    Conflict,
}

/// A candidate `SRV6_PROTOCOL` row. Match the entire value, not just the prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncapState {
    /// The one exact lookup row is the wanted encap route.
    Exact,
    /// Any other answer, including a less specific route. It never proves the
    /// row absent: with `ignore_routes_with_linkdown` Linux skips an installed
    /// row while its device has no carrier, and uses it again afterwards.
    Shadowed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Local {
        sid: Ipv6Addr,
        behavior: Behavior,
        vrf_table: u32,
        ifindex: u32,
        metric: u32,
    },
    Encap {
        prefix: IpAddr,
        len: u8,
        table: u32,
        sid: Ipv6Addr,
        mode: Mode,
        ifindex: u32,
        metric: u32,
    },
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    prefix: IpAddr,
    len: u8,
    table: u32,
    metric: u32,
}

impl Key {
    fn read(msg: &RouteMessage) -> Option<Self> {
        let prefix = match extract_prefix(msg)? {
            EvpnIpPrefixValue::V4(p) => IpAddr::V4(p.addr),
            EvpnIpPrefixValue::V6(p) => IpAddr::V6(p.addr),
        };
        let metric = msg.attributes.iter().find_map(|a| match a {
            Attr::Priority(m) => Some(*m),
            _ => None,
        })?;
        Some(Self {
            prefix,
            len: msg.header.destination_prefix_length,
            table: extract_table_id(msg),
            metric,
        })
    }
}

impl Route {
    /// A /128 in the main table delivering into `vrf_table`.
    #[must_use]
    pub const fn local(
        sid: Ipv6Addr,
        behavior: Behavior,
        vrf_table: u32,
        ifindex: u32,
        metric: u32,
    ) -> Self {
        Self::Local {
            sid,
            behavior,
            vrf_table,
            ifindex,
            metric,
        }
    }

    /// A VRF prefix whose outer destination is resolved by the underlay.
    #[must_use]
    pub const fn encap(
        prefix: IpAddr,
        len: u8,
        table: u32,
        sid: Ipv6Addr,
        mode: Mode,
        ifindex: u32,
        metric: u32,
    ) -> Self {
        Self::Encap {
            prefix,
            len,
            table,
            sid,
            mode,
            ifindex,
            metric,
        }
    }

    fn key(self) -> Key {
        match self {
            Self::Local { sid, metric, .. } => Key {
                prefix: sid.into(),
                len: 128,
                table: MAIN,
                metric,
            },
            Self::Encap {
                prefix,
                len,
                table,
                metric,
                ..
            } => Key {
                prefix,
                len,
                table,
                metric,
            },
        }
    }

    fn vrf_table(self) -> u32 {
        match self {
            Self::Local { vrf_table, .. } => vrf_table,
            Self::Encap { table, .. } => table,
        }
    }

    fn message(self) -> Result<RouteMessage, Error> {
        let Key {
            prefix,
            len,
            table,
            metric,
        } = self.key();
        let (family, zeros, width) = match prefix {
            IpAddr::V4(ip) => (AddressFamily::Inet, ip.to_bits().trailing_zeros(), 32),
            IpAddr::V6(ip) => (AddressFamily::Inet6, ip.to_bits().trailing_zeros(), 128),
        };
        if len > width || zeros < u32::from(width - len) {
            return Err(Error::InvalidArgument(format!(
                "invalid SRv6 destination {prefix}/{len}"
            )));
        }
        let (sid, ifindex) = match self {
            Self::Local { sid, ifindex, .. } | Self::Encap { sid, ifindex, .. } => (sid, ifindex),
        };
        // A zero metric is normalized on IPv6 and acts as a wildcard on delete.
        if metric == 0
            || ifindex == 0
            || self.vrf_table() == 0
            || sid.is_unspecified()
            || sid.is_multicast()
        {
            return Err(Error::InvalidArgument(format!(
                "SRv6 requires a unicast SID and nonzero table, device and metric: {self:?}"
            )));
        }
        let (kind, encap) = match self {
            Self::Local {
                behavior,
                vrf_table,
                ..
            } => {
                let action = match behavior {
                    Behavior::Dt4 => Action::EndDt4,
                    Behavior::Dt6 => Action::EndDt6,
                    Behavior::Dt46 => Action::EndDt46,
                };
                (
                    Kind::Seg6Local,
                    vec![
                        Tunnel::Seg6Local(Local::Action(action)),
                        Tunnel::Seg6Local(Local::VrfTable(vrf_table)),
                    ],
                )
            }
            Self::Encap { mode, .. } => {
                let mut srh = Seg6Header::default();
                srh.mode = match mode {
                    Mode::Encap => Seg6Mode::Encap,
                    Mode::EncapRed => RED,
                };
                srh.segments.push(sid);
                (Kind::Seg6, vec![Tunnel::Seg6(Seg6::Seg6(srh))])
            }
        };
        let mut msg = RouteMessage::default();
        msg.header = RouteHeader {
            address_family: family,
            destination_prefix_length: len,
            table: u8::try_from(table).unwrap_or(252), // RT_TABLE_COMPAT
            protocol: SRV6_PROTOCOL,
            scope: RouteScope::Universe,
            kind: RouteType::Unicast,
            ..Default::default()
        };
        msg.attributes = vec![
            Attr::Table(table),
            Attr::Destination(prefix.into()),
            Attr::Oif(ifindex),
            Attr::Priority(metric),
            Attr::EncapType(kind),
            Attr::Encap(encap),
        ];
        Ok(msg)
    }

    fn read(msg: &RouteMessage) -> Option<Self> {
        let h = &msg.header;
        let mut status = RouteFlags::Offload
            | RouteFlags::RtOffload
            | RouteFlags::Trap
            | RouteFlags::RtTrap
            | RouteFlags::OffloadFailed;
        // With ignore_routes_with_linkdown Linux reports DEAD as well.
        if h.flags.contains(RouteFlags::Linkdown) {
            status |= RouteFlags::Linkdown | RouteFlags::Dead;
        }
        if h.protocol != SRV6_PROTOCOL
            || h.kind != RouteType::Unicast
            || h.scope != RouteScope::Universe
            || !status.contains(h.flags)
            || h.tos != 0
            || h.source_prefix_length != 0
        {
            return None;
        }
        let Key {
            prefix,
            len,
            table,
            metric,
        } = Key::read(msg)?;
        let (mut oif, mut kind, mut encap) = (None, None, None);
        let mut seen = 0_u8;
        for attr in &msg.attributes {
            // IPv6 dumps add preference and cache statistics. A gateway,
            // multipath, expiry or unknown option changes the row.
            let bit = match attr {
                Attr::Destination(_) => 1,
                Attr::Table(_) => 2,
                Attr::Priority(_) => 4,
                Attr::Preference(RoutePreference::Medium) if prefix.is_ipv6() => 8,
                Attr::CacheInfo(info)
                    if prefix.is_ipv6() && info.expires == 0 && info.error == 0 =>
                {
                    128
                }
                Attr::Oif(i) => {
                    oif = Some(*i);
                    16
                }
                Attr::EncapType(t) => {
                    kind = Some(*t);
                    32
                }
                Attr::Encap(v) => {
                    encap = Some(v.as_slice());
                    64
                }
                _ => return None,
            };
            if seen & bit != 0 {
                return None;
            }
            seen |= bit;
        }
        let ifindex = oif?;
        match (kind?, encap?) {
            (
                Kind::Seg6Local,
                [
                    Tunnel::Seg6Local(Local::Action(action)),
                    Tunnel::Seg6Local(Local::VrfTable(vrf)),
                ],
            ) if table == MAIN && len == 128 => {
                let IpAddr::V6(sid) = prefix else { return None };
                let behavior = match action {
                    Action::EndDt4 => Behavior::Dt4,
                    Action::EndDt6 => Behavior::Dt6,
                    Action::EndDt46 => Behavior::Dt46,
                    _ => return None,
                };
                Some(Self::local(sid, behavior, *vrf, ifindex, metric))
            }
            (Kind::Seg6, [Tunnel::Seg6(Seg6::Seg6(srh))]) if srh.hmac.is_none() => {
                let [sid] = srh.segments.as_slice() else {
                    return None;
                };
                let mode = match srh.mode {
                    Seg6Mode::Encap => Mode::Encap,
                    RED => Mode::EncapRed,
                    _ => return None,
                };
                Some(Self::encap(prefix, len, table, *sid, mode, ifindex, metric))
            }
            _ => None,
        }
    }
}

// packet-route 0.34 decodes the mode, segments and HMAC, but drops the
// remaining SRH fields. Check them before admitting an otherwise exact row.
fn candidate(msg: &RouteMessage, payload: &[u8]) -> Option<Route> {
    let route = Route::read(msg)?;
    if matches!(route, Route::Encap { .. }) {
        const RTA_ENCAP: u16 = 22;
        let mut attrs = NlasIterator::new(payload.get(msg.header.buffer_len()..)?);
        let encap = attrs.find_map(|attr| attr.ok().filter(|a| a.kind() == RTA_ENCAP))?;
        // One SEG6_IPTUNNEL_SRH NLA: header, mode, fixed SRH and one SID.
        // No extra TLVs, tag, flags or active segments before the final SID.
        let bytes = encap.value();
        if bytes.len() != 32 || bytes[8..16] != [0, 2, 4, 0, 0, 0, 0, 0] {
            return None;
        }
    }
    Some(route)
}

// Use a one-shot socket so the original SRH is available alongside the
// typed route. Cancellation or a truncated dump drops the whole exchange.
// A strict socket sets NETLINK_GET_STRICT_CHK so the kernel applies the
// table filter; userspace still checks the table on every row.
async fn scan_query(
    query: RouteMessage,
    strict_table: bool,
    deadline: Instant,
    mut visit: impl FnMut(&RouteMessage, &[u8]),
) -> Result<(), Error> {
    let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
    if strict_table {
        socket
            .socket_mut()
            .set_netlink_get_strict_chk(true)
            .map_err(|e| {
                Error::Unconfirmed(format!(
                    "SRv6 route dumps require strict kernel table filtering: {e}"
                ))
            })?;
    }
    socket.socket_mut().bind_auto()?;
    socket.socket_mut().connect(&SocketAddr::new(0, 0))?;
    let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(query));
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.sequence_number = 1;
    request.finalize();
    let mut bytes = vec![0; request.buffer_len()];
    request.serialize(&mut bytes);
    let exchange = async {
        socket.send(&bytes).await?;
        loop {
            let (datagram, sender) = socket.recv_from_full().await?;
            if sender.port_number() != 0 {
                continue;
            }
            let mut remaining = datagram.as_slice();
            while !remaining.is_empty() {
                let frame = NetlinkBuffer::new_checked(&remaining)
                    .map_err(|e| Error::Unconfirmed(e.to_string()))?;
                let response =
                    NetlinkMessage::parse(&frame).map_err(|e| Error::Unconfirmed(e.to_string()))?;
                if response.header.sequence_number != 1 {
                    return Err(Error::Unconfirmed("unexpected SRv6 dump sequence".into()));
                }
                if let Some(result) = dump_terminal(&response, "SRv6 routes") {
                    return result.map_err(|e| Error::Unconfirmed(e.to_string()));
                }
                if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(msg)) =
                    response.payload
                {
                    visit(&msg, frame.payload());
                }
                remaining = remaining
                    .get((frame.length() as usize).next_multiple_of(4)..)
                    .ok_or_else(|| Error::Unconfirmed("truncated SRv6 route dump".into()))?;
            }
        }
    };
    tokio::time::timeout_at(deadline, exchange)
        .await
        .map_err(|_| Error::Unconfirmed("SRv6 route dump timed out".into()))?
}

async fn scan(
    family: AddressFamily,
    deadline: Instant,
    visit: impl FnMut(&RouteMessage, &[u8]),
) -> Result<(), Error> {
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    scan_query(query, false, deadline, visit).await
}

fn table_query(family: AddressFamily, table: u32) -> RouteMessage {
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    query.attributes.push(Attr::Table(table));
    query
}

async fn dump_table(
    request: &mut FdbRequest,
    family: AddressFamily,
    table: u32,
    label: &str,
    deadline: Instant,
    mut visit: impl FnMut(&RouteMessage),
) -> Result<(), Error> {
    let query = table_query(family, table);
    let mut seen = false;
    request
        .dump(
            label,
            RouteNetlinkMessage::GetRoute(query).into(),
            |row| matches!(row, RouteNetlinkMessage::NewRoute(_)),
            deadline,
            &mut seen,
            |row, _| {
                if let RouteNetlinkMessage::NewRoute(msg) = row {
                    visit(msg);
                }
            },
        )
        .await
}

#[derive(Default)]
struct LocalProbe {
    rows: u32,
    matches: bool,
    dead: bool,
}

impl LocalProbe {
    fn observe(&mut self, wanted: &Route, sid: Ipv6Addr, msg: &RouteMessage) {
        let same_sid = matches!(
            extract_prefix(msg),
            Some(EvpnIpPrefixValue::V6(prefix))
                if prefix.addr == sid && prefix.len == 128
        );
        if !same_sid || extract_table_id(msg) != MAIN {
            return;
        }
        self.rows = self.rows.saturating_add(1);
        let dead = msg
            .header
            .flags
            .intersects(RouteFlags::Dead | RouteFlags::Linkdown);
        if dead {
            self.dead = true;
            let mut plain = msg.clone();
            plain
                .header
                .flags
                .remove(RouteFlags::Dead | RouteFlags::Linkdown);
            if Route::read(&plain).is_some_and(|parsed| parsed == *wanted) {
                self.matches = true;
            }
        } else if Route::read(msg).is_some_and(|parsed| parsed == *wanted) {
            self.matches = true;
        }
    }
}

fn v6_prefix_contains(prefix: Ipv6Addr, len: u8, addr: Ipv6Addr) -> bool {
    let len = len.min(128);
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    (u128::from(prefix) & mask) == (u128::from(addr) & mask)
}

// A route in the local table wins the lookup before the main table unless it
// throws the lookup on to the next table. Dead, source- or TOS-specific and
// non-IPv6 rows do not shadow the SID.
fn local_table_shadow(msg: &RouteMessage, sid: Ipv6Addr) -> bool {
    if msg.header.address_family != AddressFamily::Inet6
        || extract_table_id(msg) != LOCAL_TABLE
        || msg.header.tos != 0
        || msg.header.source_prefix_length != 0
        || matches!(msg.header.kind, RouteType::Throw | RouteType::Unspec)
        || msg
            .header
            .flags
            .intersects(RouteFlags::Dead | RouteFlags::Cloned)
    {
        return false;
    }
    let Some(EvpnIpPrefixValue::V6(prefix)) = extract_prefix(msg) else {
        return false;
    };
    v6_prefix_contains(prefix.addr, prefix.len, sid)
}

#[derive(Default)]
struct DeviceProbe {
    observations: IpVrfObservations,
    device: Option<AdminLinkState>,
    underlay: Option<AdminLinkState>,
    vrfs: HashMap<u32, u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EncapProof {
    Absent,
    Other,
    Exact,
    Ambiguous,
}

enum EncapEntry {
    Other,
    Exact(Route),
    Ambiguous,
}

/// Strict table snapshot of encap rows. Every raw row at a key counts,
/// including foreign protocol, other type, and non-encap rows. Each key is
/// proven absent, proven to hold one other row, proven to hold exactly the
/// expected owned row, or ambiguous.
#[derive(Default)]
pub struct EncapSnapshot {
    table: u32,
    entries: HashMap<Key, EncapEntry>,
}

impl EncapSnapshot {
    /// Whether the snapshot has an ambiguous key at `metric`. Ambiguity at
    /// another metric, such as an unrelated multipath route, is ignored.
    #[must_use]
    pub fn has_ambiguity(&self, metric: u32) -> bool {
        self.entries
            .iter()
            .any(|(key, entry)| key.metric == metric && matches!(entry, EncapEntry::Ambiguous))
    }

    /// Whether `route` is the unique raw row at its key. An ambiguous key is
    /// an error, not a mismatch. A route in another table and a key never
    /// returned by the dump are absent.
    ///
    /// # Errors
    /// The key has more than one raw row in its table.
    pub fn matches(&self, route: &Route) -> Result<bool, Error> {
        match self.proof(route) {
            EncapProof::Exact => Ok(true),
            EncapProof::Absent | EncapProof::Other => Ok(false),
            EncapProof::Ambiguous => Err(Error::Other(format!(
                "SRv6 encap key is ambiguous in table {}: {route:?}",
                self.table
            ))),
        }
    }

    fn proof(&self, route: &Route) -> EncapProof {
        if route.key().table != self.table {
            return EncapProof::Absent;
        }
        match self.entries.get(&route.key()) {
            None => EncapProof::Absent,
            Some(EncapEntry::Exact(expected)) if *expected == *route => EncapProof::Exact,
            Some(EncapEntry::Other | EncapEntry::Exact(_)) => EncapProof::Other,
            Some(EncapEntry::Ambiguous) => EncapProof::Ambiguous,
        }
    }

    /// Unique owned encap rows, with no ordering contract.
    pub fn rows(&self) -> impl Iterator<Item = Route> + '_ {
        self.entries.values().filter_map(|entry| match entry {
            EncapEntry::Exact(route) => Some(*route),
            EncapEntry::Other | EncapEntry::Ambiguous => None,
        })
    }
}

/// Selects exact encap rows from one table dump. A key with more than one
/// raw row (including foreign protocols and non-encap rows) is ambiguous and
/// omitted from the unique rows.
#[derive(Default)]
struct EncapDump {
    counts: HashMap<Key, u32>,
    rows: Vec<(Key, Route)>,
}

impl EncapDump {
    fn observe(&mut self, table: u32, msg: &RouteMessage, payload: &[u8]) {
        if extract_table_id(msg) != table {
            return;
        }
        let Some(key) = Key::read(msg) else {
            return;
        };
        *self.counts.entry(key.clone()).or_insert(0) += 1;
        if let Some(route @ Route::Encap { .. }) = candidate(msg, payload)
            && route.key() == key
        {
            self.rows.push((key, route));
        }
    }

    fn finish(self, table: u32) -> EncapSnapshot {
        let EncapDump { counts, rows } = self;
        let mut entries = HashMap::new();
        for (key, count) in &counts {
            let entry = if *count > 1 {
                EncapEntry::Ambiguous
            } else {
                EncapEntry::Other
            };
            entries.insert(key.clone(), entry);
        }
        for (key, route) in rows {
            if counts.get(&key) == Some(&1) {
                entries.insert(key, EncapEntry::Exact(route));
            }
        }
        EncapSnapshot { table, entries }
    }
}

struct RawLookup {
    socket: TokioSocket,
}

struct RawRow {
    table: u32,
    route: Option<Route>,
}

impl RawLookup {
    fn connect() -> Result<Self, Error> {
        let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
        socket.socket_mut().bind_auto()?;
        socket.socket_mut().connect(&SocketAddr::new(0, 0))?;
        Ok(Self { socket })
    }

    async fn lookup(
        &mut self,
        query: RouteMessage,
        deadline: Instant,
    ) -> Result<Option<RawRow>, Error> {
        let mut request = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(query));
        request.header.flags = NLM_F_REQUEST;
        request.header.sequence_number = 1;
        request.finalize();
        let mut bytes = vec![0; request.buffer_len()];
        request.serialize(&mut bytes);
        let exchange = async {
            self.socket.send(&bytes).await?;
            loop {
                let (datagram, sender) = self.socket.recv_from_full().await?;
                if sender.port_number() != 0 {
                    continue;
                }
                let mut remaining = datagram.as_slice();
                while !remaining.is_empty() {
                    let frame = NetlinkBuffer::new_checked(&remaining)
                        .map_err(|e| Error::Unconfirmed(e.to_string()))?;
                    let response = NetlinkMessage::parse(&frame)
                        .map_err(|e| Error::Unconfirmed(e.to_string()))?;
                    if response.header.sequence_number != 1 {
                        return Err(Error::Unconfirmed(
                            "unexpected SRv6 route lookup sequence".into(),
                        ));
                    }
                    match response.payload {
                        NetlinkPayload::Error(error) => {
                            return match error.code {
                                None => Err(Error::Other(
                                    "kernel SRv6 lookup acknowledged without a row".into(),
                                )),
                                Some(code) if code.get() == -libc::ENETUNREACH => Ok(None),
                                Some(code) => {
                                    let errno = code.get().saturating_neg();
                                    if matches!(errno, libc::EPERM | libc::EACCES) {
                                        Err(Error::PermissionDenied(format!(
                                            "SRv6 route lookup: errno {errno}"
                                        )))
                                    } else {
                                        Err(Error::Io(std::io::Error::from_raw_os_error(errno)))
                                    }
                                }
                            };
                        }
                        NetlinkPayload::Done(_) => {
                            return Err(Error::Other(
                                "kernel SRv6 lookup ended without a row or an error".into(),
                            ));
                        }
                        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(msg)) => {
                            let table = extract_table_id(&msg);
                            let route = candidate(&msg, frame.payload());
                            return Ok(Some(RawRow { table, route }));
                        }
                        NetlinkPayload::Overrun(_) => {
                            return Err(Error::Unconfirmed("SRv6 route lookup overran".into()));
                        }
                        _ => {}
                    }
                    remaining = remaining
                        .get((frame.length() as usize).next_multiple_of(4)..)
                        .ok_or_else(|| Error::Unconfirmed("truncated SRv6 route lookup".into()))?;
                }
            }
        };
        tokio::time::timeout_at(deadline, exchange)
            .await
            .map_err(|_| Error::Unconfirmed("SRv6 route lookup timed out".into()))?
    }
}

fn encap_lookup_query(route: &Route, vrf_ifindex: u32) -> Result<RouteMessage, Error> {
    let Route::Encap { prefix, .. } = *route else {
        return Err(Error::InvalidArgument(
            "SRv6 encap lookup requires an encap route".into(),
        ));
    };
    let (family, host_len) = match prefix {
        IpAddr::V4(_) => (AddressFamily::Inet, 32),
        IpAddr::V6(_) => (AddressFamily::Inet6, 128),
    };
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    query.header.destination_prefix_length = host_len;
    query.header.flags = RouteFlags::FibMatch;
    if family == AddressFamily::Inet {
        query.header.flags |= RouteFlags::LookupTable;
    }
    query.attributes.push(Attr::Destination(prefix.into()));
    query.attributes.push(Attr::Oif(vrf_ifindex));
    Ok(query)
}

fn classify_exact_encap(route: &Route, row: Option<RawRow>) -> EncapState {
    match row {
        Some(row) if row.table == route.vrf_table() && row.route == Some(*route) => {
            EncapState::Exact
        }
        _ => EncapState::Shadowed,
    }
}

fn reachable_route(msg: &RouteMessage) -> bool {
    let h = &msg.header;
    if h.address_family != AddressFamily::Inet6
        || h.destination_prefix_length == 0
        || h.destination_prefix_length > 128
        || h.source_prefix_length != 0
        || h.tos != 0
        || h.kind != RouteType::Unicast
        || h.flags.intersects(RouteFlags::Dead | RouteFlags::Linkdown)
        || extract_table_id(msg) != MAIN
    {
        return false;
    }
    matches!(
        extract_prefix(msg),
        Some(EvpnIpPrefixValue::V6(prefix)) if prefix.len == h.destination_prefix_length
    )
}

/// Every address of an IPv6 prefix.
#[must_use]
pub fn v6_range(prefix: Ipv6Addr, len: u8) -> RangeInclusive<Ipv6Addr> {
    let host = u128::MAX.checked_shr(len.into()).unwrap_or(0);
    let first = prefix.to_bits() & !host;
    Ipv6Addr::from_bits(first)..=Ipv6Addr::from_bits(first | host)
}

/// The route Linux uses for a SID after encapsulation in a VRF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidPath {
    /// A unicast, nondefault route in the main table.
    Underlay,
    /// The main table has no such route, or a rule sends the SID to another
    /// table.
    Missing,
    /// The main table has one, but a route in the VRF table or a rule wins.
    Vrf,
}

// The part of `range` outside `hole`.
fn without(
    range: &RangeInclusive<Ipv6Addr>,
    hole: &RangeInclusive<Ipv6Addr>,
) -> Vec<RangeInclusive<Ipv6Addr>> {
    let (first, last) = (range.start().to_bits(), range.end().to_bits());
    let (from, to) = (hole.start().to_bits(), hole.end().to_bits());
    if to < first || last < from {
        return vec![range.clone()];
    }
    let below = (first < from).then(|| *range.start()..=Ipv6Addr::from_bits(from - 1));
    let above = (to < last).then(|| Ipv6Addr::from_bits(to + 1)..=*range.end());
    below.into_iter().chain(above).collect()
}

#[derive(PartialEq, Eq)]
enum RuleEffect {
    /// Looks in the main table.
    Main,
    /// Ends the lookup with an error.
    End,
    /// Looks in another table, which can be that of a VRF, or jumps.
    Other,
}

struct UnderlayRule {
    source: RangeInclusive<Ipv6Addr>,
    sids: RangeInclusive<Ipv6Addr>,
    device: Option<String>,
    effect: RuleEffect,
}

/// The IPv6 rules that Linux applies before it looks at a VRF table.
pub struct UnderlayRules(Vec<UnderlayRule>);

impl UnderlayRules {
    // The kernel lists rules in the order in which it applies them.
    fn read(rows: &[RuleMessage]) -> Self {
        Self(
            rows.iter()
                .take_while(|row| !row.attributes.contains(&RuleAttribute::L3MDev(true)))
                .filter_map(UnderlayRule::read)
                .collect(),
        )
    }

    /// The SIDs that packets from `source` in the VRF `device` never look up
    /// in the VRF table: one rule uses the main table for them, and a later
    /// one ends the lookup if the main table has no route. No rule before
    /// that end may send them to another table.
    #[must_use]
    pub fn sids(&self, source: Ipv6Addr, device: &str) -> Vec<RangeInclusive<Ipv6Addr>> {
        let rules: Vec<_> = self
            .0
            .iter()
            .filter(|rule| {
                rule.source.contains(&source)
                    && rule.device.as_deref().is_none_or(|name| name == device)
            })
            .collect();
        rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.effect == RuleEffect::Main)
            .filter_map(|(index, rule)| {
                let end = rules[index..].iter().position(|end| {
                    end.effect == RuleEffect::End
                        && end.sids.contains(rule.sids.start())
                        && end.sids.contains(rule.sids.end())
                })?;
                let others = rules[..index + end]
                    .iter()
                    .filter(|other| other.effect == RuleEffect::Other);
                Some(others.fold(vec![rule.sids.clone()], |kept, other| {
                    kept.iter()
                        .flat_map(|range| without(range, &other.sids))
                        .collect()
                }))
            })
            .flatten()
            .collect()
    }
}

impl UnderlayRule {
    // Any selector that is not understood here may exclude a packet, so it
    // disqualifies the rules that help. One that can lead to another table
    // counts in any case.
    fn read(row: &RuleMessage) -> Option<Self> {
        let h = &row.header;
        let inverted = h.flags.contains(RuleFlags::Invert);
        let mut plain = h.tos == 0 && !inverted;
        let mut table = u32::from(h.table);
        let mut rule = Self {
            source: v6_range(Ipv6Addr::UNSPECIFIED, h.src_len),
            sids: v6_range(Ipv6Addr::UNSPECIFIED, h.dst_len),
            device: None,
            effect: match h.action {
                RuleAction::ToTable => RuleEffect::Main,
                RuleAction::Goto => RuleEffect::Other,
                RuleAction::Blackhole | RuleAction::Unreachable | RuleAction::Prohibit => {
                    RuleEffect::End
                }
                _ => return None,
            },
        };
        for attr in &row.attributes {
            match attr {
                RuleAttribute::Source(IpAddr::V6(addr)) => rule.source = v6_range(*addr, h.src_len),
                RuleAttribute::Destination(IpAddr::V6(addr)) => {
                    rule.sids = v6_range(*addr, h.dst_len);
                }
                RuleAttribute::Iifname(name) => rule.device = Some(name.clone()),
                RuleAttribute::Table(id) => table = *id,
                RuleAttribute::Priority(_)
                | RuleAttribute::Protocol(_)
                | RuleAttribute::SuppressPrefixLen(u32::MAX) => (),
                _ => plain = false,
            }
        }
        if rule.effect == RuleEffect::Main && table != MAIN {
            if table == LOCAL_TABLE {
                return None;
            }
            rule.effect = RuleEffect::Other;
        }
        if inverted {
            let any = v6_range(Ipv6Addr::UNSPECIFIED, 0);
            (rule.source, rule.sids, rule.device) = (any.clone(), any, None);
        }
        (plain || rule.effect == RuleEffect::Other).then_some(rule)
    }
}

const NLMSG_ERROR_TYPE: u16 = 2;
const NLMSG_DONE_TYPE: u16 = 3;
const GENL_ID_CTRL: u16 = 16;
const GENL_CTRL_VERSION: u8 = 1;
const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const SEG6_GENL_VERSION: u8 = 1;
const SEG6_CMD_GET_TUNSRC: u8 = 4;
const SEG6_ATTR_DST: u16 = 1;

struct NlFrame<'a> {
    kind: u16,
    seq: u32,
    payload: &'a [u8],
}

fn nl_frames(datagram: &[u8]) -> Result<Vec<NlFrame<'_>>, Error> {
    let mut frames = Vec::new();
    let mut remaining = datagram;
    while !remaining.is_empty() {
        if remaining.len() < 16 {
            return Err(Error::Unconfirmed(
                "truncated SRv6 generic netlink reply".into(),
            ));
        }
        let len = u32::from_ne_bytes(remaining[0..4].try_into().expect("length")) as usize;
        if len < 16 || len > remaining.len() {
            return Err(Error::Unconfirmed(
                "invalid SRv6 generic netlink reply length".into(),
            ));
        }
        let kind = u16::from_ne_bytes(remaining[4..6].try_into().expect("type"));
        let seq = u32::from_ne_bytes(remaining[8..12].try_into().expect("sequence"));
        frames.push(NlFrame {
            kind,
            seq,
            payload: &remaining[16..len],
        });
        let step = len.next_multiple_of(4);
        if step >= remaining.len() {
            break;
        }
        remaining = &remaining[step..];
    }
    Ok(frames)
}

fn nla_attr(attrs: &[u8], wanted: u16) -> Option<&[u8]> {
    let mut remaining = attrs;
    while remaining.len() >= 4 {
        let len = u16::from_ne_bytes(remaining[0..2].try_into().ok()?) as usize;
        if len < 4 || len > remaining.len() {
            return None;
        }
        let kind = u16::from_ne_bytes(remaining[2..4].try_into().ok()?);
        if kind & 0x3fff == wanted {
            return Some(&remaining[4..len]);
        }
        let step = len.next_multiple_of(4);
        if step > remaining.len() {
            return None;
        }
        remaining = &remaining[step..];
    }
    None
}

fn push_nla(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = 4 + value.len();
    out.extend_from_slice(
        &u16::try_from(len)
            .expect("fixed SEG6 family name fits")
            .to_ne_bytes(),
    );
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    for _ in len..len.next_multiple_of(4) {
        out.push(0);
    }
}

fn genl_message(kind: u16, seq: u32, cmd: u8, version: u8, attrs: &[u8]) -> Vec<u8> {
    let len = 16 + 4 + attrs.len();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(
        &u32::try_from(len)
            .expect("fixed SEG6 query fits")
            .to_ne_bytes(),
    );
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.push(cmd);
    out.push(version);
    out.extend_from_slice(&0u16.to_ne_bytes());
    out.extend_from_slice(attrs);
    out
}

fn generic_error(frame: &NlFrame<'_>, label: &str) -> Error {
    let Some(raw) = frame.payload.get(0..4) else {
        return Error::Unconfirmed(format!("{label}: truncated netlink error"));
    };
    let code = i32::from_ne_bytes(raw.try_into().expect("error code"));
    if code == 0 {
        return Error::Other(format!("{label}: acknowledged without a reply"));
    }
    let errno = -code;
    match errno {
        libc::EPERM | libc::EACCES => Error::PermissionDenied(format!("{label}: errno {errno}")),
        libc::ENOENT => Error::KernelTooOld {
            feature: "SEG6 generic netlink tunsrc".into(),
        },
        _ => Error::Io(std::io::Error::from_raw_os_error(errno)),
    }
}

fn parse_family_id_frame(frame: &NlFrame<'_>) -> Result<u16, Error> {
    if frame.kind == NLMSG_ERROR_TYPE {
        return Err(generic_error(frame, "SEG6 family lookup"));
    }
    if frame.kind == NLMSG_DONE_TYPE || frame.payload.len() < 4 {
        return Err(Error::Unconfirmed(
            "SEG6 family lookup reply is malformed".into(),
        ));
    }
    if !matches!(frame.payload[0], CTRL_CMD_NEWFAMILY | CTRL_CMD_GETFAMILY) {
        return Err(Error::Unconfirmed(
            "unexpected generic netlink family reply".into(),
        ));
    }
    let raw =
        nla_attr(&frame.payload[4..], CTRL_ATTR_FAMILY_ID).ok_or_else(|| Error::KernelTooOld {
            feature: "SEG6 generic netlink family".into(),
        })?;
    let raw: [u8; 2] = raw
        .try_into()
        .map_err(|_| Error::Unconfirmed("malformed SEG6 generic netlink family id".into()))?;
    Ok(u16::from_ne_bytes(raw))
}

fn parse_tunsrc_frame(frame: &NlFrame<'_>) -> Result<Ipv6Addr, Error> {
    if frame.kind == NLMSG_ERROR_TYPE {
        return Err(generic_error(frame, "SEG6 tunsrc lookup"));
    }
    if frame.kind == NLMSG_DONE_TYPE || frame.payload.len() < 4 {
        return Err(Error::Unconfirmed(
            "SEG6 tunsrc lookup reply is malformed".into(),
        ));
    }
    if frame.payload[0] != SEG6_CMD_GET_TUNSRC {
        return Err(Error::Unconfirmed(
            "unexpected SEG6 generic netlink reply".into(),
        ));
    }
    let raw = nla_attr(&frame.payload[4..], SEG6_ATTR_DST)
        .ok_or_else(|| Error::Unconfirmed("SEG6 tunsrc reply has no address".into()))?;
    let octets: [u8; 16] = raw.try_into().map_err(|_| {
        Error::Unconfirmed("SEG6 tunsrc reply has an invalid address length".into())
    })?;
    Ok(Ipv6Addr::from(octets))
}

async fn read_tunsrc(deadline: Instant) -> Result<Ipv6Addr, Error> {
    let mut socket = TokioSocket::new(NETLINK_GENERIC)?;
    socket.socket_mut().bind_auto()?;
    socket.socket_mut().connect(&SocketAddr::new(0, 0))?;
    let exchange = async {
        let mut attrs = Vec::new();
        push_nla(&mut attrs, CTRL_ATTR_FAMILY_NAME, b"SEG6\0");
        let request = genl_message(
            GENL_ID_CTRL,
            1,
            CTRL_CMD_GETFAMILY,
            GENL_CTRL_VERSION,
            &attrs,
        );
        socket.send(&request).await?;
        let family = loop {
            let (datagram, sender) = socket.recv_from_full().await?;
            if sender.port_number() != 0 {
                continue;
            }
            let frames = nl_frames(&datagram)?;
            if let Some(frame) = frames.into_iter().find(|frame| frame.seq == 1) {
                break parse_family_id_frame(&frame)?;
            }
        };
        let request = genl_message(family, 2, SEG6_CMD_GET_TUNSRC, SEG6_GENL_VERSION, &[]);
        socket.send(&request).await?;
        loop {
            let (datagram, sender) = socket.recv_from_full().await?;
            if sender.port_number() != 0 {
                continue;
            }
            let frames = nl_frames(&datagram)?;
            if let Some(frame) = frames.into_iter().find(|frame| frame.seq == 2) {
                return parse_tunsrc_frame(&frame);
            }
        }
    };
    tokio::time::timeout_at(deadline, exchange)
        .await
        .map_err(|_| Error::Unconfirmed("SEG6 tunsrc lookup timed out".into()))?
}

fn source_candidate(addr: Ipv6Addr) -> bool {
    !addr.is_unspecified()
        && !addr.is_loopback()
        && !addr.is_multicast()
        && !addr.is_unicast_link_local()
        && addr.to_ipv4_mapped().is_none()
}

fn source_address_role(
    msg: &AddressMessage,
    ifindex: u32,
    source: Ipv6Addr,
) -> Option<(bool, bool)> {
    if msg.header.family != AddressFamily::Inet6 || msg.header.index != ifindex {
        return None;
    }
    let mut local = None;
    let mut address = None;
    let mut flags = AddressFlags::from_bits_retain(u32::from(msg.header.flags.bits()));
    for attr in &msg.attributes {
        match attr {
            AddressAttribute::Local(IpAddr::V6(addr)) => local = Some(*addr),
            AddressAttribute::Address(IpAddr::V6(addr)) => address = Some(*addr),
            AddressAttribute::Flags(value) => flags |= *value,
            _ => {}
        }
    }
    let addr = local.or(address)?;
    if !source_candidate(addr) {
        return None;
    }
    let unusable = AddressFlags::Tentative
        | AddressFlags::Dadfailed
        | AddressFlags::Optimistic
        | AddressFlags::Deprecated;
    if addr == source {
        return Some((!flags.intersects(unusable | AddressFlags::Secondary), false));
    }
    // IPv6 Secondary marks a temporary address. Linux may prefer it with
    // use_tempaddr=2, so it competes with the configured source.
    Some((false, !flags.intersects(unusable)))
}

/// Dedicated, bounded `NETLINK_ROUTE` requests in the current namespace.
pub struct Routes {
    request: FdbRequest,
    strict: Option<FdbRequest>,
    // Cached VRF ifindex by table. None records a missing device so a page
    // does not dump links for every key while the VRF is gone.
    vrf_devices: HashMap<u32, Option<u32>>,
    raw: Option<RawLookup>,
}

impl Routes {
    /// Open and use inside the same network namespace and a Tokio runtime.
    /// # Errors
    /// Returns socket setup failures.
    pub fn connect() -> Result<Self, Error> {
        Ok(Self {
            request: FdbRequest::connect()?,
            strict: None,
            vrf_devices: HashMap::new(),
            raw: None,
        })
    }

    /// Return supported `SRv6` rows only, not proof of ownership. A caller must
    /// match a desired or previously installed row before adopting it.
    /// # Errors
    /// Neither family is returned if either dump is incomplete.
    pub async fn dump(&mut self) -> Result<Vec<Route>, Error> {
        let mut rows = Vec::new();
        let deadline = Instant::now() + DUMP_TIMEOUT;
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            scan(family, deadline, |msg, payload| {
                if let Some(route) = candidate(msg, payload) {
                    rows.push(route);
                }
            })
            .await?;
        }
        Ok(rows)
    }

    fn check_strict_mode() -> Result<(), Error> {
        let strict = std::fs::read_to_string("/proc/sys/net/vrf/strict_mode").map_err(|e| {
            Error::Other(format!(
                "cannot verify kernel VRF support (net.vrf.strict_mode): {e}"
            ))
        })?;
        if strict.trim() != "1" {
            return Err(Error::InvalidArgument(
                "SRv6 VPN requires net.vrf.strict_mode=1".into(),
            ));
        }
        Ok(())
    }

    fn strict_request(&mut self) -> Result<&mut FdbRequest, Error> {
        match &mut self.strict {
            Some(request) => Ok(request),
            slot @ None => Ok(slot.insert(FdbRequest::for_strict()?)),
        }
    }

    async fn check_vrf(&mut self, table: u32) -> Result<(), Error> {
        let links =
            dump_ip_vrf_observations(&mut self.request, Instant::now() + DUMP_TIMEOUT).await?;
        if !links.binds_table(table) {
            return Err(Error::InvalidArgument(format!(
                "no VRF device for table {table}"
            )));
        }
        Self::check_strict_mode()
    }

    async fn links(
        &mut self,
        device: Option<&str>,
        underlay: Option<&str>,
    ) -> Result<DeviceProbe, Error> {
        let device = device.map(str::to_owned);
        let underlay = underlay.map(str::to_owned);
        let mut probe = DeviceProbe::default();
        self.request
            .dump(
                "SRv6 links",
                RouteNetlinkMessage::GetLink(LinkMessage::default()).into(),
                |row| matches!(row, RouteNetlinkMessage::NewLink(_)),
                Instant::now() + DUMP_TIMEOUT,
                &mut probe,
                |row, probe| {
                    if let RouteNetlinkMessage::NewLink(link) = row {
                        ingest_link_message(link, &mut probe.observations);
                        if let Some(state) = parse_link(link) {
                            if let Some(vrf) = probe.observations.snapshot_for(&state.name, "").vrf
                            {
                                probe.vrfs.insert(vrf.table_id, vrf.ifindex);
                            }
                            if device.as_deref() == Some(state.name.as_str()) {
                                probe.device = Some(state.clone());
                            }
                            if underlay.as_deref() == Some(state.name.as_str()) {
                                probe.underlay = Some(state);
                            }
                        }
                    }
                },
            )
            .await?;
        Ok(probe)
    }

    async fn refresh_vrf_devices(&mut self, table: u32) -> Result<(), Error> {
        let probe = self.links(None, None).await?;
        self.vrf_devices.clear();
        for (table, ifindex) in probe.vrfs {
            self.vrf_devices.insert(table, Some(ifindex));
        }

        self.vrf_devices.entry(table).or_insert(None);
        Ok(())
    }

    async fn vrf_ifindex(&mut self, table: u32) -> Result<Option<u32>, Error> {
        if let Some(ifindex) = self.vrf_devices.get(&table) {
            return Ok(*ifindex);
        }
        self.refresh_vrf_devices(table).await?;
        Ok(self.vrf_devices.get(&table).copied().flatten())
    }

    /// Return a strict table-filtered encap snapshot for `table`. Keys with a
    /// second raw row at the same key (foreign protocol, other type, or a
    /// duplicate encap row) are ambiguous and excluded from
    /// [`EncapSnapshot::rows`]. Other tables are never returned.
    ///
    /// # Errors
    /// Nonzero table required, strict kernel table filtering unavailable,
    /// incomplete dump or netlink failure.
    pub async fn encap_snapshot(&mut self, table: u32) -> Result<EncapSnapshot, Error> {
        if table == 0 {
            return Err(Error::InvalidArgument(
                "SRv6 snapshot requires a nonzero table".into(),
            ));
        }
        let deadline = Instant::now() + DUMP_TIMEOUT;
        let mut dump = EncapDump::default();
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            scan_query(
                table_query(family, table),
                true,
                deadline,
                |msg, payload| {
                    dump.observe(table, msg, payload);
                },
            )
            .await?;
        }
        Ok(dump.finish(table))
    }

    /// Create one encap route exclusively, without a preflight dump.
    ///
    /// # Errors
    /// Not an encap route, invalid route, kernel rejection (including an
    /// existing row) or unknown ACK.
    pub async fn encap_add(&mut self, route: &Route) -> Result<(), Error> {
        if !matches!(route, Route::Encap { .. }) {
            return Err(Error::InvalidArgument(
                "encap_add requires an encap route".into(),
            ));
        }
        let msg = route.message()?;
        self.write(
            RouteNetlinkMessage::NewRoute(msg),
            NLM_F_CREATE | NLM_F_EXCL,
        )
        .await
    }

    /// Replace one exact encap route after an exact single-prefix lookup.
    /// A shadowed lookup is confirmed by one strict table read. Does not
    /// create or delete a row, and takes the lookup fast path when it proves
    /// the exact row.
    ///
    /// # Errors
    /// Changed key, not encap routes, invalid route, absent, other or
    /// ambiguous row, kernel rejection or unknown ACK.
    pub async fn encap_replace(&mut self, old: &Route, new: &Route) -> Result<(), Error> {
        if !matches!(old, Route::Encap { .. }) || !matches!(new, Route::Encap { .. }) {
            return Err(Error::InvalidArgument(
                "encap_replace requires encap routes".into(),
            ));
        }
        if old.key() != new.key() {
            return Err(Error::InvalidArgument(
                "SRv6 replace requires the same table, prefix and metric".into(),
            ));
        }
        let msg = new.message()?;
        old.message()?;
        match self.encap_proof(old).await? {
            EncapProof::Exact => {
                self.write(RouteNetlinkMessage::NewRoute(msg), NLM_F_REPLACE)
                    .await
            }
            EncapProof::Absent | EncapProof::Other => Err(Error::Other(format!(
                "no exact SRv6 encap route matching {old:?}"
            ))),
            EncapProof::Ambiguous => Err(Error::Other(format!(
                "SRv6 encap key is ambiguous in its table: {old:?}"
            ))),
        }
    }

    async fn encap_probe(&mut self, route: &Route) -> Result<EncapState, Error> {
        let table = route.vrf_table();
        let Some(vrf_ifindex) = self.vrf_ifindex(table).await? else {
            return Ok(EncapState::Shadowed);
        };
        let query = encap_lookup_query(route, vrf_ifindex)?;
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        // A cancelled lookup must drop the socket: every request uses
        // sequence 1, so the drain must never consume a leftover reply.
        let mut raw = match self.raw.take() {
            Some(raw) => raw,
            None => RawLookup::connect()?,
        };
        let row = raw.lookup(query, deadline).await;
        if row.is_ok() {
            self.raw = Some(raw);
        }
        match row {
            Err(Error::Io(e)) if e.raw_os_error() == Some(libc::EHOSTUNREACH) => {
                Ok(EncapState::Shadowed)
            }
            Err(Error::Io(e)) if e.raw_os_error() == Some(libc::ENODEV) => {
                // The VRF device was deleted. Drop its cached ifindex; the
                // next lookup refreshes the mapping once per page instead of
                // failing every key with ENODEV.
                self.vrf_devices.remove(&table);
                Ok(EncapState::Shadowed)
            }
            result => Ok(classify_exact_encap(route, result?)),
        }
    }

    async fn encap_proof(&mut self, route: &Route) -> Result<EncapProof, Error> {
        match self.encap_probe(route).await? {
            EncapState::Exact => Ok(EncapProof::Exact),
            EncapState::Shadowed => {
                let Route::Encap { table, .. } = *route else {
                    return Ok(EncapProof::Other);
                };
                Ok(self.encap_snapshot(table).await?.proof(route))
            }
        }
    }

    /// Classify one installed encap route by a single `FIB_MATCH` lookup in its
    /// VRF table. `Shadowed` means the lookup cannot prove the exact row
    /// (another route covers the key, a more specific route hides it, or the
    /// VRF device is gone); use one [`Self::encap_snapshot`] per affected
    /// table, then [`Self::encap_delete_confirmed`] or
    /// [`Self::encap_replace_confirmed`] for a full-row match.
    ///
    /// # Errors
    /// Not an encap route, invalid route, lookup failure or netlink failure.
    pub async fn encap_state(&mut self, route: &Route) -> Result<EncapState, Error> {
        if !matches!(route, Route::Encap { .. }) {
            return Err(Error::InvalidArgument(
                "encap_state requires an encap route".into(),
            ));
        }
        route.message()?;
        self.encap_probe(route).await
    }

    /// Delete one exact encap route, treating a proven missing key as success.
    /// A shadowed lookup is confirmed by one strict table read. Another row or
    /// an ambiguous key is an error; call [`Self::encap_delete_confirmed`] only after a snapshot match.
    ///
    /// # Errors
    /// Not an encap route, invalid route, foreign or ambiguous row, lookup
    /// failure, kernel rejection or unknown ACK.
    pub async fn encap_delete(&mut self, route: &Route) -> Result<(), Error> {
        if !matches!(route, Route::Encap { .. }) {
            return Err(Error::InvalidArgument(
                "encap_delete requires an encap route".into(),
            ));
        }
        let msg = route.message()?;
        match self.encap_proof(route).await? {
            EncapProof::Absent => Ok(()),
            EncapProof::Exact => self.write_delete(msg).await,
            EncapProof::Other => Err(Error::Other(format!(
                "SRv6 encap key holds another route, not {route:?}"
            ))),
            EncapProof::Ambiguous => Err(Error::Other(format!(
                "SRv6 encap key is ambiguous in its table: {route:?}"
            ))),
        }
    }

    /// Delete one encap route already matched in a full strict table
    /// snapshot. No lookup is sent; a row that disappeared meanwhile is
    /// success. The delete message is scoped by table, prefix, metric,
    /// protocol and encap.
    ///
    /// # Errors
    /// Not an encap route, invalid route, kernel rejection or unknown ACK.
    pub async fn encap_delete_confirmed(&mut self, route: &Route) -> Result<(), Error> {
        if !matches!(route, Route::Encap { .. }) {
            return Err(Error::InvalidArgument(
                "encap_delete_confirmed requires an encap route".into(),
            ));
        }
        let msg = route.message()?;
        self.write_delete(msg).await
    }

    /// Replace one encap route already matched in a full strict table
    /// snapshot. No lookup is sent; a row that changed meanwhile is not
    /// re-read. The replace message is scoped by table, prefix, metric,
    /// protocol and encap.
    ///
    /// # Errors
    /// Changed key, not encap routes, invalid route, kernel rejection or
    /// unknown ACK.
    pub async fn encap_replace_confirmed(&mut self, old: &Route, new: &Route) -> Result<(), Error> {
        if !matches!(old, Route::Encap { .. }) || !matches!(new, Route::Encap { .. }) {
            return Err(Error::InvalidArgument(
                "encap_replace_confirmed requires encap routes".into(),
            ));
        }
        if old.key() != new.key() {
            return Err(Error::InvalidArgument(
                "SRv6 replace requires the same table, prefix and metric".into(),
            ));
        }
        let msg = new.message()?;
        old.message()?;
        self.write(RouteNetlinkMessage::NewRoute(msg), NLM_F_REPLACE)
            .await
    }

    /// Where Linux sends a packet for `sid` that it encapsulated with
    /// `source` in the VRF `vrf_ifindex`. Forwarded packets keep the VRF as
    /// their input device, so the VRF table answers before the main table.
    ///
    /// # Errors
    /// Kernel lookup or netlink failure (a missing route is `Missing`).
    pub async fn sid_path(
        &mut self,
        sid: Ipv6Addr,
        source: Ipv6Addr,
        vrf_ifindex: u32,
    ) -> Result<SidPath, Error> {
        if !source_candidate(sid) {
            return Ok(SidPath::Missing);
        }
        if self
            .in_main(sid, |query| {
                query.header.source_prefix_length = 128;
                query.attributes.extend([
                    Attr::Source(IpAddr::V6(source).into()),
                    Attr::Iif(vrf_ifindex),
                ]);
            })
            .await?
        {
            return Ok(SidPath::Underlay);
        }
        Ok(if self.in_main(sid, |_| ()).await? {
            SidPath::Vrf
        } else {
            SidPath::Missing
        })
    }

    // One FIB_MATCH lookup. A default or unreachable route does not count.
    async fn in_main(
        &mut self,
        sid: Ipv6Addr,
        scope: impl FnOnce(&mut RouteMessage),
    ) -> Result<bool, Error> {
        let mut query = RouteMessage::default();
        query.header.address_family = AddressFamily::Inet6;
        query.header.destination_prefix_length = 128;
        query.header.flags = RouteFlags::FibMatch;
        query
            .attributes
            .push(Attr::Destination(IpAddr::V6(sid).into()));
        scope(&mut query);
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        match self.request.lookup_route(query, deadline).await {
            Ok(Some(row)) => Ok(reachable_route(&row)),
            Ok(None) => Ok(false),
            Err(Error::Io(error))
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EACCES | libc::EINVAL)
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Read the IPv6 rules that apply before any VRF table.
    ///
    /// # Errors
    /// Incomplete dump or netlink failure.
    pub async fn underlay_rules(&mut self) -> Result<UnderlayRules, Error> {
        let mut query = RuleMessage::default();
        query.header.family = AddressFamily::Inet6;
        let mut rows = Vec::new();
        self.request
            .dump(
                "IPv6 rules",
                RouteNetlinkMessage::GetRule(query).into(),
                |row| matches!(row, RouteNetlinkMessage::NewRule(_)),
                Instant::now() + LOOKUP_TIMEOUT,
                &mut rows,
                |row, rows| {
                    if let RouteNetlinkMessage::NewRule(rule) = row {
                        rows.push(rule.clone());
                    }
                },
            )
            .await?;
        Ok(UnderlayRules::read(&rows))
    }

    /// Require `source` to be the effective Linux `SRv6` encap source on the
    /// underlay device. Linux selects a network-namespace global tunsrc when
    /// set, otherwise dynamic default IPv6 source selection on the egress
    /// device. This never changes tunsrc.
    ///
    /// # Errors
    /// Invalid source or ifindex, SEG6 generic netlink unavailable or
    /// denied, a different tunsrc, or no usable/unique default source
    /// address on `ifindex`.
    pub async fn check_source(&mut self, source: Ipv6Addr, ifindex: u32) -> Result<(), Error> {
        if !source_candidate(source) {
            return Err(Error::InvalidArgument(format!(
                "SRv6 source {source} must be a global or unique-local unicast IPv6 address"
            )));
        }
        if ifindex == 0 {
            return Err(Error::InvalidArgument(
                "SRv6 source check requires the underlay ifindex".into(),
            ));
        }
        let deadline = Instant::now() + LOOKUP_TIMEOUT;
        let tunsrc = read_tunsrc(deadline).await?;
        if !tunsrc.is_unspecified() {
            if tunsrc == source {
                return Ok(());
            }
            return Err(Error::InvalidArgument(format!(
                "SRv6 namespace tunsrc is {tunsrc}, not configured source {source}; \
                 run `ip sr tunsrc set {source}` or `ip sr tunsrc set ::` and assign {source} on the underlay"
            )));
        }
        let mut state = (false, false);
        self.request
            .dump(
                "SRv6 source addresses",
                RouteNetlinkMessage::GetAddress(AddressMessage::default()).into(),
                |row| matches!(row, RouteNetlinkMessage::NewAddress(_)),
                Instant::now() + DUMP_TIMEOUT,
                &mut state,
                |row, state| {
                    if let RouteNetlinkMessage::NewAddress(msg) = row
                        && let Some((found, competing)) = source_address_role(msg, ifindex, source)
                    {
                        state.0 |= found;
                        state.1 |= competing;
                    }
                },
            )
            .await?;
        if !state.0 {
            return Err(Error::InvalidArgument(format!(
                "configured SRv6 source {source} is not assigned to ifindex {ifindex}; \
                 assign it on the underlay or set `ip sr tunsrc set {source}`"
            )));
        }
        if state.1 {
            return Err(Error::InvalidArgument(format!(
                "configured SRv6 source {source} is not guaranteed by default IPv6 source selection \
                 on ifindex {ifindex}: another usable global/ULA address is present; \
                 set `ip sr tunsrc set {source}` or keep {source} as the only one"
            )));
        }
        Ok(())
    }

    /// Check the named VRF device and its table, without the underlay and
    /// strict mode that `SRv6` needs. Returns the device's index.
    ///
    /// # Errors
    /// Invalid arguments for a missing, mismatched or down device, an
    /// incomplete link dump or netlink failure.
    pub async fn check_vrf_device(&mut self, device: &str, table: u32) -> Result<u32, Error> {
        let probe = self.links(Some(device), None).await?;
        Self::usable_vrf(&probe, device, table)
    }

    /// The kernel table of the VRF device `device`, if there is such a device.
    ///
    /// # Errors
    /// An incomplete link dump or netlink failure.
    pub async fn vrf_device_table(&mut self, device: &str) -> Result<Option<u32>, Error> {
        let probe = self.links(Some(device), None).await?;
        let vrf = probe.observations.snapshot_for(device, "").vrf;
        Ok(vrf.map(|vrf| vrf.table_id))
    }

    fn usable_vrf(probe: &DeviceProbe, device: &str, table: u32) -> Result<u32, Error> {
        let Some(vrf) = probe.observations.snapshot_for(device, "").vrf else {
            return Err(Error::InvalidArgument(if probe.device.is_some() {
                format!("device {device} is not a VRF device")
            } else {
                format!("VRF device {device} not found")
            }));
        };
        if vrf.table_id != table {
            return Err(Error::InvalidArgument(format!(
                "VRF device {device} uses table {}, not {table}",
                vrf.table_id
            )));
        }
        if !vrf.up {
            return Err(Error::InvalidArgument(format!(
                "VRF device {device} is administratively down"
            )));
        }
        Ok(vrf.ifindex)
    }

    /// Check the named VRF device, table, kernel strict mode and underlay
    /// device. Returns `(underlay_ifindex, vrf_ifindex)`; the kernel pins the
    /// VRF ifindex into the SID when it creates the End.DT route.
    ///
    /// # Errors
    /// Invalid arguments for a missing, mismatched or down device, strict
    /// mode off, incomplete link dump or netlink failure.
    pub async fn check_device(
        &mut self,
        device: &str,
        table: u32,
        underlay: &str,
    ) -> Result<(u32, u32), Error> {
        if table == 0 {
            return Err(Error::InvalidArgument("VRF table must be nonzero".into()));
        }
        let mut probe = self.links(Some(device), Some(underlay)).await?;
        for (table, ifindex) in std::mem::take(&mut probe.vrfs) {
            self.vrf_devices.insert(table, Some(ifindex));
        }
        let vrf_ifindex = Self::usable_vrf(&probe, device, table)?;
        Self::check_strict_mode()?;
        let Some(link) = probe.underlay else {
            return Err(Error::InvalidArgument(format!(
                "underlay device {underlay} not found"
            )));
        };
        if !link.admin_up {
            return Err(Error::InvalidArgument(format!(
                "underlay device {underlay} is administratively down"
            )));
        }
        if !link.carrier {
            return Err(Error::InvalidArgument(format!(
                "underlay device {underlay} has no carrier"
            )));
        }
        Ok((link.ifindex, vrf_ifindex))
    }

    async fn local_address_taken(&mut self, sid: Ipv6Addr) -> Result<bool, Error> {
        let mut taken = false;
        self.request
            .dump(
                "SRv6 local addresses",
                RouteNetlinkMessage::GetAddress(AddressMessage::default()).into(),
                |row| matches!(row, RouteNetlinkMessage::NewAddress(_)),
                Instant::now() + DUMP_TIMEOUT,
                &mut taken,
                |row, taken| {
                    if let RouteNetlinkMessage::NewAddress(msg) = row {
                        for attr in &msg.attributes {
                            let is_local = matches!(
                                attr,
                                AddressAttribute::Address(IpAddr::V6(addr))
                                    | AddressAttribute::Local(IpAddr::V6(addr))
                                    if *addr == sid
                            ) || matches!(
                                attr,
                                AddressAttribute::Anycast(addr) if *addr == sid
                            );
                            if is_local {
                                *taken = true;
                            }
                        }
                    }
                },
            )
            .await?;
        Ok(taken)
    }

    async fn local_table_shadowed(
        &mut self,
        sid: Ipv6Addr,
        deadline: Instant,
    ) -> Result<bool, Error> {
        let mut shadowed = false;
        {
            let request = self.strict_request()?;
            dump_table(
                request,
                AddressFamily::Inet6,
                LOCAL_TABLE,
                "SRv6 local table",
                deadline,
                |msg| {
                    if local_table_shadow(msg, sid) {
                        shadowed = true;
                    }
                },
            )
            .await?;
        }
        Ok(shadowed)
    }

    async fn probe_local_rows(
        &mut self,
        route: &Route,
        sid: Ipv6Addr,
        deadline: Instant,
    ) -> Result<LocalProbe, Error> {
        let mut probe = LocalProbe::default();
        {
            let request = self.strict_request()?;
            dump_table(
                request,
                AddressFamily::Inet6,
                MAIN,
                "SRv6 local SID route",
                deadline,
                |msg| {
                    probe.observe(route, sid, msg);
                },
            )
            .await?;
        }
        Ok(probe)
    }

    /// Probe the main-table state of one local SID route. Rows in other
    /// tables, local addresses, covering effective local-table routes, dead
    /// or link-down rows, other metrics and foreign rows all prevent `Exact`.
    ///
    /// # Errors
    /// Invalid route (not a local SID), strict dump unavailable, or a failed
    /// kernel read.
    pub async fn local_state(&mut self, route: &Route) -> Result<LocalState, Error> {
        let Route::Local { sid, ifindex, .. } = *route else {
            return Err(Error::InvalidArgument(
                "local_state requires a local SID route".into(),
            ));
        };
        let deadline = Instant::now() + DUMP_TIMEOUT;
        let probe = self.probe_local_rows(route, sid, deadline).await?;
        if probe.rows == 0 {
            return Ok(
                if self.local_address_taken(sid).await?
                    || self.local_table_shadowed(sid, deadline).await?
                {
                    LocalState::Conflict
                } else {
                    LocalState::Missing
                },
            );
        }
        if probe.rows != 1 || !probe.matches {
            return Ok(LocalState::Conflict);
        }
        if self.local_address_taken(sid).await? || self.local_table_shadowed(sid, deadline).await? {
            return Ok(LocalState::Conflict);
        }
        if probe.dead {
            return Ok(LocalState::Offline);
        }
        let Some(link) = self
            .request
            .lookup_link(ifindex, Instant::now() + LOOKUP_TIMEOUT)
            .await?
        else {
            return Ok(LocalState::Offline);
        };
        let Some(state) = parse_link(&link) else {
            return Ok(LocalState::Offline);
        };
        if !state.admin_up || !state.carrier {
            return Ok(LocalState::Offline);
        }
        Ok(LocalState::Exact)
    }

    async fn require_exact(&mut self, old: &Route) -> Result<(), Error> {
        if let Route::Local { sid, .. } = *old {
            let deadline = Instant::now() + DUMP_TIMEOUT;
            let probe = self.probe_local_rows(old, sid, deadline).await?;
            if probe.rows != 1 || !probe.matches {
                return Err(Error::Other(format!(
                    "no unique exact SRv6 route matching {old:?}"
                )));
            }
            return Ok(());
        }
        old.message()?;
        match self.encap_proof(old).await? {
            EncapProof::Exact => Ok(()),
            EncapProof::Absent | EncapProof::Other => Err(Error::Other(format!(
                "no unique exact SRv6 route matching {old:?}"
            ))),
            EncapProof::Ambiguous => Err(Error::Other(format!(
                "ambiguous SRv6 route matching {old:?}"
            ))),
        }
    }

    async fn write_with(
        &mut self,
        msg: RouteNetlinkMessage,
        flags: u16,
        absent_is_success: bool,
    ) -> Result<(), Error> {
        self.request
            .send_write(
                msg,
                NLM_F_REQUEST | NLM_F_ACK | flags,
                "SRv6 route",
                absent_is_success,
            )
            .await?
            .map_err(|err| match netlink_errno(&err) {
                Some(libc::EOPNOTSUPP | libc::EPROTONOSUPPORT) => Error::KernelTooOld {
                    feature: "SRv6 seg6/seg6local encapsulation".into(),
                },
                Some(libc::EINVAL) => Error::InvalidArgument(format!(
                    "SRv6 route rejected; check kernel seg6/seg6local action and mode support: {err}"
                )),
                _ => classify_apply_error(&err),
            })
    }

    async fn write(&mut self, msg: RouteNetlinkMessage, flags: u16) -> Result<(), Error> {
        self.write_with(msg, flags, false).await
    }

    async fn write_delete(&mut self, msg: RouteMessage) -> Result<(), Error> {
        self.write_with(RouteNetlinkMessage::DelRoute(msg), 0, true)
            .await
    }

    /// Create exclusively; never upsert a prefix that may belong to another writer.
    /// # Errors
    /// Invalid route, missing VRF or strict mode, kernel rejection or unknown ACK.
    pub async fn add(&mut self, route: &Route) -> Result<(), Error> {
        let msg = route.message()?;
        self.check_vrf(route.vrf_table()).await?;
        self.write(
            RouteNetlinkMessage::NewRoute(msg),
            NLM_F_CREATE | NLM_F_EXCL,
        )
        .await
    }

    /// Replace in place without creating a route if the old row disappeared.
    /// # Errors
    /// As for [`Self::add`], plus changed key, absent, ambiguous or foreign row.
    pub async fn replace(&mut self, old: &Route, new: &Route) -> Result<(), Error> {
        if old.key() != new.key() {
            return Err(Error::InvalidArgument(
                "SRv6 replace requires the same table, prefix and metric".into(),
            ));
        }
        let msg = new.message()?;
        self.check_vrf(new.vrf_table()).await?;
        self.require_exact(old).await?;
        self.write(RouteNetlinkMessage::NewRoute(msg), NLM_F_REPLACE)
            .await
    }

    /// Withdraw only an exact row, even when the VRF has already gone away.
    /// # Errors
    /// Absent, ambiguous or foreign row, invalid request or netlink failure.
    pub async fn delete(&mut self, route: &Route) -> Result<(), Error> {
        let msg = route.message()?;
        self.require_exact(route).await?;
        self.write(RouteNetlinkMessage::DelRoute(msg), 0).await
    }
}

/// Invalidate the whole pass only on routes that could change a service
/// address. A full Internet feed in main must not drive periodic rescans.
pub(super) struct SidWatch {
    sids: std::collections::BTreeSet<Ipv6Addr>,
    wake: tokio::sync::watch::Sender<()>,
}

impl SidWatch {
    pub(super) fn invalidate(&self) {
        let _ = self.wake.send(());
    }
    pub(super) fn route(&self, row: &RouteMessage) {
        let table = extract_table_id(row);
        if !matches!(table, MAIN | LOCAL_TABLE) || row.header.address_family != AddressFamily::Inet6
        {
            return;
        }
        let Some(EvpnIpPrefixValue::V6(prefix)) = extract_prefix(row) else {
            return;
        };
        let relevant = if table == MAIN {
            prefix.len == 128 && self.sids.contains(&prefix.addr)
        } else {
            self.sids
                .range(prefix.addr..)
                .next()
                .is_some_and(|&sid| local_table_shadow(row, sid))
        };
        if relevant {
            self.invalidate();
        }
    }
}

impl super::LinuxDataplane {
    /// Replace the owner's SID filter before reading the new roster. A closed
    /// receiver means the multicast listener is unavailable: poll instead.
    pub fn local_sid_events(
        &self,
        sids: impl Iterator<Item = Ipv6Addr>,
    ) -> tokio::sync::watch::Receiver<()> {
        let (wake, rx) = tokio::sync::watch::channel(());
        if let Some(events) = self
            .route_events
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        {
            events.sid.replace(SidWatch {
                sids: sids.collect(),
                wake,
            });
        }
        rx
    }
}

struct CheckedSid {
    wanted: Route,
    probe: LocalProbe,
    shadow: bool,
}

impl Routes {
    /// Read all active service bindings in one pass. The caller checks the
    /// underlay and the VRF binding separately. Never use this snapshot as
    /// a write guard: delete/replace recheck the exact old route themselves.
    ///
    /// # Errors
    /// A failed or incomplete read invalidates the entire pass.
    pub async fn check_local_sids(
        &mut self,
        routes: impl Iterator<Item = Route>,
    ) -> Result<std::collections::BTreeMap<Ipv6Addr, LocalState>, Error> {
        let mut checks = std::collections::BTreeMap::new();
        for wanted in routes {
            let Route::Local { sid, .. } = wanted else {
                return Err(Error::InvalidArgument("expected local SID".into()));
            };
            checks.insert(
                sid,
                CheckedSid {
                    wanted,
                    probe: LocalProbe::default(),
                    shadow: false,
                },
            );
        }
        if checks.is_empty() {
            return Ok(std::collections::BTreeMap::new());
        }
        let deadline = Instant::now() + DUMP_TIMEOUT;
        let request = self.strict_request()?;
        dump_table(
            request,
            AddressFamily::Inet6,
            MAIN,
            "SRv6 local SIDs",
            deadline,
            |row| {
                if row.header.destination_prefix_length == 128
                    && let Some(EvpnIpPrefixValue::V6(p)) = extract_prefix(row)
                    && let Some(check) = checks.get_mut(&p.addr)
                {
                    check.probe.observe(&check.wanted, p.addr, row);
                }
            },
        )
        .await?;
        dump_table(
            request,
            AddressFamily::Inet6,
            LOCAL_TABLE,
            "SRv6 local shadows",
            deadline,
            |row| {
                if let Some(EvpnIpPrefixValue::V6(p)) = extract_prefix(row) {
                    for (&sid, check) in checks.range_mut(p.addr..) {
                        if !local_table_shadow(row, sid) {
                            break;
                        }
                        check.shadow = true;
                    }
                }
            },
        )
        .await?;
        self.request
            .dump(
                "SRv6 local addresses",
                RouteNetlinkMessage::GetAddress(AddressMessage::default()).into(),
                |row| matches!(row, RouteNetlinkMessage::NewAddress(_)),
                deadline,
                &mut checks,
                |row, out| {
                    if let RouteNetlinkMessage::NewAddress(msg) = row {
                        for attr in &msg.attributes {
                            if let AddressAttribute::Address(IpAddr::V6(addr))
                            | AddressAttribute::Local(IpAddr::V6(addr))
                            | AddressAttribute::Anycast(addr) = attr
                                && let Some(check) = out.get_mut(addr)
                            {
                                check.shadow = true;
                            }
                        }
                    }
                },
            )
            .await?;
        Ok(checks
            .into_iter()
            .map(|(sid, check)| {
                let probe = check.probe;
                let state = if check.shadow {
                    LocalState::Conflict
                } else if probe.rows == 0 {
                    LocalState::Missing
                } else if probe.rows != 1 || !probe.matches {
                    LocalState::Conflict
                } else if probe.dead {
                    LocalState::Offline
                } else {
                    LocalState::Exact
                };
                (sid, state)
            })
            .collect())
    }
}
/// An invalidation, not proof of ownership. `current` is absent for deletes
/// and for replacements outside the managed route shape.
#[derive(Clone, Copy, Debug)]
pub struct EncapChange {
    pub table: u32,
    pub prefix: IpAddr,
    pub len: u8,
    pub current: Option<Route>,
}

pub(super) struct EncapWatch {
    metric: u32,
    tables: std::collections::BTreeSet<u32>,
    tx: tokio::sync::broadcast::Sender<Option<EncapChange>>,
}
impl EncapWatch {
    pub(super) fn invalidate(&self) {
        let _ = self.tx.send(None);
    }
    pub(super) fn route(&self, msg: &RouteMessage, deleted: bool) {
        if !self.tables.contains(&extract_table_id(msg)) {
            return;
        }
        if let Some(key) = Key::read(msg)
            && key.metric == self.metric
        {
            let current = if deleted { None } else { Route::read(msg) };
            let _ = self.tx.send(Some(EncapChange {
                table: key.table,
                prefix: key.prefix,
                len: key.len,
                current,
            }));
        }
    }
}
impl super::LinuxDataplane {
    /// Replace the filter on the reserved metric in import tables. `None` or lag requires
    /// reconciliation; subscribers must never use an echo to authorize a write.
    pub fn encap_events(
        &self,
        metric: u32,
        tables: impl Iterator<Item = u32>,
    ) -> tokio::sync::broadcast::Receiver<Option<EncapChange>> {
        let (tx, rx) = tokio::sync::broadcast::channel(4096);
        if let Some(events) = self
            .route_events
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        {
            events.encap.replace(EncapWatch {
                metric,
                tables: tables.collect(),
                tx,
            });
        }
        rx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid() -> Ipv6Addr {
        "2001:db8:42::1".parse().unwrap()
    }

    fn vpn(mode: Mode) -> Route {
        Route::encap("192.0.2.0".parse().unwrap(), 24, 1001, sid(), mode, 9, 71)
    }

    fn roundtrip(route: Route) {
        let msg = route.message().unwrap();
        let mut bytes = vec![0; msg.buffer_len()];
        msg.emit(&mut bytes);
        let mut parsed = RouteMessage::parse(&bytes).unwrap();
        parsed.attributes.reverse();
        if route.key().prefix.is_ipv6() {
            parsed
                .attributes
                .push(Attr::Preference(RoutePreference::Medium));
            let mut cache = netlink_packet_route::route::RouteCacheInfo::parse(&[0; 32]).unwrap();
            cache.expires = 100;
            parsed.attributes.push(Attr::CacheInfo(cache));
            assert_eq!(Route::read(&parsed), None);
            parsed.attributes.pop();
            cache.expires = 0;
            parsed.attributes.push(Attr::CacheInfo(cache));
        }
        assert_eq!(Route::read(&parsed), Some(route));
    }

    #[test]
    fn only_plain_rules_before_the_vrf_rule_keep_a_sid_in_the_main_table() {
        let source: Ipv6Addr = "fd00:111::1".parse().unwrap();
        let block: Ipv6Addr = "fd00:2::".parse().unwrap();
        let rule = |action, attributes: &[RuleAttribute]| {
            let mut row = RuleMessage::default();
            row.header.family = AddressFamily::Inet6;
            row.header.action = action;
            row.attributes = vec![
                RuleAttribute::Table(MAIN),
                RuleAttribute::SuppressPrefixLen(u32::MAX),
            ];
            row.attributes.extend_from_slice(attributes);
            row
        };
        let vrf = rule(
            RuleAction::ToTable,
            &[RuleAttribute::Table(0), RuleAttribute::L3MDev(true)],
        );
        let from = |action| {
            let mut row = rule(action, &[RuleAttribute::Source(source.into())]);
            row.header.src_len = 128;
            row
        };
        let (main, end) = (from(RuleAction::ToTable), from(RuleAction::Unreachable));
        let to = |action, len| {
            let mut row = rule(action, &[RuleAttribute::Destination(block.into())]);
            row.header.dst_len = len;
            row
        };
        let sids = |rows: &[&RuleMessage]| {
            let rows: Vec<_> = rows.iter().map(|&row| row.clone()).collect();
            UnderlayRules::read(&rows).sids(source, "red")
        };
        let any = v6_range(Ipv6Addr::UNSPECIFIED, 0);
        let none: [RangeInclusive<Ipv6Addr>; 0] = [];

        assert_eq!(sids(&[&main, &end, &vrf]), std::slice::from_ref(&any));
        // Without an end, a missing underlay route leads to the VRF table.
        for rows in [
            [&main, &vrf, &end],
            [&end, &main, &vrf],
            [&vrf, &main, &end],
        ] {
            assert_eq!(sids(&rows), none);
        }
        let other = UnderlayRules::read(&[main.clone(), end.clone()]);
        assert_eq!(other.sids(block, "red"), none);

        let wide = to(RuleAction::Blackhole, 32);
        let narrow = to(RuleAction::Prohibit, 48);
        let to = to(RuleAction::ToTable, 32);
        assert_eq!(sids(&[&to, &wide, &vrf]), [v6_range(block, 32)]);
        assert_eq!(sids(&[&to, &narrow, &vrf]), none);

        for (attr, wanted) in [
            (RuleAttribute::Iifname("red".into()), vec![any]),
            (RuleAttribute::Iifname("blue".into()), vec![]),
            (RuleAttribute::FwMark(1), vec![]),
            (RuleAttribute::Oifname("red".into()), vec![]),
            (RuleAttribute::SuppressPrefixLen(0), vec![]),
            (RuleAttribute::Table(1001), vec![]),
        ] {
            let row = rule(RuleAction::ToTable, &[attr]);
            assert_eq!(sids(&[&row, &end, &vrf]), wanted, "{row:?}");
        }
        let mut inverted = main.clone();
        inverted.header.flags = RuleFlags::Invert;
        assert_eq!(sids(&[&inverted, &end, &vrf]), none);

        // A rule that leads to another table first takes its SIDs away.
        let any = v6_range(Ipv6Addr::UNSPECIFIED, 0);
        let table = RuleAttribute::Table(1001);
        let to_table = |attrs: &[RuleAttribute]| {
            let mut row = rule(RuleAction::ToTable, attrs);
            row.attributes.push(table.clone());
            row
        };
        let mut rest = to_table(&[RuleAttribute::Destination(block.into())]);
        rest.header.dst_len = 32;
        let low = Ipv6Addr::UNSPECIFIED..="fd00:1:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
        let high = "fd00:3::".parse().unwrap()..=Ipv6Addr::from_bits(u128::MAX);
        let halves = vec![low, high];
        let mut not_from = to_table(&[RuleAttribute::Source(source.into())]);
        not_from.header.src_len = 128;
        not_from.header.flags = RuleFlags::Invert;
        let mut elsewhere = to_table(&[RuleAttribute::Source(block.into())]);
        elsewhere.header.src_len = 128;
        for (other, wanted) in [
            (to_table(&[RuleAttribute::Iifname("red".into())]), vec![]),
            (to_table(&[RuleAttribute::FwMark(1)]), vec![]),
            (rule(RuleAction::Goto, &[RuleAttribute::Goto(950)]), vec![]),
            (not_from, vec![]),
            (rest, halves),
            (
                to_table(&[RuleAttribute::Iifname("blue".into())]),
                vec![any.clone()],
            ),
            (elsewhere, vec![any.clone()]),
        ] {
            assert_eq!(sids(&[&other, &main, &end, &vrf]), wanted, "{other:?}");
            assert_eq!(sids(&[&main, &other, &end, &vrf]), wanted, "{other:?}");
            assert_eq!(
                sids(&[&main, &end, &other, &vrf]),
                std::slice::from_ref(&any)
            );
        }
    }

    #[test]
    fn link_status_is_not_policy_but_srh_tag_and_flags_are() {
        let route = vpn(Mode::EncapRed);
        let mut msg = route.message().unwrap();
        msg.header.flags = RouteFlags::Linkdown;
        let mut bytes = vec![0; msg.buffer_len()];
        msg.emit(&mut bytes);
        assert_eq!(candidate(&msg, &bytes), Some(route));
        msg.header.flags |= RouteFlags::Dead;
        assert_eq!(candidate(&msg, &bytes), Some(route));
        msg.header.flags |= RouteFlags::Onlink;
        assert_eq!(candidate(&msg, &bytes), None);
        // The last 16 bytes are the SID. The tag and flags precede it.
        for offset in [17, 19] {
            let index = bytes.len() - offset;
            bytes[index] = 1;
            let parsed = RouteMessage::parse(&bytes).unwrap();
            assert_eq!(Route::read(&parsed), Some(route));
            assert_eq!(candidate(&parsed, &bytes), None);
            bytes[index] = 0;
        }
    }

    #[test]
    fn messages_roundtrip() {
        for behavior in [Behavior::Dt4, Behavior::Dt6, Behavior::Dt46] {
            roundtrip(Route::local(sid(), behavior, 1001, 9, 71));
        }
        for mode in [Mode::Encap, Mode::EncapRed] {
            roundtrip(vpn(mode));
            roundtrip(Route::encap(
                "::".parse().unwrap(),
                0,
                10,
                sid(),
                mode,
                9,
                71,
            ));
        }
    }

    #[test]
    fn local_table_shadow_ignores_unrelated_routes() {
        let wanted = sid();
        let route = |kind, flags, prefix: &str, len| {
            let mut msg = RouteMessage::default();
            msg.header.address_family = AddressFamily::Inet6;
            msg.header.destination_prefix_length = len;
            msg.header.kind = kind;
            msg.header.flags = flags;
            msg.attributes = vec![
                Attr::Table(LOCAL_TABLE),
                Attr::Destination(IpAddr::V6(prefix.parse().unwrap()).into()),
            ];
            msg
        };
        assert!(local_table_shadow(
            &route(RouteType::Local, RouteFlags::empty(), "2001:db8:42::1", 128),
            wanted
        ));
        assert!(local_table_shadow(
            &route(
                RouteType::Unreachable,
                RouteFlags::empty(),
                "2001:db8:42::",
                48
            ),
            wanted
        ));
        assert!(!local_table_shadow(
            &route(RouteType::Throw, RouteFlags::empty(), "2001:db8:42::", 48),
            wanted
        ));
        assert!(!local_table_shadow(
            &route(RouteType::Local, RouteFlags::Dead, "2001:db8:42::1", 128),
            wanted
        ));
        assert!(!local_table_shadow(
            &route(RouteType::Local, RouteFlags::empty(), "2001:db8:43::", 48),
            wanted
        ));
    }

    #[test]
    fn local_probe_tracks_shape_and_link_flags() {
        let wanted = Route::local(sid(), Behavior::Dt46, 1001, 9, 42760);
        let mut probe = LocalProbe::default();
        probe.observe(&wanted, sid(), &wanted.message().unwrap());
        assert_eq!(probe.rows, 1);
        assert!(probe.matches);
        assert!(!probe.dead);

        for flag in [RouteFlags::Linkdown, RouteFlags::Dead] {
            let mut dead = wanted.message().unwrap();
            dead.header.flags = flag;
            let mut probe = LocalProbe::default();
            probe.observe(&wanted, sid(), &dead);
            assert_eq!(probe.rows, 1);
            assert!(probe.matches);
            assert!(probe.dead);
        }

        let other = Route::local(sid(), Behavior::Dt46, 1001, 9, 42761);
        let mut probe = LocalProbe::default();
        probe.observe(&wanted, sid(), &other.message().unwrap());
        assert_eq!(probe.rows, 1);
        assert!(!probe.matches);
        assert!(!probe.dead);
    }

    #[test]
    fn reject_noncanonical_prefix_and_wildcard_keys() {
        for (ip, len) in [("::1", 0), ("::", 129), ("192.0.2.1", 24), ("0.0.0.0", 33)] {
            assert!(
                Route::encap(ip.parse().unwrap(), len, 10, sid(), Mode::Encap, 9, 71)
                    .message()
                    .is_err()
            );
        }
        for (table, device, metric) in [(0, 9, 71), (10, 0, 71), (10, 9, 0)] {
            assert!(
                Route::local(sid(), Behavior::Dt4, table, device, metric)
                    .message()
                    .is_err()
            );
        }
    }

    #[test]
    fn ownership_includes_every_forwarding_field() {
        let local = Route::local(sid(), Behavior::Dt4, 1001, 9, 71);
        for other in [
            Route::local(sid(), Behavior::Dt6, 1001, 9, 71),
            Route::local(sid(), Behavior::Dt4, 1002, 9, 71),
            Route::local(sid(), Behavior::Dt4, 1001, 8, 71),
            Route::local(sid(), Behavior::Dt4, 1001, 9, 72),
        ] {
            assert_ne!(Route::read(&other.message().unwrap()), Some(local));
        }
        let route = vpn(Mode::Encap);
        assert_ne!(
            Route::read(&vpn(Mode::EncapRed).message().unwrap()),
            Some(route)
        );
        let mut msg = route.message().unwrap();
        for candidate in [local, route] {
            let mut foreign = candidate.message().unwrap();
            assert_eq!(u8::from(foreign.header.protocol), 197);
            foreign.header.protocol = RouteProtocol::Bgp;
            assert_eq!(Route::read(&foreign), None);
        }
        msg.header.protocol = RouteProtocol::Static;
        assert_eq!(Route::read(&msg), None);
        msg.header.protocol = SRV6_PROTOCOL;
        for attr in [
            Attr::Priority(71),
            Attr::Oif(9),
            Attr::Gateway("192.0.2.1".parse::<IpAddr>().unwrap().into()),
        ] {
            msg.attributes.push(attr);
            assert_eq!(Route::read(&msg), None);
            msg.attributes.pop();
        }
        let Some(Attr::Encap(tunnels)) = msg.attributes.last_mut() else {
            panic!()
        };
        let [Tunnel::Seg6(Seg6::Seg6(srh))] = tunnels.as_mut_slice() else {
            panic!()
        };
        srh.segments.push(Ipv6Addr::LOCALHOST);
        assert_eq!(Route::read(&msg), None);
    }

    fn emitted(route: Route) -> (RouteMessage, Vec<u8>) {
        let msg = route.message().unwrap();
        let mut bytes = vec![0; msg.buffer_len()];
        msg.emit(&mut bytes);
        (msg, bytes)
    }

    fn metric_route(prefix: &str, len: u8, metric: u32) -> Route {
        Route::encap(
            prefix.parse().unwrap(),
            len,
            1001,
            sid(),
            Mode::EncapRed,
            9,
            metric,
        )
    }

    #[test]
    fn encap_snapshot_proves_exact_other_and_absent_keys() {
        let route = metric_route("192.0.2.0", 24, 42760);
        let (msg, bytes) = emitted(route);

        // Absent key and the iterator over unique owned rows.
        let dump = EncapDump::default();
        let absent = dump.finish(1001);
        assert_eq!(absent.proof(&route), EncapProof::Absent);
        assert!(!absent.has_ambiguity(42760));
        assert!(!absent.matches(&route).unwrap());
        assert_eq!(absent.rows().count(), 0);

        let mut dump = EncapDump::default();
        dump.observe(1001, &msg, &bytes);
        let snapshot = dump.finish(1001);
        assert_eq!(snapshot.proof(&route), EncapProof::Exact);
        assert!(!snapshot.has_ambiguity(42760));
        assert!(snapshot.matches(&route).unwrap());
        assert_eq!(snapshot.rows().collect::<Vec<_>>(), vec![route]);

        // Rows for another table are ignored even if a caller passes them.
        let mut dump = EncapDump::default();
        dump.observe(1002, &msg, &bytes);
        let snapshot = dump.finish(1001);
        assert_eq!(snapshot.proof(&route), EncapProof::Absent);
        assert!(!snapshot.has_ambiguity(42760));
        assert_eq!(snapshot.rows().count(), 0);

        // Nonzero SRH tag/flags are one other row, not an exact encap row.
        let mut tagged = bytes.clone();
        tagged[bytes.len() - 17] = 1;
        let mut dump = EncapDump::default();
        dump.observe(1001, &msg, &tagged);
        let snapshot = dump.finish(1001);
        assert_eq!(snapshot.proof(&route), EncapProof::Other);
        assert!(!snapshot.has_ambiguity(42760));
        assert!(!snapshot.matches(&route).unwrap());
        assert_eq!(snapshot.rows().count(), 0);

        // A local SID row is not an encap row.
        let local = Route::local(sid(), Behavior::Dt46, 1001, 9, 42760);
        let (local_msg, local_bytes) = emitted(local);
        let mut dump = EncapDump::default();
        dump.observe(MAIN, &local_msg, &local_bytes);
        let snapshot = dump.finish(MAIN);
        assert_eq!(snapshot.proof(&local), EncapProof::Other);
        assert!(!snapshot.has_ambiguity(42760));
        assert_eq!(snapshot.rows().count(), 0);
    }

    #[test]
    fn encap_snapshot_keeps_slash8_and_slash24_apart_and_ambiguous() {
        let wide = metric_route("10.0.0.0", 8, 42760);
        let narrow = metric_route("10.0.0.0", 24, 42760);
        let (wide_msg, wide_bytes) = emitted(wide);
        let (narrow_msg, narrow_bytes) = emitted(narrow);
        let mut dump = EncapDump::default();
        dump.observe(1001, &wide_msg, &wide_bytes);
        dump.observe(1001, &narrow_msg, &narrow_bytes);
        let snapshot = dump.finish(1001);
        assert!(snapshot.matches(&wide).unwrap());
        assert!(snapshot.matches(&narrow).unwrap());
        let mut rows = snapshot.rows().collect::<Vec<_>>();
        rows.sort_by_key(|route| route.key().len);
        assert_eq!(rows, vec![wide, narrow]);

        let mut foreign = wide_msg.clone();
        foreign.header.protocol = RouteProtocol::Static;
        let mut foreign_bytes = vec![0; foreign.buffer_len()];
        foreign.emit(&mut foreign_bytes);
        let mut dump = EncapDump::default();
        dump.observe(1001, &wide_msg, &wide_bytes);
        dump.observe(1001, &foreign, &foreign_bytes);
        dump.observe(1001, &narrow_msg, &narrow_bytes);
        let snapshot = dump.finish(1001);
        assert_eq!(snapshot.proof(&wide), EncapProof::Ambiguous);
        assert_eq!(snapshot.proof(&narrow), EncapProof::Exact);
        assert!(snapshot.has_ambiguity(42760));
        assert!(snapshot.matches(&wide).is_err());
        assert!(snapshot.matches(&narrow).unwrap());
        assert_eq!(snapshot.rows().collect::<Vec<_>>(), vec![narrow]);
    }

    #[test]
    fn encap_snapshot_marks_raw_duplicates_ambiguous_per_metric() {
        let route = metric_route("192.0.2.0", 24, 42760);
        let (msg, bytes) = emitted(route);

        // A foreign protocol row at the same key makes the key ambiguous.
        let mut foreign = msg.clone();
        foreign.header.protocol = RouteProtocol::Static;
        let mut foreign_bytes = vec![0; foreign.buffer_len()];
        foreign.emit(&mut foreign_bytes);
        let mut dump = EncapDump::default();
        dump.observe(1001, &msg, &bytes);
        dump.observe(1001, &foreign, &foreign_bytes);
        let snapshot = dump.finish(1001);
        assert_eq!(snapshot.proof(&route), EncapProof::Ambiguous);
        assert!(snapshot.has_ambiguity(42760));
        assert!(!snapshot.has_ambiguity(42761));
        assert!(snapshot.matches(&route).is_err());
        assert_eq!(snapshot.rows().count(), 0);

        // Two raw owned rows at one key are ambiguous as well.
        let mut dump = EncapDump::default();
        dump.observe(1001, &msg, &bytes);
        dump.observe(1001, &msg, &bytes);
        let snapshot = dump.finish(1001);
        assert_eq!(snapshot.proof(&route), EncapProof::Ambiguous);
        assert!(snapshot.has_ambiguity(42760));
        assert!(snapshot.matches(&route).is_err());
        assert_eq!(snapshot.rows().count(), 0);

        // Different metrics are different keys, not ambiguous.
        let a = metric_route("192.0.2.0", 24, 42760);
        let b = metric_route("192.0.2.0", 24, 42761);
        let (a_msg, a_bytes) = emitted(a);
        let (b_msg, b_bytes) = emitted(b);
        let mut dump = EncapDump::default();
        dump.observe(1001, &a_msg, &a_bytes);
        dump.observe(1001, &b_msg, &b_bytes);
        let snapshot = dump.finish(1001);
        assert!(!snapshot.has_ambiguity(42760));
        assert!(!snapshot.has_ambiguity(42761));
        let mut rows = snapshot.rows().collect::<Vec<_>>();
        rows.sort_by_key(|route| route.key().metric);
        assert_eq!(rows, vec![a, b]);
    }

    fn row(
        family: AddressFamily,
        table: u32,
        kind: RouteType,
        flags: RouteFlags,
        dest: Option<&str>,
        len: u8,
    ) -> RouteMessage {
        let mut msg = RouteMessage::default();
        msg.header.address_family = family;
        msg.header.destination_prefix_length = len;
        msg.header.kind = kind;
        msg.header.flags = flags;
        msg.attributes.push(Attr::Table(table));
        if let Some(dest) = dest {
            msg.attributes
                .push(Attr::Destination(dest.parse::<IpAddr>().unwrap().into()));
        }
        msg
    }

    #[test]
    fn reachable_selector_requires_main_unicast_nondefault() {
        let good = row(
            AddressFamily::Inet6,
            MAIN,
            RouteType::Unicast,
            RouteFlags::empty(),
            Some("fd00:2::"),
            32,
        );
        assert!(reachable_route(&good));
        for bad in [
            row(
                AddressFamily::Inet6,
                MAIN,
                RouteType::Unicast,
                RouteFlags::empty(),
                None,
                0,
            ),
            row(
                AddressFamily::Inet6,
                1001,
                RouteType::Unicast,
                RouteFlags::empty(),
                Some("fd00:2::"),
                32,
            ),
            row(
                AddressFamily::Inet6,
                MAIN,
                RouteType::Unreachable,
                RouteFlags::empty(),
                Some("fd00:2::"),
                32,
            ),
            row(
                AddressFamily::Inet6,
                MAIN,
                RouteType::BlackHole,
                RouteFlags::empty(),
                Some("fd00:2::"),
                32,
            ),
            row(
                AddressFamily::Inet6,
                MAIN,
                RouteType::Local,
                RouteFlags::empty(),
                Some("fd00:2::1"),
                128,
            ),
            row(
                AddressFamily::Inet6,
                MAIN,
                RouteType::Unicast,
                RouteFlags::Dead,
                Some("fd00:2::"),
                32,
            ),
            row(
                AddressFamily::Inet6,
                MAIN,
                RouteType::Unicast,
                RouteFlags::Linkdown,
                Some("fd00:2::"),
                32,
            ),
            row(
                AddressFamily::Inet,
                MAIN,
                RouteType::Unicast,
                RouteFlags::empty(),
                Some("192.0.2.0"),
                24,
            ),
        ] {
            assert!(!reachable_route(&bad), "{bad:?}");
        }
        let mut sourced = good.clone();
        sourced.header.source_prefix_length = 64;
        assert!(!reachable_route(&sourced));
        let mut tos = good;
        tos.header.tos = 1;
        assert!(!reachable_route(&tos));
    }

    #[test]
    fn exact_encap_lookup_proves_only_the_exact_row() {
        let route = metric_route("192.0.2.0", 24, 42760);
        assert_eq!(classify_exact_encap(&route, None), EncapState::Shadowed);
        assert_eq!(
            classify_exact_encap(
                &route,
                Some(RawRow {
                    table: 1001,
                    route: Some(route),
                })
            ),
            EncapState::Exact
        );
        // A less specific route also answers for a row without carrier.
        let default = Route::encap(
            "0.0.0.0".parse().unwrap(),
            0,
            1001,
            sid(),
            Mode::Encap,
            9,
            42760,
        );
        assert_eq!(
            classify_exact_encap(
                &route,
                Some(RawRow {
                    table: 1001,
                    route: Some(default),
                })
            ),
            EncapState::Shadowed
        );
        // A more specific route can hide the exact key.
        let specific = metric_route("192.0.2.0", 25, 42760);
        assert_eq!(
            classify_exact_encap(
                &route,
                Some(RawRow {
                    table: 1001,
                    route: Some(specific),
                })
            ),
            EncapState::Shadowed
        );
        // A foreign row at the exact prefix and another table are shadowed.
        let foreign = metric_route("192.0.3.0", 24, 42760);
        assert_eq!(
            classify_exact_encap(
                &route,
                Some(RawRow {
                    table: 1001,
                    route: Some(foreign),
                })
            ),
            EncapState::Shadowed
        );
        assert_eq!(
            classify_exact_encap(
                &route,
                Some(RawRow {
                    table: MAIN,
                    route: Some(route),
                })
            ),
            EncapState::Shadowed
        );
        let other_metric = metric_route("192.0.2.0", 24, 42761);
        assert_eq!(
            classify_exact_encap(
                &route,
                Some(RawRow {
                    table: 1001,
                    route: Some(other_metric),
                })
            ),
            EncapState::Shadowed
        );
    }

    fn genl_datagram(kind: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = 16 + payload.len();
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&u32::try_from(len).unwrap().to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn generic_netlink_tunsrc_reply_is_parsed_and_errors_are_reported() {
        let addr: Ipv6Addr = "fd00:111::1".parse().unwrap();
        let mut payload = vec![SEG6_CMD_GET_TUNSRC, SEG6_GENL_VERSION, 0, 0];
        let mut attrs = Vec::new();
        push_nla(&mut attrs, SEG6_ATTR_DST, &addr.octets());
        payload.extend_from_slice(&attrs);
        let datagram = genl_datagram(42, 2, &payload);
        let frames = nl_frames(&datagram).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(parse_tunsrc_frame(&frames[0]).unwrap(), addr);

        let mut payload = vec![CTRL_CMD_GETFAMILY, GENL_CTRL_VERSION, 0, 0];
        let mut attrs = Vec::new();
        push_nla(&mut attrs, CTRL_ATTR_FAMILY_ID, &42u16.to_ne_bytes());
        payload.extend_from_slice(&attrs);
        let datagram = genl_datagram(GENL_ID_CTRL, 1, &payload);
        let frames = nl_frames(&datagram).unwrap();
        assert_eq!(parse_family_id_frame(&frames[0]).unwrap(), 42);

        let mut err = (-libc::EPERM).to_ne_bytes().to_vec();
        err.resize(20, 0);
        let datagram = genl_datagram(NLMSG_ERROR_TYPE, 2, &err);
        let frames = nl_frames(&datagram).unwrap();
        assert!(matches!(
            parse_tunsrc_frame(&frames[0]),
            Err(Error::PermissionDenied(_))
        ));

        let mut missing = vec![SEG6_CMD_GET_TUNSRC, SEG6_GENL_VERSION, 0, 0];
        missing.extend_from_slice(&[0, 0, 0, 0]);
        let datagram = genl_datagram(42, 2, &missing);
        let frames = nl_frames(&datagram).unwrap();
        assert!(parse_tunsrc_frame(&frames[0]).is_err());

        let short = vec![1, 2, 3];
        assert!(nl_frames(&short).is_err());
    }

    #[test]
    fn source_address_selector_requires_assigned_usable_unique_source() {
        let source: Ipv6Addr = "fd00:20::1".parse().unwrap();
        let msg = |ifindex: u32, addr: Ipv6Addr, flags: AddressFlags| {
            let mut msg = AddressMessage::default();
            msg.header.family = AddressFamily::Inet6;
            msg.header.index = ifindex;
            msg.attributes
                .push(AddressAttribute::Address(IpAddr::V6(addr)));
            msg.attributes.push(AddressAttribute::Flags(flags));
            msg
        };
        assert_eq!(
            source_address_role(&msg(7, source, AddressFlags::Permanent), 7, source),
            Some((true, false))
        );
        assert_eq!(
            source_address_role(&msg(7, source, AddressFlags::Tentative), 7, source),
            Some((false, false))
        );
        assert_eq!(
            source_address_role(&msg(7, source, AddressFlags::Deprecated), 7, source),
            Some((false, false))
        );
        let other: Ipv6Addr = "fd00:21::1".parse().unwrap();
        assert_eq!(
            source_address_role(&msg(7, other, AddressFlags::Permanent), 7, source),
            Some((false, true))
        );
        assert_eq!(
            source_address_role(&msg(7, other, AddressFlags::Deprecated), 7, source),
            Some((false, false))
        );
        assert_eq!(
            source_address_role(&msg(7, other, AddressFlags::Secondary), 7, source),
            Some((false, true))
        );
        assert_eq!(
            source_address_role(&msg(8, source, AddressFlags::Permanent), 7, source),
            None
        );
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        assert_eq!(
            source_address_role(&msg(7, link_local, AddressFlags::Permanent), 7, source),
            None
        );
        assert!(!source_candidate("fe80::1".parse().unwrap()));
        assert!(!source_candidate("ff02::1".parse().unwrap()));
        assert!(!source_candidate("::".parse().unwrap()));
        assert!(source_candidate(source));
    }

    #[tokio::test]
    async fn encap_add_is_exclusive_and_sends_no_preflight_dump() {
        use std::sync::{Arc, Mutex};

        let sent = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&sent);
        let handle = super::super::scripted_socket::handle(
            move |request: &super::super::scripted_socket::Message| {
                log.lock().unwrap().push(request.clone());
                vec![(
                    NetlinkPayload::Error(netlink_packet_core::ErrorMessage::default()),
                    0,
                )]
            },
        );
        let mut routes = Routes {
            request: FdbRequest::from_handle(handle),
            strict: None,
            vrf_devices: HashMap::new(),
            raw: None,
        };
        let route = metric_route("192.0.2.0", 24, 42760);
        routes.encap_add(&route).await.unwrap();
        assert!(
            routes
                .encap_add(&Route::local(sid(), Behavior::Dt4, 1001, 9, 42760))
                .await
                .is_err()
        );
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "encap_add must not preflight dump");
        assert_eq!(
            sent[0].header.flags,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
        );
        let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(msg)) = &sent[0].payload
        else {
            panic!("unexpected request: {sent:?}");
        };
        assert_eq!(msg.header.protocol, SRV6_PROTOCOL);
        assert_eq!(Route::read(msg), Some(route));
    }

    #[test]
    fn replacement_filters_watch_the_new_table_and_sid_without_reopening_the_listener() {
        let events = super::super::vrf_routes::RouteEvents::default();
        let (wake, prior) = tokio::sync::watch::channel(());
        let old = "2001:db8:1::1".parse().unwrap();
        events.sid.replace(SidWatch {
            sids: [old].into(),
            wake,
        });
        let (wake, current) = tokio::sync::watch::channel(());
        events.sid.replace(SidWatch {
            sids: [sid()].into(),
            wake,
        });
        assert!(prior.has_changed().is_err());
        events.notify_route(
            &Route::local(old, Behavior::Dt4, 10, 2, 100)
                .message()
                .unwrap(),
        );
        assert!(!current.has_changed().unwrap());
        events.notify_route(
            &Route::local(sid(), Behavior::Dt4, 11, 2, 100)
                .message()
                .unwrap(),
        );
        assert!(current.has_changed().unwrap());

        let (tx, mut previous) = tokio::sync::broadcast::channel(4);
        events.encap.replace(EncapWatch {
            tables: [1000].into(),
            metric: 71,
            tx,
        });
        let (tx, mut changes) = tokio::sync::broadcast::channel(4);
        events.encap.replace(EncapWatch {
            tables: [1001].into(),
            metric: 71,
            tx,
        });
        assert!(matches!(
            previous.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Closed)
        ));
        let route = vpn(Mode::EncapRed);
        events
            .encap
            .get()
            .unwrap()
            .route(&route.message().unwrap(), true);
        let removed = changes.try_recv().unwrap().unwrap();
        assert_eq!(removed.table, 1001);
        assert_eq!(removed.current, None);
    }
    #[test]
    fn sid_notifications_ignore_unrelated_main_rows_but_include_shadow_and_link_loss() {
        let (wake, mut rx) = tokio::sync::watch::channel(());
        let watch = SidWatch {
            sids: std::collections::BTreeSet::from([sid()]),
            wake,
        };
        let mut row = Route::local(sid(), Behavior::Dt4, 10, 2, 100)
            .message()
            .unwrap();
        let unrelated = Route::local(Ipv6Addr::LOCALHOST, Behavior::Dt4, 10, 2, 100)
            .message()
            .unwrap();
        watch.route(&unrelated);
        assert!(!rx.has_changed().unwrap());
        watch.route(&row);
        assert!(rx.has_changed().unwrap());
        rx.mark_unchanged();
        row.header.table = 255;
        row.attributes.retain(|a| !matches!(a, Attr::Table(_)));
        row.header.destination_prefix_length = 64;
        watch.route(&row);
        assert!(rx.has_changed().unwrap());
        rx.mark_unchanged();
        watch.invalidate();
        assert!(rx.has_changed().unwrap());
    }
}
