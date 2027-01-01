//! One-SID VPN routes. No ownership database: the caller supplies the exact
//! previous row for replacement or withdrawal. Linux has no compare-and-swap
//! for routes. Serialize other writers to the same table/prefix/metric between
//! a preflight and its write; identical rows have no distinguishable owner.

use std::net::{IpAddr, Ipv6Addr};

use netlink_packet_core::{
    Emitable, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkBuffer, NetlinkMessage, NetlinkPayload, NlasIterator, Parseable,
};
use netlink_packet_route::address::{AddressAttribute, AddressMessage};
use netlink_packet_route::link::LinkMessage;
use netlink_packet_route::route::RouteFlags;
use netlink_packet_route::route::{
    RouteAttribute as Attr, RouteHeader, RouteLwEnCapType as Kind, RouteLwTunnelEncap as Tunnel,
    RouteMessage, RoutePreference, RouteProtocol, RouteScope, RouteSeg6IpTunnel as Seg6,
    RouteSeg6LocalTunnel as Local, RouteType, Seg6Header, Seg6LocalAction as Action, Seg6Mode,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{AsyncSocket, AsyncSocketExt, SocketAddr, TokioSocket, protocols::NETLINK_ROUTE};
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

#[derive(PartialEq, Eq)]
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
async fn scan(
    family: AddressFamily,
    deadline: Instant,
    mut visit: impl FnMut(&RouteMessage, &[u8]),
) -> Result<(), Error> {
    let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
    socket.socket_mut().bind_auto()?;
    socket.socket_mut().connect(&SocketAddr::new(0, 0))?;
    let mut query = RouteMessage::default();
    query.header.address_family = family;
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

fn table_query(table: u32) -> RouteMessage {
    let mut query = RouteMessage::default();
    query.header.address_family = AddressFamily::Inet6;
    query.attributes.push(Attr::Table(table));
    query
}

async fn dump_table(
    request: &mut FdbRequest,
    table: u32,
    label: &str,
    deadline: Instant,
    mut visit: impl FnMut(&RouteMessage),
) -> Result<(), Error> {
    let query = table_query(table);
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
}

/// Dedicated, bounded `NETLINK_ROUTE` requests in the current namespace.
pub struct Routes {
    request: FdbRequest,
    strict: Option<FdbRequest>,
}

impl Routes {
    /// Open and use inside the same network namespace and a Tokio runtime.
    /// # Errors
    /// Returns socket setup failures.
    pub fn connect() -> Result<Self, Error> {
        Ok(Self {
            request: FdbRequest::connect()?,
            strict: None,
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
        let device_name = device.to_string();
        let underlay_name = underlay.to_string();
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
                            if state.name == device_name {
                                probe.device = Some(state.clone());
                            }
                            if state.name == underlay_name {
                                probe.underlay = Some(state);
                            }
                        }
                    }
                },
            )
            .await?;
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
        Ok((link.ifindex, vrf.ifindex))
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
            dump_table(request, LOCAL_TABLE, "SRv6 local table", deadline, |msg| {
                if local_table_shadow(msg, sid) {
                    shadowed = true;
                }
            })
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
            dump_table(request, MAIN, "SRv6 local SID route", deadline, |msg| {
                probe.observe(route, sid, msg);
            })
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
        let key = old.key();
        let family = if key.prefix.is_ipv4() {
            AddressFamily::Inet
        } else {
            AddressFamily::Inet6
        };
        // A second row at the same key makes a kernel replace ambiguous,
        // even if one row matches and the other is not an SRv6 route.
        let mut found = None;
        scan(family, Instant::now() + DUMP_TIMEOUT, |msg, payload| {
            if Key::read(msg).as_ref() == Some(&key) {
                found = Some(found.is_none() && candidate(msg, payload).as_ref() == Some(old));
            }
        })
        .await?;
        if found != Some(true) {
            return Err(Error::Other(format!(
                "no unique exact SRv6 route matching {old:?}"
            )));
        }
        Ok(())
    }

    async fn write(&mut self, msg: RouteNetlinkMessage, flags: u16) -> Result<(), Error> {
        self.request.send_write(msg, NLM_F_REQUEST | NLM_F_ACK | flags, "SRv6 route", false).await?.map_err(|err| {
            match netlink_errno(&err) {
                Some(libc::EOPNOTSUPP | libc::EPROTONOSUPPORT) => Error::KernelTooOld { feature: "SRv6 seg6/seg6local encapsulation".into() },
                Some(libc::EINVAL) => Error::InvalidArgument(format!("SRv6 route rejected; check kernel seg6/seg6local action and mode support: {err}")),
                _ => classify_apply_error(&err),
            }
        })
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
    /// Register the owner's fixed SID set before its first read. A closed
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
            // One owner per dataplane. A second registration must not take
            // invalidations away from the first; it falls back to polling.
            let _ = events.sid.set(SidWatch {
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
        dump_table(request, MAIN, "SRv6 local SIDs", deadline, |row| {
            if row.header.destination_prefix_length == 128
                && let Some(EvpnIpPrefixValue::V6(p)) = extract_prefix(row)
                && let Some(check) = checks.get_mut(&p.addr)
            {
                check.probe.observe(&check.wanted, p.addr, row);
            }
        })
        .await?;
        dump_table(
            request,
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
