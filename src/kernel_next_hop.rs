//! One Linux next-hop reader per daemon. Resolve only the requested addresses
//! while streaming a table, not by retaining a second copy of the kernel FIB.
//! A failed round never publishes partial positives or inferred withdrawals.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RouteNextHopFlags, RouteProtocol,
    RouteScope, RouteType, RouteVia,
};
use rtnetlink::RouteMessageBuilder;
use rustbgpd_wire::Prefix;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::kernel_route_notify::{KernelRouteEventKind, parse_kernel_route_event};
use crate::netlink_request::{RequestSocket, RouteDumpCapability, collect_dump_message};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Key {
    pub table: u32,
    pub addr: IpAddr,
}

pub(crate) fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn entry(
    addr: IpAddr,
    table_id: Option<u32>,
    cover: Option<&Cover>,
    (state, reason): (&str, &str),
    changed_at: u64,
    routes: u64,
    prefixes: Vec<String>,
) -> rustbgpd_api::proto::NextHopEntry {
    rustbgpd_api::proto::NextHopEntry {
        address: addr.to_string(),
        table_id,
        state: state.into(),
        reason: reason.into(),
        metric: cover.map(|c| c.metric),
        via: cover
            .into_iter()
            .flat_map(|c| &c.members)
            .take(8)
            .map(|m| format!("{} ifindex {}", m.gateway.unwrap_or(addr), m.ifindex))
            .collect(),
        changed_at,
        routes,
        prefixes,
    }
}

/// Routes of this daemon at one key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnRows {
    pub table: u32,
    pub metric: u32,
    pub protocol: u8,
}

/// Routes that never answer. By default only those that Linux skips too.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Ignore {
    /// An installed route that covers its own next hop would otherwise
    /// withdraw itself, and return as soon as it is gone.
    pub own: Vec<OwnRows>,
    /// Routes whose links have all lost their carrier. Linux itself uses them
    /// unless `ignore_routes_with_linkdown` is set.
    pub no_carrier: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Member {
    /// A connected leg uses the queried address itself.
    pub gateway: Option<IpAddr>,
    pub ifindex: u32,
    pub weight: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cover {
    pub prefix_len: u8,
    pub metric: u32,
    pub protocol: RouteProtocol,
    pub kind: RouteType,
    /// The kernel has a live leg for it, copied into `members` or not.
    pub live: bool,
    /// Legs another route can copy. Empty for a rejecting route, and for one
    /// whose live legs add encapsulation or exist only as a nexthop object.
    pub members: Vec<Member>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    /// Missing key: not yet read. Present with no cover: confirmed absence.
    pub routes: Arc<HashMap<Key, Option<Cover>>>,
    /// Every row was still in the kernel's table at this time or later.
    pub started: Option<Instant>,
    pub completed: Option<Instant>,
    pub degraded: bool,
}

impl Snapshot {
    fn clear(&mut self) -> bool {
        if !self.degraded && self.completed.is_none() {
            return false;
        }
        *self = Self::default();
        true
    }
}

mod events;

type Requests = Arc<HashSet<Key>>;
type Matches = BTreeMap<Key, Option<Cover>>;

/// Dropping the request sender ends the reader. Consumers decide which
/// covers to accept and how long to trust an old answer.
#[must_use]
pub fn spawn(ignore: Ignore) -> (watch::Sender<Requests>, watch::Receiver<Snapshot>) {
    spawn_reader(ignore, false)
}

pub(crate) fn spawn_tracking() -> (watch::Sender<Requests>, watch::Receiver<Snapshot>) {
    spawn_reader(Ignore::default(), true)
}

fn spawn_reader(
    ignore: Ignore,
    tracking: bool,
) -> (watch::Sender<Requests>, watch::Receiver<Snapshot>) {
    let (keys, mut requested) = watch::channel(Requests::default());
    let (published, updates) = watch::channel(Snapshot::default());
    tokio::spawn(async move {
        // Together below the ten seconds after which a consumer may drop an
        // answer.
        let limit = Duration::from_secs(5);
        let mut schedule = events::Schedule::new();
        let mut active = false;
        let mut socket = None;
        loop {
            tokio::select! {
                biased;
                () = published.closed() => break,
                changed = requested.changed() => if changed.is_err() { break; },
                () = schedule.wait(), if active => {}
            }
            if tracking && active {
                tokio::select! {
                    () = published.closed() => break,
                    () = schedule.before_read() => {}
                }
            }
            let keys = requested.borrow_and_update().clone();
            if keys.is_empty() {
                active = false;
                schedule = events::Schedule::new();
                socket = None;
                published.send_if_modified(Snapshot::clear);
                continue;
            }
            if tracking && !active {
                schedule.watch();
            }
            active = true;
            let started = Instant::now();
            let result = tokio::time::timeout(limit, read(&mut socket, &keys, &ignore))
                .await
                .unwrap_or_else(|_| Err("kernel next-hop lookup timed out".to_owned()));
            schedule.completed(started.elapsed(), tracking);
            match result {
                Ok(routes) => {
                    if published.borrow().degraded {
                        tracing::info!("kernel next-hop answers are current again");
                    }
                    published.send_replace(Snapshot {
                        routes: Arc::new(routes),
                        started: Some(started),
                        completed: Some(Instant::now()),
                        degraded: false,
                    });
                }
                Err(error) => {
                    // Drop the driver with the socket: a timed-out multipart
                    // request may otherwise still own it on the next tick.
                    socket = None;
                    if !published.borrow().degraded {
                        tracing::warn!(%error, "retaining previous kernel next-hop answers");
                        published.send_modify(|last| last.degraded = true);
                    }
                }
            }
        }
    });
    (keys, updates)
}

async fn read(
    socket: &mut Option<(RequestSocket, RouteDumpCapability)>,
    keys: &HashSet<Key>,
    ignore: &Ignore,
) -> Result<HashMap<Key, Option<Cover>>, String> {
    let (socket, capability) = match socket {
        Some(pair) => pair,
        None => socket.insert(RequestSocket::connect("kernel_next_hop", true)?),
    };
    let mut matches: Matches = keys.iter().map(|&key| (key, None)).collect();
    // A point GET follows policy rules and can silently ignore RTA_TABLE.
    // Strict table dumps enumerate all ECMP legs, including in a VRF.
    let tables: BTreeSet<_> = match capability {
        RouteDumpCapability::KernelTableFiltered => keys.iter().map(|key| key.table).collect(),
        RouteDumpCapability::GlobalOnly => BTreeSet::from([0]),
    };
    for table in tables {
        let query = RouteMessageBuilder::<IpAddr>::new()
            .table_id(table)
            .protocol(RouteProtocol::Unspec)
            .scope(RouteScope::Universe)
            .kind(RouteType::Unspec)
            .build();
        collect_dump_message(
            socket.handle(),
            "next-hop route",
            RouteNetlinkMessage::GetRoute(query).into(),
            |row| matches!(row, RouteNetlinkMessage::NewRoute(_)),
            None,
            &mut matches,
            |row, matches| {
                if let RouteNetlinkMessage::NewRoute(row) = row {
                    observe(matches, row, ignore);
                }
            },
        )
        .await
        .map_err(|error| error.to_string())?;
    }
    Ok(matches.into_iter().collect())
}

fn observe(matches: &mut Matches, row: &RouteMessage, ignore: &Ignore) {
    let h = &row.header;
    if h.tos != 0 || h.source_prefix_length != 0 || h.flags.contains(RouteFlags::Cloned) {
        return;
    }
    // Linux skips a route once every leg is dead and takes the next one: the
    // same prefix at a higher metric, or a shorter prefix.
    if dead(row) {
        return;
    }
    let event = parse_kernel_route_event(KernelRouteEventKind::New, row);
    let Some(prefix) = event.prefix else { return };
    if ignore.own.contains(&OwnRows {
        table: event.table_id,
        metric: event.metric,
        protocol: event.protocol,
    }) {
        return;
    }
    let (first, last) = match prefix {
        Prefix::V4(p) => (
            IpAddr::V4(p.addr),
            IpAddr::V4(Ipv4Addr::from(
                u32::from(p.addr) | u32::MAX.checked_shr(u32::from(p.len)).unwrap_or(0),
            )),
        ),
        Prefix::V6(p) => (
            IpAddr::V6(p.addr),
            IpAddr::V6(Ipv6Addr::from(
                u128::from(p.addr) | u128::MAX.checked_shr(u32::from(p.len)).unwrap_or(0),
            )),
        ),
    };
    let key = |addr| Key {
        table: event.table_id,
        addr,
    };
    for (_, existing) in matches.range_mut(key(first)..=key(last)) {
        if let Some(previous) = existing
            && (previous.prefix_len > prefix.prefix_len()
                || (previous.prefix_len == prefix.prefix_len() && previous.metric <= event.metric))
        {
            continue;
        }
        let (live, members) = legs(row, event.oif);
        if ignore.no_carrier && h.kind == RouteType::Unicast && !live {
            return;
        }
        *existing = Some(Cover {
            prefix_len: prefix.prefix_len(),
            metric: event.metric,
            protocol: h.protocol,
            kind: h.kind,
            live,
            members,
        });
    }
}

fn dead(row: &RouteMessage) -> bool {
    row.header.flags.contains(RouteFlags::Dead)
        || row.attributes.iter().any(|attr| {
            matches!(attr, RouteAttribute::MultiPath(hops) if !hops.is_empty()
                && hops.iter().all(|hop| hop.flags.contains(RouteNextHopFlags::Dead)))
        })
}

fn legs(row: &RouteMessage, oif: Option<u32>) -> (bool, Vec<Member>) {
    if row
        .header
        .flags
        .intersects(RouteFlags::Dead | RouteFlags::Linkdown)
    {
        return (false, Vec::new());
    }
    for attr in &row.attributes {
        if let RouteAttribute::MultiPath(hops) = attr {
            let alive = || {
                hops.iter().filter(|hop| {
                    !hop.flags
                        .intersects(RouteNextHopFlags::Dead | RouteNextHopFlags::Linkdown)
                })
            };
            let members = alive()
                .filter_map(|hop| {
                    member(
                        &hop.attributes,
                        hop.interface_index,
                        u16::from(hop.hops) + 1,
                    )
                })
                .collect();
            return (alive().next().is_some(), members);
        }
    }
    // With `net.ipv4.nexthop_compat_mode = 0` a dump names only the nexthop
    // object. Linux removes the route together with a failed object.
    let object = || {
        row.attributes
            .iter()
            .any(|attr| matches!(attr, RouteAttribute::NhId(_)))
    };
    let members = oif.and_then(|id| member(&row.attributes, id, 1));
    (oif.is_some() || object(), members.into_iter().collect())
}

fn member(attrs: &[RouteAttribute], ifindex: u32, weight: u16) -> Option<Member> {
    if ifindex == 0 {
        return None;
    }
    let mut gateway = None;
    for attr in attrs {
        match attr {
            RouteAttribute::Gateway(RouteAddress::Inet(addr))
            | RouteAttribute::Via(RouteVia::Inet(addr)) => gateway = Some(IpAddr::V4(*addr)),
            RouteAttribute::Gateway(RouteAddress::Inet6(addr))
            | RouteAttribute::Via(RouteVia::Inet6(addr)) => gateway = Some(IpAddr::V6(*addr)),
            RouteAttribute::Gateway(_) | RouteAttribute::Via(_) | RouteAttribute::Encap(_) => {
                return None;
            }
            _ => {}
        }
    }
    Some(Member {
        gateway,
        ifindex,
        weight,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::route::RouteNextHop;

    #[test]
    fn removing_the_last_key_clears_a_failed_first_read() {
        let mut last = Snapshot {
            degraded: true,
            ..Snapshot::default()
        };
        assert!(last.clear());
        assert!(!last.degraded);
        assert!(!last.clear());
    }

    #[test]
    fn table_prefix_metric_and_dead_legs() {
        let key = Key {
            table: 1001,
            addr: "192.0.2.1".parse().unwrap(),
        };
        let other = Key { table: 254, ..key };
        let mut answers = BTreeMap::from([(key, None), (other, None)]);
        let mut row = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(1001)
            .destination_prefix(Ipv4Addr::new(192, 0, 2, 0), 24)
            .priority(20)
            .build();
        let mut hop = RouteNextHop::default();
        hop.interface_index = 7;
        hop.hops = 2;
        let mut dead = hop.clone();
        dead.flags = RouteNextHopFlags::Dead;
        row.attributes
            .push(RouteAttribute::MultiPath(vec![dead, hop]));
        observe(&mut answers, &row, &Ignore::default());
        let default = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(1001)
            .build();
        observe(&mut answers, &default, &Ignore::default());
        assert_eq!(
            answers[&key].as_ref().unwrap().members,
            [Member {
                gateway: None,
                ifindex: 7,
                weight: 3
            }]
        );
        let reject = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(1001)
            .destination_prefix(Ipv4Addr::new(192, 0, 2, 0), 24)
            .priority(10)
            .kind(RouteType::BlackHole)
            .build();
        observe(&mut answers, &reject, &Ignore::default());
        observe(&mut answers, &row, &Ignore::default());
        assert_eq!(answers[&key].as_ref().unwrap().kind, RouteType::BlackHole);
        // A route whose link lost its carrier does not hide the next metric.
        let mut lost = row.clone();
        lost.attributes.pop();
        lost.attributes.push(RouteAttribute::Oif(7));
        lost.header.flags |= RouteFlags::Linkdown;
        lost.header.destination_prefix_length = 25;
        let no_carrier = Ignore {
            no_carrier: true,
            ..Ignore::default()
        };
        observe(&mut answers, &lost, &no_carrier);
        assert_eq!(answers[&key].as_ref().unwrap().prefix_len, 24);
        // Our own more specific route is not an answer. Another program's
        // route at the same metric is.
        let mut specific = RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(1001)
            .destination_prefix(Ipv4Addr::new(192, 0, 2, 1), 32)
            .output_interface(9)
            .priority(200)
            .protocol(RouteProtocol::Bgp)
            .build();
        let own = Ignore {
            own: vec![OwnRows {
                table: 1001,
                metric: 200,
                protocol: 186,
            }],
            ..Ignore::default()
        };
        observe(&mut answers, &specific, &own);
        assert_eq!(answers[&key].as_ref().unwrap().prefix_len, 24);
        specific.header.protocol = RouteProtocol::Ospf;
        observe(&mut answers, &specific, &own);
        assert_eq!(answers[&key].as_ref().unwrap().prefix_len, 32);
        assert_eq!(answers[&other], None);
    }

    fn host_route() -> RouteMessage {
        RouteMessageBuilder::<Ipv4Addr>::new()
            .table_id(254)
            .destination_prefix(Ipv4Addr::new(192, 0, 2, 1), 32)
            .output_interface(7)
            .build()
    }

    fn resolve(rows: &[RouteMessage]) -> Option<Cover> {
        let key = Key {
            table: 254,
            addr: "192.0.2.1".parse().unwrap(),
        };
        let mut answers = BTreeMap::from([(key, None)]);
        for row in rows {
            observe(&mut answers, row, &Ignore::default());
        }
        answers.remove(&key).unwrap()
    }

    #[test]
    fn a_leg_that_cannot_be_copied_is_still_live() {
        // `encap mpls 16 via ...`, as LDP or segment routing installs it.
        let mut labeled = host_route();
        labeled.attributes.push(RouteAttribute::Encap(Vec::new()));
        // Only RTA_NH_ID, as with net.ipv4.nexthop_compat_mode = 0.
        let mut object = host_route();
        object
            .attributes
            .retain(|attr| !matches!(attr, RouteAttribute::Oif(_)));
        object.attributes.push(RouteAttribute::NhId(9));
        let mut hop = RouteNextHop::default();
        hop.interface_index = 7;
        hop.attributes.push(RouteAttribute::Encap(Vec::new()));
        let mut balanced = host_route();
        balanced
            .attributes
            .push(RouteAttribute::MultiPath(vec![hop]));
        for row in [labeled, object, balanced] {
            let cover = resolve(&[row]).unwrap();
            assert!(cover.live && cover.members.is_empty(), "{cover:?}");
        }
        let mut down = host_route();
        down.header.flags |= RouteFlags::Linkdown;
        assert!(!resolve(&[down]).unwrap().live);
    }

    #[test]
    fn a_route_linux_skips_does_not_hide_the_one_behind_it() {
        let mut backup = host_route();
        backup.attributes.push(RouteAttribute::Priority(200));
        let mut dead = host_route();
        dead.header.flags |= RouteFlags::Dead | RouteFlags::Linkdown;
        assert_eq!(resolve(std::slice::from_ref(&dead)), None);
        let cover = resolve(&[dead, backup.clone()]).unwrap();
        assert!(cover.live && cover.metric == 200);
        let mut hop = RouteNextHop::default();
        hop.interface_index = 7;
        hop.flags = RouteNextHopFlags::Dead | RouteNextHopFlags::Linkdown;
        let mut dead = host_route();
        dead.attributes
            .push(RouteAttribute::MultiPath(vec![hop.clone(), hop]));
        assert_eq!(resolve(&[dead, backup]).unwrap().metric, 200);
    }
}
