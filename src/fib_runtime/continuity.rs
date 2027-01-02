//! A full read plus an unbroken run of our own acknowledged operations.
//!
//! `RTM_F_FIB_MATCH` is a destination lookup under the policy rules. It cannot
//! enumerate aliases, nor select an arbitrary stand-alone table by number.
//! Instead subscribe *before* the dump, and drain directly to EAGAIN before
//! using the result. The coalesced drift channel cannot serve this purpose:
//! it discards messages on overflow and does not carry forwarding values.

use netlink_packet_route::route::{RouteAttribute, RouteType};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::sys::{Socket, protocols::NETLINK_ROUTE};

use super::{
    FibOp, extract_gateway_and_order, extract_metric, extract_prefix, extract_table_id, op_route,
};
use crate::kernel_route_notify::{RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE, RTNLGRP_LINK};

pub(super) struct Continuity {
    socket: Socket,
    buffer: Vec<u8>,
    // Only recursive mode needs to tolerate IGP churn between exact reads.
    reservations: Vec<(u32, u32)>,
}

impl Continuity {
    pub(super) fn subscribe(tables: &[super::FibTableConfig]) -> std::io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.add_membership(RTNLGRP_IPV4_ROUTE)?;
        socket.add_membership(RTNLGRP_IPV6_ROUTE)?;
        // IPv4 routes that leave with their interface send no RTM_DELROUTE.
        socket.add_membership(RTNLGRP_LINK)?;
        Ok(Self {
            socket,
            buffer: vec![0; 16 * 1024],
            reservations: if tables.iter().any(|t| t.resolve_via_table.is_some()) {
                tables.iter().map(|t| (t.table_id, t.metric)).collect()
            } else {
                Vec::new()
            },
        })
    }

    /// A successful write must have exactly one matching multicast echo
    /// before its ACK. A second row, even a BGP alias at the same key, an
    /// ENOBUFS, truncation, link change or missing echo invalidates the proof.
    /// A route outside every reservation cannot be one of the aliases we
    /// compared. Bound the drain even under continuous unrelated traffic.
    pub(super) fn current(&mut self, mut expected: Option<&FibOp>) -> bool {
        for _ in 0..256 {
            let mut destination = self.buffer.as_mut_slice();
            match self
                .socket
                .recv_from(&mut destination, libc::MSG_DONTWAIT | libc::MSG_TRUNC)
            {
                Err(e) => return e.kind() == std::io::ErrorKind::WouldBlock && expected.is_none(),
                Ok((size, sender)) => {
                    if sender.port_number() != 0 || size > self.buffer.len() {
                        return false;
                    }
                    let bytes = &self.buffer[..size];
                    if !self.reservations.is_empty()
                        && outside_reservations(bytes, &self.reservations)
                    {
                        continue;
                    }
                    if !expected.take().is_some_and(|op| matches_echo(bytes, op)) {
                        return false;
                    }
                }
            }
        }
        false
    }
}

fn outside_reservations(bytes: &[u8], reservations: &[(u32, u32)]) -> bool {
    let Ok(message) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes) else {
        return false;
    };
    if (message.header.length as usize).next_multiple_of(4) != bytes.len() {
        return false;
    }
    let (row, removed) = match message.payload {
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(row)) => (row, false),
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelRoute(row)) => (row, true),
        _ => return false,
    };
    // Removing an interface's last IPv4 address also flushes the routes over
    // it. Linux reports only the address's own routes, as with `ip addr del`.
    let address_removed = removed
        && row.header.kind == RouteType::Local
        && row.header.address_family == AddressFamily::Inet;
    !address_removed && !reservations.contains(&(extract_table_id(&row), extract_metric(&row)))
}

fn matches_echo(bytes: &[u8], op: &FibOp) -> bool {
    let Ok(message) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes) else {
        return false;
    };
    if (message.header.length as usize).next_multiple_of(4) != bytes.len() {
        return false;
    }
    let ((
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(row)),
        FibOp::Add(_) | FibOp::Replace { .. },
    )
    | (NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelRoute(row)), FibOp::Remove(_))) =
        (message.payload, op)
    else {
        return false;
    };
    let route = op_route(op);
    u8::from(row.header.protocol) == route.protocol
        && row.header.tos == 0
        && row.header.source_prefix_length == 0
        && extract_table_id(&row) == route.key.table_id
        && extract_metric(&row) == route.key.metric
        && extract_prefix(&row) == Some(route.key.prefix)
        && !row
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::NhId(_)))
        && extract_gateway_and_order(&row)
            .is_some_and(|(target, reordered)| !reordered && target == route.target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::route::RouteMessage;

    #[test]
    fn only_unrelated_routes_keep_the_proof() {
        let keeps = |table, kind, family, message: fn(RouteMessage) -> RouteNetlinkMessage| {
            let mut row = RouteMessage::default();
            row.header.address_family = family;
            row.header.table = table;
            row.header.kind = kind;
            let mut message = NetlinkMessage::from(message(row));
            message.finalize();
            let mut bytes = vec![0; message.buffer_len()];
            message.serialize(&mut bytes);
            outside_reservations(&bytes, &[(100, 0)])
        };
        let (v4, v6) = (AddressFamily::Inet, AddressFamily::Inet6);
        let (added, removed) = (RouteNetlinkMessage::NewRoute, RouteNetlinkMessage::DelRoute);
        assert!(keeps(254, RouteType::Unicast, v4, removed));
        assert!(!keeps(100, RouteType::Unicast, v4, removed));
        // An address left: Linux may have dropped our routes without a word.
        assert!(!keeps(255, RouteType::Local, v4, removed));
        assert!(keeps(255, RouteType::Local, v4, added));
        assert!(keeps(255, RouteType::Local, v6, removed));
    }
}
