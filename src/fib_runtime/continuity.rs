//! A full read plus an unbroken run of our own acknowledged operations.
//!
//! `RTM_F_FIB_MATCH` is a destination lookup under the policy rules. It cannot
//! enumerate aliases, nor select an arbitrary stand-alone table by number.
//! Instead subscribe *before* the dump, and drain directly to EAGAIN before
//! using the result. The coalesced drift channel cannot serve this purpose:
//! it discards messages on overflow and does not carry forwarding values.

use netlink_packet_route::RouteNetlinkMessage;
use netlink_packet_route::route::RouteAttribute;
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::sys::{Socket, protocols::NETLINK_ROUTE};

use super::{
    FibOp, extract_gateway_and_order, extract_metric, extract_prefix, extract_table_id, op_route,
};
use crate::kernel_route_notify::{RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE, RTNLGRP_LINK};

pub(super) struct Continuity {
    socket: Socket,
    buffer: Vec<u8>,
}

impl Continuity {
    pub(super) fn subscribe() -> std::io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.add_membership(RTNLGRP_IPV4_ROUTE)?;
        socket.add_membership(RTNLGRP_IPV6_ROUTE)?;
        // IPv4 routes that leave with their interface send no RTM_DELROUTE.
        socket.add_membership(RTNLGRP_LINK)?;
        Ok(Self {
            socket,
            buffer: vec![0; 16 * 1024],
        })
    }

    /// A successful write must have exactly one matching multicast echo
    /// before its ACK. A second row, even a BGP alias at the same key, an
    /// unrelated mutation, ENOBUFS, truncation, or a missing echo invalidates
    /// the whole proof. Bound the work to one datagram and an empty read.
    pub(super) fn current(&mut self, mut expected: Option<&FibOp>) -> bool {
        loop {
            let mut destination = self.buffer.as_mut_slice();
            match self
                .socket
                .recv_from(&mut destination, libc::MSG_DONTWAIT | libc::MSG_TRUNC)
            {
                Err(e) => return e.kind() == std::io::ErrorKind::WouldBlock && expected.is_none(),
                Ok((size, sender)) => {
                    let Some(op) = expected.take() else {
                        return false;
                    };
                    if sender.port_number() != 0
                        || size > self.buffer.len()
                        || !matches_echo(&self.buffer[..size], op)
                    {
                        return false;
                    }
                }
            }
        }
    }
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
