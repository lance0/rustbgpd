//! Evidence for a negative route reread. A successful multipart IPv6 dump
//! can omit live rows if an add follows a deletion between parts. The usual
//! coalescing event channel cannot prove a quiet read: it drops on overflow.
use std::io;
use std::time::Duration;

use netlink_packet_route::RouteNetlinkMessage;
use rtnetlink::packet_core::{NetlinkMessage, NetlinkPayload};
use rtnetlink::sys::{Socket, protocols::NETLINK_ROUTE};
use tokio::time::Instant;

use super::{KernelRouteEventKind, RTNLGRP_IPV6_ROUTE, parse_kernel_route_event};

pub(crate) const BACKOFF: Duration = Duration::from_secs(30);
pub(crate) const UNCLEAR: &str = "unclear IPv6 route reread";

#[derive(Default)]
pub(crate) struct Retry {
    waiting: Option<(Instant, String)>,
}

impl Retry {
    pub(crate) fn ready(&self) -> Result<(), String> {
        if let Some((until, reason)) = &self.waiting
            && Instant::now() < *until
        {
            return Err(reason.clone());
        }
        Ok(())
    }
    /// Subscribe before sending the request, and stop accepting messages
    /// after DONE. A busy table cannot keep the drain open indefinitely.
    pub(crate) async fn read<T>(
        &mut self,
        watched: impl Fn(u32) -> bool,
        read: impl Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        self.ready()?;
        let socket = subscribe().map_err(|e| self.defer(&e))?;
        let answer = read.await?;
        let quiet = finish(&socket, watched);
        #[cfg(test)]
        let quiet = tests::ignore_other_programs(quiet);
        quiet.map_err(|e| self.defer(&e))?;
        self.waiting = None;
        Ok(answer)
    }

    #[cfg(test)]
    pub(crate) fn hold(&mut self) {
        self.defer(&io::Error::other("table 254 changed during dump"));
    }

    fn defer(&mut self, cause: &io::Error) -> String {
        let reason = format!("{UNCLEAR}: {cause}; retry in 30s");
        self.waiting = Some((Instant::now() + BACKOFF, reason.clone()));
        reason
    }
}

fn subscribe() -> io::Result<Socket> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.add_membership(RTNLGRP_IPV6_ROUTE)?;
    Ok(socket)
}

fn finish(socket: &Socket, watched: impl Fn(u32) -> bool) -> io::Result<()> {
    socket.drop_membership(RTNLGRP_IPV6_ROUTE)?;
    let mut buf = vec![0; 16 * 1024];
    loop {
        let mut target = buf.as_mut_slice();
        match socket.recv_from(&mut target, libc::MSG_DONTWAIT | libc::MSG_TRUNC) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e),
            Ok((n, sender)) if n > 0 && n <= buf.len() && sender.port_number() == 0 => {
                check_datagram(&buf[..n], &watched)?;
            }
            Ok(_) => {
                return Err(io::Error::other(
                    "truncated or unexpected route notification",
                ));
            }
        }
    }
}

fn check_datagram(mut bytes: &[u8], watched: &impl Fn(u32) -> bool) -> io::Result<()> {
    while !bytes.is_empty() {
        let message =
            NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes).map_err(io::Error::other)?;
        let size = (message.header.length as usize).next_multiple_of(4);
        if size < 16 || size > bytes.len() {
            return Err(io::Error::other("invalid route notification length"));
        }
        match message.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => {
                let table = parse_kernel_route_event(KernelRouteEventKind::New, &route).table_id;
                if watched(table) {
                    return Err(io::Error::other(format!(
                        "table {table} changed during dump"
                    )));
                }
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelRoute(_)) => (),
            _ => return Err(io::Error::other("lost route notification continuity")),
        }
        bytes = &bytes[size..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_route::route::{RouteAttribute, RouteMessage};

    /// A unit test shares the main table of its host with other programs, also
    /// if its own kernel is a mock. They can add routes at any time. A network
    /// namespace belongs to one test, so there the answer counts.
    pub(super) fn ignore_other_programs(quiet: io::Result<()>) -> io::Result<()> {
        quiet.or_else(|error| {
            let busy = error.to_string() == "table 254 changed during dump";
            if busy && std::env::var_os("EVPN_LINUX_NETNS").is_none() {
                Ok(())
            } else {
                Err(error)
            }
        })
    }

    fn wire(payload: NetlinkPayload<RouteNetlinkMessage>) -> Vec<u8> {
        let mut message =
            NetlinkMessage::new(rtnetlink::packet_core::NetlinkHeader::default(), payload);
        message.finalize();
        let mut data = vec![0; message.buffer_len().next_multiple_of(4)];
        message.serialize(&mut data);
        data
    }

    #[test]
    fn only_same_table_adds_and_replacements_invalidate_a_complete_read() {
        let mut route = RouteMessage::default();
        route.header.address_family = netlink_packet_route::AddressFamily::Inet6;
        route.attributes.push(RouteAttribute::Table(1000));
        let mut data = wire(NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelRoute(
            route.clone(),
        )));
        check_datagram(&data, &|t| t == 1000).unwrap();
        data.extend(wire(NetlinkPayload::InnerMessage(
            RouteNetlinkMessage::NewRoute(route),
        )));
        check_datagram(&data, &|t| t == 1001).unwrap();
        assert!(check_datagram(&data, &|t| t == 1000).is_err());
        assert!(check_datagram(&data[..data.len() - 1], &|_| false).is_err());
        assert!(check_datagram(&wire(NetlinkPayload::Overrun(Vec::new())), &|_| false).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn lost_notifications_hold_the_reason_and_delay_the_next_read() {
        let mut retry = Retry::default();
        let reason = retry.defer(&io::Error::from_raw_os_error(libc::ENOBUFS));
        assert!(reason.contains(UNCLEAR));
        let result: Result<(), _> = retry
            .read(|_| true, async { panic!("read during cooldown") })
            .await;
        assert_eq!(result.unwrap_err(), reason);
        tokio::time::advance(BACKOFF).await;
        assert_eq!(retry.read(|_| false, async { Ok(42) }).await.unwrap(), 42);
    }
}
