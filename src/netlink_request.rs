//! Shared `NETLINK_ROUTE` request-socket lifecycle and reply classification
//! for the general-FIB and BLACKHOLE reconcilers.
//!
//! Both workers program routes on a dedicated socket and share one accounting
//! rule: a write is confirmed only by an explicit positive ACK, and a dump only
//! by an uninterrupted `NLMSG_DONE`. Anything else leaves the kernel outcome
//! unknown, so the worker retires the socket and settles ownership from a
//! fresh snapshot. Per-request deadlines stay with each worker.

use std::pin::Pin;

use futures::Stream;
use netlink_packet_route::RouteNetlinkMessage;
use rtnetlink::packet_core::NetlinkMessage;

use crate::kernel_route_notify::RouteDumpCapability;

/// A request handle plus the task driving its connection. Dropping the bundle
/// aborts the driver, retiring replies that can no longer be matched.
pub(crate) struct RequestSocket {
    handle: rtnetlink::Handle,
    driver: tokio::task::JoinHandle<()>,
}

impl RequestSocket {
    /// Open a request socket with explicit ACK and DONE forwarding; without
    /// those flags netlink-proto consumes the terminators, leaving a dead
    /// connection indistinguishable from a clean reply.
    ///
    /// `strict_table_filtering` asks for `NETLINK_GET_STRICT_CHK`. Older
    /// kernels reject it, which degrades route dumps to the full families
    /// instead of failing setup.
    pub(crate) fn connect(
        actor: &str,
        strict_table_filtering: bool,
    ) -> Result<(Self, RouteDumpCapability), String> {
        use rtnetlink::sys::AsyncSocket;

        let (mut connection, handle, _messages) =
            rtnetlink::new_connection().map_err(|error| format!("open NETLINK_ROUTE: {error}"))?;
        connection.set_forward_ack(true);
        connection.set_forward_done(true);
        let capability = if strict_table_filtering {
            match connection
                .socket_mut()
                .socket_mut()
                .set_netlink_get_strict_chk(true)
            {
                Ok(()) => RouteDumpCapability::KernelTableFiltered,
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        actor,
                        "kernel rejected strict netlink dump checking; route snapshots \
                         degrade to full IPv4 and IPv6 dumps"
                    );
                    RouteDumpCapability::GlobalOnly
                }
            }
        } else {
            RouteDumpCapability::GlobalOnly
        };
        Ok((
            Self {
                handle,
                driver: tokio::spawn(connection),
            },
            capability,
        ))
    }

    pub(crate) fn handle(&self) -> &rtnetlink::Handle {
        &self.handle
    }

    #[cfg(test)]
    pub(crate) fn from_parts(
        handle: rtnetlink::Handle,
        driver: tokio::task::JoinHandle<()>,
    ) -> Self {
        Self { handle, driver }
    }
}

impl Drop for RequestSocket {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Outcome of one kernel programming request.
#[derive(Debug)]
pub(crate) enum RequestOutcome {
    Confirmed,
    Rejected(rtnetlink::Error),
    /// The request message could not be built; nothing was sent.
    Build(String),
    /// The request was never submitted; the kernel state is unchanged.
    NotSent(String),
    /// The reply stream ended without a positive acknowledgement.
    Unconfirmed(String),
}

impl RequestOutcome {
    /// Whether the request may still be pending on a socket whose reply can no
    /// longer be matched.
    pub(crate) fn retires_socket(&self) -> bool {
        matches!(self, Self::NotSent(_) | Self::Unconfirmed(_))
    }
}

/// Send one route request and require an explicit positive ACK.
///
/// `delete` makes an absent-row errno the idempotent success it has always
/// been; the same errno on any other operation stays a rejection.
pub(crate) async fn request_route_ack(
    handle: &rtnetlink::Handle,
    message: NetlinkMessage<RouteNetlinkMessage>,
    action: &str,
    delete: bool,
) -> RequestOutcome {
    let mut handle = handle.clone();
    let responses = match handle.request(message) {
        Ok(responses) => responses,
        Err(error) => {
            // Nothing was submitted, so the kernel state is unchanged.
            return RequestOutcome::NotSent(format!(
                "kernel route {action} request could not be sent: {error}"
            ));
        }
    };
    let mut responses = std::pin::pin!(responses);
    confirm_ack(responses.as_mut(), action, delete).await
}

/// Require an explicit positive ACK; an ended stream may already have applied
/// the request, so it is never success.
async fn confirm_ack<S>(mut responses: Pin<&mut S>, action: &str, delete: bool) -> RequestOutcome
where
    S: Stream<Item = NetlinkMessage<RouteNetlinkMessage>> + ?Sized,
{
    use futures::StreamExt;
    use rtnetlink::packet_core::NetlinkPayload;

    while let Some(response) = responses.next().await {
        let NetlinkPayload::Error(error) = response.payload else {
            continue;
        };
        // A positive ACK is `NLMSG_ERROR` with no code; a kernel NACK carries
        // the errno.
        if error.code.is_none() {
            return RequestOutcome::Confirmed;
        }
        let error = rtnetlink::Error::NetlinkError(error);
        if delete && is_idempotent_route_delete(&error) {
            return RequestOutcome::Confirmed;
        }
        return RequestOutcome::Rejected(error);
    }
    RequestOutcome::Unconfirmed(format!(
        "kernel {action} reply ended without a positive acknowledgement"
    ))
}

fn is_idempotent_route_delete(err: &rtnetlink::Error) -> bool {
    matches!(
        netlink_errno(err),
        Some(code) if code == libc::ENOENT || code == libc::ESRCH
    )
}

fn netlink_errno(err: &rtnetlink::Error) -> Option<i32> {
    match err {
        rtnetlink::Error::NetlinkError(msg) => Some(msg.raw_code().unsigned_abs().cast_signed()),
        _ => None,
    }
}

/// Why one route dump did not complete.
#[derive(Debug)]
pub(crate) enum DumpError {
    /// The reply stream ended or timed out before `NLMSG_DONE`, so the
    /// snapshot is partial.
    Incomplete(String),
    /// The dump request was never submitted; the kernel state is unchanged.
    NotSent(String),
    /// The kernel rejected the dump request.
    Kernel(String),
}

impl std::fmt::Display for DumpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Incomplete(message) | Self::NotSent(message) | Self::Kernel(message) => {
                f.write_str(message)
            }
        }
    }
}

impl DumpError {
    /// Whether the reply stream is in an unknown position, so the socket must
    /// be retired before its next use.
    pub(crate) fn retires_socket(&self) -> bool {
        matches!(self, Self::Incomplete(_) | Self::NotSent(_))
    }
}

/// Send one route-dump request.
pub(crate) fn request_dump(
    handle: &rtnetlink::Handle,
    label: &str,
    query: netlink_packet_route::route::RouteMessage,
) -> Result<impl Stream<Item = NetlinkMessage<RouteNetlinkMessage>>, DumpError> {
    use netlink_packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_core::{NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage};

    let mut message = NetlinkMessage::from(RouteNetlinkMessage::GetRoute(query));
    message.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    let mut handle = handle.clone();
    handle.request(message).map_err(|error| {
        DumpError::NotSent(format!(
            "kernel {label} route dump request could not be sent: {error}"
        ))
    })
}

/// Terminal status of one dump reply. `None` means more route messages may
/// follow; `Some(Ok(()))` is a clean `NLMSG_DONE`; anything else leaves the
/// snapshot unsafe to diff ownership against.
pub(crate) fn dump_terminal(
    message: &NetlinkMessage<RouteNetlinkMessage>,
    label: &str,
) -> Option<Result<(), DumpError>> {
    use netlink_packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_core::{NLM_F_DUMP_INTR, NetlinkPayload};

    if message.header.flags & NLM_F_DUMP_INTR != 0 {
        return Some(Err(DumpError::Incomplete(format!(
            "kernel {label} route dump was interrupted (NLM_F_DUMP_INTR)"
        ))));
    }
    match &message.payload {
        NetlinkPayload::Done(done) if done.code == 0 => Some(Ok(())),
        NetlinkPayload::Done(done) => Some(Err(DumpError::Incomplete(format!(
            "kernel {label} route dump ended with status {}",
            done.code
        )))),
        NetlinkPayload::Error(error) if error.code.is_none() => Some(Err(DumpError::Incomplete(
            format!("kernel {label} route dump: acknowledged without NLMSG_DONE"),
        ))),
        NetlinkPayload::Error(error) => Some(Err(DumpError::Kernel(format!(
            "kernel {label} route dump: {error}"
        )))),
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(_)) | NetlinkPayload::Noop => {
            None
        }
        NetlinkPayload::Overrun(_) => Some(Err(DumpError::Incomplete(format!(
            "kernel {label} route dump overran; one or more route messages were lost"
        )))),
        NetlinkPayload::InnerMessage(_) => Some(Err(DumpError::Kernel(format!(
            "kernel {label} route dump returned an unexpected route message"
        )))),
        _ => Some(Err(DumpError::Kernel(format!(
            "kernel {label} route dump returned an unexpected netlink response"
        )))),
    }
}

/// The dump reply stream ended before its `NLMSG_DONE`.
pub(crate) fn dump_ended(label: &str) -> DumpError {
    DumpError::Incomplete(format!(
        "kernel {label} route dump ended without NLMSG_DONE"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroI32;

    use netlink_packet_route::RouteNetlinkMessage;
    use rtnetlink::packet_core::{
        DoneMessage, ErrorMessage, NLM_F_DUMP_INTR, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };

    fn nack(code: i32) -> NetlinkMessage<RouteNetlinkMessage> {
        let mut error = ErrorMessage::default();
        error.code = NonZeroI32::new(code);
        NetlinkMessage::new(NetlinkHeader::default(), NetlinkPayload::Error(error))
    }

    #[tokio::test]
    async fn confirm_ack_requires_a_positive_ack() {
        let mut header = NetlinkHeader::default();
        header.sequence_number = 1;
        let ack = NetlinkMessage::new(header, NetlinkPayload::Error(ErrorMessage::default()));
        let mut responses = std::pin::pin!(futures::stream::iter([ack]));
        assert!(matches!(
            confirm_ack(responses.as_mut(), "add", false).await,
            RequestOutcome::Confirmed
        ));

        let mut empty =
            std::pin::pin!(futures::stream::empty::<NetlinkMessage<RouteNetlinkMessage>>());
        assert!(matches!(
            confirm_ack(empty.as_mut(), "add", false).await,
            RequestOutcome::Unconfirmed(_)
        ));
    }

    #[tokio::test]
    async fn confirm_ack_keeps_nacks_and_idempotent_delete() {
        let mut eexist = std::pin::pin!(futures::stream::iter([nack(-libc::EEXIST)]));
        assert!(matches!(
            confirm_ack(eexist.as_mut(), "add", false).await,
            RequestOutcome::Rejected(_)
        ));

        let mut absent = std::pin::pin!(futures::stream::iter([nack(-libc::ENOENT)]));
        assert!(matches!(
            confirm_ack(absent.as_mut(), "del", true).await,
            RequestOutcome::Confirmed
        ));

        let mut absent_install = std::pin::pin!(futures::stream::iter([nack(-libc::ENOENT)]));
        assert!(matches!(
            confirm_ack(absent_install.as_mut(), "add", false).await,
            RequestOutcome::Rejected(_)
        ));

        let mut stale = std::pin::pin!(futures::stream::iter([nack(-libc::ESRCH)]));
        assert!(matches!(
            confirm_ack(stale.as_mut(), "del", true).await,
            RequestOutcome::Confirmed
        ));

        let mut denied = std::pin::pin!(futures::stream::iter([nack(-libc::EPERM)]));
        assert!(matches!(
            confirm_ack(denied.as_mut(), "del", true).await,
            RequestOutcome::Rejected(_)
        ));
    }

    #[test]
    fn dump_ack_without_done_retires_socket_but_nack_does_not() {
        let ack = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::default()),
        );
        for (reply, retire) in [(ack, true), (nack(-libc::EPERM), false)] {
            let error = dump_terminal(&reply, "IPv4").unwrap().unwrap_err();
            assert_eq!(error.retires_socket(), retire, "{error}");
        }
    }

    #[test]
    #[allow(
        clippy::field_reassign_with_default,
        reason = "DoneMessage is non-exhaustive outside netlink-packet-core"
    )]
    fn dump_terminal_rejects_incomplete_terminals() {
        let done = |code: i32, flags: u16| {
            let mut header = NetlinkHeader::default();
            header.flags = flags;
            let mut done = DoneMessage::default();
            done.code = code;
            NetlinkMessage::new(header, NetlinkPayload::Done(done))
        };
        assert!(matches!(dump_terminal(&done(0, 0), "IPv4"), Some(Ok(()))));
        assert!(matches!(
            dump_terminal(&done(0, NLM_F_DUMP_INTR), "IPv4"),
            Some(Err(DumpError::Incomplete(message))) if message.contains("NLM_F_DUMP_INTR")
        ));
        assert!(matches!(
            dump_terminal(&done(-libc::EIO, 0), "IPv4"),
            Some(Err(DumpError::Incomplete(_)))
        ));

        let route = rtnetlink::RouteMessageBuilder::<std::net::Ipv4Addr>::new()
            .destination_prefix(std::net::Ipv4Addr::new(192, 0, 2, 0), 24)
            .build();
        let mut data = done(0, 0);
        data.payload = NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route));
        assert!(dump_terminal(&data, "IPv4").is_none());
        data.header.flags = NLM_F_DUMP_INTR;
        assert!(matches!(
            dump_terminal(&data, "IPv4"),
            Some(Err(DumpError::Incomplete(_)))
        ));
    }
}
