//! Bounded, replaceable netlink transport over the shared `NETLINK_ROUTE`
//! request socket.
//!
//! FDB writes, FDB preflight reads, and FDB/L3 dumps use this socket.
//! Replacing it does not interrupt the multicast neighbour, route or link
//! feeds on the observer connection. L3 writes still use the observer handle.
//!
//! Reply accounting lives in [`super::netlink_request`]: a write succeeds
//! only on a positive ACK, and a dump only on a clean `NLMSG_DONE`; every
//! admitted request without a confirmed outcome is
//! [`DataplaneError::Unconfirmed`].

use std::time::Duration;

#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicU64, Ordering};

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::link::LinkMessage;
use netlink_packet_route::neighbour::NeighbourMessage;
use netlink_packet_route::route::RouteMessage;
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::Handle;
use tokio::time::{Instant, timeout_at};

use super::netlink_request::{self, DumpError, RequestOutcome, RequestSocket};
use crate::error::DataplaneError;

/// Deadline for one mutation.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Deadline for one multipart dump or preflight read.
pub(crate) const DUMP_TIMEOUT: Duration = Duration::from_secs(30);
/// Deadline for one exact `RTM_GETNEIGH` key lookup, or one link by index.
pub(super) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Deadline for all requests about one L3 row that a full read left out.
pub(super) const SKIPPED_L3_ROW_TIMEOUT: Duration = Duration::from_secs(1);

/// Debug-build instrumentation: what one FDB request socket asked the
/// kernel, counted at the netlink request boundary.
#[cfg(debug_assertions)]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FdbRequestCounts {
    /// `AF_BRIDGE` `GetNeighbour` dumps sent through this socket.
    pub host_dumps: u64,
    /// Single-row `RTM_GETNEIGH` and `RTM_GETROUTE` lookups sent through
    /// this socket.
    pub lookups: u64,
    /// Port-scoped bridge VLAN database reads taken by the guard.
    pub vlan_scans: u64,
}

#[cfg(debug_assertions)]
#[derive(Debug, Default)]
struct RequestCounters {
    host_dumps: AtomicU64,
    lookups: AtomicU64,
    vlan_scans: AtomicU64,
}

#[cfg(debug_assertions)]
impl RequestCounters {
    fn view(&self) -> FdbRequestCounts {
        FdbRequestCounts {
            host_dumps: self.host_dumps.load(Ordering::Relaxed),
            lookups: self.lookups.load(Ordering::Relaxed),
            vlan_scans: self.vlan_scans.load(Ordering::Relaxed),
        }
    }

    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Bridge-FDB mutation shape; the adapter owns the flags and deadlines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FdbWrite {
    Add,
    Replace,
    Append,
    Delete,
}

/// Bridge-port link mutation shape; the adapter owns the flags and deadlines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LinkWrite {
    /// `RTM_NEWLINK` with `NLM_F_REQUEST | NLM_F_ACK` (matches `LinkHandle::set_port`).
    SetPort,
    /// `RTM_SETLINK` with `NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE`
    /// (matches `LinkHandle::set`).
    SetLink,
}

/// One dedicated `NETLINK_ROUTE` connection for FDB writes and dumps.
pub(crate) struct FdbRequest {
    socket: Option<RequestSocket>,
    #[cfg(debug_assertions)]
    counters: RequestCounters,
}

impl FdbRequest {
    /// # Errors
    /// [`DataplaneError::Io`] if the kernel refuses the socket.
    pub(crate) fn connect() -> Result<Self, DataplaneError> {
        let (socket, _) = RequestSocket::connect("evpn-fdb", false)
            .map_err(|detail| DataplaneError::Io(std::io::Error::other(detail)))?;
        Ok(Self {
            socket: Some(socket),
            #[cfg(debug_assertions)]
            counters: RequestCounters::default(),
        })
    }

    /// The live handle, reconnecting after a retirement.
    fn current(&mut self) -> Result<Handle, DataplaneError> {
        if let Some(socket) = &self.socket {
            return Ok(socket.handle().clone());
        }
        let (socket, _) = RequestSocket::connect("evpn-fdb", false)
            .map_err(|detail| DataplaneError::Io(std::io::Error::other(detail)))?;
        let handle = socket.handle().clone();
        self.socket = Some(socket);
        Ok(handle)
    }

    /// Debug-build instrumentation: request counts at the netlink boundary.
    #[cfg(debug_assertions)]
    pub(crate) fn counts(&self) -> FdbRequestCounts {
        self.counters.view()
    }

    /// Debug-build instrumentation: one port-scoped bridge VLAN read.
    #[cfg(debug_assertions)]
    pub(crate) fn note_vlan_scan(&self) {
        RequestCounters::bump(&self.counters.vlan_scans);
    }

    /// Test-only: wrap an externally driven handle. The placeholder driver
    /// never polls the connection the test owns.
    #[cfg(test)]
    pub(super) fn from_handle(handle: Handle) -> Self {
        let driver = tokio::spawn(std::future::pending::<()>());
        Self {
            socket: Some(RequestSocket::from_parts(handle, driver)),
            #[cfg(debug_assertions)]
            counters: RequestCounters::default(),
        }
    }

    /// Test-only: true after `retire()` dropped the active request socket.
    #[cfg(test)]
    pub(super) fn is_retired(&self) -> bool {
        self.socket.is_none()
    }

    /// Close this connection and await its driver. The observer connection
    /// and its feeds are untouched.
    pub(crate) async fn retire(&mut self) {
        if let Some(mut socket) = self.socket.take() {
            socket.retire().await;
        }
    }

    /// Program one bridge-FDB neighbour mutation.
    ///
    /// A delete treats an absent row as success. A NACK is classified with
    /// the same errno mapping as every other FDB write.
    ///
    /// # Errors
    /// [`DataplaneError::Io`] when the request was not submitted,
    /// [`DataplaneError::Unconfirmed`] when it was admitted but no ACK
    /// arrived, or the classified kernel error.
    pub(super) async fn write_neighbour(
        &mut self,
        mode: FdbWrite,
        message: NeighbourMessage,
    ) -> Result<(), DataplaneError> {
        self.write_neighbour_with(mode, message, super::fdb::classify_apply_error)
            .await
    }

    /// Use the caller's diagnostic for a kernel rejection. Deadlines, ACK
    /// handling, and socket retirement are identical for all FDB writes.
    pub(super) async fn write_neighbour_with(
        &mut self,
        mode: FdbWrite,
        message: NeighbourMessage,
        rejected: impl FnOnce(&rtnetlink::Error) -> DataplaneError,
    ) -> Result<(), DataplaneError> {
        let (inner, flags, action, delete) = match mode {
            FdbWrite::Add => (
                RouteNetlinkMessage::NewNeighbour(message),
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                "add",
                false,
            ),
            FdbWrite::Replace => (
                RouteNetlinkMessage::NewNeighbour(message),
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                "replace",
                false,
            ),
            FdbWrite::Append => (
                RouteNetlinkMessage::NewNeighbour(message),
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_APPEND,
                "append",
                false,
            ),
            FdbWrite::Delete => (
                RouteNetlinkMessage::DelNeighbour(message),
                NLM_F_REQUEST | NLM_F_ACK,
                "del",
                true,
            ),
        };
        let mut message = NetlinkMessage::from(inner);
        message.header.flags = flags;

        let handle = self.current()?;
        let Ok(outcome) = timeout_at(
            Instant::now() + WRITE_TIMEOUT,
            netlink_request::request_route_ack(&handle, message, action, delete),
        )
        .await
        else {
            self.retire().await;
            return Err(DataplaneError::Unconfirmed(
                "no ACK before the write deadline".to_owned(),
            ));
        };
        if outcome.retires_socket() {
            self.retire().await;
        }
        match outcome {
            RequestOutcome::Confirmed => Ok(()),
            RequestOutcome::Rejected(error) => Err(rejected(&error)),
            RequestOutcome::Build(detail) | RequestOutcome::NotSent(detail) => {
                Err(DataplaneError::Io(std::io::Error::other(detail)))
            }
            RequestOutcome::Unconfirmed(detail) => Err(DataplaneError::Unconfirmed(detail)),
        }
    }

    /// Program one bridge-port link mutation (`SetBumPortFlags` or
    /// `SetAcPortState`) under [`WRITE_TIMEOUT`]. A timeout or closed reply
    /// stream retires the socket and returns [`DataplaneError::Unconfirmed`].
    pub(super) async fn write_link_with(
        &mut self,
        mode: LinkWrite,
        message: LinkMessage,
        rejected: impl FnOnce(&rtnetlink::Error) -> DataplaneError,
    ) -> Result<(), DataplaneError> {
        let (inner, flags, action) = match mode {
            LinkWrite::SetPort => (
                RouteNetlinkMessage::NewLink(message),
                NLM_F_REQUEST | NLM_F_ACK,
                "link-set-port",
            ),
            LinkWrite::SetLink => (
                RouteNetlinkMessage::SetLink(message),
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
                "link-set",
            ),
        };
        let mut message = NetlinkMessage::from(inner);
        message.header.flags = flags;

        let handle = self.current()?;
        let Ok(outcome) = timeout_at(
            Instant::now() + WRITE_TIMEOUT,
            netlink_request::request_route_ack(&handle, message, action, false),
        )
        .await
        else {
            self.retire().await;
            return Err(DataplaneError::Unconfirmed(
                "no ACK before the write deadline".to_owned(),
            ));
        };
        if outcome.retires_socket() {
            self.retire().await;
        }
        match outcome {
            RequestOutcome::Confirmed => Ok(()),
            RequestOutcome::Rejected(error) => Err(rejected(&error)),
            RequestOutcome::Build(detail) | RequestOutcome::NotSent(detail) => {
                Err(DataplaneError::Io(std::io::Error::other(detail)))
            }
            RequestOutcome::Unconfirmed(detail) => Err(DataplaneError::Unconfirmed(detail)),
        }
    }

    /// One exact `RTM_GETNEIGH` key lookup (`bridge fdb get`).
    ///
    /// `Ok(None)` is the kernel's `ENOENT`: the key is provably absent.
    ///
    /// # Errors
    /// See [`Self::lookup`].
    pub(super) async fn lookup_neighbour(
        &mut self,
        label: &str,
        message: NeighbourMessage,
        deadline: Instant,
    ) -> Result<Option<NeighbourMessage>, DataplaneError> {
        #[cfg(debug_assertions)]
        RequestCounters::bump(&self.counters.lookups);
        let request = RouteNetlinkMessage::GetNeighbour(message);
        self.lookup(label, request, libc::ENOENT, deadline, |row| match row {
            RouteNetlinkMessage::NewNeighbour(row) => Some(row),
            _ => None,
        })
        .await
    }

    /// One `RTM_GETROUTE` lookup (`ip route get`).
    ///
    /// `Ok(None)` is the kernel's `ENETUNREACH`: no route covers the
    /// address.
    ///
    /// # Errors
    /// See [`Self::lookup`].
    pub(super) async fn lookup_route(
        &mut self,
        message: RouteMessage,
        deadline: Instant,
    ) -> Result<Option<RouteMessage>, DataplaneError> {
        #[cfg(debug_assertions)]
        RequestCounters::bump(&self.counters.lookups);
        let request = RouteNetlinkMessage::GetRoute(message);
        self.lookup(
            "route",
            request,
            libc::ENETUNREACH,
            deadline,
            |row| match row {
                RouteNetlinkMessage::NewRoute(row) => Some(row),
                _ => None,
            },
        )
        .await
    }

    /// One `RTM_GETLINK` lookup for a single `ifindex`.
    ///
    /// `Ok(None)` is the kernel's `ENODEV`: the device is provably absent.
    ///
    /// # Errors
    /// See [`Self::lookup`].
    pub(super) async fn lookup_link(
        &mut self,
        ifindex: u32,
        deadline: Instant,
    ) -> Result<Option<LinkMessage>, DataplaneError> {
        let mut msg = LinkMessage::default();
        msg.header.index = ifindex;
        self.lookup(
            "link",
            RouteNetlinkMessage::GetLink(msg),
            libc::ENODEV,
            deadline,
            |row| match row {
                RouteNetlinkMessage::NewLink(link) => Some(link),
                _ => None,
            },
        )
        .await
    }

    /// One single-row read. `Ok(None)` means the kernel answered with the
    /// `absent` errno. Every other failure leaves the kernel view unknown
    /// and is returned as an error — a caller guarding a write must never
    /// read an unreadable key as absent.
    ///
    /// # Errors
    /// [`DataplaneError::Io`] on submission failure or a kernel errno,
    /// [`DataplaneError::Unanswered`] when the reply stream closed or the
    /// deadline expired (retiring the socket, without claiming an unknown
    /// mutation), or [`DataplaneError::Other`] on an unexpected reply shape.
    async fn lookup<T>(
        &mut self,
        label: &str,
        request: RouteNetlinkMessage,
        absent: i32,
        deadline: Instant,
        row: impl Fn(RouteNetlinkMessage) -> Option<T>,
    ) -> Result<Option<T>, DataplaneError> {
        let mut handle = self.current()?;
        let mut message = NetlinkMessage::from(request);
        message.header.flags = NLM_F_REQUEST;
        let mut responses = handle.request(message).map_err(|error| {
            DataplaneError::Io(std::io::Error::other(format!(
                "kernel {label} lookup request could not be sent: {error}"
            )))
        })?;
        let answer = timeout_at(deadline, async {
            use futures::StreamExt;

            while let Some(response) = responses.next().await {
                match response.payload {
                    NetlinkPayload::InnerMessage(message) => {
                        if let Some(row) = row(message) {
                            return Ok(Some(row));
                        }
                    }
                    NetlinkPayload::Error(error) => {
                        return match error.code {
                            None => Err(DataplaneError::Other(format!(
                                "kernel {label} lookup was acknowledged without a row"
                            ))),
                            Some(code) if code.get() == -absent => Ok(None),
                            Some(code) => Err(std::io::Error::from_raw_os_error(
                                code.get().saturating_neg(),
                            )
                            .into()),
                        };
                    }
                    NetlinkPayload::Done(_) => {
                        return Err(DataplaneError::Other(format!(
                            "kernel {label} lookup ended without a row or an error"
                        )));
                    }
                    _ => {}
                }
            }
            Err(DataplaneError::Unconfirmed(format!(
                "kernel {label} lookup reply ended without an answer"
            )))
        })
        .await;
        // A read never leaves a mutation outstanding. An unanswered or
        // ended reply still leaves the *socket* misaligned, so retire it —
        // report `Unanswered`, not `Unconfirmed`, so callers stop the pass
        // without recording an unknown write.
        if let Ok(result) = answer {
            match result {
                Err(DataplaneError::Unconfirmed(detail)) => {
                    self.retire().await;
                    Err(DataplaneError::Unanswered(format!(
                        "kernel {label} lookup {detail}; no mutation was sent"
                    )))
                }
                other => other,
            }
        } else {
            self.retire().await;
            Err(DataplaneError::Unanswered(format!(
                "kernel {label} lookup exceeded its deadline; no mutation was sent"
            )))
        }
    }

    /// Read the ifindex the kernel gives `name` now, or `None` when no
    /// such link exists.
    ///
    /// # Errors
    /// [`DataplaneError::Other`] when the kernel gave no answer.
    pub(super) async fn link_ifindex(&mut self, name: &str) -> Result<Option<u32>, DataplaneError> {
        use futures::TryStreamExt;

        let handle = self.current()?;
        let mut links = handle.link().get().match_name(name).execute();
        match timeout_at(Instant::now() + LOOKUP_TIMEOUT, links.try_next()).await {
            Ok(Ok(Some(link))) => Ok(Some(link.header.index)),
            Ok(Err(rtnetlink::Error::NetlinkError(e))) if e.raw_code() == -libc::ENODEV => Ok(None),
            Ok(Err(e)) => Err(DataplaneError::Other(format!("link {name} read: {e}"))),
            Ok(Ok(None)) | Err(_) => {
                self.retire().await;
                Err(DataplaneError::Other(format!("link {name} read: no reply")))
            }
        }
    }

    /// Run one bounded multipart dump, staging the rows `is_row` accepts
    /// into `out` through `ingest`. `Ok(())` means `NLMSG_DONE` with code 0.
    /// On `Err`, `out` holds rows from an incomplete dump and must not be
    /// published.
    ///
    /// `label` names the surface in diagnostics; the caller owns the
    /// per-dump deadline so one settlement pass can share a budget.
    ///
    /// # Errors
    /// [`DataplaneError::Io`] before the send, or
    /// [`DataplaneError::Unconfirmed`] when the dump did not complete.
    pub(crate) async fn dump<T>(
        &mut self,
        label: &str,
        message: NetlinkMessage<RouteNetlinkMessage>,
        is_row: fn(&RouteNetlinkMessage) -> bool,
        deadline: Instant,
        out: &mut T,
        ingest: impl FnMut(&RouteNetlinkMessage, &mut T),
    ) -> Result<(), DataplaneError> {
        self.dump_with(label, message, is_row, deadline, None, out, ingest)
            .await
    }

    /// [`Self::dump`] of link rows that keeps going when the kernel flags
    /// the dump as interrupted, and says so in `interrupted`. Some links
    /// may then be missing.
    pub(super) async fn dump_links(
        &mut self,
        label: &str,
        query: LinkMessage,
        deadline: Instant,
        interrupted: &mut bool,
        links: &mut Vec<LinkMessage>,
    ) -> Result<(), DataplaneError> {
        self.dump_with(
            label,
            RouteNetlinkMessage::GetLink(query).into(),
            |row| matches!(row, RouteNetlinkMessage::NewLink(_)),
            deadline,
            Some(interrupted),
            links,
            |row, links| {
                if let RouteNetlinkMessage::NewLink(link) = row {
                    links.push(link.clone());
                }
            },
        )
        .await
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the one dump body behind the strict and the link form"
    )]
    async fn dump_with<T>(
        &mut self,
        label: &str,
        message: NetlinkMessage<RouteNetlinkMessage>,
        is_row: fn(&RouteNetlinkMessage) -> bool,
        deadline: Instant,
        interrupted: Option<&mut bool>,
        out: &mut T,
        ingest: impl FnMut(&RouteNetlinkMessage, &mut T),
    ) -> Result<(), DataplaneError> {
        #[cfg(debug_assertions)]
        if matches!(
            &message.payload,
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetNeighbour(row))
                if row.header.family == AddressFamily::Bridge
        ) {
            RequestCounters::bump(&self.counters.host_dumps);
        }
        let handle = self.current()?;
        let Ok(result) = timeout_at(
            deadline,
            netlink_request::collect_dump_message(
                &handle,
                label,
                message,
                is_row,
                interrupted,
                out,
                ingest,
            ),
        )
        .await
        else {
            self.retire().await;
            return Err(DataplaneError::Unconfirmed(format!(
                "no NLMSG_DONE for the {label} dump before its deadline"
            )));
        };
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                if error.retires_socket() {
                    self.retire().await;
                }
                Err(dump_error(error))
            }
        }
    }

    /// Re-read the cached VXLAN target on the request socket before a write.
    ///
    /// # Errors
    /// [`DataplaneError::Unanswered`] when the kernel stops answering before
    /// the deadline, [`DataplaneError::Other`] on a missing or stale target,
    /// or the link read's own error otherwise.
    pub(crate) async fn confirm_target(
        &mut self,
        target: super::links::FdbVxlanTarget,
        vni: rustbgpd_evpn::EvpnInstanceId,
    ) -> Result<(), DataplaneError> {
        let deadline = Instant::now() + DUMP_TIMEOUT;
        super::links::confirm_fdb_vxlan_target(self, target, vni, deadline).await
    }
}

fn dump_error(error: DumpError) -> DataplaneError {
    match error {
        DumpError::Incomplete(detail) => DataplaneError::Unconfirmed(detail),
        DumpError::Kernel(detail) => DataplaneError::Other(detail),
        DumpError::NotSent(detail) => DataplaneError::Io(std::io::Error::other(detail)),
    }
}

/// Neighbour-table dump for one family (`AF_BRIDGE` for FDB). The shared dump
/// sender adds `REQUEST | DUMP`.
#[must_use]
pub(crate) fn neighbour_dump(family: AddressFamily) -> NetlinkMessage<RouteNetlinkMessage> {
    let mut message = NeighbourMessage::default();
    message.header.family = family;
    NetlinkMessage::from(RouteNetlinkMessage::GetNeighbour(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::Poll;

    /// Poll `future` once so its request is queued, then leave it pending.
    async fn poll_once<F: Future + ?Sized>(mut future: Pin<&mut F>) {
        std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(_) => panic!("future completed before the connection was lost"),
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_write_is_unconfirmed_and_retires() {
        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let result = tokio::time::timeout(
            WRITE_TIMEOUT * 2,
            request.write_neighbour(FdbWrite::Delete, NeighbourMessage::default()),
        )
        .await
        .expect("write exceeded its deadline");
        assert!(
            matches!(result, Err(DataplaneError::Unconfirmed(_))),
            "unanswered write: {result:?}"
        );
        assert!(request.socket.is_none());
        drop(connection);
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_lookup_is_transient_and_never_an_unknown_write() {
        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let result = tokio::time::timeout(
            LOOKUP_TIMEOUT * 2,
            request.lookup_neighbour(
                "test",
                NeighbourMessage::default(),
                Instant::now() + LOOKUP_TIMEOUT,
            ),
        )
        .await
        .expect("lookup exceeded its deadline");
        let error = result.expect_err("unanswered lookup reported success");
        assert!(
            matches!(error, DataplaneError::Unanswered(_)),
            "a read must report Unanswered, never an unknown write: {error:?}"
        );
        assert!(error.stops_fdb_pass());
        assert_eq!(error.class(), crate::FailureClass::Transient);
        assert!(
            request.socket.is_none(),
            "misaligned socket was not retired"
        );
        drop(connection);
    }

    #[tokio::test(start_paused = true)]
    async fn silent_fdb_dump_expires_without_publishing_an_empty_snapshot() {
        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let cache = super::super::links::LinkCache::default();
        let result = tokio::time::timeout(
            DUMP_TIMEOUT * 2,
            super::super::fdb::dump_fdb(&mut request, &cache),
        )
        .await
        .expect("dump exceeded its deadline");
        assert!(result.is_err(), "silent dump published a snapshot");
        assert!(request.socket.is_none());
        drop(connection);
    }

    #[tokio::test(start_paused = true)]
    async fn closed_reply_stream_is_unconfirmed_and_retires() {
        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let mut write =
            Box::pin(request.write_neighbour(FdbWrite::Delete, NeighbourMessage::default()));
        poll_once(write.as_mut()).await;
        drop(connection);
        let error = write.await.unwrap_err();
        assert!(
            matches!(error, DataplaneError::Unconfirmed(_)),
            "closed reply stream: {error:?}"
        );
        assert!(request.socket.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn closed_reply_stream_on_lookup_is_unanswered_and_retires() {
        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let mut lookup = Box::pin(request.lookup_neighbour(
            "FDB",
            NeighbourMessage::default(),
            Instant::now() + LOOKUP_TIMEOUT,
        ));
        poll_once(lookup.as_mut()).await;
        drop(connection);
        let error = lookup.await.unwrap_err();
        assert!(
            matches!(error, DataplaneError::Unanswered(_)),
            "closed reply stream on lookup_neighbour: {error:?}"
        );
        assert!(error.stops_fdb_pass());
        assert!(request.socket.is_none());

        let Ok((connection, handle, _messages)) = rtnetlink::new_connection() else {
            return;
        };
        let mut request = FdbRequest::from_handle(handle);
        let mut link = Box::pin(request.lookup_link(11, Instant::now() + LOOKUP_TIMEOUT));
        poll_once(link.as_mut()).await;
        drop(connection);
        let error = link.await.unwrap_err();
        assert!(
            matches!(error, DataplaneError::Unanswered(_)),
            "closed reply stream on lookup_link: {error:?}"
        );
        assert!(error.stops_fdb_pass());
        assert!(request.socket.is_none());
    }

    #[tokio::test]
    async fn retirement_reconnects_the_request_socket() {
        let Ok(mut request) = FdbRequest::connect() else {
            return;
        };
        request.retire().await;
        assert!(request.socket.is_none());

        // The next request reconnects and receives a real kernel reply; a
        // NACK is classified, never reported as an unknown outcome.
        let result = request
            .write_neighbour(FdbWrite::Delete, NeighbourMessage::default())
            .await;
        assert!(
            !matches!(
                result,
                Err(DataplaneError::Unconfirmed(_) | DataplaneError::Io(_))
            ),
            "retired request socket did not reconnect: {result:?}"
        );
    }
}
