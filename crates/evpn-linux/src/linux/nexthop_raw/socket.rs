//! Async wrapper around a dedicated `NETLINK_ROUTE` socket for
//! FDB nexthop group programming.
//!
//! ADR-0059 §3 mandates a socket distinct from the daemon's primary
//! `rtnetlink::Handle` so nexthop-group programming doesn't compete
//! with the existing FDB / link / route traffic. The socket uses
//! `netlink-sys::TokioSocket` directly (no rtnetlink request/response
//! machinery) so we can emit our own clean-room wire bytes per the
//! sibling `encode` module.
//!
//! ## Concurrency
//!
//! Every send→ACK pairing must run atomically against a single
//! socket: two concurrent awaits would race their ACKs and could
//! swap them. We enforce this at the borrow checker with `&mut self`
//! on every operation. Slice 3's reconcile actor owns exactly one
//! [`NexthopSocket`], so the constraint is free in practice.
//!
//! ## Address-family coverage
//!
//! `add_fdb_member` accepts both IPv4 and IPv6 gateways (ADR-0059
//! slice 3.5 PR 3). The encoder picks `nh_family = AF_INET` /
//! `AF_INET6` from the gateway form.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;

use netlink_sys::{AsyncSocket, AsyncSocketExt, SocketAddr, TokioSocket, protocols::NETLINK_ROUTE};
use thiserror::Error;
use tracing::debug;

use super::encode::{
    NexthopEncodeError, encode_add_fdb_group, encode_add_fdb_member, encode_del, encode_dump,
    encode_neigh_dump,
};
use super::uapi::{
    NDA_NH_ID, NDMSG_SIZE, NHA_FDB, NHA_GATEWAY, NHA_GROUP, NHA_ID, NexthopGrp, RTM_NEWNEIGH,
    RTM_NEWNEXTHOP,
};
use crate::dataplane::{FdbNexthopReferences, KernelNexthop, KernelNexthopKind};
use crate::nh_id_alloc::NhIdAllocator;

/// Netlink message type for ACK / error responses.
const NLMSG_ERROR: u16 = 2;
/// Netlink message type for no-op messages (skip during parse).
const NLMSG_NOOP: u16 = 1;
/// Netlink message type marking the end of a multi-part response
/// (we don't expect these for our request/reply pattern but skip
/// them defensively).
const NLMSG_DONE: u16 = 3;
/// Netlink message type reporting that the kernel dropped messages
/// from this socket's receive queue.
const NLMSG_OVERRUN: u16 = 4;
/// `NLM_F_DUMP_INTR` — the kernel abandoned a consistent snapshot
/// (the table changed mid-dump). Present on any multipart frame.
const NLM_F_DUMP_INTR: u16 = 0x10;
/// Bound for one ownership dump or the whole two-dump GC reference census.
/// Measured on an isolated Linux network namespace holding 100,000
/// VXLAN FDB rows, 1,000 nexthop groups, and 100 member nexthops, a
/// release-build reference check completes in 473–1,290 ms across 5
/// runs (mean 819 ms; 473 ms fastest run), leaving ~4–10x headroom
/// under this 5 s bound.
const CENSUS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Size of the fixed `nlmsghdr` prefix on every netlink message.
const NLMSGHDR_SIZE: usize = 16;
/// Mask off the `NLA_F_NESTED` / `NLA_F_NET_BYTEORDER` flag bits to
/// recover the attribute kind.
const NLA_TYPE_MASK: u16 = 0x3fff;

/// Linux's `EEXIST` errno. Treat as idempotent ACK on add per
/// ADR-0059 §5 invariant 8.
const EEXIST: i32 = 17;
/// Linux's `ENOENT` errno. Treat as idempotent ACK on del per
/// ADR-0059 §5 invariant 8.
const ENOENT: i32 = 2;

/// One member of an FDB nexthop group.
///
/// Constructed via [`Self::new`] / [`Self::with_weight`] so the
/// kernel's "id != 0" invariant is enforced before the encoder
/// sees the value. The on-wire reserved fields are always zero
/// and unreachable from callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NexthopGroupMember {
    id: u32,
    weight: u8,
}

impl NexthopGroupMember {
    /// Construct a member with uniform weight (weight = 0, which
    /// the kernel interprets as weight 1).
    ///
    /// # Errors
    ///
    /// Returns [`NexthopValidationError::ZeroId`] if `id == 0`.
    pub fn new(id: u32) -> Result<Self, NexthopValidationError> {
        if id == 0 {
            return Err(NexthopValidationError::ZeroId);
        }
        Ok(Self { id, weight: 0 })
    }

    /// Construct a member with an explicit weight byte.
    ///
    /// # Errors
    ///
    /// Returns [`NexthopValidationError::ZeroId`] if `id == 0`.
    pub fn with_weight(id: u32, weight: u8) -> Result<Self, NexthopValidationError> {
        if id == 0 {
            return Err(NexthopValidationError::ZeroId);
        }
        Ok(Self { id, weight })
    }

    /// Nexthop ID this member references.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Kernel-visible weight (0 means weight 1).
    #[must_use]
    pub fn weight(&self) -> u8 {
        self.weight
    }
}

/// Input-validation failures that fire before any netlink send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NexthopValidationError {
    /// Caller tried to construct a group with no members.
    #[error("nexthop group must have at least one member")]
    EmptyGroup,
    /// Caller-supplied group contains the same nexthop ID twice.
    #[error("nexthop group contains duplicate member id {0}")]
    DuplicateMemberId(u32),
    /// Caller supplied id 0; reserved by the kernel.
    #[error("nexthop id 0 is reserved")]
    ZeroId,
}

/// Failures that can come back from [`NexthopSocket`] operations.
#[derive(Debug, Error)]
pub enum NexthopError {
    /// Underlying socket I/O failed.
    #[error("netlink I/O: {0}")]
    Io(#[from] io::Error),
    /// Kernel returned a non-zero errno in the ACK. Positive errno
    /// (we negate the on-wire `-errno`).
    #[error("kernel returned errno {0}")]
    Kernel(i32),
    /// Sent, but no conclusive ACK arrived on the request socket.
    #[error("nexthop write unconfirmed: {0}")]
    Unconfirmed(String),
    /// Receive buffer was shorter than the declared `nlmsg_len`, or a
    /// terminator was short.
    #[error("netlink datagram truncated")]
    Truncated,
    /// The multipart dump did not complete consistently: the kernel
    /// set `NLM_F_DUMP_INTR`, reported `NLMSG_OVERRUN`, terminated with
    /// a nonzero `NLMSG_DONE` status, sent a stray ACK instead of
    /// `NLMSG_DONE`, or the bounded wait expired. The caller must treat
    /// the observed set as incomplete.
    #[error("incomplete netlink dump: {0}")]
    DumpIncomplete(&'static str),
    /// Got something other than `NLMSG_ERROR` for our seq.
    #[error("unexpected netlink message type {0} for our seq")]
    UnexpectedMessage(u16),
    /// Caller-side validation failed before the send.
    #[error("nexthop validation: {0}")]
    Validation(#[from] NexthopValidationError),
    /// Local netlink request encoding failed before the send.
    #[error("nexthop encode: {0}")]
    Encode(#[from] NexthopEncodeError),
}

/// A `NETLINK_ROUTE` socket dedicated to FDB nexthop group
/// programming.
pub struct NexthopSocket {
    socket: TokioSocket,
    seq: u32,
}

impl NexthopSocket {
    #[cfg(test)]
    pub(crate) fn test_peer(address: SocketAddr) -> Self {
        let mut socket = TokioSocket::new(netlink_sys::protocols::NETLINK_USERSOCK).unwrap();
        socket.socket_mut().bind_auto().unwrap();
        socket.socket_mut().connect(&address).unwrap();
        Self { socket, seq: 1 }
    }

    /// Open a new `NETLINK_ROUTE` socket, bind to a kernel-assigned
    /// pid, and connect the peer endpoint to the kernel (pid 0).
    /// Doesn't subscribe to any multicast groups; slice 2 is
    /// request/reply only.
    ///
    /// # Errors
    ///
    /// Returns [`NexthopError::Io`] if `NETLINK_ROUTE` socket open,
    /// `bind_auto`, or peer-`connect` fails.
    pub fn connect() -> Result<Self, NexthopError> {
        let mut socket = TokioSocket::new(NETLINK_ROUTE)?;
        socket.socket_mut().bind_auto()?;
        socket.socket_mut().connect(&SocketAddr::new(0, 0))?;
        Ok(Self { socket, seq: 1 })
    }

    /// Install one per-VTEP FDB nexthop. The nexthop ID must be
    /// non-zero. ADR-0059 slice 3.5 PR 3 enables IPv6 gateways
    /// alongside IPv4 — the encoder picks `nh_family = AF_INET` or
    /// `AF_INET6` from the gateway form.
    ///
    /// # Errors
    ///
    /// - [`NexthopError::Validation`] with `ZeroId` if `id == 0`.
    /// - [`NexthopError::Encode`] if the local netlink request would exceed
    ///   netlink length fields.
    /// - [`NexthopError::Io`] if opening or sending on the socket failed.
    /// - [`NexthopError::Unconfirmed`] if the deadline expired or the reply was lost.
    /// - [`NexthopError::Kernel`] on kernel-side errno ≠ 0
    ///   (`EEXIST` is treated as idempotent ACK).
    pub async fn add_fdb_member(&mut self, id: u32, gateway: IpAddr) -> Result<(), NexthopError> {
        if id == 0 {
            return Err(NexthopValidationError::ZeroId.into());
        }
        let seq = self.next_seq()?;
        let bytes = encode_add_fdb_member(seq, id, gateway)?;
        self.exchange(seq, &bytes, /* idempotent_eexist */ true)
            .await
    }

    /// Install an FDB nexthop group whose members reference per-VTEP
    /// nexthops already in the kernel (typically pre-installed by
    /// [`Self::add_fdb_member`] calls).
    ///
    /// # Errors
    ///
    /// - [`NexthopError::Validation`] with `ZeroId`, `EmptyGroup`,
    ///   or `DuplicateMemberId` on precondition violation.
    /// - [`NexthopError::Encode`] if the local netlink request would exceed
    ///   netlink length fields.
    /// - [`NexthopError::Io`] if opening or sending on the socket failed.
    /// - [`NexthopError::Unconfirmed`] if the deadline expired or the reply was lost.
    /// - [`NexthopError::Kernel`] on kernel-side errno ≠ 0
    ///   (`EEXIST` is treated as idempotent ACK).
    pub async fn add_fdb_group(
        &mut self,
        id: u32,
        members: &[NexthopGroupMember],
    ) -> Result<(), NexthopError> {
        if id == 0 {
            return Err(NexthopValidationError::ZeroId.into());
        }
        if members.is_empty() {
            return Err(NexthopValidationError::EmptyGroup.into());
        }
        // Duplicate scan: sort a small Vec of ids, compare adjacent.
        let mut ids: Vec<u32> = members.iter().map(|m| m.id).collect();
        ids.sort_unstable();
        for w in ids.windows(2) {
            if w[0] == w[1] {
                return Err(NexthopValidationError::DuplicateMemberId(w[0]).into());
            }
        }

        // Project the domain-shaped members into wire-shaped NexthopGrp.
        let wire: Vec<NexthopGrp> = members
            .iter()
            .map(|m| NexthopGrp {
                id: m.id,
                weight: m.weight,
                resvd1: 0,
                resvd2: 0,
            })
            .collect();

        let seq = self.next_seq()?;
        let bytes = encode_add_fdb_group(seq, id, &wire)?;
        self.exchange(seq, &bytes, /* idempotent_eexist */ true)
            .await
    }

    /// Dump every rustbgpd-tagged L2 FDB nexthop in the kernel,
    /// filtered client-side by [`NhIdAllocator::is_ours`] + presence
    /// of `NHA_FDB`. ADR-0059 slice 3b uses this from the
    /// reconcile actor's first `reconcile_once` pass (via the
    /// `NexthopOps::dump_owned_nexthops` trait method on
    /// `LinuxDataplane`, which forwards here) so the allocator can
    /// reserve any IDs left behind by a prior daemon instance,
    /// preventing accidental `NLM_F_REPLACE`-style overwrites of
    /// kernel state still referenced by stale FDB rows. Adoption is
    /// intentionally deferred past `connect()` so allocator + refcount
    /// state stays owned by the actor (ADR-0059 §7 boundary).
    ///
    /// Kernel is allowed to emit `NHA_GROUP_TYPE` and
    /// `NHA_OP_FLAGS` on dump even when we never set them on add;
    /// the parser tolerates both gracefully (research §1).
    ///
    /// # Errors
    ///
    /// - [`NexthopError::Encode`] if the local netlink request would exceed
    ///   netlink length fields.
    /// - [`NexthopError::Io`] on socket failure.
    /// - [`NexthopError::Kernel`] on a kernel-side error frame.
    /// - [`NexthopError::DumpIncomplete`] on interruption or timeout.
    /// - [`NexthopError::Truncated`] / [`NexthopError::UnexpectedMessage`]
    ///   if the multipart parser hits a malformed datagram.
    pub async fn dump_owned(&mut self) -> Result<Vec<KernelNexthop>, NexthopError> {
        self.dump_owned_with_class(NexthopDumpClass::L2FdbNhg).await
    }

    /// Dump every rustbgpd-tagged L3VXLAN FDB nexthop in the kernel,
    /// filtered client-side by [`NhIdAllocator::is_l3_ours`] +
    /// presence of `NHA_FDB`. This is intentionally separate from
    /// [`Self::dump_owned`] so L2 adoption cannot see L3 NHID ranges.
    ///
    /// # Errors
    ///
    /// Same failure modes as [`Self::dump_owned`].
    pub async fn dump_owned_l3(&mut self) -> Result<Vec<KernelNexthop>, NexthopError> {
        self.dump_owned_with_class(NexthopDumpClass::L3FdbNhg).await
    }

    async fn dump_owned_with_class(
        &mut self,
        class: NexthopDumpClass,
    ) -> Result<Vec<KernelNexthop>, NexthopError> {
        let dump = self.dump_into(
            encode_dump,
            |buf, seq, out| drain_dump_datagram_for_class(buf, seq, class, out),
            Vec::new(),
        );
        tokio::time::timeout(CENSUS_TIMEOUT, dump)
            .await
            .map_err(|_| NexthopError::DumpIncomplete("timed out"))?
    }

    /// Census every NHID that live bridge FDB rows still make
    /// reachable — the garbage-collection gate for tagged nexthops.
    ///
    /// One host-wide `AF_BRIDGE` dump yields the direct `NDA_NH_ID`
    /// values of every row, *before* VNI / VLAN / MAC attribution, so
    /// rows on ports rustbgpd cannot attribute and rows belonging to
    /// other VNIs still count. A second `RTM_GETNEXTHOP` dump returns
    /// every group currently in the kernel, not just the ones an FDB
    /// row names: the caller must know a group still exists to keep
    /// its members alive when the group delete is deferred.
    /// Foreign-owned and non-rustbgpd IDs are included, because
    /// another writer's live reference is just as fatal to delete
    /// through.
    ///
    /// Both dumps always run; an empty FDB half does not imply an
    /// empty group half. All-or-nothing: each dump must end in a clean
    /// `NLMSG_DONE`. `NLM_F_DUMP_INTR`, `NLMSG_OVERRUN`, a nonzero
    /// `NLMSG_DONE` status, a stray ACK instead of `NLMSG_DONE`, a
    /// malformed datagram, or the bounded wait expiring are all
    /// errors, never a partial view, so the caller must skip
    /// deletions.
    ///
    /// # Errors
    ///
    /// - [`NexthopError::Encode`] if either local request exceeds a
    ///   netlink length field.
    /// - [`NexthopError::Io`] on socket failure.
    /// - [`NexthopError::Kernel`] on a kernel error frame or failed
    ///   `NLMSG_DONE` status.
    /// - [`NexthopError::Truncated`] / [`NexthopError::UnexpectedMessage`]
    ///   if a datagram is malformed.
    /// - [`NexthopError::DumpIncomplete`] if the snapshot is not
    ///   trustworthy (interrupted, overrun, unterminated, timed out).
    pub async fn fdb_nexthop_references(&mut self) -> Result<FdbNexthopReferences, NexthopError> {
        match tokio::time::timeout(CENSUS_TIMEOUT, self.census_fdb_references()).await {
            Ok(result) => result,
            Err(_elapsed) => Err(NexthopError::DumpIncomplete("timed out")),
        }
    }

    async fn census_fdb_references(&mut self) -> Result<FdbNexthopReferences, NexthopError> {
        let fdb_ids = self.dump_fdb_nexthop_ids().await?;
        let groups = self.dump_group_members().await?;
        Ok(FdbNexthopReferences { fdb_ids, groups })
    }

    /// One `AF_BRIDGE` neighbour dump, reduced to every `NDA_NH_ID`
    /// value on every row. No attribution filter is applied.
    async fn dump_fdb_nexthop_ids(&mut self) -> Result<BTreeSet<u32>, NexthopError> {
        self.dump_into(
            encode_neigh_dump,
            drain_neigh_dump_datagram,
            BTreeSet::new(),
        )
        .await
    }

    /// One full nexthop dump, reduced to `group id -> member ids` for
    /// every group object present in the kernel.
    async fn dump_group_members(&mut self) -> Result<BTreeMap<u32, Vec<u32>>, NexthopError> {
        self.dump_into(encode_dump, drain_group_dump_datagram, BTreeMap::new())
            .await
    }

    /// Send one dump request and collect into `out` until the kernel
    /// terminates the multipart stream with a clean `NLMSG_DONE`. A
    /// missing terminator, error frame, or malformed datagram is
    /// propagated; nothing is returned as a successful partial dump.
    ///
    /// `recv_from_full` peeks each datagram's length with `MSG_TRUNC`
    /// and then reads it whole, so a datagram is never silently cut;
    /// socket errors surface as [`NexthopError::Io`]. A `nlmsg_len`
    /// that overruns its datagram is rejected as `Truncated` by the
    /// walker.
    async fn dump_into<T>(
        &mut self,
        encode: impl FnOnce(u32) -> Result<Vec<u8>, NexthopEncodeError>,
        mut drain: impl FnMut(&[u8], u32, &mut T) -> Result<DumpProgress, NexthopError>,
        mut out: T,
    ) -> Result<T, NexthopError> {
        let seq = self.next_seq()?;
        let bytes = encode(seq)?;
        // A fresh sequence cannot clear an unfinished multipart dump.
        let next = std::mem::take(&mut self.seq);
        self.socket.send(&bytes).await?;

        // Multipart dumps can span many datagrams; keep reading
        // until we see NLMSG_DONE (or NLMSG_ERROR).
        loop {
            let (buf, _addr) = self.socket.recv_from_full().await?;
            match drain(&buf, seq, &mut out)? {
                DumpProgress::Continue => {}
                DumpProgress::Done => {
                    self.seq = next;
                    return Ok(out);
                }
            }
        }
    }

    /// Remove the nexthop named by `id`. Returns Ok if the entry
    /// didn't exist (`ENOENT` is treated as idempotent ACK per
    /// ADR-0059 §5 invariant 8).
    ///
    /// # Errors
    ///
    /// - [`NexthopError::Validation`] with `ZeroId` if `id == 0`.
    /// - [`NexthopError::Encode`] if the local netlink request would exceed
    ///   netlink length fields.
    /// - [`NexthopError::Io`] if opening or sending on the socket failed.
    /// - [`NexthopError::Unconfirmed`] if the deadline expired or the reply was lost.
    /// - [`NexthopError::Kernel`] on kernel-side errno ≠ 0 other
    ///   than `ENOENT` (which is treated as idempotent ACK).
    pub async fn del(&mut self, id: u32) -> Result<(), NexthopError> {
        if id == 0 {
            return Err(NexthopValidationError::ZeroId.into());
        }
        let seq = self.next_seq()?;
        let bytes = encode_del(seq, id)?;
        self.exchange(seq, &bytes, /* idempotent_eexist */ false)
            .await
    }

    fn next_seq(&mut self) -> Result<u32, NexthopError> {
        // Zero retires the socket. Never send again on it, even if opening
        // its replacement fails. No other request shares this owner.
        if self.seq == 0 {
            *self = Self::connect()?;
        }
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        if self.seq == 0 {
            self.seq = 1; // skip 0 to keep "our seq" cleanly non-zero
        }
        Ok(s)
    }

    /// Send `bytes`, then loop reading datagrams until we see an
    /// `NLMSG_ERROR` matching `seq`. Returns Ok on errno=0 ACK or
    /// on idempotent EEXIST/ENOENT per `idempotent_eexist` /
    /// del-path semantics.
    async fn exchange(
        &mut self,
        seq: u32,
        bytes: &[u8],
        idempotent_eexist: bool,
    ) -> Result<(), NexthopError> {
        // A cancelled or unanswered exchange taints this socket for both
        // writes and dumps. Only a conclusive reply restores its sequence.
        let next = std::mem::take(&mut self.seq);
        let exchange = async {
            self.socket.send(bytes).await?;
            self.receive_ack(seq, idempotent_eexist)
                .await
                .map_err(|error| match error {
                    NexthopError::Kernel(_) => error,
                    other => NexthopError::Unconfirmed(other.to_string()),
                })
        };
        let result = tokio::time::timeout(super::super::request::WRITE_TIMEOUT, exchange)
            .await
            .map_err(|_| NexthopError::Unconfirmed("no ACK before the write deadline".into()))?;
        if !matches!(result, Err(NexthopError::Unconfirmed(_))) {
            self.seq = next;
        }
        result
    }

    async fn receive_ack(&mut self, seq: u32, idempotent_eexist: bool) -> Result<(), NexthopError> {
        // Loop in case multiple netlink messages share one datagram
        // or another sender's traffic interleaves (rare on our
        // dedicated socket but cheap to handle correctly).
        loop {
            let (buf, _addr) = self.socket.recv_from_full().await?;
            if let Some(outcome) = parse_response_for_seq(&buf, seq)? {
                return match outcome {
                    AckOutcome::Ok => Ok(()),
                    AckOutcome::Errno(EEXIST) if idempotent_eexist => {
                        debug!(seq, "nexthop: EEXIST treated as idempotent ACK");
                        Ok(())
                    }
                    AckOutcome::Errno(ENOENT) if !idempotent_eexist => {
                        debug!(seq, "nexthop: ENOENT on del treated as idempotent ACK");
                        Ok(())
                    }
                    AckOutcome::Errno(e) => Err(NexthopError::Kernel(e)),
                };
            }
            // No message matching our seq in this datagram; loop and read again.
        }
    }
}

/// Outcome of parsing a single `NLMSG_ERROR` for our seq.
enum AckOutcome {
    Ok,
    Errno(i32),
}

/// Walk `buf` as a sequence of netlink messages. For the first
/// message whose `nlmsg_seq` matches `seq`, return:
///
/// - `Ok(Some(AckOutcome::Ok))` if it's an `NLMSG_ERROR` with errno 0,
/// - `Ok(Some(AckOutcome::Errno(e)))` for nonzero errno (positive),
/// - `Err(NexthopError::UnexpectedMessage(t))` if it's a different
///   `nlmsg_type` than `NLMSG_ERROR`.
///
/// If no message in `buf` matches `seq`, returns `Ok(None)` so the
/// caller can read the next datagram.
fn parse_response_for_seq(buf: &[u8], seq: u32) -> Result<Option<AckOutcome>, NexthopError> {
    let mut offset = 0;
    while offset + NLMSGHDR_SIZE <= buf.len() {
        let header_slice = &buf[offset..offset + NLMSGHDR_SIZE];
        let nlmsg_len = read_u32_ne(header_slice, 0)? as usize;
        let nlmsg_type = read_u16_ne(header_slice, 4)?;
        let nlmsg_seq = read_u32_ne(header_slice, 8)?;

        if nlmsg_len < NLMSGHDR_SIZE || offset + nlmsg_len > buf.len() {
            return Err(NexthopError::Truncated);
        }

        if nlmsg_seq != seq {
            // Not our reply; advance past this message (aligned to 4 bytes).
            offset += nla_align(nlmsg_len);
            continue;
        }

        // Match. Expect NLMSG_ERROR for the request/reply pattern.
        match nlmsg_type {
            NLMSG_ERROR => {
                // Payload starts at offset + NLMSGHDR_SIZE; first
                // 4 bytes are the i32 errno (native-endian, on-wire
                // negative-errno convention — kernel sends -EEXIST
                // as -17, we negate to 17).
                if nlmsg_len < NLMSGHDR_SIZE + 4 {
                    return Err(NexthopError::Truncated);
                }
                let raw = read_i32_ne(buf, offset + NLMSGHDR_SIZE)?;
                if raw == 0 {
                    return Ok(Some(AckOutcome::Ok));
                }
                // Kernel sends negative errno; produce positive.
                // unsigned_abs() yields u32; clamp to i32 to avoid
                // wrap in the (impossible) raw == i32::MIN case.
                let positive = i32::try_from(raw.unsigned_abs()).unwrap_or(i32::MAX);
                return Ok(Some(AckOutcome::Errno(positive)));
            }
            NLMSG_NOOP | NLMSG_DONE => {
                // Skip; continue scanning the rest of the datagram.
                offset += nla_align(nlmsg_len);
            }
            other => return Err(NexthopError::UnexpectedMessage(other)),
        }
    }
    Ok(None)
}

const fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

fn read_bytes<const N: usize>(buf: &[u8], offset: usize) -> Result<[u8; N], NexthopError> {
    let end = offset.checked_add(N).ok_or(NexthopError::Truncated)?;
    let slice = buf.get(offset..end).ok_or(NexthopError::Truncated)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

fn read_u16_ne(buf: &[u8], offset: usize) -> Result<u16, NexthopError> {
    Ok(u16::from_ne_bytes(read_bytes(buf, offset)?))
}

fn read_u32_ne(buf: &[u8], offset: usize) -> Result<u32, NexthopError> {
    Ok(u32::from_ne_bytes(read_bytes(buf, offset)?))
}

fn read_i32_ne(buf: &[u8], offset: usize) -> Result<i32, NexthopError> {
    Ok(i32::from_ne_bytes(read_bytes(buf, offset)?))
}

/// Per-datagram dump-pump state. Every failure is an
/// [`NexthopError`]; this only says whether the stream ended.
#[derive(Debug)]
enum DumpProgress {
    /// Keep reading: this datagram had no terminator. Multipart dumps
    /// span many datagrams.
    Continue,
    /// Saw a clean `NLMSG_DONE` — dump complete.
    Done,
}

/// Size of the on-wire `nhmsg` struct (`u8` family + `u8` scope +
/// `u8` protocol + `u8` resvd + `u32` flags = 8 bytes natural).
const NHMSG_SIZE: usize = 8;

/// Which rustbgpd NHID ownership domain a dump should return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NexthopDumpClass {
    /// Existing ADR-0059 L2 FDB-NHG IDs.
    L2FdbNhg,
    /// LAN-75 L3VXLAN FDB-NHG IDs.
    L3FdbNhg,
}

impl NexthopDumpClass {
    fn accepts(self, id: u32) -> bool {
        match self {
            Self::L2FdbNhg => NhIdAllocator::is_ours(id),
            Self::L3FdbNhg => NhIdAllocator::is_l3_ours(id),
        }
    }
}

/// Walk `buf` as a sequence of netlink messages. For each
/// `RTM_NEWNEXTHOP` matching our `seq`, parse it through
/// [`parse_dump_message_for_class`] and append owned entries
/// (filtered by tag bits + `NHA_FDB`) to `out`. Returns the
/// per-datagram progress state.
fn drain_dump_datagram_for_class(
    buf: &[u8],
    seq: u32,
    class: NexthopDumpClass,
    out: &mut Vec<KernelNexthop>,
) -> Result<DumpProgress, NexthopError> {
    walk_dump_datagram(buf, seq, |msg_type, body| {
        if msg_type != RTM_NEWNEXTHOP {
            return Err(NexthopError::UnexpectedMessage(msg_type));
        }
        if let Some(entry) = parse_dump_message_for_class(body, class)? {
            out.push(entry);
        }
        Ok(())
    })
}

/// Collect every `NDA_NH_ID` from one `RTM_GETNEIGH` `AF_BRIDGE`
/// datagram. The row's family, ifindex, port, and VNI are ignored on
/// purpose: the census must see references the attributed FDB
/// snapshot drops.
fn drain_neigh_dump_datagram(
    buf: &[u8],
    seq: u32,
    out: &mut BTreeSet<u32>,
) -> Result<DumpProgress, NexthopError> {
    walk_dump_datagram(buf, seq, |msg_type, body| {
        if msg_type != RTM_NEWNEIGH {
            return Err(NexthopError::UnexpectedMessage(msg_type));
        }
        if let Some(nh_id) = parse_neigh_nh_id(body)? {
            out.insert(nh_id);
        }
        Ok(())
    })
}

/// Collect every group (`NHA_ID` + `NHA_GROUP`) from one
/// `RTM_GETNEXTHOP` datagram. Non-group nexthops are ignored;
/// malformed attribute framing fails the dump.
fn drain_group_dump_datagram(
    buf: &[u8],
    seq: u32,
    out: &mut BTreeMap<u32, Vec<u32>>,
) -> Result<DumpProgress, NexthopError> {
    walk_dump_datagram(buf, seq, |msg_type, body| {
        if msg_type != RTM_NEWNEXTHOP {
            return Err(NexthopError::UnexpectedMessage(msg_type));
        }
        if let Some((id, members)) = parse_group_dump_message(body)? {
            out.insert(id, members);
        }
        Ok(())
    })
}

/// Walk one datagram's `nlmsghdr` sequence, letting `visit` consume
/// every message type other than the `NLMSG_DONE` / `NLMSG_ERROR` /
/// `NLMSG_NOOP` terminators. Non-matching sequence numbers are skipped.
fn walk_dump_datagram(
    buf: &[u8],
    seq: u32,
    mut visit: impl FnMut(u16, &[u8]) -> Result<(), NexthopError>,
) -> Result<DumpProgress, NexthopError> {
    let mut offset = 0;
    while offset + NLMSGHDR_SIZE <= buf.len() {
        let hdr = &buf[offset..offset + NLMSGHDR_SIZE];
        let nlmsg_len = read_u32_ne(hdr, 0)? as usize;
        let nlmsg_type = read_u16_ne(hdr, 4)?;
        let nlmsg_seq = read_u32_ne(hdr, 8)?;

        if nlmsg_len < NLMSGHDR_SIZE || offset + nlmsg_len > buf.len() {
            return Err(NexthopError::Truncated);
        }

        // Multipart messages share our seq; non-matching seqs are
        // either someone else's traffic (impossible on our dedicated
        // socket but cheap to skip) or noise.
        if nlmsg_seq != seq {
            offset += nla_align(nlmsg_len);
            continue;
        }

        // `NLM_F_DUMP_INTR` can ride on any frame of the dump: the
        // kernel's snapshot is not consistent, so no frame set is
        // trustworthy.
        if read_u16_ne(hdr, 6)? & NLM_F_DUMP_INTR != 0 {
            return Err(NexthopError::DumpIncomplete("NLM_F_DUMP_INTR"));
        }

        match nlmsg_type {
            NLMSG_DONE => {
                // A dump may terminate with an `int` status after the
                // header. Only an absent or zero status is success;
                // anything else means the snapshot failed or is
                // inconsistent.
                let status_len = nlmsg_len - NLMSGHDR_SIZE;
                if status_len == 0 {
                    return Ok(DumpProgress::Done);
                }
                if status_len < 4 {
                    return Err(NexthopError::Truncated);
                }
                let status = read_i32_ne(buf, offset + NLMSGHDR_SIZE)?;
                if status == 0 {
                    return Ok(DumpProgress::Done);
                }
                let positive = i32::try_from(status.unsigned_abs()).unwrap_or(i32::MAX);
                return Err(NexthopError::Kernel(positive));
            }
            NLMSG_ERROR => {
                if nlmsg_len < NLMSGHDR_SIZE + 4 {
                    return Err(NexthopError::Truncated);
                }
                let raw = read_i32_ne(buf, offset + NLMSGHDR_SIZE)?;
                if raw == 0 {
                    // Dump requests do not ask for ACK; a zero-error
                    // acknowledgement without NLMSG_DONE means the
                    // snapshot is incomplete.
                    return Err(NexthopError::DumpIncomplete("ack without done"));
                }
                let positive = i32::try_from(raw.unsigned_abs()).unwrap_or(i32::MAX);
                return Err(NexthopError::Kernel(positive));
            }
            NLMSG_OVERRUN => return Err(NexthopError::DumpIncomplete("overrun")),
            NLMSG_NOOP => {
                offset += nla_align(nlmsg_len);
            }
            other => {
                visit(other, &buf[offset + NLMSGHDR_SIZE..offset + nlmsg_len])?;
                offset += nla_align(nlmsg_len);
            }
        }
    }
    Ok(DumpProgress::Continue)
}

/// Parse one `RTM_NEWNEIGH` body (`ndmsg` + attributes) and return its
/// `NDA_NH_ID`, if any. A malformed length is an error, not a silent
/// miss: an incomplete census must never authorize a delete.
fn parse_neigh_nh_id(body: &[u8]) -> Result<Option<u32>, NexthopError> {
    if body.len() < NDMSG_SIZE {
        return Err(NexthopError::Truncated);
    }
    let mut attrs = &body[NDMSG_SIZE..];
    let mut nh_id = None;
    while !attrs.is_empty() {
        let nla_len = read_u16_ne(attrs, 0)? as usize;
        let nla_type = read_u16_ne(attrs, 2)? & NLA_TYPE_MASK;
        if nla_len < 4 || nla_len > attrs.len() {
            return Err(NexthopError::Truncated);
        }
        if nla_type == NDA_NH_ID {
            let payload = &attrs[4..nla_len];
            if payload.len() != 4 {
                return Err(NexthopError::Truncated);
            }
            nh_id = Some(read_u32_ne(payload, 0)?);
        }
        let advance = nla_align(nla_len);
        if advance > attrs.len() {
            break;
        }
        attrs = &attrs[advance..];
    }
    Ok(nh_id)
}

/// Parse one `RTM_NEWNEXTHOP` body and return `(group id, members)`
/// when the object is a group. Any other shape yields `None`.
fn parse_group_dump_message(body: &[u8]) -> Result<Option<(u32, Vec<u32>)>, NexthopError> {
    let parsed = parse_nexthop_attrs(body)?;
    match (parsed.id, parsed.member_ids) {
        (Some(id), Some(member_ids)) => Ok(Some((id, member_ids))),
        (None, Some(_)) => Err(NexthopError::DumpIncomplete("group without ID")),
        (_, None) => Ok(None),
    }
}

/// The `RTM_NEWNEXTHOP` attributes the dump paths read. Unknown
/// attributes are tolerated; framing is not.
struct NexthopAttrs {
    id: Option<u32>,
    is_fdb: bool,
    gateway: Option<IpAddr>,
    member_ids: Option<Vec<u32>>,
}

/// Parse `nhmsg` + attributes from one `RTM_NEWNEXTHOP` body (without
/// the `nlmsghdr`).
fn parse_nexthop_attrs(body: &[u8]) -> Result<NexthopAttrs, NexthopError> {
    if body.len() < NHMSG_SIZE {
        return Err(NexthopError::Truncated);
    }
    // Skip the nhmsg fixed header; we don't read its fields for dump.
    let mut attrs = &body[NHMSG_SIZE..];

    let mut parsed = NexthopAttrs {
        id: None,
        is_fdb: false,
        gateway: None,
        member_ids: None,
    };

    while !attrs.is_empty() {
        let nla_len = read_u16_ne(attrs, 0)? as usize;
        let nla_type = read_u16_ne(attrs, 2)? & NLA_TYPE_MASK;
        if nla_len < 4 || nla_len > attrs.len() {
            return Err(NexthopError::Truncated);
        }
        let payload = &attrs[4..nla_len];
        match nla_type {
            NHA_ID if payload.len() == 4 => {
                parsed.id = Some(read_u32_ne(payload, 0)?);
            }
            NHA_FDB => {
                parsed.is_fdb = true;
            }
            NHA_GATEWAY => match payload.len() {
                4 => {
                    let v4 = read_bytes(payload, 0)?;
                    parsed.gateway = Some(IpAddr::V4(v4.into()));
                }
                16 => {
                    let v6 = read_bytes(payload, 0)?;
                    parsed.gateway = Some(IpAddr::V6(v6.into()));
                }
                _ => {} // malformed; ignore
            },
            NHA_GROUP => {
                // Payload is an array of `nexthop_grp` (8 bytes each).
                let (chunks, remainder) = payload.as_chunks::<8>();
                if !remainder.is_empty() {
                    return Err(NexthopError::Truncated);
                }
                let mut ids = Vec::with_capacity(payload.len() / 8);
                for chunk in chunks {
                    ids.push(read_u32_ne(chunk, 0)?);
                }
                parsed.member_ids = Some(ids);
            }
            // Tolerate NHA_GROUP_TYPE, NHA_OP_FLAGS, NHA_OIF, etc. —
            // we don't need them for adoption.
            _ => {}
        }
        // Advance past the aligned attribute.
        let advance = nla_align(nla_len);
        if advance > attrs.len() {
            break;
        }
        attrs = &attrs[advance..];
    }
    Ok(parsed)
}

/// Parse one `RTM_NEWNEXTHOP` body (without the `nlmsghdr`). Returns
/// `Some` if the entry passes the rustbgpd-owned filter (tag bits +
/// `NHA_FDB`); `None` if it's a foreign nexthop or non-FDB entry we
/// should ignore on adoption.
///
/// Tolerates unknown attributes including `NHA_GROUP_TYPE` and
/// `NHA_OP_FLAGS` (research §1).
fn parse_dump_message_for_class(
    body: &[u8],
    class: NexthopDumpClass,
) -> Result<Option<KernelNexthop>, NexthopError> {
    let NexthopAttrs {
        id,
        is_fdb,
        gateway,
        member_ids,
    } = parse_nexthop_attrs(body)?;

    // Filter: must have an ID and be rustbgpd-tagged in the selected
    // ownership domain. Foreign-tagged IDs are invisible to adoption.
    let Some(nh_id) = id else { return Ok(None) };
    if !class.accepts(nh_id) {
        return Ok(None);
    }

    // LAN-290 shape validation: rustbgpd only ever writes FDB
    // nexthops in its reserved ranges — a gateway member under a
    // member tag, a group under a group tag, never both, never a
    // non-FDB object (the kernel forbids `NHA_OIF` on FDB nexthops,
    // so "has a device" is subsumed by the missing-FDB case). An
    // in-range object failing these checks was written by another
    // netlink agent in violation of the single-writer contract;
    // surface it as `ShapeConflict` so the reconcile actor can fail
    // closed (reserve the ID, never adopt, never delete) instead of
    // silently dropping it — a dropped ID would leave its allocator
    // slot free and a later alloc would `NLM_F_REPLACE` the foreign
    // object.
    let tag_is_group = NhIdAllocator::is_nhg(nh_id) || NhIdAllocator::is_l3_nhg(nh_id);
    let shape_ok = is_fdb
        && if tag_is_group {
            member_ids.is_some() && gateway.is_none()
        } else {
            gateway.is_some() && member_ids.is_none()
        };
    if !shape_ok {
        return Ok(Some(KernelNexthop {
            id: nh_id,
            kind: KernelNexthopKind::ShapeConflict,
        }));
    }

    let kind = if let Some(member_ids) = member_ids {
        KernelNexthopKind::Group { member_ids }
    } else {
        KernelNexthopKind::Member {
            gateway: gateway.expect("shape_ok guarantees gateway for member tags"),
        }
    };

    Ok(Some(KernelNexthop { id: nh_id, kind }))
}

#[cfg(feature = "fuzz-support")]
pub(crate) fn fuzz_nexthop_datagram(buf: &[u8]) {
    let seq = 1u32;

    // 1. ACK / error response parser determinism.
    let r1 = parse_response_for_seq(buf, seq);
    let r2 = parse_response_for_seq(buf, seq);
    assert_eq!(
        r1.is_ok(),
        r2.is_ok(),
        "parse_response_for_seq non-deterministic"
    );
    assert_eq!(
        r1.as_ref().ok().map(|o| o.as_ref().map(|a| match a {
            AckOutcome::Ok => 0,
            AckOutcome::Errno(e) => *e,
        })),
        r2.as_ref().ok().map(|o| o.as_ref().map(|a| match a {
            AckOutcome::Ok => 0,
            AckOutcome::Errno(e) => *e,
        })),
        "parse_response_for_seq non-deterministic"
    );

    // 2. Multipart dump parsers (L2 NHG, L3 NHG, FDB NHID census, group census).
    let mut l2_a = Vec::new();
    let mut l2_b = Vec::new();
    let d_l2_a = drain_dump_datagram_for_class(buf, seq, NexthopDumpClass::L2FdbNhg, &mut l2_a);
    let d_l2_b = drain_dump_datagram_for_class(buf, seq, NexthopDumpClass::L2FdbNhg, &mut l2_b);
    assert_eq!(d_l2_a.is_ok(), d_l2_b.is_ok());
    assert_eq!(l2_a, l2_b);
    for entry in &l2_a {
        assert!(
            NhIdAllocator::is_ours(entry.id),
            "L2 dump returned non-L2 NHID {:#x}",
            entry.id
        );
    }

    let mut l3_a = Vec::new();
    let mut l3_b = Vec::new();
    let d_l3_a = drain_dump_datagram_for_class(buf, seq, NexthopDumpClass::L3FdbNhg, &mut l3_a);
    let d_l3_b = drain_dump_datagram_for_class(buf, seq, NexthopDumpClass::L3FdbNhg, &mut l3_b);
    assert_eq!(d_l3_a.is_ok(), d_l3_b.is_ok());
    assert_eq!(l3_a, l3_b);
    for entry in &l3_a {
        assert!(
            NhIdAllocator::is_l3_ours(entry.id),
            "L3 dump returned non-L3 NHID {:#x}",
            entry.id
        );
    }

    let mut neigh_a = BTreeSet::new();
    let mut neigh_b = BTreeSet::new();
    let neigh_res_a = drain_neigh_dump_datagram(buf, seq, &mut neigh_a);
    let neigh_res_b = drain_neigh_dump_datagram(buf, seq, &mut neigh_b);
    assert_eq!(neigh_res_a.is_ok(), neigh_res_b.is_ok());
    assert_eq!(neigh_a, neigh_b);

    let mut grp_a = BTreeMap::new();
    let mut grp_b = BTreeMap::new();
    let grp_res_a = drain_group_dump_datagram(buf, seq, &mut grp_a);
    let grp_res_b = drain_group_dump_datagram(buf, seq, &mut grp_b);
    assert_eq!(grp_res_a.is_ok(), grp_res_b.is_ok());
    assert_eq!(grp_a, grp_b);

    fuzz_nexthop_body_and_intr(buf, seq);
}

#[cfg(feature = "fuzz-support")]
fn fuzz_nexthop_body_and_intr(buf: &[u8], seq: u32) {
    // 3. Direct body decoders + independent NDA_NH_ID TLV walk agreement.
    let nh_id = parse_neigh_nh_id(buf);
    assert_eq!(nh_id.is_ok(), parse_neigh_nh_id(buf).is_ok());
    if let Ok(parsed_id) = nh_id {
        let mut cursor = &buf[NDMSG_SIZE..];
        let mut ref_id = None;
        while !cursor.is_empty() {
            let nla_len = usize::from(u16::from_ne_bytes([cursor[0], cursor[1]]));
            let nla_type = u16::from_ne_bytes([cursor[2], cursor[3]]) & NLA_TYPE_MASK;
            if nla_type == NDA_NH_ID {
                ref_id = Some(u32::from_ne_bytes([
                    cursor[4], cursor[5], cursor[6], cursor[7],
                ]));
            }
            let step = nla_align(nla_len);
            if step > cursor.len() {
                break;
            }
            cursor = &cursor[step..];
        }
        assert_eq!(
            parsed_id, ref_id,
            "parse_neigh_nh_id disagreed with independent TLV walk"
        );
    }
    let _ = parse_nexthop_attrs(buf);
    let _ = parse_group_dump_message(buf);
    let _ = parse_dump_message_for_class(buf, NexthopDumpClass::L2FdbNhg);
    let _ = parse_dump_message_for_class(buf, NexthopDumpClass::L3FdbNhg);

    // 4. NLM_F_DUMP_INTR fail-closed oracle: if the first frame matching `seq`
    // is well-framed and we set NLM_F_DUMP_INTR on it, every dump drainer must
    // reject the datagram as DumpIncomplete("NLM_F_DUMP_INTR").
    let mut offset = 0usize;
    while offset + NLMSGHDR_SIZE <= buf.len() {
        let hdr = &buf[offset..offset + NLMSGHDR_SIZE];
        let nlmsg_len = u32::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let nlmsg_seq = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if nlmsg_len < NLMSGHDR_SIZE || offset + nlmsg_len > buf.len() {
            break;
        }
        if nlmsg_seq == seq {
            let mut intr = buf.to_vec();
            let flags = u16::from_ne_bytes([intr[offset + 6], intr[offset + 7]]) | NLM_F_DUMP_INTR;
            intr[offset + 6..offset + 8].copy_from_slice(&flags.to_ne_bytes());
            let mut tmp_l2 = Vec::new();
            let err =
                drain_dump_datagram_for_class(&intr, seq, NexthopDumpClass::L2FdbNhg, &mut tmp_l2)
                    .expect_err("NLM_F_DUMP_INTR datagram must fail closed");
            assert!(
                matches!(err, NexthopError::DumpIncomplete("NLM_F_DUMP_INTR")),
                "unexpected error for NLM_F_DUMP_INTR: {err:?}"
            );
            break;
        }
        offset += nla_align(nlmsg_len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ack_bytes(seq: u32, errno: i32) -> Vec<u8> {
        // 16 nlmsghdr + 4 errno + 16 echoed original header = 36
        let mut buf = Vec::with_capacity(36);
        buf.extend_from_slice(&36u32.to_ne_bytes()); // len
        buf.extend_from_slice(&NLMSG_ERROR.to_ne_bytes()); // type
        buf.extend_from_slice(&0u16.to_ne_bytes()); // flags
        buf.extend_from_slice(&seq.to_ne_bytes()); // seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        buf.extend_from_slice(&errno.to_ne_bytes());
        buf.resize(36, 0);
        buf
    }

    // Exercise the actual write exchange against a silent local peer, not
    // the routing subsystem. Only advance virtual time once the add arrived.
    #[tokio::test]
    async fn lost_nexthop_ack_cannot_wait_forever() {
        use netlink_sys::protocols::NETLINK_USERSOCK;
        use tokio::time::{Duration, timeout};

        let mut peer = TokioSocket::new(NETLINK_USERSOCK).unwrap();
        let address = peer.socket_mut().bind_auto().unwrap();
        let mut socket = TokioSocket::new(NETLINK_USERSOCK).unwrap();
        socket.socket_mut().bind_auto().unwrap();
        socket.socket_mut().connect(&address).unwrap();
        let mut writer = NexthopSocket { socket, seq: 1 };
        let gateway = "192.0.2.1".parse().unwrap();
        let write = writer.add_fdb_member(7, gateway);
        tokio::pin!(write);
        tokio::select! {
            reply = &mut write => panic!("unexpected result before peer read: {reply:?}"),
            request = timeout(Duration::from_secs(2), peer.recv_from_full()) => {
                let (bytes, _) = request.expect("send did not reach peer").unwrap();
                assert_eq!(bytes, encode_add_fdb_member(1, 7, gateway).unwrap());
            }
        }
        tokio::time::pause();
        let result = timeout(Duration::from_secs(60), write)
            .await
            .expect("still waiting for the missing nexthop ACK after 60 virtual seconds");
        assert!(matches!(result, Err(NexthopError::Unconfirmed(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn silent_nexthop_ownership_dumps_retire_the_socket() {
        for l3 in [false, true] {
            silent_read(false, l3).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_nexthop_reference_census_retires_the_socket() {
        silent_read(true, false).await;
    }

    async fn silent_read(census: bool, l3: bool) {
        use std::os::fd::AsRawFd;
        use tokio::time::{Instant, timeout};
        let mut peer = TokioSocket::new(netlink_sys::protocols::NETLINK_USERSOCK).unwrap();
        let mut reader = NexthopSocket::test_peer(peer.socket_mut().bind_auto().unwrap());
        let old = reader.socket.socket_ref().as_raw_fd();
        let start = Instant::now();
        let read = async {
            if census {
                reader.fdb_nexthop_references().await.map(drop)
            } else if l3 {
                reader.dump_owned_l3().await.map(drop)
            } else {
                reader.dump_owned().await.map(drop)
            }
        };
        let result = timeout(CENSUS_TIMEOUT * 2, read)
            .await
            .expect("unbounded dump");
        assert!(matches!(
            result,
            Err(NexthopError::DumpIncomplete("timed out"))
        ));
        assert_eq!(start.elapsed(), CENSUS_TIMEOUT);
        let (sent, _) = peer.recv_from_full().await.unwrap();
        assert_eq!(
            sent,
            if census {
                encode_neigh_dump(1)
            } else {
                encode_dump(1)
            }
            .unwrap()
        );
        assert_eq!(reader.next_seq().unwrap(), 1);
        assert_ne!(old, reader.socket.socket_ref().as_raw_fd());
    }

    #[tokio::test]
    async fn nexthop_delete_rejection_is_final_but_silence_retires_the_socket() {
        use std::os::fd::AsRawFd;
        let mut peer = TokioSocket::new(netlink_sys::protocols::NETLINK_USERSOCK).unwrap();
        let mut writer = NexthopSocket::test_peer(peer.socket_mut().bind_auto().unwrap());
        let (reply, ()) = tokio::join!(writer.del(7), async {
            let (_, sender) = peer.recv_from_full().await.unwrap();
            peer.send_to(&ack_bytes(1, -libc::EINVAL), &sender)
                .await
                .unwrap();
        });
        assert!(matches!(reply, Err(NexthopError::Kernel(libc::EINVAL))));
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        let lost = writer.del(7).await;
        assert!(matches!(lost, Err(NexthopError::Unconfirmed(_))));
        assert!((2000..=2001).contains(&start.elapsed().as_millis()));
        let (bytes, _) = peer.recv_from_full().await.unwrap();
        assert_eq!(bytes, encode_del(2, 7).unwrap());

        let retired = writer.socket.socket_ref().as_raw_fd();
        assert_eq!(writer.next_seq().unwrap(), 1);
        assert_ne!(writer.socket.socket_ref().as_raw_fd(), retired);
    }

    #[test]
    fn parse_ack_zero_errno_is_ok() {
        let buf = ack_bytes(42, 0);
        let out = parse_response_for_seq(&buf, 42).unwrap().unwrap();
        assert!(matches!(out, AckOutcome::Ok));
    }

    #[test]
    fn parse_ack_negative_errno_is_positive_kernel_variant() {
        // Kernel sends -EEXIST = -17.
        let buf = ack_bytes(42, -17);
        let out = parse_response_for_seq(&buf, 42).unwrap().unwrap();
        match out {
            AckOutcome::Errno(e) => assert_eq!(e, 17),
            AckOutcome::Ok => panic!("expected Errno, got Ok"),
        }
    }

    #[test]
    fn parse_skips_mismatched_seq_returns_none() {
        let buf = ack_bytes(99, 0);
        assert!(parse_response_for_seq(&buf, 42).unwrap().is_none());
    }

    #[test]
    fn parse_truncated_datagram_errors() {
        // Claims len=36 but only provides 20.
        let mut buf = vec![0u8; 20];
        buf[0..4].copy_from_slice(&36u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        buf[8..12].copy_from_slice(&42u32.to_ne_bytes());
        assert!(matches!(
            parse_response_for_seq(&buf, 42),
            Err(NexthopError::Truncated)
        ));
    }

    #[test]
    fn parse_unexpected_type_errors() {
        // Type 999, our seq.
        let mut buf = vec![0u8; 36];
        buf[0..4].copy_from_slice(&36u32.to_ne_bytes());
        buf[4..6].copy_from_slice(&999u16.to_ne_bytes());
        buf[8..12].copy_from_slice(&42u32.to_ne_bytes());
        assert!(matches!(
            parse_response_for_seq(&buf, 42),
            Err(NexthopError::UnexpectedMessage(999))
        ));
    }

    #[test]
    fn native_read_helpers_report_truncated() {
        assert!(matches!(
            read_u32_ne(&[1, 2, 3], 0),
            Err(NexthopError::Truncated)
        ));
        assert!(matches!(
            read_u16_ne(&[1, 2], usize::MAX),
            Err(NexthopError::Truncated)
        ));
    }

    #[test]
    fn nexthop_group_member_rejects_zero() {
        assert!(matches!(
            NexthopGroupMember::new(0),
            Err(NexthopValidationError::ZeroId)
        ));
        assert!(matches!(
            NexthopGroupMember::with_weight(0, 10),
            Err(NexthopValidationError::ZeroId)
        ));
    }

    #[test]
    fn nexthop_group_member_accessors() {
        let m = NexthopGroupMember::with_weight(7, 42).unwrap();
        assert_eq!(m.id(), 7);
        assert_eq!(m.weight(), 42);
    }

    // -----------------------------------------------------------------
    // dump_owned multipart parser tests
    // -----------------------------------------------------------------

    use super::super::uapi::{AF_BRIDGE, NHA_GROUP_TYPE, NHA_OP_FLAGS};

    /// Build an `RTM_NEWNEXTHOP` body (nhmsg + attrs). The caller
    /// wraps it with `wrap_dump_msg` to produce a full netlink
    /// message including `nlmsghdr`.
    fn build_dump_body(attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        // nhmsg: 8 bytes zeroed.
        body.extend_from_slice(&[0u8; NHMSG_SIZE]);
        for (kind, payload) in attrs {
            let nla_len = 4 + payload.len();
            let nla_len_u16 = u16::try_from(nla_len).expect("test payload fits u16");
            body.extend_from_slice(&nla_len_u16.to_ne_bytes());
            body.extend_from_slice(&kind.to_ne_bytes());
            body.extend_from_slice(payload);
            // Pad to 4-byte alignment.
            let pad = nla_align(nla_len) - nla_len;
            body.resize(body.len() + pad, 0);
        }
        body
    }

    /// Wrap a body in an `RTM_NEWNEXTHOP` nlmsghdr with seq=42.
    fn wrap_dump_msg(body: &[u8]) -> Vec<u8> {
        let total = NLMSGHDR_SIZE + body.len();
        let mut buf = Vec::with_capacity(total);
        let total_u32 = u32::try_from(total).expect("test datagram fits u32");
        buf.extend_from_slice(&total_u32.to_ne_bytes());
        buf.extend_from_slice(&RTM_NEWNEXTHOP.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes()); // flags
        buf.extend_from_slice(&42u32.to_ne_bytes()); // seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        buf.extend_from_slice(body);
        buf
    }

    /// Append an `NLMSG_DONE` terminator.
    fn nlmsg_done(seq: u32) -> Vec<u8> {
        let mut buf = Vec::with_capacity(NLMSGHDR_SIZE);
        let size_u32 = u32::try_from(NLMSGHDR_SIZE).expect("NLMSGHDR_SIZE fits u32");
        buf.extend_from_slice(&size_u32.to_ne_bytes());
        buf.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf
    }

    #[test]
    fn parse_member_dump_decodes_id_and_gateway() {
        let id = 0x3000_0001u32;
        let body = build_dump_body(&[
            (NHA_ID, id.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 2]),
            (NHA_FDB, vec![]),
        ]);
        let entry = parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg)
            .unwrap()
            .expect("entry");
        assert_eq!(entry.id, id);
        match entry.kind {
            KernelNexthopKind::Member { gateway } => {
                assert_eq!(gateway, "10.0.0.2".parse::<IpAddr>().unwrap());
            }
            KernelNexthopKind::Group { .. } | KernelNexthopKind::ShapeConflict => {
                panic!("expected Member, got {:?}", entry.kind)
            }
        }
    }

    #[test]
    fn parse_group_dump_decodes_member_ids() {
        let id = 0x4000_0001u32;
        // Two members: (id=12, weight=0, resvd1=0, resvd2=0), (id=13, …)
        let mut group_payload = Vec::new();
        for member_id in [12u32, 13u32] {
            group_payload.extend_from_slice(&member_id.to_ne_bytes());
            group_payload.extend_from_slice(&[0u8, 0, 0, 0]);
        }
        let body = build_dump_body(&[
            (NHA_ID, id.to_ne_bytes().to_vec()),
            (NHA_GROUP, group_payload),
            (NHA_FDB, vec![]),
        ]);
        let entry = parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg)
            .unwrap()
            .expect("entry");
        assert_eq!(entry.id, id);
        match entry.kind {
            KernelNexthopKind::Group { member_ids } => {
                assert_eq!(member_ids, vec![12, 13]);
            }
            KernelNexthopKind::Member { .. } | KernelNexthopKind::ShapeConflict => {
                panic!("expected Group, got other kind")
            }
        }
    }

    #[test]
    fn parse_dump_tolerates_unknown_attrs() {
        // Kernel often emits NHA_GROUP_TYPE + NHA_OP_FLAGS on dump
        // even when we didn't set them; parser must skip them.
        let id = 0x3000_0007u32;
        let body = build_dump_body(&[
            (NHA_ID, id.to_ne_bytes().to_vec()),
            (NHA_GROUP_TYPE, vec![0, 0]),
            (NHA_OP_FLAGS, vec![0, 0, 0, 0]),
            (NHA_GATEWAY, vec![10, 0, 0, 9]),
            (NHA_FDB, vec![]),
        ]);
        let entry = parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg)
            .unwrap()
            .expect("entry");
        assert!(matches!(entry.kind, KernelNexthopKind::Member { .. }));
    }

    #[test]
    fn parse_dump_errors_on_oversized_attr_len() {
        let mut body = Vec::new();
        body.extend_from_slice(&[0u8; NHMSG_SIZE]);
        body.extend_from_slice(&8u16.to_ne_bytes());
        body.extend_from_slice(&NHA_ID.to_ne_bytes());

        assert!(matches!(
            parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg),
            Err(NexthopError::Truncated)
        ));
    }

    #[test]
    fn parse_group_dump_rejects_trailing_partial_member() {
        let id = 0x4000_0001u32;
        let mut group_payload = Vec::new();
        group_payload.extend_from_slice(&12u32.to_ne_bytes());
        group_payload.extend_from_slice(&[0u8, 0, 0, 0]);
        group_payload.extend_from_slice(&13u32.to_ne_bytes());

        let body = build_dump_body(&[
            (NHA_ID, id.to_ne_bytes().to_vec()),
            (NHA_GROUP, group_payload),
            (NHA_FDB, vec![]),
        ]);
        assert!(matches!(
            parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg),
            Err(NexthopError::Truncated)
        ));
    }

    #[test]
    fn parse_dump_filters_by_tag_bits() {
        // FRR-tagged ID (0x1000_xxxx) — not ours.
        let body = build_dump_body(&[
            (NHA_ID, 0x1000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 5]),
            (NHA_FDB, vec![]),
        ]);
        assert!(
            parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn parse_l2_dump_ignores_l3_tags() {
        let body = build_dump_body(&[
            (NHA_ID, 0x5000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 5]),
            (NHA_FDB, vec![]),
        ]);
        assert!(
            parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg)
                .unwrap()
                .is_none(),
            "legacy L2 dump must not adopt L3 member IDs"
        );

        let mut group_payload = Vec::new();
        group_payload.extend_from_slice(&0x5000_0001u32.to_ne_bytes());
        group_payload.extend_from_slice(&[0u8, 0, 0, 0]);
        let group_body = build_dump_body(&[
            (NHA_ID, 0x6000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GROUP, group_payload),
            (NHA_FDB, vec![]),
        ]);
        assert!(
            parse_dump_message_for_class(&group_body, NexthopDumpClass::L2FdbNhg)
                .unwrap()
                .is_none(),
            "legacy L2 dump must not adopt L3 group IDs"
        );
    }

    #[test]
    fn parse_l3_dump_accepts_only_l3_tags() {
        let l3_member_body = build_dump_body(&[
            (NHA_ID, 0x5000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 5]),
            (NHA_FDB, vec![]),
        ]);
        let entry = parse_dump_message_for_class(&l3_member_body, NexthopDumpClass::L3FdbNhg)
            .unwrap()
            .expect("l3 member");
        assert_eq!(entry.id, 0x5000_0001);
        assert!(matches!(entry.kind, KernelNexthopKind::Member { .. }));

        let l2_member_body = build_dump_body(&[
            (NHA_ID, 0x3000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 2]),
            (NHA_FDB, vec![]),
        ]);
        assert!(
            parse_dump_message_for_class(&l2_member_body, NexthopDumpClass::L3FdbNhg)
                .unwrap()
                .is_none(),
            "L3 dump must not adopt L2 member IDs"
        );

        let mut group_payload = Vec::new();
        for member_id in [0x5000_0001u32, 0x5000_0002] {
            group_payload.extend_from_slice(&member_id.to_ne_bytes());
            group_payload.extend_from_slice(&[0u8, 0, 0, 0]);
        }
        let l3_group_body = build_dump_body(&[
            (NHA_ID, 0x6000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GROUP, group_payload),
            (NHA_FDB, vec![]),
        ]);
        let group = parse_dump_message_for_class(&l3_group_body, NexthopDumpClass::L3FdbNhg)
            .unwrap()
            .expect("l3 group");
        match group.kind {
            KernelNexthopKind::Group { member_ids } => {
                assert_eq!(member_ids, vec![0x5000_0001, 0x5000_0002]);
            }
            KernelNexthopKind::Member { .. } | KernelNexthopKind::ShapeConflict => {
                panic!("expected Group, got other kind")
            }
        }
    }

    #[test]
    fn parse_dump_flags_non_fdb_in_range_as_shape_conflict() {
        // Rustbgpd-tagged but no NHA_FDB attribute — a co-resident
        // writer squatting in our reserved range (LAN-290). Must be
        // surfaced (not dropped) so the actor can fail closed.
        let body = build_dump_body(&[
            (NHA_ID, 0x3000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 2]),
        ]);
        let entry = parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg)
            .unwrap()
            .expect("in-range object must be surfaced");
        assert_eq!(entry.id, 0x3000_0001);
        assert!(matches!(entry.kind, KernelNexthopKind::ShapeConflict));
    }

    #[test]
    fn parse_dump_flags_group_under_member_tag_as_shape_conflict() {
        // FDB group object squatting on a member-tagged ID.
        let mut group_payload = Vec::new();
        group_payload.extend_from_slice(&12u32.to_ne_bytes());
        group_payload.extend_from_slice(&[0u8, 0, 0, 0]);
        let body = build_dump_body(&[
            (NHA_ID, 0x3000_0002u32.to_ne_bytes().to_vec()),
            (NHA_GROUP, group_payload),
            (NHA_FDB, vec![]),
        ]);
        let entry = parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg)
            .unwrap()
            .expect("entry");
        assert!(matches!(entry.kind, KernelNexthopKind::ShapeConflict));
    }

    #[test]
    fn parse_dump_flags_gateway_under_group_tag_as_shape_conflict() {
        // FDB member object squatting on a group-tagged ID (L3 range
        // exercised via the L3 class for coverage of both domains).
        let body = build_dump_body(&[
            (NHA_ID, 0x6000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 2]),
            (NHA_FDB, vec![]),
        ]);
        let entry = parse_dump_message_for_class(&body, NexthopDumpClass::L3FdbNhg)
            .unwrap()
            .expect("entry");
        assert!(matches!(entry.kind, KernelNexthopKind::ShapeConflict));
    }

    #[test]
    fn parse_dump_flags_fdb_without_gateway_or_group_as_shape_conflict() {
        // Tagged + FDB but neither gateway nor group — malformed /
        // foreign; previously silently dropped, now fail-closed.
        let body = build_dump_body(&[
            (NHA_ID, 0x4000_0003u32.to_ne_bytes().to_vec()),
            (NHA_FDB, vec![]),
        ]);
        let entry = parse_dump_message_for_class(&body, NexthopDumpClass::L2FdbNhg)
            .unwrap()
            .expect("entry");
        assert!(matches!(entry.kind, KernelNexthopKind::ShapeConflict));
    }

    #[test]
    fn drain_dump_datagram_terminates_on_nlmsg_done() {
        let id = 0x3000_0001u32;
        let entry_body = build_dump_body(&[
            (NHA_ID, id.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 2]),
            (NHA_FDB, vec![]),
        ]);
        let mut buf = wrap_dump_msg(&entry_body);
        buf.extend_from_slice(&nlmsg_done(42));

        let mut out = Vec::new();
        let progress =
            drain_dump_datagram_for_class(&buf, 42, NexthopDumpClass::L2FdbNhg, &mut out).unwrap();
        assert!(matches!(progress, DumpProgress::Done));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].id, id);
    }

    // -----------------------------------------------------------------
    // FDB reference census parser tests
    // -----------------------------------------------------------------

    /// Build an `RTM_NEWNEIGH` body (`ndmsg` + attrs) for `ifindex`.
    fn build_neigh_body(ifindex: i32, attrs: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::with_capacity(NDMSG_SIZE);
        body.push(AF_BRIDGE); // ndm_family
        body.push(0); // ndm_pad1
        body.extend_from_slice(&0u16.to_ne_bytes()); // ndm_pad2
        body.extend_from_slice(&ifindex.to_ne_bytes()); // ndm_ifindex
        body.extend_from_slice(&0u16.to_ne_bytes()); // ndm_state
        body.push(0); // ndm_flags
        body.push(0); // ndm_type
        assert_eq!(body.len(), NDMSG_SIZE);
        for (kind, payload) in attrs {
            let nla_len = 4 + payload.len();
            let nla_len_u16 = u16::try_from(nla_len).expect("test payload fits u16");
            body.extend_from_slice(&nla_len_u16.to_ne_bytes());
            body.extend_from_slice(&kind.to_ne_bytes());
            body.extend_from_slice(payload);
            let pad = nla_align(nla_len) - nla_len;
            body.resize(body.len() + pad, 0);
        }
        body
    }

    /// Wrap a neighbour body in an `RTM_NEWNEIGH` nlmsghdr with seq=42.
    fn wrap_neigh_msg(body: &[u8]) -> Vec<u8> {
        let total = NLMSGHDR_SIZE + body.len();
        let mut buf = Vec::with_capacity(total);
        let total_u32 = u32::try_from(total).expect("test datagram fits u32");
        buf.extend_from_slice(&total_u32.to_ne_bytes());
        buf.extend_from_slice(&RTM_NEWNEIGH.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes()); // flags
        buf.extend_from_slice(&42u32.to_ne_bytes()); // seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        buf.extend_from_slice(body);
        buf
    }

    fn nh_id_attr(id: u32) -> (u16, Vec<u8>) {
        (NDA_NH_ID, id.to_ne_bytes().to_vec())
    }

    #[test]
    fn neigh_census_includes_unassigned_ports_and_other_vnis() {
        // ifindex 9999 belongs to no configured VNI, and the second
        // row carries an explicit NDA_VNI for a foreign VNI. Neither
        // has any VNI / VLAN / MAC attribution available here; the
        // census must still see both references.
        let mut buf = wrap_neigh_msg(&build_neigh_body(
            9999,
            &[
                (2, vec![0, 0, 0, 0, 0, 1]), // NDA_LLADDR
                nh_id_attr(0x4000_0001),
            ],
        ));
        buf.extend_from_slice(&wrap_neigh_msg(&build_neigh_body(
            1234,
            &[
                (2, vec![0, 0, 0, 0, 0, 2]),
                (7, 0x00AB_CDEFu32.to_ne_bytes().to_vec()), // NDA_VNI
                (11, 0x00AB_CDEFu32.to_ne_bytes().to_vec()), // NDA_SRC_VNI
                nh_id_attr(0x4000_0002),
            ],
        )));
        buf.extend_from_slice(&nlmsg_done(42));

        let mut out = BTreeSet::new();
        let progress = drain_neigh_dump_datagram(&buf, 42, &mut out).unwrap();
        assert!(matches!(progress, DumpProgress::Done));
        assert_eq!(out, BTreeSet::from([0x4000_0001, 0x4000_0002]));
    }

    #[test]
    fn neigh_census_ignores_rows_without_nh_id() {
        // A plain dst row (`NDA_DST`, kind 1) references a VTEP, not a
        // nexthop group; it must not manufacture an ID.
        let body = build_neigh_body(
            7,
            &[
                (1, vec![10, 0, 0, 1]), // NDA_DST
                (2, vec![0, 0, 0, 0, 0, 3]),
            ],
        );
        assert_eq!(parse_neigh_nh_id(&body).unwrap(), None);
    }

    #[test]
    fn neigh_census_rejects_malformed_nh_id_length() {
        let body = build_neigh_body(7, &[(NDA_NH_ID, vec![1, 2])]);
        assert!(matches!(
            parse_neigh_nh_id(&body),
            Err(NexthopError::Truncated)
        ));
    }

    #[test]
    fn neigh_census_rejects_overlong_attribute() {
        // Claim an attribute longer than the datagram: the census is
        // incomplete and must fail, not silently skip the row.
        let mut body = build_neigh_body(7, &[nh_id_attr(0x4000_0001)]);
        // Rewrite the first attribute's `nla_len` to reach past the end
        // of the datagram.
        body[NDMSG_SIZE..NDMSG_SIZE + 2].copy_from_slice(&4096u16.to_ne_bytes());
        assert!(matches!(
            parse_neigh_nh_id(&body),
            Err(NexthopError::Truncated)
        ));
    }

    #[test]
    fn neigh_census_propagates_kernel_error_frame() {
        let buf = ack_bytes(42, -13); // -EACCES
        let mut out = BTreeSet::new();
        assert!(matches!(
            drain_neigh_dump_datagram(&buf, 42, &mut out),
            Err(NexthopError::Kernel(13))
        ));
    }

    /// Build a full netlink frame with explicit type / flags.
    fn wrap_raw(msg_type: u16, flags: u16, body: &[u8]) -> Vec<u8> {
        let total = NLMSGHDR_SIZE + body.len();
        let mut buf = Vec::with_capacity(total);
        let total_u32 = u32::try_from(total).expect("test datagram fits u32");
        buf.extend_from_slice(&total_u32.to_ne_bytes());
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&42u32.to_ne_bytes()); // seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
        buf.extend_from_slice(body);
        buf
    }

    #[test]
    fn dump_rejects_inconsistent_or_nonterminal_endings() {
        let entry = build_dump_body(&[
            (NHA_ID, 0x3000_0001u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 1]),
            (NHA_FDB, vec![]),
        ]);
        let cases: [(&str, Vec<u8>); 5] = [
            (
                "NLM_F_DUMP_INTR data frame",
                wrap_raw(RTM_NEWNEXTHOP, NLM_F_DUMP_INTR, &entry),
            ),
            (
                "nonzero DONE status",
                wrap_raw(NLMSG_DONE, 0, &(-5i32).to_ne_bytes()),
            ),
            ("short DONE status", wrap_raw(NLMSG_DONE, 0, &[0, 0])),
            ("NLMSG_OVERRUN", wrap_raw(NLMSG_OVERRUN, 0, &[])),
            ("zero ACK without DONE", ack_bytes(42, 0)),
        ];
        for (name, buf) in cases {
            let mut out = Vec::new();
            let result =
                drain_dump_datagram_for_class(&buf, 42, NexthopDumpClass::L2FdbNhg, &mut out);
            assert!(result.is_err(), "{name} must fail the dump: {result:?}");
        }
    }

    #[test]
    fn group_dump_collects_every_group_regardless_of_owner() {
        // A rustbgpd group and a foreign (non-tagged) group, plus a
        // per-VTEP member that must be ignored as a group.
        let rustbgpd = build_dump_body(&[
            (NHA_ID, 0x4000_0001u32.to_ne_bytes().to_vec()),
            (
                NHA_GROUP,
                [0x3000_0001u32, 0x3000_0002u32]
                    .iter()
                    .flat_map(|id| {
                        let mut entry = id.to_ne_bytes().to_vec();
                        entry.extend_from_slice(&[0, 0, 0, 0]);
                        entry
                    })
                    .collect(),
            ),
            (NHA_FDB, vec![]),
        ]);
        let foreign = build_dump_body(&[
            (NHA_ID, 0x00AB_CDEFu32.to_ne_bytes().to_vec()),
            (
                NHA_GROUP,
                [0x00AB_0001u32]
                    .iter()
                    .flat_map(|id| {
                        let mut entry = id.to_ne_bytes().to_vec();
                        entry.extend_from_slice(&[0, 0, 0, 0]);
                        entry
                    })
                    .collect(),
            ),
        ]);
        let member = build_dump_body(&[
            (NHA_ID, 0x3000_0009u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 9]),
            (NHA_FDB, vec![]),
        ]);
        let mut buf = wrap_dump_msg(&rustbgpd);
        buf.extend_from_slice(&wrap_dump_msg(&foreign));
        buf.extend_from_slice(&wrap_dump_msg(&member));
        buf.extend_from_slice(&nlmsg_done(42));

        let mut out = BTreeMap::new();
        let progress = drain_group_dump_datagram(&buf, 42, &mut out).unwrap();
        assert!(matches!(progress, DumpProgress::Done));
        assert_eq!(
            out,
            BTreeMap::from([
                (0x4000_0001, vec![0x3000_0001, 0x3000_0002]),
                (0x00AB_CDEF, vec![0x00AB_0001]),
            ])
        );
    }

    #[test]
    fn drain_dump_datagram_continues_without_terminator() {
        let entry_body = build_dump_body(&[
            (NHA_ID, 0x3000_0002u32.to_ne_bytes().to_vec()),
            (NHA_GATEWAY, vec![10, 0, 0, 3]),
            (NHA_FDB, vec![]),
        ]);
        let buf = wrap_dump_msg(&entry_body);
        let mut out = Vec::new();
        let progress =
            drain_dump_datagram_for_class(&buf, 42, NexthopDumpClass::L2FdbNhg, &mut out).unwrap();
        assert!(matches!(progress, DumpProgress::Continue));
        assert_eq!(out.len(), 1);
    }
}
