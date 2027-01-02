//! Pure encoding functions for MRT `TABLE_DUMP_V2` records (RFC 6396).
use rustbgpd_rib::PeerId;
use rustbgpd_rib::route::{EvpnRibRoute, Route};
use rustbgpd_rib::update::MrtPeerEntry;
use rustbgpd_wire::attribute::encode_path_attributes;
use rustbgpd_wire::error::EncodeError as WireEncodeError;
use rustbgpd_wire::{
    Afi, EvpnRouteKey, MpReachNlri, PathAttribute, Prefix, Safi, decode_evpn_nlri, encode_evpn_nlri,
};
#[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
use std::cell::Cell;
use std::cmp::Ordering as CmpOrdering;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use thiserror::Error;
const MRT_HEADER_LEN: usize = 12;
/// MRT message type for `TABLE_DUMP_V2`.
pub(crate) const TABLE_DUMP_V2: u16 = 13;
/// `TABLE_DUMP_V2` subtypes.
pub(crate) const PEER_INDEX_TABLE: u16 = 1;
pub(crate) const RIB_IPV4_UNICAST: u16 = 2;
pub(crate) const RIB_IPV6_UNICAST: u16 = 4;
/// RFC 6396 §4.3.3 — generic RIB record carrying any AFI/SAFI.
/// Used here for L2VPN/EVPN (AFI 25 / SAFI 70).
pub(crate) const RIB_GENERIC: u16 = 6;
pub(crate) const RIB_IPV4_UNICAST_ADDPATH: u16 = 8;
pub(crate) const RIB_IPV6_UNICAST_ADDPATH: u16 = 10;
/// An individual RIB entry within a RIB_* record.
pub struct RibEntry {
    /// Index into the `PEER_INDEX_TABLE`.
    pub peer_index: u16,
    /// Unix timestamp when this route was originated.
    pub originated_time: u32,
    /// Add-Path path identifier (RFC 8050). 0 = no Add-Path.
    pub path_id: u32,
    /// BGP path attributes for this RIB entry.
    pub attributes: Vec<PathAttribute>,
}

/// One peer/family for which the warm snapshot must use RFC 8050 framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MrtAddPathReceiveProfile {
    /// Peer transport address.
    pub peer: IpAddr,
    /// Address family.
    pub afi: Afi,
    /// Subsequent address family.
    pub safi: Safi,
}

/// Per-invocation counters from the ordinary snapshot allocation probe.
///
/// This surface is intentionally available only to the manual allocation
/// harness. It is not part of daemon telemetry or warm-checkpoint behavior.
#[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotAllocationDiagnostics {
    /// Capacity misses that reached the top-level unbounded output allocator.
    ///
    /// Attribute child buffers and every buffer carrying a warm-snapshot
    /// budget are excluded.
    pub ordinary_output_growth_reservations: u64,
}

/// Shared hard bound and cooperative cancellation contract for warm encoding.
///
/// The same cancellation token and monotonic deadline are used by the shutdown
/// coordinator, MRT encoder, and durable bundle writer. The byte cap applies to
/// the complete encoded snapshot and is checked before every output-buffer
/// reservation, so a rejected checkpoint never materializes an oversized MRT
/// byte vector.
#[derive(Debug, Clone)]
pub struct WarmSnapshotBudget {
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    max_snapshot_bytes: usize,
}

impl WarmSnapshotBudget {
    /// Create a bounded warm-snapshot work contract.
    #[must_use]
    pub fn new(deadline: Instant, cancelled: Arc<AtomicBool>, max_snapshot_bytes: usize) -> Self {
        Self {
            deadline,
            cancelled,
            max_snapshot_bytes,
        }
    }

    /// Fail closed when the coordinator has gone away or its deadline elapsed.
    ///
    /// # Errors
    ///
    /// Returns [`WarmSnapshotBudgetError::Cancelled`] or
    /// [`WarmSnapshotBudgetError::DeadlineExceeded`] as appropriate.
    pub fn check(&self) -> Result<(), WarmSnapshotBudgetError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(WarmSnapshotBudgetError::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(WarmSnapshotBudgetError::DeadlineExceeded);
        }
        Ok(())
    }

    pub(crate) fn check_growth(
        &self,
        current: usize,
        additional: usize,
    ) -> Result<usize, WarmSnapshotBudgetError> {
        self.check()?;
        let attempted =
            current
                .checked_add(additional)
                .ok_or(WarmSnapshotBudgetError::SizeLimitExceeded {
                    attempted: usize::MAX,
                    cap: self.max_snapshot_bytes,
                })?;
        if attempted > self.max_snapshot_bytes {
            return Err(WarmSnapshotBudgetError::SizeLimitExceeded {
                attempted,
                cap: self.max_snapshot_bytes,
            });
        }
        Ok(attempted)
    }

    fn check_temporary_allocation(&self, bytes: usize) -> Result<(), WarmSnapshotBudgetError> {
        self.check_growth(0, bytes).map(drop)
    }
}

/// Terminal warm-snapshot work-budget failure.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum WarmSnapshotBudgetError {
    /// The async shutdown coordinator stopped waiting for this work.
    #[error("warm checkpoint work was cancelled")]
    Cancelled,
    /// The shared monotonic shutdown deadline elapsed.
    #[error("warm checkpoint work exceeded its terminal deadline")]
    DeadlineExceeded,
    /// Encoding would exceed the configured complete-snapshot cap.
    #[error("warm checkpoint encoding would need {attempted} bytes, exceeding the {cap}-byte cap")]
    SizeLimitExceeded {
        /// Encoded length that the attempted append would produce.
        attempted: usize,
        /// Maximum complete encoded snapshot length.
        cap: usize,
    },
}

/// MRT encoding errors.
#[derive(Debug, Error)]
pub enum EncodeError {
    /// A field value exceeds the maximum representable MRT wire size.
    #[error("{field} too large for MRT encoding: {value}")]
    FieldTooLarge {
        /// Name of the field that overflowed.
        field: &'static str,
        /// The actual value that was too large.
        value: usize,
    },
    /// A BGP path attribute could not be encoded.
    #[error("path attribute encode failed: {0}")]
    AttributeEncode(#[from] WireEncodeError),
    /// Add-Path profile contained duplicates or an unsupported family.
    #[error("invalid MRT Add-Path receive profile for {peer} ({afi:?}/{safi:?}): {reason}")]
    InvalidAddPathProfile {
        /// Peer in the invalid profile.
        peer: IpAddr,
        /// Address family in the invalid profile.
        afi: Afi,
        /// Subsequent address family in the invalid profile.
        safi: Safi,
        /// Why the profile cannot be encoded.
        reason: &'static str,
    },
    /// A non-Add-Path profile carried a nonzero path identifier.
    #[error("route from {peer} has path_id {path_id} but its MRT profile is not Add-Path")]
    AddPathProfileMismatch {
        /// Advertising peer.
        peer: IpAddr,
        /// Unexpected nonzero path identifier.
        path_id: u32,
    },
    /// A route depends on identity that V1 cannot recover exactly.
    #[error("route from {peer} cannot be used in a V1 warm snapshot: {reason}")]
    UnsupportedWarmRouteProfile {
        /// Advertising peer.
        peer: IpAddr,
        /// Why the route cannot be restored exactly.
        reason: &'static str,
    },
    /// Warm checkpoint cancellation, deadline, or complete-output cap fired.
    #[error(transparent)]
    WarmSnapshotBudget(#[from] WarmSnapshotBudgetError),
    /// A checked output-buffer reservation failed.
    #[error("failed to reserve {attempted} bytes for MRT encoding")]
    AllocationFailed {
        /// Encoded buffer length requested by the failed append.
        attempted: usize,
    },
    /// One streamed record would exceed its temporary byte buffer cap.
    #[error("MRT record would need {attempted} bytes, exceeding the {cap}-byte cap")]
    RecordSizeLimitExceeded {
        /// Encoded record length that the append would produce.
        attempted: usize,
        /// Maximum temporary record-buffer capacity.
        cap: usize,
    },
    /// A streamed route cannot be related to the frozen peer inventory.
    #[error("invalid MRT snapshot peer {peer:?}: {reason}")]
    InvalidSnapshotPeer {
        /// Neighbor whose frozen identity is missing or repeated.
        peer: PeerId,
        /// Why the inventory cannot be used.
        reason: &'static str,
    },
}

/// Checked append-only view over an MRT output vector.
///
/// Bounded buffers reserve geometrically, but never beyond the remaining hard
/// cap. `try_reserve_exact` avoids `Vec`'s ordinary speculative over-allocation
/// when the buffer is close to that cap.
struct EncodeBuffer<'a> {
    bytes: &'a mut Vec<u8>,
    budget: Option<&'a WarmSnapshotBudget>,
    record_cap: Option<usize>,
    accounted_prefix: usize,
    snapshot_output: bool,
    /// Per-attribute encoding scratch, reused for every attribute written
    /// through this buffer instead of allocating one `Vec` per attribute.
    attr_scratch: Vec<u8>,
    #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
    snapshot_allocation_probe: Option<&'a Cell<u64>>,
}

impl<'a> EncodeBuffer<'a> {
    fn new(bytes: &'a mut Vec<u8>, budget: Option<&'a WarmSnapshotBudget>) -> Self {
        Self {
            bytes,
            budget,
            record_cap: None,
            accounted_prefix: 0,
            snapshot_output: false,
            attr_scratch: Vec::new(),
            #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
            snapshot_allocation_probe: None,
        }
    }

    fn snapshot_output(bytes: &'a mut Vec<u8>, budget: Option<&'a WarmSnapshotBudget>) -> Self {
        Self {
            bytes,
            budget,
            record_cap: None,
            accounted_prefix: 0,
            snapshot_output: true,
            attr_scratch: Vec::new(),
            #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
            snapshot_allocation_probe: None,
        }
    }

    fn child(
        bytes: &'a mut Vec<u8>,
        budget: Option<&'a WarmSnapshotBudget>,
        accounted_prefix: usize,
    ) -> Self {
        Self {
            bytes,
            budget,
            record_cap: None,
            accounted_prefix,
            snapshot_output: false,
            attr_scratch: Vec::new(),
            #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
            snapshot_allocation_probe: None,
        }
    }

    fn record(bytes: &'a mut Vec<u8>, cap: usize, attr_scratch: Vec<u8>) -> Self {
        Self {
            record_cap: Some(cap),
            attr_scratch,
            ..Self::new(bytes, None)
        }
    }

    #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
    fn with_snapshot_allocation_probe(mut self, probe: &'a Cell<u64>) -> Self {
        self.snapshot_allocation_probe = Some(probe);
        self
    }

    fn check(&self) -> Result<(), EncodeError> {
        self.budget.map_or(Ok(()), WarmSnapshotBudget::check)?;
        Ok(())
    }

    fn reserve_for(&mut self, additional: usize) -> Result<usize, EncodeError> {
        let local_attempted =
            self.bytes
                .len()
                .checked_add(additional)
                .ok_or(EncodeError::AllocationFailed {
                    attempted: usize::MAX,
                })?;
        let attempted = if let Some(budget) = self.budget {
            budget.check_growth(self.effective_len(), additional)?
        } else {
            local_attempted
        };
        if let Some(cap) = self.record_cap
            && local_attempted > cap
        {
            return Err(EncodeError::RecordSizeLimitExceeded {
                attempted: local_attempted,
                cap,
            });
        }
        if local_attempted <= self.bytes.capacity() {
            return Ok(attempted);
        }

        #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
        if self.snapshot_output
            && self.budget.is_none()
            && let Some(probe) = self.snapshot_allocation_probe
        {
            probe.set(probe.get().saturating_add(1));
        }

        let target_capacity = if let Some(budget) = self.budget {
            let doubled = self.bytes.capacity().max(4096).saturating_mul(2);
            local_attempted.max(doubled).min(
                budget
                    .max_snapshot_bytes
                    .saturating_sub(self.accounted_prefix),
            )
        } else if let Some(cap) = self.record_cap {
            local_attempted
                .max(self.bytes.capacity().max(4096).saturating_mul(2))
                .min(cap)
        } else if self.snapshot_output {
            let baseline = self.bytes.capacity().max(4096);
            local_attempted.max(baseline.saturating_add(baseline / 4))
        } else {
            local_attempted
        };
        self.bytes
            .try_reserve_exact(target_capacity.saturating_sub(self.bytes.len()))
            .map_err(|_| EncodeError::AllocationFailed { attempted })?;
        // Cancellation can race the allocation itself. Recheck before any
        // bytes are committed; on failure the caller drops this bounded Vec.
        self.check()?;
        Ok(attempted)
    }

    fn extend_from_slice(&mut self, value: &[u8]) -> Result<(), EncodeError> {
        self.reserve_for(value.len())?;
        self.bytes.extend_from_slice(value);
        Ok(())
    }

    fn push(&mut self, value: u8) -> Result<(), EncodeError> {
        self.reserve_for(1)?;
        self.bytes.push(value);
        Ok(())
    }

    fn len(&self) -> usize {
        self.bytes.len()
    }

    fn effective_len(&self) -> usize {
        self.accounted_prefix.saturating_add(self.bytes.len())
    }

    fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
    }

    fn finish_record(&mut self, start: usize) -> Result<(), EncodeError> {
        let payload_len = self
            .len()
            .saturating_sub(start)
            .saturating_sub(MRT_HEADER_LEN);
        let length = u32::try_from(payload_len).map_err(|_| EncodeError::FieldTooLarge {
            field: "MRT payload length",
            value: payload_len,
        })?;
        self.bytes[start + 8..start + MRT_HEADER_LEN].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }

    fn patch_u16(&mut self, offset: usize, value: u16) {
        self.bytes[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
    }
}

const CANCELLABLE_SORT_RUN: usize = 256;

fn collect_cancellable<T>(
    values: impl ExactSizeIterator<Item = T>,
    budget: Option<&WarmSnapshotBudget>,
) -> Result<Vec<T>, EncodeError> {
    let len = values.len();
    let allocation_bytes =
        len.checked_mul(std::mem::size_of::<T>())
            .ok_or(EncodeError::AllocationFailed {
                attempted: usize::MAX,
            })?;
    if let Some(budget) = budget {
        budget.check_temporary_allocation(allocation_bytes)?;
    }
    let mut collected = Vec::new();
    collected
        .try_reserve_exact(len)
        .map_err(|_| EncodeError::AllocationFailed {
            attempted: allocation_bytes,
        })?;
    if let Some(budget) = budget {
        budget.check()?;
    }
    for value in values {
        collected.push(value);
        // Iterators used here yield borrowed keys in constant time. Checking
        // after each yield also catches cancellation raised while a key is
        // being materialized rather than waiting for the later sort.
        if let Some(budget) = budget {
            budget.check()?;
        }
    }
    Ok(collected)
}

/// Bottom-up merge sort whose non-cancellable leaf work is capped to a
/// small fixed run. Warm checkpoint inputs use reference/copy keys, so the one
/// scratch allocation never duplicates route attributes or encoded records.
fn sort_cancellable_by<T: Clone>(
    values: &mut [T],
    budget: Option<&WarmSnapshotBudget>,
    compare: impl Fn(&T, &T) -> CmpOrdering + Copy,
) -> Result<(), EncodeError> {
    let Some(budget) = budget else {
        values.sort_by(compare);
        return Ok(());
    };
    if values.len() < 2 {
        return budget.check().map_err(Into::into);
    }

    for run in values.chunks_mut(CANCELLABLE_SORT_RUN) {
        budget.check()?;
        run.sort_unstable_by(compare);
        budget.check()?;
    }

    let scratch_bytes = values.len().checked_mul(std::mem::size_of::<T>()).ok_or(
        EncodeError::AllocationFailed {
            attempted: usize::MAX,
        },
    )?;
    budget.check_temporary_allocation(scratch_bytes)?;
    let mut scratch = Vec::<T>::new();
    scratch
        .try_reserve_exact(values.len())
        .map_err(|_| EncodeError::AllocationFailed {
            attempted: scratch_bytes,
        })?;
    budget.check()?;

    let mut width = CANCELLABLE_SORT_RUN;
    while width < values.len() {
        let step = width.saturating_mul(2);
        let mut start = 0usize;
        while start < values.len() {
            budget.check()?;
            let middle = start.saturating_add(width).min(values.len());
            let end = start.saturating_add(step).min(values.len());
            if middle == end {
                start = end;
                continue;
            }
            scratch.clear();
            let mut left = start;
            let mut right = middle;
            let mut copied = 0usize;
            while left < middle && right < end {
                if copied.is_multiple_of(CANCELLABLE_SORT_RUN) {
                    budget.check()?;
                }
                if compare(&values[left], &values[right]) == CmpOrdering::Greater {
                    scratch.push(values[right].clone());
                    right += 1;
                } else {
                    scratch.push(values[left].clone());
                    left += 1;
                }
                copied += 1;
            }
            while left < middle {
                if copied.is_multiple_of(CANCELLABLE_SORT_RUN) {
                    budget.check()?;
                }
                scratch.push(values[left].clone());
                left += 1;
                copied += 1;
            }
            while right < end {
                if copied.is_multiple_of(CANCELLABLE_SORT_RUN) {
                    budget.check()?;
                }
                scratch.push(values[right].clone());
                right += 1;
                copied += 1;
            }
            values[start..end].clone_from_slice(&scratch);
            start = end;
        }
        width = step;
    }
    budget.check()?;
    Ok(())
}

/// Begin an MRT record with a placeholder payload length.
fn begin_mrt_record(
    buf: &mut EncodeBuffer<'_>,
    timestamp: u32,
    subtype: u16,
) -> Result<usize, EncodeError> {
    let start = buf.len();
    buf.extend_from_slice(&timestamp.to_be_bytes())?;
    buf.extend_from_slice(&TABLE_DUMP_V2.to_be_bytes())?;
    buf.extend_from_slice(&subtype.to_be_bytes())?;
    buf.extend_from_slice(&0u32.to_be_bytes())?;
    Ok(start)
}

#[cfg(test)]
fn encode_mrt_header(buf: &mut Vec<u8>, timestamp: u32, mrt_type: u16, subtype: u16, length: u32) {
    buf.extend_from_slice(&timestamp.to_be_bytes());
    buf.extend_from_slice(&mrt_type.to_be_bytes());
    buf.extend_from_slice(&subtype.to_be_bytes());
    buf.extend_from_slice(&length.to_be_bytes());
}
/// Encode the `PEER_INDEX_TABLE` record (subtype 1).
///
/// Always uses AS4 (type bit 1 set) and includes IPv6 peers (type bit 0).
///
/// # Errors
///
/// Returns [`EncodeError::FieldTooLarge`] if the view name or peer count
/// exceeds the representable MRT field width.
pub fn encode_peer_index_table(
    buf: &mut Vec<u8>,
    timestamp: u32,
    collector_bgp_id: Ipv4Addr,
    view_name: &str,
    peers: &[MrtPeerEntry],
) -> Result<(), EncodeError> {
    let mut output = EncodeBuffer::new(buf, None);
    encode_peer_index_table_inner(&mut output, timestamp, collector_bgp_id, view_name, peers)
}

fn encode_peer_index_table_inner(
    buf: &mut EncodeBuffer<'_>,
    timestamp: u32,
    collector_bgp_id: Ipv4Addr,
    view_name: &str,
    peers: &[MrtPeerEntry],
) -> Result<(), EncodeError> {
    let start = begin_mrt_record(buf, timestamp, PEER_INDEX_TABLE)?;
    let result = (|| {
        // Collector BGP ID
        buf.extend_from_slice(&collector_bgp_id.octets())?;
        // View name
        let name_bytes = view_name.as_bytes();
        let view_name_len =
            u16::try_from(name_bytes.len()).map_err(|_| EncodeError::FieldTooLarge {
                field: "PEER_INDEX_TABLE.view_name length",
                value: name_bytes.len(),
            })?;
        buf.extend_from_slice(&view_name_len.to_be_bytes())?;
        buf.extend_from_slice(name_bytes)?;
        // Peer count
        let peer_count = u16::try_from(peers.len()).map_err(|_| EncodeError::FieldTooLarge {
            field: "PEER_INDEX_TABLE.peer_count",
            value: peers.len(),
        })?;
        buf.extend_from_slice(&peer_count.to_be_bytes())?;
        for peer in peers {
            buf.check()?;
            // Peer type: bit 0 = IPv6, bit 1 = AS4 (always set)
            let peer_type: u8 = match peer.peer_addr {
                IpAddr::V6(_) => 0b11, // IPv6 + AS4
                IpAddr::V4(_) => 0b10, // AS4 only
            };
            buf.push(peer_type)?;
            // Peer BGP ID
            buf.extend_from_slice(&peer.peer_bgp_id.octets())?;
            // Peer IP address
            match peer.peer_addr {
                IpAddr::V4(v4) => buf.extend_from_slice(&v4.octets())?,
                IpAddr::V6(v6) => buf.extend_from_slice(&v6.octets())?,
            }
            // Peer AS (always 4 bytes)
            buf.extend_from_slice(&peer.peer_asn.to_be_bytes())?;
        }
        buf.finish_record(start)
    })();
    if result.is_err() {
        buf.truncate(start);
    }
    result
}
/// Synthesize path attributes for MRT encoding from a `Route`.
///
/// The next hop always comes from `route.next_hop`, never from a stored
/// `NEXT_HOP` attribute (see [`Route::attributes_except_next_hop`]); the
/// stored attributes never contain `MP_REACH`. We reconstruct the appropriate
/// attribute based on the route's prefix family:
/// - IPv4: `PathAttribute::NextHop(ipv4)` (type 3)
/// - IPv6: `PathAttribute::MpReachNlri` with IPv6 next-hop, empty NLRI
#[must_use]
pub fn synthesize_attributes(route: &Route) -> Vec<PathAttribute> {
    let mut attrs: Vec<_> = route.attributes_except_next_hop().cloned().collect();
    match route.prefix {
        Prefix::V4(_) => {
            match route.next_hop {
                IpAddr::V4(nh) => {
                    // Synthesize NEXT_HOP for IPv4.
                    // Insert after ORIGIN and AS_PATH if they exist (canonical order).
                    let insert_pos = attrs
                        .iter()
                        .position(|a| {
                            !matches!(a, PathAttribute::Origin(_) | PathAttribute::AsPath(_))
                        })
                        .unwrap_or(attrs.len());
                    attrs.insert(insert_pos, PathAttribute::NextHop(nh));
                }
                IpAddr::V6(_) => {
                    // RFC 8950: IPv4 NLRI can carry IPv6 next-hop via MP_REACH_NLRI.
                    use rustbgpd_wire::{Afi, MpReachNlri, Safi};
                    attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                        next_hop: route.next_hop,
                        link_local_next_hop: route.link_local_next_hop,
                        announced: vec![],
                        flowspec_announced: vec![],
                        evpn_announced: vec![],
                        bgpls_announced: vec![],
                        labeled_announced: vec![],
                        vpn_announced: vec![],
                        rtc_announced: vec![],
                        vpn_flowspec_announced: vec![],
                    })));
                }
            }
        }
        Prefix::V6(_) => {
            // Synthesize MP_REACH_NLRI for IPv6 with `next_hop` only (no NLRI —
            // the prefix is in the RIB entry header per `TABLE_DUMP_V2` spec).
            use rustbgpd_wire::{Afi, MpReachNlri, Safi};
            let mp_reach = PathAttribute::MpReachNlri(Box::new(MpReachNlri {
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
                next_hop: route.next_hop,
                link_local_next_hop: route.link_local_next_hop,
                announced: vec![],
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            }));
            attrs.push(mp_reach);
        }
    }
    attrs
}
/// Synthesize path attributes for an EVPN RIB entry.
///
/// `EvpnRibRoute.attributes` was stripped of `MP_REACH_NLRI` at decode
/// (per MP-BGP architecture). For the MRT encoding we add a fresh
/// `MP_REACH_NLRI` carrying the next-hop only — the EVPN NLRI itself
/// rides in the `RIB_GENERIC` record header per RFC 6396 §4.3.3, not
/// in the attribute. The attribute's NLRI/AFI/SAFI fields are dropped
/// when the entry is serialized by the internal MRT RIB-attribute
/// encoder, which rewrites `MP_REACH_NLRI` to the RFC 6396 §4.3.4
/// reduced form (NH-Len + NH bytes only).
#[must_use]
pub fn synthesize_evpn_attributes(route: &EvpnRibRoute) -> Vec<PathAttribute> {
    let mut attrs: Vec<_> = route.attributes.except_next_hop().cloned().collect();
    attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
        afi: Afi::L2Vpn,
        safi: Safi::Evpn,
        next_hop: route.next_hop,
        link_local_next_hop: route.link_local_next_hop,
        announced: vec![],
        flowspec_announced: vec![],
        evpn_announced: vec![],
        bgpls_announced: vec![],
        labeled_announced: vec![],
        vpn_announced: vec![],
        rtc_announced: vec![],
        vpn_flowspec_announced: vec![],
    })));
    attrs
}
/// Encode a single EVPN route as a `RIB_GENERIC` (subtype 6) record.
///
/// Layout per RFC 6396 §4.3.3:
/// ```text
///   Sequence Number (4)
///   AFI (2)              = 25 (L2VPN)
///   SAFI (1)             = 70 (EVPN)
///   NLRI (variable)      = encoded EVPN route TLV (route_type + length + body)
///   Entry Count (2)      = 1 (EVPN does not use Add-Path in this codebase)
///   RIB Entries          = single entry [peer_index, originated_time,
///                          attribute_length, attributes]
/// ```
///
/// # Errors
///
/// Returns [`EncodeError::FieldTooLarge`] if the encoded attribute payload
/// for the entry exceeds the 16-bit `attribute_length` field.
fn encode_evpn_rib_generic(
    buf: &mut EncodeBuffer<'_>,
    timestamp: u32,
    seq_num: u32,
    route: &EvpnRibRoute,
    peer_index: u16,
    originated_time: u32,
) -> Result<(), EncodeError> {
    let start = begin_mrt_record(buf, timestamp, RIB_GENERIC)?;
    let result = (|| {
        buf.extend_from_slice(&seq_num.to_be_bytes())?;
        buf.extend_from_slice(&(Afi::L2Vpn as u16).to_be_bytes())?;
        buf.push(Safi::Evpn as u8)?;
        let mut nlri = Vec::new();
        encode_evpn_nlri(std::slice::from_ref(&route.route), &mut nlri)?;
        buf.extend_from_slice(&nlri)?;
        buf.extend_from_slice(&1u16.to_be_bytes())?;
        encode_evpn_route_rib_entry(buf, route, peer_index, originated_time)?;
        buf.finish_record(start)
    })();
    if result.is_err() {
        buf.truncate(start);
    }
    result
}
/// Encode a single RIB entry (shared by all RIB_* subtypes).
fn encode_rib_entry(
    buf: &mut EncodeBuffer<'_>,
    entry: &RibEntry,
    add_path: bool,
) -> Result<(), EncodeError> {
    buf.extend_from_slice(&entry.peer_index.to_be_bytes())?;
    buf.extend_from_slice(&entry.originated_time.to_be_bytes())?;
    if add_path {
        buf.extend_from_slice(&entry.path_id.to_be_bytes())?;
    }
    let mut attr_buf = Vec::new();
    {
        let mut checked_attrs = EncodeBuffer::child(
            &mut attr_buf,
            buf.budget,
            buf.effective_len().saturating_add(2),
        );
        encode_mrt_rib_attributes(&entry.attributes, &mut checked_attrs)?;
    }
    debug_assert_unique_attribute_types(&attr_buf);
    let attr_len = u16::try_from(attr_buf.len()).map_err(|_| EncodeError::FieldTooLarge {
        field: "RIB entry attribute length",
        value: attr_buf.len(),
    })?;
    // Account for the two-byte length before appending the bounded attribute
    // buffer. A single RIB entry remains protocol-bounded to u16 bytes.
    if let Some(budget) = buf.budget {
        budget.check_growth(buf.effective_len(), 2usize.saturating_add(attr_buf.len()))?;
    }
    buf.extend_from_slice(&attr_len.to_be_bytes())?;
    buf.extend_from_slice(&attr_buf)?;
    Ok(())
}

fn encode_route_rib_entry(
    buf: &mut EncodeBuffer<'_>,
    route: &Route,
    peer_index: u16,
    originated_time: u32,
    add_path: bool,
) -> Result<(), EncodeError> {
    buf.extend_from_slice(&peer_index.to_be_bytes())?;
    buf.extend_from_slice(&originated_time.to_be_bytes())?;
    if add_path {
        buf.extend_from_slice(&route.path_id.to_be_bytes())?;
    }
    let attr_len_offset = buf.len();
    buf.extend_from_slice(&0u16.to_be_bytes())?;
    let attr_start = buf.len();
    encode_route_mrt_attributes(route, buf)?;
    debug_assert_unique_attribute_types(&buf.bytes[attr_start..]);
    let attr_len = buf.len().saturating_sub(attr_start);
    let attr_len = u16::try_from(attr_len).map_err(|_| EncodeError::FieldTooLarge {
        field: "RIB entry attribute length",
        value: attr_len,
    })?;
    buf.patch_u16(attr_len_offset, attr_len);
    Ok(())
}

fn encode_evpn_route_rib_entry(
    buf: &mut EncodeBuffer<'_>,
    route: &EvpnRibRoute,
    peer_index: u16,
    originated_time: u32,
) -> Result<(), EncodeError> {
    buf.extend_from_slice(&peer_index.to_be_bytes())?;
    buf.extend_from_slice(&originated_time.to_be_bytes())?;
    let attr_len_offset = buf.len();
    buf.extend_from_slice(&0u16.to_be_bytes())?;
    let attr_start = buf.len();
    // The next hop rides in MP_REACH; never beside it as a stored NEXT_HOP.
    for attr in route.attributes.except_next_hop() {
        encode_one_mrt_rib_attribute(attr, buf)?;
    }
    encode_mrt_mp_reach(route.next_hop, route.link_local_next_hop, buf)?;
    debug_assert_unique_attribute_types(&buf.bytes[attr_start..]);
    let attr_len = buf.len().saturating_sub(attr_start);
    let attr_len = u16::try_from(attr_len).map_err(|_| EncodeError::FieldTooLarge {
        field: "RIB entry attribute length",
        value: attr_len,
    })?;
    buf.patch_u16(attr_len_offset, attr_len);
    Ok(())
}

/// RFC 4271 §5: an attribute type appears at most once per RIB entry. Debug
/// builds walk the encoded entry; release builds skip it. MRT encodes one
/// attribute per wire-encoder call, so the wire encoder's own check cannot
/// see a duplicate across them.
///
/// An entry over `u16::MAX` bytes is skipped, not judged: each attribute was
/// encoded, but together they exceed the entry's length field, and the
/// caller's length check rejects it as `FieldTooLarge`.
fn debug_assert_unique_attribute_types(attrs: &[u8]) {
    if !cfg!(debug_assertions) || attrs.len() > usize::from(u16::MAX) {
        return;
    }
    let mut seen = [false; 256];
    let mut rest = attrs;
    while let [flags, type_code, tail @ ..] = rest {
        let extended = flags & rustbgpd_wire::constants::attr_flags::EXTENDED_LENGTH != 0;
        let (len, tail) = match (extended, tail) {
            (true, [hi, lo, tail @ ..]) => (usize::from(u16::from_be_bytes([*hi, *lo])), tail),
            (false, [len, tail @ ..]) => (usize::from(*len), tail),
            _ => return,
        };
        assert!(
            !std::mem::replace(&mut seen[usize::from(*type_code)], true),
            "duplicate path attribute type {type_code} in one MRT RIB entry"
        );
        let Some(next) = tail.get(len..) else {
            return;
        };
        rest = next;
    }
}

fn encode_route_mrt_attributes(
    route: &Route,
    buf: &mut EncodeBuffer<'_>,
) -> Result<(), EncodeError> {
    let inject_ipv4_next_hop =
        matches!(route.prefix, Prefix::V4(_)) && matches!(route.next_hop, IpAddr::V4(_));
    let mut injected = false;
    for attr in route.attributes_except_next_hop() {
        if inject_ipv4_next_hop
            && !injected
            && !matches!(attr, PathAttribute::Origin(_) | PathAttribute::AsPath(_))
        {
            let IpAddr::V4(next_hop) = route.next_hop else {
                unreachable!("IPv4 next-hop profile checked above")
            };
            encode_one_mrt_rib_attribute(&PathAttribute::NextHop(next_hop), buf)?;
            injected = true;
        }
        encode_one_mrt_rib_attribute(attr, buf)?;
    }
    if inject_ipv4_next_hop && !injected {
        let IpAddr::V4(next_hop) = route.next_hop else {
            unreachable!("IPv4 next-hop profile checked above")
        };
        encode_one_mrt_rib_attribute(&PathAttribute::NextHop(next_hop), buf)?;
    } else if !inject_ipv4_next_hop {
        encode_mrt_mp_reach(route.next_hop, route.link_local_next_hop, buf)?;
    }
    Ok(())
}
/// Encode path attributes for an MRT RIB entry per RFC 6396 §4.3.4.
///
/// `MP_REACH_NLRI` is rewritten to the MRT-reduced form: only NH-Len
/// and the next-hop bytes appear in the attribute value. The AFI,
/// SAFI, Reserved, and NLRI fields are omitted because the RIB entry
/// header already carries that information. All other attributes
/// encode identically to a regular BGP UPDATE.
fn encode_mrt_rib_attributes(
    attrs: &[PathAttribute],
    buf: &mut EncodeBuffer<'_>,
) -> Result<(), EncodeError> {
    for attr in attrs {
        buf.check()?;
        encode_one_mrt_rib_attribute(attr, buf)?;
    }
    Ok(())
}

fn encode_one_mrt_rib_attribute(
    attr: &PathAttribute,
    buf: &mut EncodeBuffer<'_>,
) -> Result<(), EncodeError> {
    buf.check()?;
    if let PathAttribute::MpReachNlri(mp) = attr {
        encode_mrt_mp_reach(mp.next_hop, mp.link_local_next_hop, buf)
    } else {
        // The wire encoder is Vec-based. One received BGP attribute is
        // protocol-bounded to u16 bytes; append it immediately rather than
        // retaining owned attributes for a complete prefix record. The
        // scratch keeps its capacity across attributes of one encode.
        let mut encoded = std::mem::take(&mut buf.attr_scratch);
        encoded.clear();
        let result =
            match encode_path_attributes(std::slice::from_ref(attr), &mut encoded, true, false) {
                Ok(()) => buf.extend_from_slice(&encoded),
                Err(error) => Err(error.into()),
            };
        buf.attr_scratch = encoded;
        result
    }
}
/// Append a single `MP_REACH_NLRI` attribute in MRT-reduced form.
///
/// Wire layout per RFC 6396 §4.3.4 — TLV header followed by the
/// reduced value (NH-Len + NH bytes only). The attribute uses the
/// optional flag (0x80) and type code 14, matching the standard
/// `MP_REACH_NLRI` framing.
///
/// When `link_local` is `Some`, the value is 33 bytes: NH-Len=32 +
/// 16-byte global + 16-byte link-local, per RFC 4760 §3 / RFC 2545.
fn encode_mrt_mp_reach(
    next_hop: IpAddr,
    link_local: Option<std::net::Ipv6Addr>,
    buf: &mut EncodeBuffer<'_>,
) -> Result<(), EncodeError> {
    // Attribute header (flags, type, length) plus the at most 33-byte value,
    // built on the stack and appended in one reservation.
    let mut attr = [0u8; 36];
    let value_len: u8 = match (next_hop, link_local) {
        (IpAddr::V4(addr), _) => {
            attr[4..8].copy_from_slice(&addr.octets());
            4
        }
        (IpAddr::V6(addr), Some(ll)) => {
            attr[4..20].copy_from_slice(&addr.octets());
            attr[20..36].copy_from_slice(&ll.octets());
            32
        }
        (IpAddr::V6(addr), None) => {
            attr[4..20].copy_from_slice(&addr.octets());
            16
        }
    };
    attr[..4].copy_from_slice(&[0x80, 14, value_len + 1, value_len]);
    buf.extend_from_slice(&attr[..4 + usize::from(value_len)])
}
/// Encode a prefix into MRT format: length byte then ceil(len/8) prefix bytes.
fn encode_prefix_bytes(buf: &mut EncodeBuffer<'_>, prefix: &Prefix) -> Result<(), EncodeError> {
    match prefix {
        Prefix::V4(v4) => {
            if v4.len > 32 {
                return Err(EncodeError::FieldTooLarge {
                    field: "IPv4 prefix length",
                    value: usize::from(v4.len),
                });
            }
            buf.push(v4.len)?;
            let byte_len = usize::from(v4.len).div_ceil(8);
            buf.extend_from_slice(&v4.addr.octets()[..byte_len])?;
        }
        Prefix::V6(v6) => {
            if v6.len > 128 {
                return Err(EncodeError::FieldTooLarge {
                    field: "IPv6 prefix length",
                    value: usize::from(v6.len),
                });
            }
            buf.push(v6.len)?;
            let byte_len = usize::from(v6.len).div_ceil(8);
            buf.extend_from_slice(&v6.addr.octets()[..byte_len])?;
        }
    }
    Ok(())
}
/// Encode a `RIB_IPV4_UNICAST` or `RIB_IPV6_UNICAST` record.
///
/// If any entry has `path_id != 0`, the ADDPATH subtype is used instead.
///
/// # Errors
///
/// Returns [`EncodeError::FieldTooLarge`] if the number of entries or encoded
/// attribute payload for an entry exceeds MRT field limits.
pub fn encode_rib_entries(
    buf: &mut Vec<u8>,
    timestamp: u32,
    seq_num: u32,
    prefix: &Prefix,
    entries: &[RibEntry],
) -> Result<(), EncodeError> {
    let has_addpath = entries.iter().any(|e| e.path_id != 0);
    let mut output = EncodeBuffer::new(buf, None);
    encode_rib_entries_profile(
        &mut output,
        timestamp,
        seq_num,
        prefix,
        entries,
        has_addpath,
    )
}

fn encode_rib_entries_profile(
    buf: &mut EncodeBuffer<'_>,
    timestamp: u32,
    seq_num: u32,
    prefix: &Prefix,
    entries: &[RibEntry],
    has_addpath: bool,
) -> Result<(), EncodeError> {
    let subtype = match (prefix, has_addpath) {
        (Prefix::V4(_), false) => RIB_IPV4_UNICAST,
        (Prefix::V4(_), true) => RIB_IPV4_UNICAST_ADDPATH,
        (Prefix::V6(_), false) => RIB_IPV6_UNICAST,
        (Prefix::V6(_), true) => RIB_IPV6_UNICAST_ADDPATH,
    };
    let start = begin_mrt_record(buf, timestamp, subtype)?;
    let result = (|| {
        buf.extend_from_slice(&seq_num.to_be_bytes())?;
        encode_prefix_bytes(buf, prefix)?;
        let entry_count = u16::try_from(entries.len()).map_err(|_| EncodeError::FieldTooLarge {
            field: "RIB entry count",
            value: entries.len(),
        })?;
        buf.extend_from_slice(&entry_count.to_be_bytes())?;
        for entry in entries {
            buf.check()?;
            encode_rib_entry(buf, entry, has_addpath)?;
        }
        buf.finish_record(start)
    })();
    if result.is_err() {
        buf.truncate(start);
    }
    result
}

#[derive(Clone, Copy)]
enum RouteEntrySelection {
    All,
    Legacy,
    AddPath,
}

/// Each neighbor's `PEER_INDEX_TABLE` position and the address its entry
/// captured. Keyed by neighbor, not address: two neighbors that share a
/// scoped link-local address get one entry each.
type PeerIndex = HashMap<PeerId, (u16, IpAddr)>;

/// The address `route`'s neighbor had when the snapshot was built.
fn captured_addr(peer_index: &PeerIndex, route: &Route) -> IpAddr {
    peer_index
        .get(&route.peer)
        .map_or_else(|| route.peer.addr(), |&(_, addr)| addr)
}

fn route_uses_add_path(
    route: &Route,
    peer_index: &PeerIndex,
    profiles: Option<&HashSet<MrtAddPathReceiveProfile>>,
) -> bool {
    profiles.is_some_and(|profiles| {
        let afi = match route.prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        };
        profiles.contains(&MrtAddPathReceiveProfile {
            peer: captured_addr(peer_index, route),
            afi,
            safi: Safi::Unicast,
        })
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "borrowed route records need explicit MRT identity, selection, and timing inputs"
)]
fn encode_route_entries_profile<const FIX_ORIGINATED_TIME: bool>(
    buf: &mut EncodeBuffer<'_>,
    timestamp: u32,
    seq_num: u32,
    prefix: &Prefix,
    routes: &[&Route],
    peer_index: &PeerIndex,
    profiles: Option<&HashSet<MrtAddPathReceiveProfile>>,
    selection: RouteEntrySelection,
    entry_count: u16,
    add_path: bool,
    now_secs: u64,
    fixed_originated_time: u32,
) -> Result<(), EncodeError> {
    let subtype = match (prefix, add_path) {
        (Prefix::V4(_), false) => RIB_IPV4_UNICAST,
        (Prefix::V4(_), true) => RIB_IPV4_UNICAST_ADDPATH,
        (Prefix::V6(_), false) => RIB_IPV6_UNICAST,
        (Prefix::V6(_), true) => RIB_IPV6_UNICAST_ADDPATH,
    };
    let start = begin_mrt_record(buf, timestamp, subtype)?;
    let result = (|| {
        buf.extend_from_slice(&seq_num.to_be_bytes())?;
        encode_prefix_bytes(buf, prefix)?;
        buf.extend_from_slice(&entry_count.to_be_bytes())?;
        let mut encoded_count = 0u16;
        for route in routes {
            buf.check()?;
            let uses_add_path = route_uses_add_path(route, peer_index, profiles);
            let selected = match selection {
                RouteEntrySelection::All => true,
                RouteEntrySelection::Legacy => !uses_add_path,
                RouteEntrySelection::AddPath => uses_add_path,
            };
            if !selected {
                continue;
            }
            let (peer_index, _) = peer_index
                .get(&route.peer)
                .copied()
                .expect("effective peer inventory includes every route origin");
            let age = route.received_at.elapsed().as_secs();
            let originated = u32::try_from(now_secs.saturating_sub(age)).unwrap_or(u32::MAX);
            let originated = if FIX_ORIGINATED_TIME {
                fixed_originated_time
            } else {
                originated
            };
            encode_route_rib_entry(buf, route, peer_index, originated, add_path)?;
            encoded_count = encoded_count
                .checked_add(1)
                .ok_or(EncodeError::FieldTooLarge {
                    field: "RIB entry count",
                    value: usize::from(entry_count).saturating_add(1),
                })?;
        }
        debug_assert_eq!(encoded_count, entry_count);
        buf.finish_record(start)
    })();
    if result.is_err() {
        buf.truncate(start);
    }
    result
}
/// Encode a full MRT `TABLE_DUMP_V2` dump from a snapshot.
///
/// Returns the complete binary output suitable for writing to a file.
///
/// # Errors
///
/// Returns [`EncodeError::FieldTooLarge`] if any encoded MRT field exceeds its
/// wire-size bounds (for example peer index, record payload, or attribute
/// lengths).
pub fn encode_snapshot(
    collector_bgp_id: Ipv4Addr,
    peers: &[MrtPeerEntry],
    routes: &[Route],
    evpn_routes: &[EvpnRibRoute],
    timestamp: u32,
) -> Result<Vec<u8>, EncodeError> {
    encode_snapshot_with_view(collector_bgp_id, "", peers, routes, evpn_routes, timestamp)
}

/// Encode a full MRT snapshot with an explicit `PEER_INDEX_TABLE` view name.
///
/// Warm checkpoints use the view name as a caller-issued generation and bind
/// it into the warm-bundle identity. Periodic dumps should continue to use
/// [`encode_snapshot`], whose view name remains empty for compatibility.
///
/// # Errors
///
/// Returns [`EncodeError::FieldTooLarge`] if the view name or another encoded
/// MRT field exceeds its wire-size bound.
pub fn encode_snapshot_with_view(
    collector_bgp_id: Ipv4Addr,
    view_name: &str,
    peers: &[MrtPeerEntry],
    routes: &[Route],
    evpn_routes: &[EvpnRibRoute],
    timestamp: u32,
) -> Result<Vec<u8>, EncodeError> {
    encode_snapshot_inner::<false>(
        collector_bgp_id,
        view_name,
        peers,
        routes,
        evpn_routes,
        timestamp,
        None,
        None,
        0,
        #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
        None,
    )
}

/// Encode an ordinary snapshot through the real encoder while collecting its
/// top-level unbounded output-growth count.
///
/// This uses the same internal encoder as [`encode_snapshot`], then substitutes
/// the final `originated_time` value at the unicast and EVPN write sites so
/// repeated diagnostic runs are byte deterministic. Diagnostic runs are never
/// timing evidence; the default build and public encoder provide that evidence.
///
/// # Errors
///
/// Returns the same errors as [`encode_snapshot`].
#[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
#[doc(hidden)]
pub fn encode_snapshot_with_allocation_diagnostics(
    collector_bgp_id: Ipv4Addr,
    peers: &[MrtPeerEntry],
    routes: &[Route],
    evpn_routes: &[EvpnRibRoute],
    timestamp: u32,
    fixed_originated_time: u32,
) -> Result<(Vec<u8>, SnapshotAllocationDiagnostics), EncodeError> {
    let ordinary_output_growth_reservations = Cell::new(0);
    let snapshot = encode_snapshot_inner::<true>(
        collector_bgp_id,
        "",
        peers,
        routes,
        evpn_routes,
        timestamp,
        None,
        None,
        fixed_originated_time,
        Some(&ordinary_output_growth_reservations),
    )?;
    Ok((
        snapshot,
        SnapshotAllocationDiagnostics {
            ordinary_output_growth_reservations: ordinary_output_growth_reservations.get(),
        },
    ))
}

/// Encode a warm snapshot with an exact per-peer Add-Path receive profile.
///
/// Entries for one prefix are split into separate Add-Path and legacy RIB
/// records when peers negotiated different profiles. This preserves a zero
/// path identifier as an Add-Path entry and gives the warm loader an exact
/// record-subtype identity to validate.
///
/// # Errors
///
/// Returns [`EncodeError::InvalidAddPathProfile`] for duplicate or non-unicast
/// profiles, [`EncodeError::AddPathProfileMismatch`] when a route with a
/// nonzero path ID is assigned to a legacy profile, and
/// [`EncodeError::UnsupportedWarmRouteProfile`] when next-hop scope cannot be
/// recovered exactly.
pub fn encode_warm_snapshot(
    collector_bgp_id: Ipv4Addr,
    view_name: &str,
    peers: &[MrtPeerEntry],
    routes: &[Route],
    evpn_routes: &[EvpnRibRoute],
    timestamp: u32,
    add_path_receive: &[MrtAddPathReceiveProfile],
) -> Result<Vec<u8>, EncodeError> {
    encode_warm_snapshot_inner(
        collector_bgp_id,
        view_name,
        peers,
        routes,
        evpn_routes,
        timestamp,
        add_path_receive,
        None,
    )
}

/// Encode a warm snapshot under a hard complete-output cap and shared
/// cancellation/deadline contract.
///
/// Unlike [`encode_warm_snapshot`], every reservation of the complete MRT
/// output is checked before `Vec` growth. The encoder also checks the shared
/// cancellation token throughout peer, route, prefix, and EVPN traversal.
///
/// # Errors
///
/// Returns the same profile errors as [`encode_warm_snapshot`], plus
/// [`EncodeError::WarmSnapshotBudget`] when the cap, cancellation token, or
/// deadline rejects the work.
#[expect(
    clippy::too_many_arguments,
    reason = "bounded warm encoding extends the established snapshot API with one shared work budget"
)]
pub fn encode_warm_snapshot_bounded(
    collector_bgp_id: Ipv4Addr,
    view_name: &str,
    peers: &[MrtPeerEntry],
    routes: &[Route],
    evpn_routes: &[EvpnRibRoute],
    timestamp: u32,
    add_path_receive: &[MrtAddPathReceiveProfile],
    budget: &WarmSnapshotBudget,
) -> Result<Vec<u8>, EncodeError> {
    encode_warm_snapshot_inner(
        collector_bgp_id,
        view_name,
        peers,
        routes,
        evpn_routes,
        timestamp,
        add_path_receive,
        Some(budget),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal wrapper preserves the public snapshot fields plus the optional work budget"
)]
fn encode_warm_snapshot_inner(
    collector_bgp_id: Ipv4Addr,
    view_name: &str,
    peers: &[MrtPeerEntry],
    routes: &[Route],
    evpn_routes: &[EvpnRibRoute],
    timestamp: u32,
    add_path_receive: &[MrtAddPathReceiveProfile],
    budget: Option<&WarmSnapshotBudget>,
) -> Result<Vec<u8>, EncodeError> {
    if let Some(budget) = budget {
        budget.check()?;
    }
    for route in routes {
        if let Some(budget) = budget {
            budget.check()?;
        }
        if route.next_hop_scope.is_some()
            || route.link_local_next_hop.is_some()
            || is_ipv6_link_local(route.next_hop)
        {
            return Err(EncodeError::UnsupportedWarmRouteProfile {
                peer: route.peer.addr(),
                reason: "scoped or link-local next-hop identity",
            });
        }
    }
    for route in evpn_routes {
        if let Some(budget) = budget {
            budget.check()?;
        }
        if route.link_local_next_hop.is_some() || is_ipv6_link_local(route.next_hop) {
            return Err(EncodeError::UnsupportedWarmRouteProfile {
                peer: route.peer.addr(),
                reason: "link-local next-hop identity",
            });
        }
    }
    let profile_bytes = add_path_receive
        .len()
        .checked_mul(std::mem::size_of::<MrtAddPathReceiveProfile>())
        .ok_or(EncodeError::AllocationFailed {
            attempted: usize::MAX,
        })?;
    if let Some(budget) = budget {
        budget.check_temporary_allocation(profile_bytes)?;
    }
    let mut unique = HashSet::new();
    unique
        .try_reserve(add_path_receive.len())
        .map_err(|_| EncodeError::AllocationFailed {
            attempted: profile_bytes,
        })?;
    for profile in add_path_receive {
        if let Some(budget) = budget {
            budget.check()?;
        }
        if !unique.insert(*profile) {
            return Err(EncodeError::InvalidAddPathProfile {
                peer: profile.peer,
                afi: profile.afi,
                safi: profile.safi,
                reason: "duplicate profile",
            });
        }
        if !matches!(
            (profile.afi, profile.safi),
            (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast)
        ) {
            return Err(EncodeError::InvalidAddPathProfile {
                peer: profile.peer,
                afi: profile.afi,
                safi: profile.safi,
                reason: "only IPv4/IPv6 unicast Add-Path is supported by TABLE_DUMP_V2",
            });
        }
    }
    encode_snapshot_inner::<false>(
        collector_bgp_id,
        view_name,
        peers,
        routes,
        evpn_routes,
        timestamp,
        Some(&unique),
        budget,
        0,
        #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
        None,
    )
}

fn is_ipv6_link_local(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(address) if address.segments()[0] & 0xffc0 == 0xfe80)
}

#[expect(
    clippy::too_many_lines,
    reason = "Single-pass encoder over peer index, unicast prefix groups, and EVPN RIB_GENERIC records — splitting hides the linear flow"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "snapshot identity, route families, Add-Path profile, and work budget are independent inputs"
)]
fn encode_snapshot_inner<const FIX_ORIGINATED_TIME: bool>(
    collector_bgp_id: Ipv4Addr,
    view_name: &str,
    peers: &[MrtPeerEntry],
    routes: &[Route],
    evpn_routes: &[EvpnRibRoute],
    timestamp: u32,
    add_path_receive: Option<&HashSet<MrtAddPathReceiveProfile>>,
    budget: Option<&WarmSnapshotBudget>,
    fixed_originated_time: u32,
    #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
    snapshot_allocation_probe: Option<&Cell<u64>>,
) -> Result<Vec<u8>, EncodeError> {
    let mut buf = Vec::new();
    let mut output = EncodeBuffer::snapshot_output(&mut buf, budget);
    #[cfg(any(test, feature = "snapshot-allocation-diagnostics"))]
    if let Some(probe) = snapshot_allocation_probe {
        output = output.with_snapshot_allocation_probe(probe);
    }
    output.check()?;
    // 1. Build effective peer list from explicit peers + any route-origin peers.
    if peers.len() > usize::from(u16::MAX) {
        return Err(EncodeError::FieldTooLarge {
            field: "PEER_INDEX_TABLE.peer_count",
            value: peers.len(),
        });
    }
    let peer_bytes = peers
        .len()
        .checked_mul(std::mem::size_of::<MrtPeerEntry>())
        .ok_or(EncodeError::AllocationFailed {
            attempted: usize::MAX,
        })?;
    if let Some(budget) = budget {
        budget.check_temporary_allocation(peer_bytes)?;
    }
    let mut effective_peers = Vec::<MrtPeerEntry>::new();
    effective_peers
        .try_reserve_exact(peers.len())
        .map_err(|_| EncodeError::AllocationFailed {
            attempted: peer_bytes,
        })?;
    effective_peers.extend_from_slice(peers);
    let mut seen_peers = HashSet::<PeerId>::new();
    seen_peers
        .try_reserve(peers.len())
        .map_err(|_| EncodeError::AllocationFailed {
            attempted: peers.len().saturating_mul(std::mem::size_of::<PeerId>()),
        })?;
    seen_peers.extend(effective_peers.iter().map(|peer| peer.peer));
    for route in routes {
        output.check()?;
        if !seen_peers.contains(&route.peer) {
            if effective_peers.len() == usize::from(u16::MAX) {
                return Err(EncodeError::FieldTooLarge {
                    field: "PEER_INDEX_TABLE.peer_count",
                    value: effective_peers.len().saturating_add(1),
                });
            }
            seen_peers
                .try_reserve(1)
                .map_err(|_| EncodeError::AllocationFailed {
                    attempted: seen_peers
                        .len()
                        .saturating_add(1)
                        .saturating_mul(std::mem::size_of::<PeerId>()),
                })?;
            effective_peers
                .try_reserve_exact(1)
                .map_err(|_| EncodeError::AllocationFailed {
                    attempted: effective_peers
                        .len()
                        .saturating_add(1)
                        .saturating_mul(std::mem::size_of::<MrtPeerEntry>()),
                })?;
            seen_peers.insert(route.peer);
            // A caller that listed every source (the RIB snapshot does)
            // never reaches this; others get the endpoint as of now.
            effective_peers.push(MrtPeerEntry::capture(route.peer, 0, Ipv4Addr::UNSPECIFIED));
        }
    }
    for route in evpn_routes {
        output.check()?;
        if !seen_peers.contains(&route.peer) {
            if effective_peers.len() == usize::from(u16::MAX) {
                return Err(EncodeError::FieldTooLarge {
                    field: "PEER_INDEX_TABLE.peer_count",
                    value: effective_peers.len().saturating_add(1),
                });
            }
            seen_peers
                .try_reserve(1)
                .map_err(|_| EncodeError::AllocationFailed {
                    attempted: seen_peers
                        .len()
                        .saturating_add(1)
                        .saturating_mul(std::mem::size_of::<PeerId>()),
                })?;
            effective_peers
                .try_reserve_exact(1)
                .map_err(|_| EncodeError::AllocationFailed {
                    attempted: effective_peers
                        .len()
                        .saturating_add(1)
                        .saturating_mul(std::mem::size_of::<MrtPeerEntry>()),
                })?;
            seen_peers.insert(route.peer);
            // A caller that listed every source (the RIB snapshot does)
            // never reaches this; others get the endpoint as of now.
            effective_peers.push(MrtPeerEntry::capture(route.peer, 0, Ipv4Addr::UNSPECIFIED));
        }
    }
    // Captured fields only: the live peer table can change while this runs,
    // and a comparator reading it would not be a total order. Same-address
    // neighbors order by interface name bytewise, as selection does, never
    // by handle; an unscoped entry sorts first.
    sort_cancellable_by(&mut effective_peers, budget, |a, b| {
        a.peer_addr
            .cmp(&b.peer_addr)
            // `str` orders bytewise.
            .then_with(|| a.interface.cmp(&b.interface))
            .then(a.peer_asn.cmp(&b.peer_asn))
            .then(a.peer_bgp_id.octets().cmp(&b.peer_bgp_id.octets()))
    })?;
    output.check()?;
    // 2. `PEER_INDEX_TABLE`
    encode_peer_index_table_inner(
        &mut output,
        timestamp,
        collector_bgp_id,
        view_name,
        &effective_peers,
    )?;
    // 3. Build peer index lookup
    let mut peer_index = PeerIndex::new();
    peer_index
        .try_reserve(effective_peers.len())
        .map_err(|_| EncodeError::AllocationFailed {
            attempted: effective_peers
                .len()
                .saturating_mul(std::mem::size_of::<(PeerId, (u16, IpAddr))>()),
        })?;
    for (index, peer) in effective_peers.iter().enumerate() {
        output.check()?;
        let index = u16::try_from(index).map_err(|_| EncodeError::FieldTooLarge {
            field: "peer index",
            value: index,
        })?;
        peer_index.insert(peer.peer, (index, peer.peer_addr));
    }
    output.check()?;
    // 4. Order borrowed routes once. No path attributes are cloned or retained
    // per prefix; record entries are synthesized directly into the checked
    // output after their profile counts have been preflighted.
    let mut ordered_routes = collect_cancellable(routes.iter(), budget)?;
    sort_cancellable_by(&mut ordered_routes, budget, |a, b| {
        let a_index = peer_index
            .get(&a.peer)
            .map_or(u16::MAX, |&(index, _)| index);
        let b_index = peer_index
            .get(&b.peer)
            .map_or(u16::MAX, |&(index, _)| index);
        a.prefix
            .cmp(&b.prefix)
            .then(a_index.cmp(&b_index))
            .then(a.path_id.cmp(&b.path_id))
    })?;

    // 5. Encode each contiguous prefix group.
    let mut seq_num: u32 = 0;
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut group_start = 0usize;
    while group_start < ordered_routes.len() {
        output.check()?;
        let prefix = ordered_routes[group_start].prefix;
        let mut group_end = group_start + 1;
        while group_end < ordered_routes.len() && ordered_routes[group_end].prefix == prefix {
            if (group_end - group_start).is_multiple_of(CANCELLABLE_SORT_RUN) {
                output.check()?;
            }
            group_end += 1;
        }
        let prefix_routes = &ordered_routes[group_start..group_end];
        if add_path_receive.is_none() {
            let count =
                u16::try_from(prefix_routes.len()).map_err(|_| EncodeError::FieldTooLarge {
                    field: "RIB entry count",
                    value: prefix_routes.len(),
                })?;
            let add_path = prefix_routes.iter().any(|route| route.path_id != 0);
            encode_route_entries_profile::<FIX_ORIGINATED_TIME>(
                &mut output,
                timestamp,
                seq_num,
                &prefix,
                prefix_routes,
                &peer_index,
                None,
                RouteEntrySelection::All,
                count,
                add_path,
                now_secs,
                fixed_originated_time,
            )?;
            seq_num = seq_num.wrapping_add(1);
            group_start = group_end;
            continue;
        }

        let mut legacy_count = 0usize;
        let mut add_path_count = 0usize;
        for route in prefix_routes {
            output.check()?;
            let uses_add_path = route_uses_add_path(route, &peer_index, add_path_receive);
            if !uses_add_path && route.path_id != 0 {
                return Err(EncodeError::AddPathProfileMismatch {
                    peer: captured_addr(&peer_index, route),
                    path_id: route.path_id,
                });
            }
            if uses_add_path {
                add_path_count = add_path_count.saturating_add(1);
            } else {
                legacy_count = legacy_count.saturating_add(1);
            }
        }
        if legacy_count != 0 {
            let count = u16::try_from(legacy_count).map_err(|_| EncodeError::FieldTooLarge {
                field: "RIB entry count",
                value: legacy_count,
            })?;
            encode_route_entries_profile::<FIX_ORIGINATED_TIME>(
                &mut output,
                timestamp,
                seq_num,
                &prefix,
                prefix_routes,
                &peer_index,
                add_path_receive,
                RouteEntrySelection::Legacy,
                count,
                false,
                now_secs,
                fixed_originated_time,
            )?;
            seq_num = seq_num.wrapping_add(1);
        }
        if add_path_count != 0 {
            let count = u16::try_from(add_path_count).map_err(|_| EncodeError::FieldTooLarge {
                field: "RIB entry count",
                value: add_path_count,
            })?;
            encode_route_entries_profile::<FIX_ORIGINATED_TIME>(
                &mut output,
                timestamp,
                seq_num,
                &prefix,
                prefix_routes,
                &peer_index,
                add_path_receive,
                RouteEntrySelection::AddPath,
                count,
                true,
                now_secs,
                fixed_originated_time,
            )?;
            seq_num = seq_num.wrapping_add(1);
        }
        group_start = group_end;
    }
    // 6. Encode EVPN routes as RIB_GENERIC records (RFC 6396 §4.3.3).
    // EVPN does not use Add-Path in this codebase, and EVPN keys are
    // already per-route (RD + ESI + ETag + MAC + IP), so each route maps
    // to a single-entry RIB_GENERIC record. Sort for deterministic output
    // by (peer_index, route).
    // The typed identity key is allocation-free and totally ordered in wire
    // route-type/field order. Do not retain one encoded NLRI Vec per route.
    let mut sorted_evpn = collect_cancellable(evpn_routes.iter(), budget)?;
    sort_cancellable_by(&mut sorted_evpn, budget, |a, b| {
        let a_idx = peer_index
            .get(&a.peer)
            .map_or(u16::MAX, |&(index, _)| index);
        let b_idx = peer_index
            .get(&b.peer)
            .map_or(u16::MAX, |&(index, _)| index);
        a_idx
            .cmp(&b_idx)
            .then_with(|| a.route.key().cmp(&b.route.key()))
    })?;
    for route in sorted_evpn {
        output.check()?;
        let Some(&(idx, _)) = peer_index.get(&route.peer) else {
            continue;
        };
        let age = route.received_at.elapsed().as_secs();
        let originated_u64 = now_secs.saturating_sub(age);
        let originated = u32::try_from(originated_u64).unwrap_or(u32::MAX);
        let originated = if FIX_ORIGINATED_TIME {
            fixed_originated_time
        } else {
            originated
        };
        encode_evpn_rib_generic(&mut output, timestamp, seq_num, route, idx, originated)?;
        seq_num = seq_num.wrapping_add(1);
    }
    output.check()?;
    Ok(buf)
}
/// Errors stay separated so the manager can distinguish encoding and disk failures.
#[derive(Debug, Error)]
pub(crate) enum StreamEncodeError {
    #[error(transparent)]
    Encode(#[from] EncodeError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Encodes a frozen peer inventory and complete prefix groups one record at a time.
pub(crate) struct StreamingEncoder {
    collector_bgp_id: Ipv4Addr,
    peers: Vec<MrtPeerEntry>,
    peer_index: PeerIndex,
    timestamp: u32,
    sequence: u32,
    max_record_bytes: usize,
    record: Vec<u8>,
    attr_scratch: Vec<u8>,
    /// Test-only fixed `originated_time`, for byte comparisons.
    #[cfg(test)]
    fixed_originated_time: Option<u32>,
}

impl StreamingEncoder {
    pub(crate) fn new(
        collector_bgp_id: Ipv4Addr,
        peers: &[MrtPeerEntry],
        timestamp: u32,
        max_record_bytes: usize,
    ) -> Result<Self, EncodeError> {
        if peers.len() > usize::from(u16::MAX) {
            return Err(EncodeError::FieldTooLarge {
                field: "PEER_INDEX_TABLE.peer_count",
                value: peers.len(),
            });
        }
        let mut peers = collect_cancellable(peers.iter().cloned(), None)?;
        sort_cancellable_by(&mut peers, None, |a, b| {
            a.peer_addr
                .cmp(&b.peer_addr)
                .then_with(|| a.interface.cmp(&b.interface))
                .then(a.peer_asn.cmp(&b.peer_asn))
                .then(a.peer_bgp_id.octets().cmp(&b.peer_bgp_id.octets()))
        })?;
        let mut peer_index = PeerIndex::new();
        peer_index
            .try_reserve(peers.len())
            .map_err(|_| EncodeError::AllocationFailed {
                attempted: peers
                    .len()
                    .saturating_mul(std::mem::size_of::<(PeerId, (u16, IpAddr))>()),
            })?;
        for (index, peer) in peers.iter().enumerate() {
            let index = u16::try_from(index).map_err(|_| EncodeError::FieldTooLarge {
                field: "peer index",
                value: index,
            })?;
            if peer_index
                .insert(peer.peer, (index, peer.peer_addr))
                .is_some()
            {
                return Err(EncodeError::InvalidSnapshotPeer {
                    peer: peer.peer,
                    reason: "duplicate frozen peer identity",
                });
            }
        }
        Ok(Self {
            collector_bgp_id,
            peers,
            peer_index,
            timestamp,
            sequence: 0,
            max_record_bytes,
            record: Vec::new(),
            attr_scratch: Vec::new(),
            #[cfg(test)]
            fixed_originated_time: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn fix_originated_time(&mut self, originated: u32) {
        self.fixed_originated_time = Some(originated);
    }

    pub(crate) fn peer_index(&self, peer: PeerId) -> Result<u16, EncodeError> {
        self.peer_index.get(&peer).map(|&(index, _)| index).ok_or(
            EncodeError::InvalidSnapshotPeer {
                peer,
                reason: "route origin is absent from the frozen peer inventory",
            },
        )
    }

    pub(crate) fn next_sequence(&self) -> u32 {
        self.sequence
    }

    pub(crate) fn write_peer_index(
        &mut self,
        writer: &mut impl Write,
    ) -> Result<(), StreamEncodeError> {
        self.record.clear();
        let mut output = EncodeBuffer::record(
            &mut self.record,
            self.max_record_bytes,
            std::mem::take(&mut self.attr_scratch),
        );
        let result = encode_peer_index_table_inner(
            &mut output,
            self.timestamp,
            self.collector_bgp_id,
            "",
            &self.peers,
        );
        self.attr_scratch = output.attr_scratch;
        result?;
        writer.write_all(&self.record)?;
        Ok(())
    }

    /// Every prefix must be wholly contained in this chunk, in dump order.
    pub(crate) fn write_unicast(
        &mut self,
        routes: &[Route],
        writer: &mut impl Write,
    ) -> Result<(), StreamEncodeError> {
        #[cfg(test)]
        if let Some(originated) = self.fixed_originated_time {
            return self.write_unicast_inner::<true>(routes, writer, originated);
        }
        self.write_unicast_inner::<false>(routes, writer, 0)
    }

    fn write_unicast_inner<const FIX_ORIGINATED_TIME: bool>(
        &mut self,
        routes: &[Route],
        writer: &mut impl Write,
        fixed_originated_time: u32,
    ) -> Result<(), StreamEncodeError> {
        for route in routes {
            self.peer_index(route.peer)?;
        }
        let mut ordered = collect_cancellable(routes.iter(), None)?;
        sort_cancellable_by(&mut ordered, None, |a, b| {
            a.prefix
                .cmp(&b.prefix)
                .then(self.peer_index[&a.peer].0.cmp(&self.peer_index[&b.peer].0))
                .then(a.path_id.cmp(&b.path_id))
        })?;
        let mut start = 0;
        while start < ordered.len() {
            let prefix = ordered[start].prefix;
            let mut end = start + 1;
            while end < ordered.len() && ordered[end].prefix == prefix {
                end += 1;
            }
            let group = &ordered[start..end];
            let count = u16::try_from(group.len()).map_err(|_| EncodeError::FieldTooLarge {
                field: "RIB entry count",
                value: group.len(),
            })?;
            self.record.clear();
            let mut output = EncodeBuffer::record(
                &mut self.record,
                self.max_record_bytes,
                std::mem::take(&mut self.attr_scratch),
            );
            let result = encode_route_entries_profile::<FIX_ORIGINATED_TIME>(
                &mut output,
                self.timestamp,
                self.sequence,
                &prefix,
                group,
                &self.peer_index,
                None,
                RouteEntrySelection::All,
                count,
                group.iter().any(|route| route.path_id != 0),
                unix_now_seconds(),
                fixed_originated_time,
            );
            self.attr_scratch = output.attr_scratch;
            result?;
            writer.write_all(&self.record)?;
            self.sequence = self.sequence.wrapping_add(1);
            start = end;
        }
        Ok(())
    }

    /// The disk merge assigns the final sequence after sorting EVPN records.
    pub(crate) fn encode_evpn(
        &mut self,
        route: &EvpnRibRoute,
    ) -> Result<(u16, &[u8]), EncodeError> {
        #[cfg(test)]
        if let Some(originated) = self.fixed_originated_time {
            return self.encode_evpn_inner::<true>(route, originated);
        }
        self.encode_evpn_inner::<false>(route, 0)
    }

    fn encode_evpn_inner<const FIX_ORIGINATED_TIME: bool>(
        &mut self,
        route: &EvpnRibRoute,
        fixed_originated_time: u32,
    ) -> Result<(u16, &[u8]), EncodeError> {
        let index = self.peer_index(route.peer)?;
        let originated = if FIX_ORIGINATED_TIME {
            fixed_originated_time
        } else {
            // Pair the current age with the current wall time, even late in a long dump.
            u32::try_from(unix_now_seconds().saturating_sub(route.received_at.elapsed().as_secs()))
                .unwrap_or(u32::MAX)
        };
        self.record.clear();
        let mut output = EncodeBuffer::record(
            &mut self.record,
            self.max_record_bytes,
            std::mem::take(&mut self.attr_scratch),
        );
        let result =
            encode_evpn_rib_generic(&mut output, self.timestamp, 0, route, index, originated);
        self.attr_scratch = output.attr_scratch;
        result?;
        Ok((index, &self.record))
    }
}

fn unix_now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Recover the existing typed sort key from one single-entry EVPN disk-run record.
pub(crate) fn evpn_record_sort_key(record: &[u8]) -> io::Result<(u16, EvpnRouteKey)> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid EVPN MRT disk-run record",
        )
    };
    let header: &[u8; MRT_HEADER_LEN] = record
        .get(..MRT_HEADER_LEN)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    let payload_len = usize::try_from(u32::from_be_bytes([
        header[8], header[9], header[10], header[11],
    ]))
    .map_err(|_| invalid())?;
    if u16::from_be_bytes([header[4], header[5]]) != TABLE_DUMP_V2
        || u16::from_be_bytes([header[6], header[7]]) != RIB_GENERIC
        || record.len().checked_sub(MRT_HEADER_LEN) != Some(payload_len)
        || record.get(16..19) != Some(&[0, 25, 70])
    {
        return Err(invalid());
    }
    let nlri_len = usize::from(*record.get(20).ok_or_else(invalid)?);
    let nlri_end = 21 + nlri_len;
    let nlri = record.get(19..nlri_end).ok_or_else(invalid)?;
    let tail = record.get(nlri_end..).ok_or_else(invalid)?;
    let [
        count_hi,
        count_lo,
        peer_hi,
        peer_lo,
        _,
        _,
        _,
        _,
        attr_hi,
        attr_lo,
        attrs @ ..,
    ] = tail
    else {
        return Err(invalid());
    };
    if u16::from_be_bytes([*count_hi, *count_lo]) != 1
        || attrs.len() != usize::from(u16::from_be_bytes([*attr_hi, *attr_lo]))
    {
        return Err(invalid());
    }
    let routes = decode_evpn_nlri(nlri)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let [route] = routes.as_slice() else {
        return Err(invalid());
    };
    Ok((u16::from_be_bytes([*peer_hi, *peer_lo]), route.key()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbgpd_rib::AttrSet;
    use rustbgpd_rib::PeerId;
    use rustbgpd_rib::route::{Route, RouteOrigin};
    use rustbgpd_wire::{
        Aggregator, AsPath, ExtendedCommunity, Ipv4Prefix, Ipv6Prefix, LargeCommunity, Origin,
        PathAttribute, Prefix, RpkiValidation,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    fn emitted_table_dump_v2_subtypes() -> [(&'static str, u16); 6] {
        [
            (stringify!(PEER_INDEX_TABLE), PEER_INDEX_TABLE),
            (stringify!(RIB_IPV4_UNICAST), RIB_IPV4_UNICAST),
            (stringify!(RIB_IPV6_UNICAST), RIB_IPV6_UNICAST),
            (stringify!(RIB_GENERIC), RIB_GENERIC),
            (
                stringify!(RIB_IPV4_UNICAST_ADDPATH),
                RIB_IPV4_UNICAST_ADDPATH,
            ),
            (
                stringify!(RIB_IPV6_UNICAST_ADDPATH),
                RIB_IPV6_UNICAST_ADDPATH,
            ),
        ]
    }

    #[test]
    fn mrt_rib_attributes_preserve_partial_transitive_framing() {
        let pmsi = rustbgpd_wire::PmsiTunnel::for_evpn_ingress_replication(
            100,
            "192.0.2.1".parse().unwrap(),
        );
        let attrs = [
            PathAttribute::CommunitiesPartial(vec![0xFDE8_0064]),
            PathAttribute::ExtendedCommunitiesPartial(vec![ExtendedCommunity::new(
                0x0002_FDE8_0000_0064,
            )]),
            PathAttribute::PmsiTunnelPartial(pmsi),
            PathAttribute::LargeCommunitiesPartial(vec![LargeCommunity::new(65_000, 1, 100)]),
        ];
        let mut bytes = Vec::new();
        encode_mrt_rib_attributes(&attrs, &mut EncodeBuffer::new(&mut bytes, None)).unwrap();

        let mut expected = vec![0xe0, 8, 4];
        expected.extend_from_slice(&0xFDE8_0064u32.to_be_bytes());
        expected.extend_from_slice(&[0xe0, 16, 8]);
        expected.extend_from_slice(&0x0002_FDE8_0000_0064u64.to_be_bytes());
        expected.extend_from_slice(&[0xe0, 22, 9, 0, 6, 0, 0, 100, 192, 0, 2, 1]);
        expected.extend_from_slice(&[0xe0, 32, 12]);
        for value in [65_000u32, 1, 100] {
            expected.extend_from_slice(&value.to_be_bytes());
        }
        assert_eq!(bytes, expected);
    }

    /// The per-attribute scratch is reused across attributes and routes of
    /// one encode. Every attribute must still encode exactly as a fresh
    /// buffer would, including a short attribute written after a long one
    /// and a second route after the first; stale scratch bytes must never
    /// leak into the output.
    #[test]
    fn reused_attribute_scratch_encodes_like_fresh_buffers() {
        let long_path = PathAttribute::AsPath(AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(
                (64_512..64_512 + 200).collect(),
            )],
        });
        let routes: Vec<Route> = [
            vec![
                PathAttribute::Origin(Origin::Igp),
                long_path.clone(),
                PathAttribute::Med(7),
                PathAttribute::Communities(vec![0xFDE8_0064, 0xFDE8_00C8]),
            ],
            vec![
                PathAttribute::Origin(Origin::Egp),
                PathAttribute::LocalPref(50),
                long_path,
                PathAttribute::LargeCommunities(vec![LargeCommunity::new(65_000, 1, 2)]),
                PathAttribute::Med(9),
            ],
            // Inbound IPv4 storage keeps the received NEXT_HOP, which import
            // `next-hop self` leaves stale; only `route.next_hop` is encoded.
            vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::NextHop(Ipv4Addr::new(198, 51, 100, 7)),
                PathAttribute::Med(3),
            ],
        ]
        .into_iter()
        .enumerate()
        .map(|(index, attributes)| Route {
            attributes: AttrSet::new(attributes),
            ..make_route(
                Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::new(203, 0, 113, u8::try_from(index * 16).unwrap()),
                    28,
                )),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            )
        })
        .collect();

        let mut reused = Vec::new();
        let mut output = EncodeBuffer::new(&mut reused, None);
        for route in &routes {
            encode_route_mrt_attributes(route, &mut output).unwrap();
        }
        drop(output);

        for route in &routes {
            let next_hops: Vec<_> = synthesize_attributes(route)
                .into_iter()
                .filter(|attr| matches!(attr, PathAttribute::NextHop(_)))
                .collect();
            assert_eq!(
                next_hops,
                [PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 1))]
            );
        }
        let mut expected = Vec::new();
        for attr in routes.iter().flat_map(synthesize_attributes) {
            let mut fresh = Vec::new();
            encode_path_attributes(std::slice::from_ref(&attr), &mut fresh, true, false).unwrap();
            expected.extend_from_slice(&fresh);
        }
        assert_eq!(reused, expected);
    }

    /// IPv6 routes encode their next hop as the RFC 6396 reduced
    /// `MP_REACH_NLRI` (NH-Len plus next-hop bytes), 16 bytes global-only
    /// and 32 bytes with a link-local next hop, after the route's own
    /// attributes. Pin the exact bytes for both forms back to back.
    #[test]
    fn ipv6_mp_reach_next_hops_encode_reduced_form() {
        let global: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
        let link_local: Ipv6Addr = "fe80::2".parse().unwrap();
        let mut routes = Vec::new();
        for (index, ll) in [None, Some(link_local)].into_iter().enumerate() {
            let mut route = make_route(
                Prefix::V6(Ipv6Prefix::new(
                    Ipv6Addr::from(
                        (0x2001_0db8_u128 << 96) | (u128::try_from(index).unwrap() << 64),
                    ),
                    64,
                )),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                IpAddr::V6(global),
            );
            route.link_local_next_hop = ll;
            routes.push(route);
        }

        let mut encoded = Vec::new();
        let mut output = EncodeBuffer::new(&mut encoded, None);
        for route in &routes {
            encode_route_mrt_attributes(route, &mut output).unwrap();
        }
        drop(output);

        let mut expected = Vec::new();
        for route in &routes {
            encode_path_attributes(route.attributes.as_slice(), &mut expected, true, false)
                .unwrap();
            match route.link_local_next_hop {
                None => expected.extend_from_slice(&[0x80, 14, 17, 16]),
                Some(_) => expected.extend_from_slice(&[0x80, 14, 33, 32]),
            }
            expected.extend_from_slice(&global.octets());
            if let Some(ll) = route.link_local_next_hop {
                expected.extend_from_slice(&ll.octets());
            }
        }
        assert_eq!(encoded, expected);
    }

    fn subtype_marker(name: &str, subtype: u16) -> String {
        format!("`{name}` (subtype {subtype})")
    }

    fn emitted_subtype_doc_failures(document_name: &str, contents: &str) -> Vec<String> {
        emitted_table_dump_v2_subtypes()
            .into_iter()
            .filter_map(|(name, subtype)| {
                let marker = subtype_marker(name, subtype);
                let count = contents.matches(&marker).count();
                (count != 1).then(|| {
                    format!(
                        "{document_name}: expected exactly one emitted TABLE_DUMP_V2 marker \
                         {marker:?}, found {count}"
                    )
                })
            })
            .collect()
    }

    fn emitted_subtype_documents() -> [(&'static str, String); 2] {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        [
            (
                "docs/reference/configuration.md",
                read_subtype_document(&manifest_dir.join("../../docs/reference/configuration.md")),
            ),
            (
                "crates/mrt/README.md",
                read_subtype_document(&manifest_dir.join("README.md")),
            ),
        ]
    }

    fn read_subtype_document(path: &std::path::Path) -> String {
        std::fs::read_to_string(path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }

    #[test]
    fn emitted_table_dump_v2_subtypes_are_documented() {
        let failures: Vec<_> = emitted_subtype_documents()
            .into_iter()
            .flat_map(|(name, contents)| emitted_subtype_doc_failures(name, &contents))
            .collect();

        assert!(
            failures.is_empty(),
            "emitted TABLE_DUMP_V2 documentation contract failed:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn emitted_table_dump_v2_doc_contract_rejects_marker_mutations() {
        for (document_name, contents) in emitted_subtype_documents() {
            for (name, subtype) in emitted_table_dump_v2_subtypes() {
                let marker = subtype_marker(name, subtype);
                let mutations = [
                    ("removed", contents.replacen(&marker, "", 1)),
                    (
                        "renumbered",
                        contents.replacen(&marker, &subtype_marker(name, subtype + 100), 1),
                    ),
                ];

                for (mutation, mutated) in mutations {
                    let failures = emitted_subtype_doc_failures(document_name, &mutated);
                    assert!(
                        failures.iter().any(|failure| {
                            failure.contains(document_name) && failure.contains(&marker)
                        }),
                        "{document_name}: {mutation} mutation of {marker:?} must fail with a \
                         document-and-marker diagnostic; got {failures:?}"
                    );
                }
            }
        }
    }

    fn make_peer(addr: IpAddr, asn: u32) -> MrtPeerEntry {
        let bgp_id = match addr {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => Ipv4Addr::new(10, 0, 0, 1),
        };
        MrtPeerEntry {
            peer: PeerId::from_addr(addr),
            peer_addr: addr,
            interface: None,
            peer_bgp_id: bgp_id,
            peer_asn: asn,
        }
    }
    fn make_route(prefix: Prefix, peer: IpAddr, next_hop: IpAddr) -> Route {
        Route {
            prefix,
            next_hop,
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(peer),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65001])],
                }),
                PathAttribute::LocalPref(100),
            ]),
            received_at: rustbgpd_rib::route::ReceivedAt::now(),
            origin_type: RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
            is_stale: false,
            status: rustbgpd_rib::route::PathStatus::default(),
            path_id: 0,
            validation_state: RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
        }
    }

    /// Load-bearing proof: exact or doubling top-level growth violates the
    /// count or slack bounds; removing the miss increment, changing child
    /// growth, or counting child/budgeted growth violates an assertion.
    #[test]
    fn snapshot_allocation_probe_counts_bounded_snapshot_growth_only() {
        let probe = Cell::new(0_u64);

        let mut ordinary_bytes = Vec::with_capacity(1);
        let mut ordinary = EncodeBuffer::snapshot_output(&mut ordinary_bytes, None)
            .with_snapshot_allocation_probe(&probe);
        ordinary.push(1).unwrap();
        assert_eq!(probe.get(), 0, "writes within capacity are not growth");
        ordinary.push(2).unwrap();
        assert_eq!(probe.get(), 1, "top-level ordinary growth is counted");

        let bounded_growth_probe = Cell::new(0_u64);
        let mut grown_bytes = Vec::new();
        let mut grown = EncodeBuffer::snapshot_output(&mut grown_bytes, None)
            .with_snapshot_allocation_probe(&bounded_growth_probe);
        for _ in 0..600 {
            grown.extend_from_slice(&[0; 1024]).unwrap();
        }
        assert!(bounded_growth_probe.get() <= 64);
        assert!(grown.bytes.capacity() - grown.len() <= grown.len() / 4);

        let mut child_bytes = Vec::new();
        let mut child =
            EncodeBuffer::child(&mut child_bytes, None, 0).with_snapshot_allocation_probe(&probe);
        child.extend_from_slice(&[1; 1024]).unwrap();
        child.extend_from_slice(&[1; 1024]).unwrap();
        assert_eq!(child.bytes.capacity(), child.len());
        assert_eq!(probe.get(), 1, "child-buffer growth is excluded");

        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::new(AtomicBool::new(false)),
            128,
        );
        let mut bounded_bytes = Vec::new();
        let mut bounded = EncodeBuffer::snapshot_output(&mut bounded_bytes, Some(&budget))
            .with_snapshot_allocation_probe(&probe);
        bounded.push(1).unwrap();
        assert_eq!(probe.get(), 1, "bounded top-level growth is excluded");
    }

    #[test]
    fn bounded_buffer_rejects_before_vec_growth_and_stops_after_cancellation() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::clone(&cancelled),
            16,
        );
        let mut bytes = Vec::new();
        let mut output = EncodeBuffer::new(&mut bytes, Some(&budget));
        output.extend_from_slice(&[0; 16]).unwrap();
        assert_eq!(output.len(), 16);
        assert!(output.bytes.capacity() <= 16);

        assert!(matches!(
            output.push(1),
            Err(EncodeError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::SizeLimitExceeded {
                    attempted: 17,
                    cap: 16
                }
            ))
        ));
        assert_eq!(output.len(), 16, "cap failure must happen before growth");
        assert!(output.bytes.capacity() <= 16);

        output.truncate(8);
        cancelled.store(true, Ordering::Release);
        assert!(matches!(
            output.push(1),
            Err(EncodeError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::Cancelled
            ))
        ));
        assert_eq!(output.len(), 8, "cancellation must happen before growth");
        assert!(output.bytes.capacity() <= 16);
    }

    #[test]
    fn warm_snapshot_complete_output_cap_fails_closed() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let prefix = Prefix::V4(Ipv4Prefix {
            addr: Ipv4Addr::new(198, 51, 100, 0),
            len: 24,
        });
        let peers = [make_peer(peer, 64_501)];
        let routes = [make_route(prefix, peer, peer)];
        let unbounded = encode_warm_snapshot(
            Ipv4Addr::new(10, 0, 0, 1),
            "generation-1",
            &peers,
            &routes,
            &[],
            1_700_000_000,
            &[],
        )
        .unwrap();
        let cap = unbounded.len() - 1;
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::new(AtomicBool::new(false)),
            cap,
        );

        assert!(matches!(
            encode_warm_snapshot_bounded(
                Ipv4Addr::new(10, 0, 0, 1),
                "generation-1",
                &peers,
                &routes,
                &[],
                1_700_000_000,
                &[],
                &budget,
            ),
            Err(EncodeError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::SizeLimitExceeded { attempted, cap: actual_cap }
            )) if attempted > actual_cap && actual_cap == cap
        ));
    }

    #[test]
    fn cancellable_sort_stops_within_one_bounded_run() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::clone(&cancelled),
            2 * 1024 * 1024,
        );
        let comparisons = AtomicUsize::new(0);
        let mut values: Vec<_> = (0..100_000usize).rev().collect();
        let result = sort_cancellable_by(&mut values, Some(&budget), |left, right| {
            if comparisons.fetch_add(1, Ordering::Relaxed) == 1_000 {
                cancelled.store(true, Ordering::Release);
            }
            left.cmp(right)
        });

        assert!(matches!(
            result,
            Err(EncodeError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::Cancelled
            ))
        ));
        assert!(
            comparisons.load(Ordering::Relaxed) < 2_000,
            "cancellation must stop before another unbounded sort phase"
        );
    }

    #[test]
    fn cancellation_during_key_materialization_stops_before_sorting() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::clone(&cancelled),
            2 * 1024 * 1024,
        );
        let materialized = AtomicUsize::new(0);
        let values: Vec<_> = (0..100_000usize).collect();
        let keys = values.iter().enumerate().map(|(index, value)| {
            materialized.fetch_add(1, Ordering::Relaxed);
            if index == 1_000 {
                cancelled.store(true, Ordering::Release);
            }
            value
        });

        assert!(matches!(
            collect_cancellable(keys, Some(&budget)),
            Err(EncodeError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::Cancelled
            ))
        ));
        assert_eq!(materialized.load(Ordering::Relaxed), 1_001);
    }

    #[test]
    fn large_same_prefix_attributes_hit_cap_without_owned_entry_staging() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let prefix = Prefix::V4(Ipv4Prefix {
            addr: Ipv4Addr::new(198, 51, 100, 0),
            len: 24,
        });
        let attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65001])],
            }),
            PathAttribute::Communities(vec![0x000a_000b; 2_048]),
        ]);
        let routes: Vec<_> = (1..=2_048u32)
            .map(|path_id| {
                let mut route = make_route(prefix, peer, peer);
                route.path_id = path_id;
                route.attributes = Arc::clone(&attributes);
                route
            })
            .collect();
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::new(AtomicBool::new(false)),
            128 * 1024,
        );

        assert!(matches!(
            encode_warm_snapshot_bounded(
                Ipv4Addr::new(10, 0, 0, 1),
                "generation-large-prefix",
                &[make_peer(peer, 64_501)],
                &routes,
                &[],
                1_700_000_000,
                &[MrtAddPathReceiveProfile {
                    peer,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                }],
                &budget,
            ),
            Err(EncodeError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::SizeLimitExceeded { cap: 131_072, .. }
            ))
        ));
        assert_eq!(
            Arc::strong_count(&attributes),
            routes.len() + 1,
            "borrowed encoding must retain the shared route attributes"
        );
    }
    #[test]
    fn mrt_header_encoding() {
        let mut buf = Vec::new();
        encode_mrt_header(&mut buf, 1_700_000_000, TABLE_DUMP_V2, PEER_INDEX_TABLE, 42);
        assert_eq!(buf.len(), 12);
        // timestamp
        assert_eq!(
            u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            1_700_000_000
        );
        // type = 13
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 13);
        // subtype = 1
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);
        // length = 42
        assert_eq!(u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]), 42);
    }
    #[test]
    fn peer_index_table_encoding() {
        let peers = vec![
            make_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 65001),
            make_peer(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                65002,
            ),
        ];
        let mut buf = Vec::new();
        encode_peer_index_table(
            &mut buf,
            1_700_000_000,
            Ipv4Addr::new(1, 2, 3, 4),
            "",
            &peers,
        )
        .unwrap();
        // Load-bearing: standalone public encoders retain exact growth.
        assert_eq!(buf.capacity(), buf.len());
        // Should have 12-byte header + payload
        assert!(buf.len() > 12);
        // MRT type = 13, subtype = 1
        assert_eq!(u16::from_be_bytes([buf[4], buf[5]]), 13);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 1);
        // Collector BGP ID at offset 12
        assert_eq!(&buf[12..16], &[1, 2, 3, 4]);
        // View name length = 0
        assert_eq!(u16::from_be_bytes([buf[16], buf[17]]), 0);
        // Peer count = 2
        assert_eq!(u16::from_be_bytes([buf[18], buf[19]]), 2);
        // First peer: type = 0b10 (AS4, IPv4)
        assert_eq!(buf[20], 0b10);
        // Second peer: type = 0b11 (AS4, IPv6)
        // After first peer: 1 (type) + 4 (bgp_id) + 4 (ipv4) + 4 (asn) = 13
        let second_peer_offset = 20 + 13;
        assert_eq!(buf[second_peer_offset], 0b11);
    }
    #[test]
    fn rib_ipv4_unicast_encoding() {
        let entry = RibEntry {
            peer_index: 0,
            originated_time: 1_700_000_000,
            path_id: 0,
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
            ],
        };
        let prefix = Prefix::V4(Ipv4Prefix {
            addr: Ipv4Addr::new(192, 168, 1, 0),
            len: 24,
        });
        let mut buf = Vec::new();
        encode_rib_entries(&mut buf, 1_700_000_000, 0, &prefix, &[entry]).unwrap();
        assert_eq!(buf.capacity(), buf.len());
        assert!(buf.len() > 12);
        // subtype = 2 (RIB_IPV4_UNICAST)
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 2);
        // seq_num at offset 12 = 0
        assert_eq!(u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]), 0);
        // prefix_len at offset 16 = 24
        assert_eq!(buf[16], 24);
        // prefix bytes: 3 bytes for /24
        assert_eq!(&buf[17..20], &[192, 168, 1]);
        // entry_count at offset 20 = 1
        assert_eq!(u16::from_be_bytes([buf[20], buf[21]]), 1);
    }
    #[test]
    fn rib_ipv6_unicast_encoding() {
        let entry = RibEntry {
            peer_index: 1,
            originated_time: 1_700_000_000,
            path_id: 0,
            attributes: vec![PathAttribute::Origin(Origin::Igp)],
        };
        let prefix = Prefix::V6(Ipv6Prefix {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            len: 32,
        });
        let mut buf = Vec::new();
        encode_rib_entries(&mut buf, 1_700_000_000, 1, &prefix, &[entry]).unwrap();
        // subtype = 4 (RIB_IPV6_UNICAST)
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 4);
        // prefix_len = 32
        assert_eq!(buf[16], 32);
        // 4 bytes for /32 prefix
        assert_eq!(&buf[17..21], &[0x20, 0x01, 0x0d, 0xb8]);
    }
    #[test]
    fn rib_entry_encoders_match_rfc8050_field_order() {
        let mut route = make_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24)),
            "192.0.2.1".parse().unwrap(),
            "192.0.2.9".parse().unwrap(),
        );
        route.attributes = AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]);
        for add_path in [false, true] {
            for path_id in [0, 0x5566_7788_u32] {
                route.path_id = path_id;
                // RFC 6396 legacy header, then RFC 8050's inserted path ID,
                // then literal ORIGIN and synthesized NEXT_HOP attributes.
                let mut expected = vec![0x01, 0x02, 0x11, 0x22, 0x33, 0x44];
                if add_path {
                    expected.extend_from_slice(&path_id.to_be_bytes());
                }
                expected.extend_from_slice(&[0, 11, 0x40, 1, 1, 0, 0x40, 3, 4, 192, 0, 2, 9]);
                let entry = RibEntry {
                    peer_index: 0x0102,
                    originated_time: 0x1122_3344,
                    path_id,
                    attributes: synthesize_attributes(&route),
                };
                let mut owned = Vec::new();
                encode_rib_entry(&mut EncodeBuffer::new(&mut owned, None), &entry, add_path)
                    .unwrap();
                assert_eq!(owned, expected);
                let mut borrowed = Vec::new();
                encode_route_rib_entry(
                    &mut EncodeBuffer::new(&mut borrowed, None),
                    &route,
                    entry.peer_index,
                    entry.originated_time,
                    add_path,
                )
                .unwrap();
                assert_eq!(borrowed, expected);
            }
        }
    }

    #[test]
    fn unicast_subtypes_match_rfc8050_assignments() {
        let entry = RibEntry {
            peer_index: 1,
            originated_time: 0x1122_3344,
            path_id: 0,
            attributes: vec![],
        };
        for (prefix, legacy, addpath) in [
            (Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)), 2, 8),
            (Prefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0)), 4, 10),
        ] {
            for (add_path, subtype) in [(false, legacy), (true, addpath)] {
                let mut bytes = Vec::new();
                encode_rib_entries_profile(
                    &mut EncodeBuffer::new(&mut bytes, None),
                    0,
                    0,
                    &prefix,
                    std::slice::from_ref(&entry),
                    add_path,
                )
                .unwrap();
                let mut expected = vec![
                    0,
                    0,
                    0,
                    0,
                    0,
                    13,
                    0,
                    subtype,
                    0,
                    0,
                    0,
                    if add_path { 19 } else { 15 },
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    1,
                    0,
                    1,
                    0x11,
                    0x22,
                    0x33,
                    0x44,
                ];
                if add_path {
                    expected.extend_from_slice(&[0; 4]);
                }
                expected.extend_from_slice(&[0, 0]);
                assert_eq!(bytes, expected);
            }
        }
    }

    #[test]
    fn addpath_subtype_used_when_path_id_nonzero() {
        let entry = RibEntry {
            peer_index: 0,
            originated_time: 1_700_000_000,
            path_id: 42,
            attributes: vec![PathAttribute::Origin(Origin::Igp)],
        };
        let prefix = Prefix::V4(Ipv4Prefix {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            len: 8,
        });
        let mut buf = Vec::new();
        encode_rib_entries(&mut buf, 1_700_000_000, 0, &prefix, &[entry]).unwrap();
        // subtype = 8 (RIB_IPV4_UNICAST_ADDPATH)
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 8);
    }

    #[test]
    fn warm_snapshot_splits_mixed_profiles_and_preserves_zero_addpath_id() {
        let prefix = Prefix::V4(Ipv4Prefix {
            addr: Ipv4Addr::new(198, 51, 100, 0),
            len: 24,
        });
        let add_peer_addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let plain_peer_addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let peers = vec![
            make_peer(add_peer_addr, 64_501),
            make_peer(plain_peer_addr, 64_502),
        ];
        let routes = vec![
            make_route(prefix, add_peer_addr, add_peer_addr),
            make_route(prefix, plain_peer_addr, plain_peer_addr),
        ];
        let snapshot = encode_warm_snapshot(
            Ipv4Addr::new(10, 0, 0, 1),
            "generation-1",
            &peers,
            &routes,
            &[],
            1_700_000_000,
            &[MrtAddPathReceiveProfile {
                peer: add_peer_addr,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            }],
        )
        .unwrap();
        let reader = crate::reader::SnapshotReader::new(&snapshot).unwrap();
        assert_eq!(reader.view_name(), "generation-1");
        let entries: Vec<_> = reader.map(Result::unwrap).collect();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|entry| {
            entry.peer.peer_addr == add_peer_addr && entry.add_path && entry.path_id == 0
        }));
        assert!(
            entries
                .iter()
                .any(|entry| entry.peer.peer_addr == plain_peer_addr && !entry.add_path)
        );
    }

    #[test]
    fn warm_snapshot_rejects_link_local_next_hop_before_encoding() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let prefix = Prefix::V6(Ipv6Prefix {
            addr: "2001:db8::".parse().unwrap(),
            len: 64,
        });
        let route = make_route(prefix, peer, "fe80::1".parse().unwrap());
        assert!(matches!(
            encode_warm_snapshot(
                Ipv4Addr::new(10, 0, 0, 1),
                "generation-1",
                &[make_peer(peer, 64_501)],
                &[route],
                &[],
                1_700_000_000,
                &[],
            ),
            Err(EncodeError::UnsupportedWarmRouteProfile { .. })
        ));
    }
    #[test]
    fn synthesize_ipv4_next_hop() {
        let route = make_route(
            Prefix::V4(Ipv4Prefix {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                len: 8,
            }),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        );
        let attrs = synthesize_attributes(&route);
        let has_nh = attrs.iter().any(|a| matches!(a, PathAttribute::NextHop(_)));
        assert!(has_nh, "IPv4 route should have synthesized NextHop");
    }
    #[test]
    fn synthesize_ipv6_mp_reach() {
        let route = make_route(
            Prefix::V6(Ipv6Prefix {
                addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                len: 32,
            }),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        );
        let attrs = synthesize_attributes(&route);
        let has_mp = attrs
            .iter()
            .any(|a| matches!(a, PathAttribute::MpReachNlri(_)));
        assert!(has_mp, "IPv6 route should have synthesized MpReachNlri");
    }
    #[test]
    fn synthesize_ipv4_mp_reach_for_ipv6_next_hop() {
        let route = make_route(
            Prefix::V4(Ipv4Prefix {
                addr: Ipv4Addr::new(203, 0, 113, 0),
                len: 24,
            }),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        );
        let attrs = synthesize_attributes(&route);
        assert!(
            attrs
                .iter()
                .any(|a| matches!(a, PathAttribute::MpReachNlri(_))),
            "RFC 8950 IPv4 route with IPv6 NH should synthesize MpReachNlri"
        );
        assert!(
            !attrs.iter().any(|a| matches!(a, PathAttribute::NextHop(_))),
            "RFC 8950 IPv4 route with IPv6 NH must not synthesize IPv4 NextHop"
        );
    }
    #[test]
    fn full_snapshot_encoding() {
        let peer = make_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 65001);
        let route = make_route(
            Prefix::V4(Ipv4Prefix {
                addr: Ipv4Addr::new(192, 168, 0, 0),
                len: 16,
            }),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        );
        let data = encode_snapshot(
            Ipv4Addr::new(1, 2, 3, 4),
            &[peer],
            &[route],
            &[],
            1_700_000_000,
        )
        .unwrap();
        // Should have at least two MRT records (peer index + one RIB entry)
        assert!(data.len() > 24);
        // First record: `PEER_INDEX_TABLE`
        assert_eq!(u16::from_be_bytes([data[4], data[5]]), 13);
        assert_eq!(u16::from_be_bytes([data[6], data[7]]), 1);
        // Find second record
        let first_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let second_offset = 12 + first_len;
        // Second record: RIB_IPV4_UNICAST
        assert_eq!(
            u16::from_be_bytes([data[second_offset + 4], data[second_offset + 5]]),
            13
        );
        assert_eq!(
            u16::from_be_bytes([data[second_offset + 6], data[second_offset + 7]]),
            2
        );
    }

    /// Load-bearing snapshot proof: deleting AGGREGATOR encoding, decoding it
    /// as an untyped compatibility attribute, or clearing Partial makes the
    /// exact typed round-trip assertion fail.
    #[test]
    fn snapshot_round_trip_preserves_typed_aggregator() {
        let peer = make_peer(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 65001);
        let mut route = make_route(
            Prefix::V4(Ipv4Prefix {
                addr: Ipv4Addr::new(192, 168, 0, 0),
                len: 16,
            }),
            peer.peer_addr,
            peer.peer_addr,
        );
        let aggregator = Aggregator {
            asn: 4_200_000_001,
            router_id: Ipv4Addr::new(192, 0, 2, 9),
            partial: true,
        };
        let mut attrs = route.attributes.to_vec();
        attrs.push(PathAttribute::Aggregator(aggregator));
        route.attributes = AttrSet::new(attrs);

        let snapshot = encode_snapshot(
            Ipv4Addr::new(1, 2, 3, 4),
            &[peer],
            &[route],
            &[],
            1_700_000_000,
        )
        .unwrap();
        let entries: Vec<_> = crate::reader::SnapshotReader::new(&snapshot)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(entries.len(), 1);
        assert!(
            entries[0]
                .attributes
                .contains(&PathAttribute::Aggregator(aggregator)),
            "MRT snapshot must preserve canonical ASN, router ID, and Partial"
        );
    }
    #[test]
    fn empty_snapshot_encoding() {
        let data =
            encode_snapshot(Ipv4Addr::new(1, 2, 3, 4), &[], &[], &[], 1_700_000_000).unwrap();
        // Should have exactly one MRT record (peer index table with 0 peers)
        assert!(data.len() > 12);
        assert_eq!(u16::from_be_bytes([data[6], data[7]]), 1);
    }

    #[test]
    fn streaming_records_match_full_snapshot_bytes() {
        let collector = Ipv4Addr::new(1, 2, 3, 4);
        let peers = [
            make_peer("192.0.2.2".parse().unwrap(), 65002),
            make_peer("2001:db8::1".parse().unwrap(), 65001),
            make_peer("192.0.2.1".parse().unwrap(), 65001),
        ];
        let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48));
        let routes = [
            Route {
                path_id: 9,
                ..make_route(v4, peers[0].peer_addr, peers[0].peer_addr)
            },
            make_route(v4, peers[2].peer_addr, peers[2].peer_addr),
            Route {
                path_id: 1,
                ..make_route(v4, peers[0].peer_addr, peers[0].peer_addr)
            },
            make_route(v6, peers[1].peer_addr, peers[1].peer_addr),
        ];
        let evpn = [
            make_evpn_ipprefix(peers[0].peer_addr, peers[0].peer_addr),
            make_evpn_macip(peers[0].peer_addr, peers[0].peer_addr),
            make_evpn_macip(peers[2].peer_addr, peers[2].peer_addr),
        ];
        let timestamp = 1_700_000_000;
        let originated = timestamp - 30;
        let expected = encode_snapshot_with_allocation_diagnostics(
            collector, &peers, &routes, &evpn, timestamp, originated,
        )
        .unwrap()
        .0;
        let mut encoder = StreamingEncoder::new(collector, &peers, timestamp, 4096).unwrap();
        let mut actual = Vec::new();
        encoder.write_peer_index(&mut actual).unwrap();
        encoder
            .write_unicast_inner::<true>(&routes[..3], &mut actual, originated)
            .unwrap();
        encoder
            .write_unicast_inner::<true>(&routes[3..], &mut actual, originated)
            .unwrap();
        let mut evpn_order: Vec<_> = evpn.iter().collect();
        evpn_order.sort_by_key(|route| (encoder.peer_index(route.peer).unwrap(), route.key()));
        let sequence = encoder.next_sequence();
        assert_eq!(sequence, 2);
        for (sequence, route) in (sequence..).zip(evpn_order) {
            let (index, record) = encoder
                .encode_evpn_inner::<true>(route, originated)
                .unwrap();
            assert_eq!(evpn_record_sort_key(record).unwrap(), (index, route.key()));
            let mut record = record.to_vec();
            record[12..16].copy_from_slice(&sequence.to_be_bytes());
            actual.extend_from_slice(&record);
        }
        assert_eq!(actual, expected);
        assert!(encoder.record.capacity() <= 4096);
    }

    #[test]
    fn streaming_record_cap_precedes_buffer_growth_and_partial_write() {
        let collector = Ipv4Addr::new(1, 2, 3, 4);
        let mut encoder = StreamingEncoder::new(collector, &[], 1, 19).unwrap();
        let mut bytes = Vec::new();
        assert!(matches!(
            encoder.write_peer_index(&mut bytes),
            Err(StreamEncodeError::Encode(
                EncodeError::RecordSizeLimitExceeded {
                    attempted: 20,
                    cap: 19
                }
            ))
        ));
        assert_eq!(bytes, [] as [u8; 0]);
        assert_eq!(encoder.record, [] as [u8; 0]);
        assert!(encoder.record.capacity() <= 19);

        let peer = make_peer("192.0.2.1".parse().unwrap(), 65001);
        let mut route = make_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            peer.peer_addr,
            peer.peer_addr,
        );
        route.attributes = AttrSet::new(vec![PathAttribute::Communities((0..100).collect())]);
        let mut encoder =
            StreamingEncoder::new(collector, std::slice::from_ref(&peer), 1, 64).unwrap();
        encoder.write_peer_index(&mut bytes).unwrap();
        let before = bytes.clone();
        assert!(matches!(
            encoder.write_unicast(&[route], &mut bytes),
            Err(StreamEncodeError::Encode(
                EncodeError::RecordSizeLimitExceeded { cap: 64, .. }
            ))
        ));
        assert_eq!(bytes, before, "a failed record writes none of its prefix");
        assert_eq!(encoder.record, [] as [u8; 0]);
        assert!(encoder.record.capacity() <= 64);
        let evpn = make_evpn_macip(peer.peer_addr, peer.peer_addr);
        assert!(matches!(
            encoder.encode_evpn(&evpn),
            Err(EncodeError::RecordSizeLimitExceeded { cap: 64, .. })
        ));
        assert_eq!(encoder.record, [] as [u8; 0]);
        assert!(encoder.record.capacity() <= 64);
    }

    #[test]
    fn streaming_frozen_inventory_rejects_missing_and_duplicate_peers() {
        let collector = Ipv4Addr::new(1, 2, 3, 4);
        let peer = make_peer("192.0.2.1".parse().unwrap(), 65001);
        assert!(matches!(
            StreamingEncoder::new(collector, &[peer.clone(), peer.clone()], 1, 4096),
            Err(EncodeError::InvalidSnapshotPeer { .. })
        ));
        let mut encoder = StreamingEncoder::new(collector, &[], 1, 4096).unwrap();
        let mut bytes = Vec::new();
        encoder.write_peer_index(&mut bytes).unwrap();
        assert_eq!(bytes, encode_snapshot(collector, &[], &[], &[], 1).unwrap());
        let route = make_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
            peer.peer_addr,
            peer.peer_addr,
        );
        assert!(matches!(
            encoder.write_unicast(&[route], &mut bytes),
            Err(StreamEncodeError::Encode(
                EncodeError::InvalidSnapshotPeer { .. }
            ))
        ));
        assert!(matches!(
            encoder.encode_evpn(&make_evpn_macip(peer.peer_addr, peer.peer_addr)),
            Err(EncodeError::InvalidSnapshotPeer { .. })
        ));
    }

    #[test]
    fn streaming_evpn_run_key_rejects_truncation_and_invalid_record_shape() {
        let peer = make_peer("192.0.2.1".parse().unwrap(), 65001);
        let route = make_evpn_macip(peer.peer_addr, peer.peer_addr);
        let mut encoder = StreamingEncoder::new(Ipv4Addr::LOCALHOST, &[peer], 1, 4096).unwrap();
        let bytes = encoder.encode_evpn(&route).unwrap().1.to_vec();
        for end in 0..bytes.len() {
            assert!(
                evpn_record_sort_key(&bytes[..end]).is_err(),
                "truncation at {end}"
            );
        }
        let nlri_end = 21 + usize::from(bytes[20]);
        for offset in [4, 6, 8, 16, 18, 20, nlri_end, nlri_end + 8] {
            let mut invalid = bytes.clone();
            invalid[offset] ^= 1;
            assert!(
                evpn_record_sort_key(&invalid).is_err(),
                "changed field at {offset}"
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(evpn_record_sort_key(&trailing).is_err());
    }
    fn make_evpn_macip(peer: IpAddr, next_hop: IpAddr) -> EvpnRibRoute {
        use rustbgpd_wire::{
            EthernetSegmentIdentifier, EthernetTagId, EvpnMacIp, EvpnRoute, MacAddress, MplsLabel,
            RouteDistinguisher,
        };
        let rd = RouteDistinguisher([0x00, 0x00, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]);
        let mac = MacAddress([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01]);
        let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
        let route = EvpnRoute::MacIp(EvpnMacIp {
            rd,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            mac,
            ip,
            label1: MplsLabel::new(100),
            label2: None,
        });
        EvpnRibRoute {
            route,
            next_hop,
            link_local_next_hop: None,
            peer: PeerId::from_addr(peer),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65001])],
                }),
                PathAttribute::LocalPref(100),
            ]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            is_stale: false,
            is_llgr_stale: false,
        }
    }
    fn make_evpn_ipprefix(peer: IpAddr, next_hop: IpAddr) -> EvpnRibRoute {
        use rustbgpd_wire::{
            EthernetSegmentIdentifier, EthernetTagId, EvpnIpPrefixRoute, EvpnIpPrefixValue,
            EvpnRoute, MplsLabel, RouteDistinguisher,
        };
        let rd = RouteDistinguisher([0x00, 0x00, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]);
        let prefix = EvpnIpPrefixValue::V4(Ipv4Prefix {
            addr: Ipv4Addr::new(192, 0, 2, 0),
            len: 24,
        });
        let route = EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            prefix,
            gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label: MplsLabel::new(200),
        });
        EvpnRibRoute {
            route,
            next_hop,
            link_local_next_hop: None,
            peer: PeerId::from_addr(peer),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65001])],
                }),
                PathAttribute::LocalPref(100),
            ]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ebgp,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            is_stale: false,
            is_llgr_stale: false,
        }
    }

    /// Load-bearing proof: removing the final originated-time replacement from
    /// either the unicast or EVPN write site makes that family's assertion fail.
    #[test]
    fn snapshot_allocation_diagnostics_fix_both_family_originated_times() {
        use crate::reader::{SnapshotNlri, SnapshotReader};

        const FIXED_ORIGINATED_TIME: u32 = 0x0102_0304;
        let peer_addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let peer = make_peer(peer_addr, 64_509);
        let route = make_route(
            Prefix::V4(Ipv4Prefix {
                addr: Ipv4Addr::new(198, 51, 100, 0),
                len: 24,
            }),
            peer_addr,
            peer_addr,
        );
        let evpn = make_evpn_macip(peer_addr, peer_addr);
        let (data, diagnostics) = encode_snapshot_with_allocation_diagnostics(
            Ipv4Addr::new(192, 0, 2, 1),
            &[peer],
            &[route],
            &[evpn],
            1_700_000_000,
            FIXED_ORIGINATED_TIME,
        )
        .unwrap();
        assert!(diagnostics.ordinary_output_growth_reservations > 0);

        let mut reader = SnapshotReader::new(&data).unwrap();
        let mut saw_unicast = false;
        let mut saw_evpn = false;
        let mut count = 0_u64;
        for decoded in &mut reader {
            let entry = decoded.unwrap();
            assert_eq!(entry.originated_time, FIXED_ORIGINATED_TIME);
            match entry.nlri {
                SnapshotNlri::Unicast(_) => saw_unicast = true,
                SnapshotNlri::Generic {
                    afi: 25, safi: 70, ..
                } => saw_evpn = true,
                other @ SnapshotNlri::Generic { .. } => {
                    panic!("unexpected snapshot family: {other:?}")
                }
            }
            count += 1;
        }
        assert_eq!(count, 2);
        assert!(saw_unicast, "unicast timestamp path must be exercised");
        assert!(saw_evpn, "EVPN timestamp path must be exercised");
        assert_eq!(reader.skipped_records(), 0);
    }

    /// Locate an `RIB_GENERIC` (subtype 6) record in `data` after the
    /// `PEER_INDEX_TABLE`. Returns the offset of its MRT header.
    fn find_rib_generic(data: &[u8]) -> Option<usize> {
        let mut offset = 0;
        while offset + 12 <= data.len() {
            let mrt_type = u16::from_be_bytes([data[offset + 4], data[offset + 5]]);
            let subtype = u16::from_be_bytes([data[offset + 6], data[offset + 7]]);
            let length = u32::from_be_bytes([
                data[offset + 8],
                data[offset + 9],
                data[offset + 10],
                data[offset + 11],
            ]) as usize;
            if mrt_type == TABLE_DUMP_V2 && subtype == RIB_GENERIC {
                return Some(offset);
            }
            offset += 12 + length;
        }
        None
    }
    /// EVPN Type 2 (MAC/IP Advertisement) → MRT `RIB_GENERIC`. Asserts the
    /// record carries AFI 25 / SAFI 70 and the encoded EVPN NLRI bytes
    /// match `encode_evpn_nlri` for the same route.
    #[test]
    fn evpn_type2_rib_generic_encoding() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let peer = make_peer(peer_addr, 65002);
        let route = make_evpn_macip(peer_addr, peer_addr);
        let data = encode_snapshot(
            Ipv4Addr::new(1, 2, 3, 4),
            &[peer],
            &[],
            std::slice::from_ref(&route),
            1_700_000_000,
        )
        .unwrap();
        let rib_offset =
            find_rib_generic(&data).expect("RIB_GENERIC record must be present for EVPN route");
        // Payload starts after 12-byte MRT header.
        let payload = &data[rib_offset + 12..];
        // Sequence Number (4 bytes), then AFI (2), SAFI (1).
        let afi = u16::from_be_bytes([payload[4], payload[5]]);
        let safi = payload[6];
        assert_eq!(afi, 25, "RIB_GENERIC AFI must be 25 (L2VPN) for EVPN");
        assert_eq!(safi, 70, "RIB_GENERIC SAFI must be 70 (EVPN)");
        // NLRI bytes follow. Compare against an independent encode of the
        // same EvpnRoute — proves the record header carries the canonical
        // EVPN NLRI TLV (route_type + length + body).
        let mut expected_nlri = Vec::new();
        encode_evpn_nlri(std::slice::from_ref(&route.route), &mut expected_nlri).unwrap();
        let nlri_start = 7; // after seq(4) + afi(2) + safi(1)
        let nlri_end = nlri_start + expected_nlri.len();
        assert_eq!(
            &payload[nlri_start..nlri_end],
            expected_nlri.as_slice(),
            "encoded NLRI bytes must match encode_evpn_nlri output"
        );
        // Entry Count (2 bytes) immediately after NLRI = 1.
        let entry_count = u16::from_be_bytes([payload[nlri_end], payload[nlri_end + 1]]);
        assert_eq!(
            entry_count, 1,
            "EVPN does not use Add-Path; entry count must be 1"
        );
    }
    /// EVPN Type 5 (IP Prefix) → MRT `RIB_GENERIC`. Same shape as the Type 2
    /// test but exercises the longer IP-Prefix NLRI encoding.
    #[test]
    fn evpn_type5_rib_generic_encoding() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let peer = make_peer(peer_addr, 65002);
        let route = make_evpn_ipprefix(peer_addr, peer_addr);
        let data = encode_snapshot(
            Ipv4Addr::new(1, 2, 3, 4),
            &[peer],
            &[],
            std::slice::from_ref(&route),
            1_700_000_000,
        )
        .unwrap();
        let rib_offset =
            find_rib_generic(&data).expect("RIB_GENERIC record must be present for EVPN Type 5");
        let payload = &data[rib_offset + 12..];
        assert_eq!(u16::from_be_bytes([payload[4], payload[5]]), 25);
        assert_eq!(payload[6], 70);
        let mut expected_nlri = Vec::new();
        encode_evpn_nlri(std::slice::from_ref(&route.route), &mut expected_nlri).unwrap();
        assert_eq!(
            &payload[7..7 + expected_nlri.len()],
            expected_nlri.as_slice()
        );
    }

    #[test]
    fn large_evpn_inventory_hits_cap_without_owned_encoded_sort_keys() {
        use rustbgpd_wire::{EvpnRoute, MacAddress};

        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut routes = Vec::new();
        routes.try_reserve_exact(4_096).unwrap();
        for suffix in 0..4_096u16 {
            let mut route = make_evpn_macip(peer_addr, peer_addr);
            let EvpnRoute::MacIp(mac_ip) = &mut route.route else {
                unreachable!("helper always returns MAC/IP routes")
            };
            let [high, low] = suffix.to_be_bytes();
            mac_ip.mac = MacAddress([0x02, 0, 0, 0, high, low]);
            routes.push(route);
        }
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::new(AtomicBool::new(false)),
            64 * 1024,
        );

        assert!(matches!(
            encode_warm_snapshot_bounded(
                Ipv4Addr::new(1, 2, 3, 4),
                "generation-large-evpn",
                &[make_peer(peer_addr, 65_002)],
                &[],
                &routes,
                1_700_000_000,
                &[],
                &budget,
            ),
            Err(EncodeError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::SizeLimitExceeded { cap: 65_536, .. }
            ))
        ));
    }
    /// Walk a serialized BGP attribute block and return the value bytes
    /// of the first attribute matching `type_code`. Used by the
    /// MRT-reduced-form regression tests below.
    fn find_attribute_value(attrs: &[u8], type_code: u8) -> Option<&[u8]> {
        let mut offset = 0;
        while offset + 2 <= attrs.len() {
            let flags = attrs[offset];
            let tc = attrs[offset + 1];
            let extended = (flags & 0x10) != 0;
            let (len, header_len) = if extended {
                if offset + 4 > attrs.len() {
                    return None;
                }
                (
                    u16::from_be_bytes([attrs[offset + 2], attrs[offset + 3]]) as usize,
                    4,
                )
            } else {
                if offset + 3 > attrs.len() {
                    return None;
                }
                (attrs[offset + 2] as usize, 3)
            };
            let value_start = offset + header_len;
            let value_end = value_start + len;
            if value_end > attrs.len() {
                return None;
            }
            if tc == type_code {
                return Some(&attrs[value_start..value_end]);
            }
            offset = value_end;
        }
        None
    }
    /// Locate the encoded `MP_REACH_NLRI` (type 14) value bytes inside
    /// the single RIB entry of an EVPN `RIB_GENERIC` record.
    fn evpn_rib_generic_mp_reach_value(data: &[u8]) -> Vec<u8> {
        let rib_offset = find_rib_generic(data).expect("RIB_GENERIC must be present");
        let payload = &data[rib_offset + 12..];
        // Walk: seq(4) + afi(2) + safi(1) + nlri(var) + entry_count(2) + entry.
        let nlri_start = 7;
        // EVPN NLRI = route_type(1) + length(1) + body(length) — peek the
        // length byte to skip past it without re-decoding the whole thing.
        let nlri_body_len = payload[nlri_start + 1] as usize;
        let nlri_end = nlri_start + 2 + nlri_body_len;
        let entry_start = nlri_end + 2; // skip entry_count
        // Entry header: peer_index(2) + originated_time(4) + attr_len(2).
        let attr_len_offset = entry_start + 6;
        let attr_len =
            u16::from_be_bytes([payload[attr_len_offset], payload[attr_len_offset + 1]]) as usize;
        let attrs_start = attr_len_offset + 2;
        let attrs = &payload[attrs_start..attrs_start + attr_len];
        find_attribute_value(attrs, 14)
            .expect("MP_REACH_NLRI must be present in EVPN RIB entry")
            .to_vec()
    }
    /// RFC 6396 §4.3.4: `MP_REACH_NLRI` inside an MRT RIB entry must
    /// carry only NH-Len + NH bytes. AFI/SAFI/Reserved/NLRI must be
    /// omitted because the RIB entry header already encodes them.
    /// Regression for the EVPN export path.
    #[test]
    fn evpn_rib_entry_mp_reach_is_mrt_reduced_form() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let next_hop = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        let peer = make_peer(peer_addr, 65002);
        let route = make_evpn_macip(peer_addr, next_hop);
        let data = encode_snapshot(
            Ipv4Addr::new(1, 2, 3, 4),
            &[peer],
            &[],
            std::slice::from_ref(&route),
            1_700_000_000,
        )
        .unwrap();
        let mp_value = evpn_rib_generic_mp_reach_value(&data);
        // Reduced form: 1-byte NH-Len + NH octets, nothing else.
        assert_eq!(
            mp_value.len(),
            5,
            "EVPN MP_REACH must be 5 bytes (NH-Len=4 + 4-byte IPv4 NH); got {} bytes",
            mp_value.len()
        );
        assert_eq!(mp_value[0], 4, "NH-Len byte must equal 4 for IPv4 NH");
        assert_eq!(
            &mp_value[1..5],
            &[10, 0, 0, 99],
            "NH bytes must equal the route's next-hop"
        );
    }
    /// Same regression for IPv6 unicast — `MP_REACH` in MRT RIB entries
    /// must be reduced form, not the BGP UPDATE form. Pre-existing
    /// codepath but never byte-level asserted before.
    #[test]
    fn ipv6_unicast_rib_entry_mp_reach_is_mrt_reduced_form() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer = make_peer(peer_addr, 65001);
        let nh = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let route = make_route(
            Prefix::V6(Ipv6Prefix {
                addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                len: 32,
            }),
            peer_addr,
            IpAddr::V6(nh),
        );
        let data = encode_snapshot(
            Ipv4Addr::new(1, 2, 3, 4),
            &[peer],
            &[route],
            &[],
            1_700_000_000,
        )
        .unwrap();
        // Walk past PEER_INDEX_TABLE to the RIB_IPV6_UNICAST record.
        let first_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let rib_offset = 12 + first_len;
        let payload = &data[rib_offset + 12..];
        // Payload: seq(4) + prefix_len(1) + prefix_bytes(ceil(32/8)=4) +
        // entry_count(2) + entry.
        let entry_start = 4 + 1 + 4 + 2;
        let attr_len_offset = entry_start + 6;
        let attr_len =
            u16::from_be_bytes([payload[attr_len_offset], payload[attr_len_offset + 1]]) as usize;
        let attrs = &payload[attr_len_offset + 2..attr_len_offset + 2 + attr_len];
        let mp_value = find_attribute_value(attrs, 14).expect("MP_REACH must be present");
        assert_eq!(
            mp_value.len(),
            17,
            "IPv6 MP_REACH must be 17 bytes (NH-Len=16 + 16-byte IPv6 NH); got {}",
            mp_value.len()
        );
        assert_eq!(mp_value[0], 16, "NH-Len must equal 16 for IPv6 NH");
        assert_eq!(
            &mp_value[1..17],
            &nh.octets(),
            "NH bytes must equal the route's IPv6 next-hop"
        );
    }
    /// RFC 4760 §3 / RFC 2545: IPv6 next-hop can carry global +
    /// link-local (32 bytes total). When `Route.link_local_next_hop`
    /// is `Some`, the MRT-reduced `MP_REACH_NLRI` value must be 33
    /// bytes — NH-Len=32, then the 16-byte global, then the 16-byte
    /// link-local. Regression for the pre-existing gap where this
    /// data was discarded.
    #[test]
    fn ipv6_unicast_32byte_next_hop_emits_33_byte_attribute_value() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer = make_peer(peer_addr, 65001);
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let mut route = make_route(
            Prefix::V6(Ipv6Prefix {
                addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                len: 32,
            }),
            peer_addr,
            IpAddr::V6(global),
        );
        route.link_local_next_hop = Some(link_local);
        let data = encode_snapshot(
            Ipv4Addr::new(1, 2, 3, 4),
            &[peer],
            &[route],
            &[],
            1_700_000_000,
        )
        .unwrap();
        let first_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let rib_offset = 12 + first_len;
        let payload = &data[rib_offset + 12..];
        let entry_start = 4 + 1 + 4 + 2;
        let attr_len_offset = entry_start + 6;
        let attr_len =
            u16::from_be_bytes([payload[attr_len_offset], payload[attr_len_offset + 1]]) as usize;
        let attrs = &payload[attr_len_offset + 2..attr_len_offset + 2 + attr_len];
        let mp_value = find_attribute_value(attrs, 14).expect("MP_REACH must be present");
        assert_eq!(
            mp_value.len(),
            33,
            "32-byte NH must produce a 33-byte MP_REACH value (NH-Len=32 + 16 + 16); got {}",
            mp_value.len()
        );
        assert_eq!(mp_value[0], 32, "NH-Len must equal 32 for global+LL form");
        assert_eq!(
            &mp_value[1..17],
            &global.octets(),
            "global NH bytes mismatch"
        );
        assert_eq!(
            &mp_value[17..33],
            &link_local.octets(),
            "link-local NH bytes mismatch"
        );
    }
    /// RFC 8950: IPv4 NLRI carried in an `MP_REACH_NLRI` with an IPv6
    /// next-hop. The MRT encoding still uses the reduced form — the
    /// `RIB_IPV4_UNICAST` record header carries the prefix, the
    /// attribute carries only NH-Len + NH.
    #[test]
    fn rfc8950_ipv4_with_ipv6_nh_mp_reach_is_mrt_reduced_form() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer = make_peer(peer_addr, 65001);
        let nh = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 99);
        let route = make_route(
            Prefix::V4(Ipv4Prefix {
                addr: Ipv4Addr::new(203, 0, 113, 0),
                len: 24,
            }),
            peer_addr,
            IpAddr::V6(nh),
        );
        let data = encode_snapshot(
            Ipv4Addr::new(1, 2, 3, 4),
            &[peer],
            &[route],
            &[],
            1_700_000_000,
        )
        .unwrap();
        let first_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let rib_offset = 12 + first_len;
        let payload = &data[rib_offset + 12..];
        // RIB_IPV4_UNICAST payload: seq(4) + prefix_len(1) +
        // prefix_bytes(ceil(24/8)=3) + entry_count(2) + entry.
        let entry_start = 4 + 1 + 3 + 2;
        let attr_len_offset = entry_start + 6;
        let attr_len =
            u16::from_be_bytes([payload[attr_len_offset], payload[attr_len_offset + 1]]) as usize;
        let attrs = &payload[attr_len_offset + 2..attr_len_offset + 2 + attr_len];
        let mp_value = find_attribute_value(attrs, 14).expect("MP_REACH must be present");
        assert_eq!(
            mp_value.len(),
            17,
            "RFC 8950 MP_REACH must be 17 bytes (NH-Len=16 + 16-byte IPv6 NH); got {}",
            mp_value.len()
        );
        assert_eq!(mp_value[0], 16);
        assert_eq!(&mp_value[1..17], &nh.octets());
    }
    #[test]
    fn snapshot_includes_routes_for_missing_peer_metadata() {
        let route = make_route(
            Prefix::V4(Ipv4Prefix {
                addr: Ipv4Addr::new(198, 51, 100, 0),
                len: 24,
            }),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        );
        let data =
            encode_snapshot(Ipv4Addr::new(1, 2, 3, 4), &[], &[route], &[], 1_700_000_000).unwrap();
        // Must include a peer index table plus at least one RIB record.
        let first_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let second_offset = 12 + first_len;
        assert!(data.len() > second_offset + 12);
        assert_eq!(
            u16::from_be_bytes([data[second_offset + 6], data[second_offset + 7]]),
            RIB_IPV4_UNICAST
        );
    }

    fn encoded_mrt_attributes(attrs: &[PathAttribute]) -> Vec<u8> {
        let mut bytes = Vec::new();
        encode_mrt_rib_attributes(attrs, &mut EncodeBuffer::new(&mut bytes, None)).unwrap();
        bytes
    }

    /// An Extended Length attribute that a one-octet length reading would
    /// split into a second type-3 header.
    fn extended_length_unknown() -> PathAttribute {
        PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: 0xd0,
            type_code: 99,
            data: bytes::Bytes::from_static(&[3, 0]),
        })
    }

    #[test]
    fn unique_attribute_guard_walks_extended_length_attributes() {
        let next_hop = PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 9));
        debug_assert_unique_attribute_types(&encoded_mrt_attributes(&[
            extended_length_unknown(),
            next_hop,
        ]));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "duplicate path attribute type 3 in one MRT RIB entry")]
    fn unique_attribute_guard_rejects_a_duplicate_type() {
        let next_hop = PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 9));
        debug_assert_unique_attribute_types(&encoded_mrt_attributes(&[
            next_hop.clone(),
            extended_length_unknown(),
            next_hop,
        ]));
    }

    #[test]
    fn oversized_attribute_returns_field_too_large_instead_of_guard_panic() {
        // Two valid attributes whose combined encoded length exceeds u16::MAX
        // exercise the MRT RIB entry attribute-length guard; a single > u16::MAX
        // attribute is already rejected by the wire encoder.
        let part_a = PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: 0xc0,
            type_code: 99,
            data: bytes::Bytes::from(vec![0; 35_000]),
        });
        let part_b = PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: 0xc0,
            type_code: 100,
            data: bytes::Bytes::from(vec![0; 35_000]),
        });
        let mut route = make_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        );
        route.attributes = AttrSet::new(vec![part_a.clone(), part_b.clone()]);
        let entry = RibEntry {
            peer_index: 0,
            originated_time: 0,
            path_id: 0,
            attributes: vec![part_a, part_b],
        };
        let mut route_bytes = Vec::new();
        let mut entry_bytes = Vec::new();
        for result in [
            encode_route_rib_entry(
                &mut EncodeBuffer::new(&mut route_bytes, None),
                &route,
                0,
                0,
                false,
            ),
            encode_rib_entry(
                &mut EncodeBuffer::new(&mut entry_bytes, None),
                &entry,
                false,
            ),
        ] {
            assert!(matches!(
                result,
                Err(EncodeError::FieldTooLarge {
                    field: "RIB entry attribute length",
                    ..
                })
            ));
        }

        let single_oversized = PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
            flags: 0xc0,
            type_code: 99,
            data: bytes::Bytes::from(vec![0; usize::from(u16::MAX) + 5]),
        });
        let entry = RibEntry {
            peer_index: 0,
            originated_time: 0,
            path_id: 0,
            attributes: vec![single_oversized],
        };
        let mut single_bytes = Vec::new();
        assert!(matches!(
            encode_rib_entry(
                &mut EncodeBuffer::new(&mut single_bytes, None),
                &entry,
                false,
            ),
            Err(EncodeError::AttributeEncode(
                WireEncodeError::ValueOutOfRange {
                    field: "attribute length",
                    ..
                }
            ))
        ));
    }

    /// Compatibility pin: a snapshot of ordinary (one neighbor per address)
    /// peers encodes to exactly the bytes main produced before the peer index
    /// was keyed by neighbor identity. Covers explicit IPv4 and IPv6 peers, a
    /// peer known only from its routes, an Add-Path entry, a shared prefix
    /// and EVPN. Regenerate with `BLESS=1` only for an intended format change.
    #[test]
    fn ordinary_peer_snapshot_bytes_are_unchanged() {
        let v4_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let v4_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let v6 = IpAddr::V6("2001:db8::7".parse().unwrap());
        let implicit = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let shared = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut add_path = make_route(shared, v4_b, nh);
        add_path.path_id = 7;
        let routes = vec![
            make_route(shared, v4_a, nh),
            add_path,
            make_route(shared, implicit, nh),
            make_route(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                v4_b,
                nh,
            ),
            make_route(
                Prefix::V6(Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48)),
                v6,
                IpAddr::V6("2001:db8::7".parse().unwrap()),
            ),
        ];
        let evpn = vec![make_evpn_macip(v4_a, nh), make_evpn_ipprefix(implicit, nh)];
        let peers = [
            make_peer(v6, 65003),
            make_peer(v4_a, 65002),
            make_peer(v4_b, 65001),
        ];
        let (bytes, _) = encode_snapshot_with_allocation_diagnostics(
            Ipv4Addr::new(10, 255, 0, 1),
            &peers,
            &routes,
            &evpn,
            1_700_000_000,
            1_699_999_000,
        )
        .unwrap();
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ordinary_peer_snapshot.mrt"
        );
        if std::env::var_os("BLESS").is_some() {
            std::fs::create_dir_all(std::path::Path::new(fixture).parent().unwrap()).unwrap();
            std::fs::write(fixture, &bytes).unwrap();
        }
        assert_eq!(bytes, std::fs::read(fixture).unwrap());
    }

    fn scoped_neighbor(addr: &str, interface: &str) -> PeerId {
        PeerId::allocate(rustbgpd_rib::PeerEndpoint::new(
            addr.parse().unwrap(),
            Some(interface),
            None,
        ))
    }

    /// Acceptance: two neighbors on one link-local address, on different
    /// interfaces, get one `PEER_INDEX_TABLE` entry each, every route
    /// references its own neighbor's entry, and
    /// the file round-trips through the repository's decoder.
    #[test]
    fn same_address_neighbors_get_their_own_peer_index_entries() {
        let addr: IpAddr = "fe80::1".parse().unwrap();
        let eth0 = scoped_neighbor("fe80::1", "eth0");
        let eth1 = scoped_neighbor("fe80::1", "eth1");
        let nh: IpAddr = "2001:db8::1".parse().unwrap();
        let shared = Prefix::V6(Ipv6Prefix::new("2001:db8:10::".parse().unwrap(), 48));
        let only_eth1 = Prefix::V6(Ipv6Prefix::new("2001:db8:11::".parse().unwrap(), 48));
        let route = |prefix, peer| Route {
            peer,
            ..make_route(prefix, addr, nh)
        };
        // ASNs reversed against interface order: the interface decides
        // between same-address entries before the ASN does.
        let bgp_id = Ipv4Addr::new(10, 0, 0, 1);
        let peers = [
            MrtPeerEntry::capture(eth1, 65010, bgp_id),
            MrtPeerEntry::capture(eth0, 65011, bgp_id),
        ];
        let routes = [
            route(shared, eth0),
            route(shared, eth1),
            route(only_eth1, eth1),
        ];
        let bytes = encode_snapshot(Ipv4Addr::new(10, 255, 0, 1), &peers, &routes, &[], 1).unwrap();

        let mut reader = crate::reader::SnapshotReader::new(&bytes).unwrap();
        let table: Vec<_> = reader
            .peers()
            .iter()
            .map(|peer| (peer.peer_addr, peer.peer_asn))
            .collect();
        // Ordered by interface name, eth0 first, never by handle or ASN.
        assert_eq!(table, [(addr, 65011), (addr, 65010)]);
        let mut decoded: Vec<_> = reader
            .by_ref()
            .map(|entry| {
                let entry = entry.unwrap();
                let crate::reader::SnapshotNlri::Unicast(prefix) = entry.nlri else {
                    panic!("unicast entry expected");
                };
                (prefix, entry.peer_index, entry.peer.peer_asn)
            })
            .collect();
        decoded.sort_unstable();
        assert_eq!(
            decoded,
            [
                (shared, 0, 65011),
                (shared, 1, 65010),
                (only_eth1, 1, 65010)
            ]
        );
    }

    /// The prefixes `bytes` files under each `PEER_INDEX_TABLE` position.
    fn prefixes_by_index(bytes: &[u8]) -> Vec<(u16, Prefix)> {
        let mut decoded: Vec<_> = crate::reader::SnapshotReader::new(bytes)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let crate::reader::SnapshotNlri::Unicast(prefix) = entry.nlri else {
                    panic!("unicast entry expected");
                };
                (entry.peer_index, prefix)
            })
            .collect();
        decoded.sort_unstable();
        decoded
    }

    /// Two otherwise-identical same-address entries keep the order of the
    /// interfaces captured with the snapshot when one neighbor's endpoint
    /// changes before encoding: the encoder orders by captured fields, not
    /// by the peer table as it is during the sort.
    #[test]
    fn peer_index_order_follows_the_endpoints_captured_with_the_snapshot() {
        let addr: IpAddr = "fe80::1".parse().unwrap();
        let (eth0, eth1) = (
            scoped_neighbor("fe80::1", "eth0"),
            scoped_neighbor("fe80::1", "eth1"),
        );
        let bgp_id = Ipv4Addr::new(10, 0, 0, 1);
        let peers = [
            MrtPeerEntry::capture(eth1, 65000, bgp_id),
            MrtPeerEntry::capture(eth0, 65000, bgp_id),
        ];
        let (p0, p1) = (
            Prefix::V6(Ipv6Prefix::new("2001:db8:30::".parse().unwrap(), 48)),
            Prefix::V6(Ipv6Prefix::new("2001:db8:31::".parse().unwrap(), 48)),
        );
        let nh: IpAddr = "2001:db8::1".parse().unwrap();
        let routes = [
            Route {
                peer: eth0,
                ..make_route(p0, addr, nh)
            },
            Route {
                peer: eth1,
                ..make_route(p1, addr, nh)
            },
        ];
        // After the capture, eth0's neighbor moves to an interface that
        // sorts after eth1.
        assert!(eth0.rebind(rustbgpd_rib::PeerEndpoint::new(addr, Some("eth9"), None)));

        let bytes = encode_snapshot(Ipv4Addr::new(10, 255, 0, 1), &peers, &routes, &[], 1).unwrap();
        assert_eq!(prefixes_by_index(&bytes), [(0, p0), (1, p1)]);
        assert!(eth0.release() && eth1.release());
    }

    /// The encoder orders peer entries without consulting the peer table:
    /// handles the table cannot resolve still encode in the order of their
    /// captured interfaces.
    #[test]
    fn peer_index_order_never_reads_the_peer_table() {
        let addr: IpAddr = "fe80::1".parse().unwrap();
        let unknown = |generation: u64| PeerId::from_raw(generation << 32 | 0xFFFF_FF00).unwrap();
        let (on_eth0, on_eth1) = (unknown(3), unknown(4));
        assert_eq!((on_eth0.endpoint(), on_eth1.endpoint()), (None, None));
        let entry = |peer, name: &str| MrtPeerEntry {
            peer,
            interface: Some(Arc::from(name)),
            ..make_peer(addr, 65000)
        };
        let peers = [entry(on_eth1, "eth1"), entry(on_eth0, "eth0")];
        let (p0, p1) = (
            Prefix::V6(Ipv6Prefix::new("2001:db8:40::".parse().unwrap(), 48)),
            Prefix::V6(Ipv6Prefix::new("2001:db8:41::".parse().unwrap(), 48)),
        );
        let nh: IpAddr = "2001:db8::1".parse().unwrap();
        let routes = [
            Route {
                peer: on_eth0,
                ..make_route(p0, addr, nh)
            },
            Route {
                peer: on_eth1,
                ..make_route(p1, addr, nh)
            },
        ];
        let bytes = encode_snapshot(Ipv4Addr::new(10, 255, 0, 1), &peers, &routes, &[], 1).unwrap();
        assert_eq!(prefixes_by_index(&bytes), [(0, p0), (1, p1)]);
    }

    /// Acceptance: an MRT snapshot taken before an interface-only neighbor
    /// learns a new address (`RebindPeer`) and encoded after it attributes
    /// each route to the endpoint that held it when the RIB built the
    /// snapshot. The neighbor's session has ended under graceful restart:
    /// resolving its address in the encoder would file the retained routes
    /// under the new address.
    #[tokio::test]
    async fn a_snapshot_encoded_after_a_rebind_keeps_the_endpoint_it_was_built_with() {
        use rustbgpd_rib::update::RibUpdate;
        use tokio::sync::mpsc;

        let (tx, rx) = mpsc::channel(16);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let actor = tokio::spawn(manager.run());
        let old: IpAddr = "fe80::a".parse().unwrap();
        let peer = scoped_neighbor("fe80::a", "swp1");
        let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:20::".parse().unwrap(), 48));
        let route = Route {
            peer,
            ..make_route(prefix, old, "2001:db8::1".parse().unwrap())
        };
        let (outbound_tx, _outbound_rx) = mpsc::channel(1);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 1,
            peer_asn: 65001,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: vec![],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 1,
            peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        tx.send(RibUpdate::PeerGracefulRestart {
            peer,
            session_id: 1,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: vec![(rustbgpd_wire::Afi::Ipv6, rustbgpd_wire::Safi::Unicast)],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        })
        .await
        .unwrap();
        let before = rib_snapshot(&tx).await;
        assert_eq!(before.routes.len(), 1);
        assert!(before.routes[0].is_stale);

        tx.send(RibUpdate::RebindPeer {
            peer,
            endpoint: rustbgpd_rib::PeerEndpoint::new(
                "fe80::b".parse().unwrap(),
                Some("swp1"),
                None,
            ),
        })
        .await
        .unwrap();
        assert!(rib_snapshot(&tx).await.routes.is_empty(), "rebind purges");
        assert_eq!(peer.addr(), "fe80::b".parse::<IpAddr>().unwrap());

        let bytes = encode_snapshot(
            Ipv4Addr::new(10, 255, 0, 1),
            &before.peers,
            &before.routes,
            &before.evpn_routes,
            1,
        )
        .unwrap();
        let mut reader = crate::reader::SnapshotReader::new(&bytes).unwrap();
        let table: Vec<_> = reader.peers().iter().map(|peer| peer.peer_addr).collect();
        assert_eq!(table, [old]);
        let sources: Vec<_> = reader
            .by_ref()
            .map(|entry| entry.unwrap().peer.peer_addr)
            .collect();
        assert_eq!(sources, [old]);

        drop(tx);
        actor.await.unwrap();
    }

    /// Gather one chunked snapshot from a running RIB actor, calling
    /// `after_first` once, between its first and second turns.
    async fn rib_snapshot_with<F: Future<Output = ()>>(
        tx: &tokio::sync::mpsc::Sender<rustbgpd_rib::update::RibUpdate>,
        after_first: impl FnOnce() -> F,
    ) -> (rustbgpd_rib::MrtSnapshotData, usize) {
        let mut after_first = Some(after_first);
        let mut snapshot = rustbgpd_rib::MrtSnapshotData::default();
        let mut cursor = None;
        let mut turns = 0;
        loop {
            let chunk = rib_chunk(tx, cursor).await;
            // Only the first chunk carries the frozen peer roster.
            snapshot.peers.extend(chunk.peers);
            snapshot.routes.extend(chunk.routes);
            snapshot.evpn_routes.extend(chunk.evpn_routes);
            cursor = chunk.next;
            turns += 1;
            if cursor.is_none() {
                return (snapshot, turns);
            }
            if let Some(after_first) = after_first.take() {
                after_first().await;
            }
        }
    }

    async fn rib_chunk(
        tx: &tokio::sync::mpsc::Sender<rustbgpd_rib::update::RibUpdate>,
        cursor: Option<rustbgpd_rib::MrtSnapshotCursor>,
    ) -> rustbgpd_rib::MrtSnapshotChunk {
        let (reply, chunk) = tokio::sync::oneshot::channel();
        tx.send(rustbgpd_rib::update::RibUpdate::QueryMrtSnapshotChunk { cursor, reply })
            .await
            .unwrap();
        chunk.await.unwrap().unwrap()
    }

    async fn rib_snapshot(
        tx: &tokio::sync::mpsc::Sender<rustbgpd_rib::update::RibUpdate>,
    ) -> rustbgpd_rib::MrtSnapshotData {
        rib_snapshot_with(tx, || async {}).await.0
    }

    /// Register a session for `peer` and store `routes` and `evpn` from it.
    async fn rib_session(
        tx: &tokio::sync::mpsc::Sender<rustbgpd_rib::update::RibUpdate>,
        peer: PeerId,
        peer_asn: u32,
        routes: Vec<Route>,
        evpn: Vec<EvpnRibRoute>,
    ) {
        use rustbgpd_rib::update::RibUpdate;
        let (outbound_tx, _outbound_rx) = tokio::sync::mpsc::channel(1);
        tx.send(RibUpdate::PeerUp {
            supersedes: None,
            peer,
            session_id: 1,
            peer_asn,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
            outbound_tx,
            export_policy: None,
            sendable_families: vec![],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            session_id: 1,
            peer,
            announced: routes,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: evpn,
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }

    fn chunk_test_routes(addr: IpAddr, v4: u32, v6: u32) -> Vec<Route> {
        let v4 = (0..v4)
            .map(|n| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0b00_0000 + (n << 8)), 24)));
        let v6 = (0..v6).map(|n| {
            let addr = Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(n) << 64));
            Prefix::V6(Ipv6Prefix::new(addr, 64))
        });
        v4.chain(v6)
            .map(|prefix| {
                let next_hop = match prefix {
                    Prefix::V4(_) => addr,
                    Prefix::V6(_) => "2001:db8::1".parse().unwrap(),
                };
                make_route(prefix, addr, next_hop)
            })
            .collect()
    }

    /// A quiescent table gathered over several RIB turns encodes to exactly
    /// the bytes of the routes that were stored, both unicast families and
    /// EVPN, and the repository's reader decodes every entry.
    #[tokio::test]
    async fn a_chunked_snapshot_of_a_quiescent_table_is_byte_identical_and_complete() {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            tokio::sync::mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let actor = tokio::spawn(manager.run());

        let mut expected_peers = Vec::new();
        let mut expected_routes = Vec::new();
        let mut expected_evpn = Vec::new();
        for (index, asn) in [(1u8, 65_001u32), (2, 65_002), (3, 65_003)] {
            let addr = IpAddr::V4(Ipv4Addr::new(10, 88, 0, index));
            let peer = PeerId::from_addr(addr);
            let routes = chunk_test_routes(addr, 3_000, 1_500);
            let evpn = if index == 1 {
                vec![make_evpn_macip(addr, addr), make_evpn_ipprefix(addr, addr)]
            } else {
                vec![]
            };
            expected_peers.push(MrtPeerEntry {
                peer,
                peer_addr: addr,
                interface: None,
                peer_bgp_id: Ipv4Addr::new(10, 0, 0, 1),
                peer_asn: asn,
            });
            expected_routes.extend(routes.iter().cloned());
            expected_evpn.extend(evpn.iter().cloned());
            rib_session(&tx, peer, asn, routes, evpn).await;
        }

        let (snapshot, turns) = rib_snapshot_with(&tx, || async {}).await;
        assert!(
            turns >= 4,
            "the table must span several turns, took {turns}"
        );
        let collector = Ipv4Addr::new(10, 255, 0, 1);
        let chunked = encode_snapshot_with_allocation_diagnostics(
            collector,
            &snapshot.peers,
            &snapshot.routes,
            &snapshot.evpn_routes,
            1,
            7,
        )
        .unwrap()
        .0;
        let direct = encode_snapshot_with_allocation_diagnostics(
            collector,
            &expected_peers,
            &expected_routes,
            &expected_evpn,
            1,
            7,
        )
        .unwrap()
        .0;
        assert!(chunked == direct, "chunked snapshot bytes differ");

        let mut reader = crate::reader::SnapshotReader::new(&chunked).unwrap();
        assert_eq!(reader.peers().len(), 3);
        let mut decoded = HashSet::new();
        for entry in reader.by_ref() {
            let entry = entry.unwrap();
            let nlri = match entry.nlri {
                crate::reader::SnapshotNlri::Unicast(prefix) => format!("{prefix:?}"),
                crate::reader::SnapshotNlri::Generic { nlri, .. } => format!("{nlri:?}"),
            };
            assert!(
                decoded.insert((entry.peer.peer_addr, nlri)),
                "duplicate entry"
            );
        }
        assert_eq!(decoded.len(), expected_routes.len() + expected_evpn.len());

        drop(tx);
        actor.await.unwrap();
    }

    fn make_evpn_imet(peer: IpAddr, tag: u32) -> EvpnRibRoute {
        use rustbgpd_wire::{EthernetTagId, EvpnImet, EvpnRoute, RouteDistinguisher};
        EvpnRibRoute {
            route: EvpnRoute::Imet(EvpnImet {
                rd: RouteDistinguisher([0x00, 0x00, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]),
                ethernet_tag: EthernetTagId(tag),
                originator_ip: peer,
            }),
            ..make_evpn_macip(peer, peer)
        }
    }

    fn read_dump_file(path: &std::path::Path, compress: bool) -> Vec<u8> {
        use std::io::Read;
        let bytes = std::fs::read(path).unwrap();
        if !compress {
            return bytes;
        }
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(bytes.as_slice())
            .read_to_end(&mut plain)
            .unwrap();
        plain
    }

    /// Two sessions, each with 3,000 unicast prefixes and 20,000 EVPN routes.
    async fn seed_streamed_dump_table(
        tx: &tokio::sync::mpsc::Sender<rustbgpd_rib::update::RibUpdate>,
    ) -> (Vec<MrtPeerEntry>, Vec<Route>, Vec<EvpnRibRoute>) {
        let mut table = (Vec::new(), Vec::new(), Vec::new());
        for (index, asn) in [(1u8, 65_001u32), (2, 65_002)] {
            let addr = IpAddr::V4(Ipv4Addr::new(10, 90, 0, index));
            let peer = PeerId::from_addr(addr);
            let routes = chunk_test_routes(addr, 2_000, 1_000);
            let evpn: Vec<_> = (0..20_000).map(|tag| make_evpn_imet(addr, tag)).collect();
            table.0.push(MrtPeerEntry {
                peer,
                peer_addr: addr,
                interface: None,
                peer_bgp_id: Ipv4Addr::new(10, 0, 0, 1),
                peer_asn: asn,
            });
            table.1.extend(routes.iter().cloned());
            table.2.extend(evpn.iter().cloned());
            rib_session(tx, peer, asn, routes, evpn).await;
        }
        table
    }

    /// The production streaming path over a real RIB actor, through several
    /// unicast turns and enough EVPN turns for more than eight sort runs (a
    /// multi-level disk merge), writes the same file bytes as the
    /// whole-table encoder for the same table, plain and gzip. An unfixed
    /// third pass pins `originated_time` to wall time minus route age, not
    /// to the frozen record timestamp.
    #[tokio::test]
    async fn streamed_dump_files_match_the_whole_table_encoder() {
        use crate::stream::StreamingSnapshot;
        use crate::types::MrtWriterConfig;

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            tokio::sync::mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let actor = tokio::spawn(manager.run());
        let (expected_peers, expected_routes, expected_evpn) = seed_streamed_dump_table(&tx).await;

        let collector = Ipv4Addr::new(10, 255, 0, 1);
        let (timestamp, originated) = (1_000, 7);
        let started = unix_now_seconds();
        let cancelled = Arc::new(AtomicBool::new(false));
        let dirs = [(), (), ()].map(|()| crate::writer::private_tempdir());
        let mut chunk = rib_chunk(&tx, None).await;
        let mut streams: Vec<_> = [(false, true), (true, true), (false, false)]
            .into_iter()
            .zip(&dirs)
            .map(|((compress, fixed), dir)| {
                let config = MrtWriterConfig {
                    output_dir: dir.path().to_path_buf(),
                    dump_interval: 3600,
                    compress,
                    file_prefix: "rib".to_owned(),
                    max_files: None,
                    ancestor_check: None,
                };
                let mut stream = StreamingSnapshot::new(
                    &config,
                    collector,
                    timestamp,
                    &chunk.peers,
                    Arc::clone(&cancelled),
                )
                .unwrap();
                if fixed {
                    stream.fix_originated_time(originated);
                }
                (compress, stream)
            })
            .collect();
        let (mut unicast_turns, mut evpn_turns) = (0, 0);
        loop {
            unicast_turns += usize::from(!chunk.routes.is_empty());
            evpn_turns += usize::from(!chunk.evpn_routes.is_empty());
            for (_, stream) in &mut streams {
                stream.push(&chunk).unwrap();
            }
            let Some(cursor) = chunk.next.take() else {
                break;
            };
            chunk = rib_chunk(&tx, Some(cursor)).await;
        }
        assert!(unicast_turns >= 2, "unicast took {unicast_turns} turns");
        assert!(evpn_turns > 8, "EVPN made only {evpn_turns} sort runs");
        let files: Vec<_> = streams
            .into_iter()
            .map(|(compress, stream)| read_dump_file(&stream.finish().unwrap().0, compress))
            .collect();
        let finished = unix_now_seconds();

        let expected = encode_snapshot_with_allocation_diagnostics(
            collector,
            &expected_peers,
            &expected_routes,
            &expected_evpn,
            timestamp,
            originated,
        )
        .unwrap()
        .0;
        assert!(files[0] == expected, "plain streamed dump bytes differ");
        assert!(files[1] == expected, "gzip streamed dump bytes differ");

        let mut reader = crate::reader::SnapshotReader::new(&files[2]).unwrap();
        let mut rows = 0;
        for entry in reader.by_ref() {
            let entry = entry.unwrap();
            let originated = u64::from(entry.originated_time);
            assert!(
                (started.saturating_sub(3_600)..=finished).contains(&originated),
                "originated {originated} outside wall time {started}..={finished} for {:?}",
                entry.nlri
            );
            rows += 1;
        }
        assert_eq!(rows, expected_routes.len() + expected_evpn.len());

        drop(tx);
        actor.await.unwrap();
    }

    /// The peer inventory is frozen before the first RIB turn. Departed
    /// peers keep the metadata for rows already read; late joiners are excluded.
    #[tokio::test]
    async fn peers_that_leave_or_join_mid_dump_keep_every_peer_index_valid() {
        use rustbgpd_rib::update::RibUpdate;

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let manager = rustbgpd_rib::RibManager::new(
            rx,
            tokio::sync::mpsc::channel(1).1,
            None,
            None,
            rustbgpd_telemetry::BgpMetrics::new(),
        );
        let actor = tokio::spawn(manager.run());
        let addr = |index: u8| IpAddr::V4(Ipv4Addr::new(10, 89, 0, index));
        let (leaver, stayer, joiner) = (addr(1), addr(2), addr(3));
        for (addr, asn) in [(leaver, 65_001), (stayer, 65_002)] {
            let routes = chunk_test_routes(addr, 3_000, 0);
            rib_session(&tx, PeerId::from_addr(addr), asn, routes, vec![]).await;
        }

        let (snapshot, _) = rib_snapshot_with(&tx, || async {
            tx.send(RibUpdate::PeerDown {
                peer: PeerId::from_addr(leaver),
                session_id: 1,
            })
            .await
            .unwrap();
            let routes = chunk_test_routes(joiner, 3_000, 0);
            rib_session(&tx, PeerId::from_addr(joiner), 65_003, routes, vec![]).await;
        })
        .await;

        let bytes = encode_snapshot(
            Ipv4Addr::new(10, 255, 0, 1),
            &snapshot.peers,
            &snapshot.routes,
            &snapshot.evpn_routes,
            1,
        )
        .unwrap();
        let mut reader = crate::reader::SnapshotReader::new(&bytes).unwrap();
        let mut table: Vec<_> = reader
            .peers()
            .iter()
            .map(|peer| (peer.peer_addr, peer.peer_asn))
            .collect();
        table.sort_unstable();
        assert_eq!(table, [(leaver, 65_001), (stayer, 65_002)]);
        let mut rows = std::collections::HashMap::<IpAddr, usize>::new();
        for entry in reader.by_ref() {
            let entry = entry.unwrap();
            *rows.entry(entry.peer.peer_addr).or_default() += 1;
        }
        // The first turn reads 2,048 prefixes from both neighbors present.
        let first_turn = rustbgpd_rib::update::MRT_SNAPSHOT_CHUNK_ROWS / 2;
        assert_eq!(rows[&stayer], 3_000);
        assert_eq!(rows[&leaver], first_turn);
        assert!(!rows.contains_key(&joiner));

        drop(tx);
        actor.await.unwrap();
    }

    #[test]
    fn encode_rib_entries_rejects_oversized_prefix_len() {
        let v4 = Prefix::V4(Ipv4Prefix {
            addr: Ipv4Addr::new(192, 0, 2, 0),
            len: 33,
        });
        let v6 = Prefix::V6(Ipv6Prefix {
            addr: "2001:db8::".parse().unwrap(),
            len: 129,
        });
        for prefix in [v4, v6] {
            let mut buf = Vec::new();
            let err = encode_rib_entries(&mut buf, 1, 0, &prefix, &[])
                .expect_err("oversized prefix length must return Err");
            assert!(
                matches!(err, EncodeError::FieldTooLarge { .. }),
                "{prefix:?}: {err:?}"
            );
            assert!(buf.is_empty(), "buffer must be restored on error");
        }
    }

    #[test]
    fn sort_cancellable_by_merges_runs_and_handles_two_elements() {
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::new(AtomicBool::new(false)),
            1 << 20,
        );
        let mut values = vec![1_u32, 0];
        sort_cancellable_by(&mut values, Some(&budget), u32::cmp).unwrap();
        assert_eq!(values, vec![0, 1]);

        let mut values: Vec<u32> = (0..600).map(|index| (index * 37) % 257).collect();
        let mut expected = values.clone();
        expected.sort_unstable();
        sort_cancellable_by(&mut values, Some(&budget), u32::cmp).unwrap();
        assert_eq!(values, expected);
    }

    #[test]
    fn budget_checks_temporary_allocation_and_buffer_check_honors_cancellation() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let budget = WarmSnapshotBudget::new(
            Instant::now() + Duration::from_mins(1),
            Arc::clone(&cancelled),
            4,
        );
        assert!(matches!(
            budget.check_temporary_allocation(5),
            Err(WarmSnapshotBudgetError::SizeLimitExceeded {
                attempted: 5,
                cap: 4
            })
        ));
        cancelled.store(true, Ordering::Release);
        let mut bytes = Vec::new();
        let buffer = EncodeBuffer::new(&mut bytes, Some(&budget));
        assert!(matches!(
            buffer.check(),
            Err(EncodeError::WarmSnapshotBudget(
                WarmSnapshotBudgetError::Cancelled
            ))
        ));
    }

    #[test]
    fn record_buffer_keeps_attribute_scratch_and_accepts_exact_cap() {
        let mut scratch = Vec::with_capacity(128);
        scratch.extend_from_slice(&[7; 32]);
        let mut bytes = Vec::new();
        let mut buffer = EncodeBuffer::record(&mut bytes, 4, scratch);
        assert_eq!(buffer.attr_scratch.len(), 32);
        buffer.extend_from_slice(&[1, 2, 3, 4]).unwrap();
        assert_eq!(buffer.len(), 4);
    }

    #[test]
    fn synthesize_evpn_attributes_keeps_route_attributes_and_next_hop() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut route = make_evpn_macip(peer, peer);
        route.next_hop = "2001:db8::1".parse().unwrap();
        route.link_local_next_hop = Some("fe80::1".parse().unwrap());
        route.attributes = AttrSet::new(vec![PathAttribute::Med(42)]);
        let attrs = synthesize_evpn_attributes(&route);
        assert!(attrs.contains(&PathAttribute::Med(42)));
        assert!(attrs.iter().any(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => {
                mp.afi == Afi::L2Vpn
                    && mp.safi == Safi::Evpn
                    && mp.next_hop == route.next_hop
                    && mp.link_local_next_hop == route.link_local_next_hop
                    && mp.evpn_announced.is_empty()
            }
            _ => false,
        }));
    }

    #[test]
    fn debug_unique_attribute_check_uses_length_bounds() {
        if !cfg!(debug_assertions) {
            return;
        }
        let mut below_limit = vec![0_u8; usize::from(u16::MAX) - 1];
        below_limit[..6].copy_from_slice(&[0x40, 1, 0, 0x40, 1, 0]);
        assert!(
            std::panic::catch_unwind(|| debug_assert_unique_attribute_types(&below_limit)).is_err()
        );
        let mut at_limit = vec![0_u8; usize::from(u16::MAX)];
        at_limit[..6].copy_from_slice(&[0x40, 1, 0, 0x40, 1, 0]);
        assert!(
            std::panic::catch_unwind(|| debug_assert_unique_attribute_types(&at_limit)).is_err()
        );
        let mut above_limit = vec![0_u8; usize::from(u16::MAX) + 1];
        above_limit[..6].copy_from_slice(&[0x40, 1, 0, 0x40, 1, 0]);
        assert!(
            std::panic::catch_unwind(|| debug_assert_unique_attribute_types(&above_limit)).is_ok()
        );
    }

    #[test]
    fn encode_prefix_bytes_accepts_maximum_lengths() {
        let v4 = Prefix::V4(Ipv4Prefix {
            addr: Ipv4Addr::BROADCAST,
            len: 32,
        });
        let v6 = Prefix::V6(Ipv6Prefix {
            addr: Ipv6Addr::from([0xFF; 16]),
            len: 128,
        });
        for (prefix, expected_len) in [(v4, 1 + 4), (v6, 1 + 16)] {
            let mut bytes = Vec::new();
            let mut buffer = EncodeBuffer::new(&mut bytes, None);
            encode_prefix_bytes(&mut buffer, &prefix).unwrap();
            assert_eq!(buffer.len(), expected_len);
        }
    }

    #[test]
    fn warm_snapshot_rejects_scoped_route_and_evpn_link_local_companion() {
        let peer_addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let peer = make_peer(peer_addr, 64_501);
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let mut route = make_route(prefix, peer_addr, peer_addr);
        route.next_hop_scope = Some(Box::new(rustbgpd_rib::route::NextHopScope {
            interface: Arc::from("eth0"),
            ifindex: 7,
        }));
        assert!(matches!(
            encode_warm_snapshot(
                Ipv4Addr::new(10, 0, 0, 1),
                "generation-1",
                std::slice::from_ref(&peer),
                &[route],
                &[],
                1_700_000_000,
                &[],
            ),
            Err(EncodeError::UnsupportedWarmRouteProfile { .. })
        ));

        let mut evpn = make_evpn_macip(peer_addr, peer_addr);
        evpn.next_hop = "2001:db8::1".parse().unwrap();
        evpn.link_local_next_hop = Some("fe80::1".parse().unwrap());
        assert!(matches!(
            encode_warm_snapshot(
                Ipv4Addr::new(10, 0, 0, 1),
                "generation-1",
                &[peer],
                &[],
                &[evpn],
                1_700_000_000,
                &[],
            ),
            Err(EncodeError::UnsupportedWarmRouteProfile { .. })
        ));
    }

    #[test]
    fn streaming_live_unicast_groups_same_prefix_and_uses_current_time() {
        let wall = || {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            u32::try_from(now).unwrap()
        };
        let before = wall();
        let collector = Ipv4Addr::new(1, 2, 3, 4);
        let peers = [
            make_peer("192.0.2.1".parse().unwrap(), 65_001),
            make_peer("192.0.2.2".parse().unwrap(), 65_002),
        ];
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
        let routes = [
            make_route(prefix, peers[0].peer_addr, peers[0].peer_addr),
            make_route(prefix, peers[1].peer_addr, peers[1].peer_addr),
        ];
        let mut encoder = StreamingEncoder::new(collector, &peers, 1_700_000_000, 4096).unwrap();
        let mut bytes = Vec::new();
        encoder.write_peer_index(&mut bytes).unwrap();
        encoder.write_unicast(&routes, &mut bytes).unwrap();
        let after = wall();
        let rows: Vec<_> = crate::reader::SnapshotReader::new(&bytes)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert!(
                row.originated_time >= before,
                "{} < {before}",
                row.originated_time
            );
            assert!(
                row.originated_time <= after,
                "{} > {after}",
                row.originated_time
            );
        }
    }

    #[test]
    fn snapshot_accepts_maximum_peer_table() {
        let peers: Vec<_> = (0..u16::MAX)
            .map(|index| {
                let addr = IpAddr::V4(Ipv4Addr::new(
                    10,
                    0,
                    u8::try_from(index >> 8).unwrap(),
                    u8::try_from(index & 0xFF).unwrap(),
                ));
                make_peer(addr, 65_000)
            })
            .collect();
        let bytes =
            encode_snapshot(Ipv4Addr::new(1, 2, 3, 4), &peers, &[], &[], 1_700_000_000).unwrap();
        let reader = crate::reader::SnapshotReader::new(&bytes).unwrap();
        assert_eq!(reader.peers().len(), peers.len());
    }

    #[test]
    fn warm_snapshot_deadline_exceeded_fails_closed() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let budget =
            WarmSnapshotBudget::new(Instant::now(), Arc::new(AtomicBool::new(false)), 4096);
        let err = encode_warm_snapshot_bounded(
            Ipv4Addr::new(10, 0, 0, 1),
            "gen",
            &[make_peer(peer, 64_501)],
            &[make_route(prefix, peer, peer)],
            &[],
            1_700_000_000,
            &[],
            &budget,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            EncodeError::WarmSnapshotBudget(WarmSnapshotBudgetError::DeadlineExceeded)
        ));
        assert!(err.to_string().contains("terminal deadline"), "{err}");
    }

    #[test]
    fn warm_snapshot_supports_ipv6_add_path_and_rejects_profile_mismatch() {
        let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
        let nh = IpAddr::V6("2001:db8::1".parse().unwrap());
        let profile = MrtAddPathReceiveProfile {
            peer,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        };
        let bytes = encode_warm_snapshot(
            Ipv4Addr::new(10, 0, 0, 1),
            "gen-v6",
            &[make_peer(peer, 64_501)],
            &[make_route(v6, peer, nh)],
            &[],
            1_700_000_000,
            &[profile],
        )
        .unwrap();
        let mut reader = crate::reader::SnapshotReader::new(&bytes).unwrap();
        let entry = reader.next().unwrap().unwrap();
        assert!(entry.add_path);
        assert_eq!(entry.path_id, 0);
        assert_eq!(entry.nlri, crate::reader::SnapshotNlri::Unicast(v6));
        assert!(reader.next().is_none());

        let mut mismatched = make_route(v6, peer, nh);
        mismatched.path_id = 7;
        let err = encode_warm_snapshot(
            Ipv4Addr::new(10, 0, 0, 1),
            "gen-v6",
            &[make_peer(peer, 64_501)],
            &[mismatched],
            &[],
            1_700_000_000,
            &[],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            EncodeError::AddPathProfileMismatch {
                peer: captured,
                path_id: 7,
            } if captured == peer
        ));
        assert!(err.to_string().contains("path_id 7"), "{err}");
    }

    #[test]
    fn snapshot_rejects_peer_table_overflow_and_accepts_implicit_evpn_peer() {
        let peers: Vec<_> = (0..=u16::MAX)
            .map(|index| {
                let octets = index.to_be_bytes();
                make_peer(
                    IpAddr::V4(Ipv4Addr::new(10, 1, octets[0], octets[1])),
                    65_000,
                )
            })
            .collect();
        let err = encode_snapshot(Ipv4Addr::LOCALHOST, &peers, &[], &[], 1).unwrap_err();
        assert!(matches!(
            err,
            EncodeError::FieldTooLarge {
                field: "PEER_INDEX_TABLE.peer_count",
                value,
            } if value == peers.len()
        ));
        let max_peers = &peers[..usize::from(u16::MAX)];

        let extra_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200));
        let route = make_route(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
            extra_peer,
            extra_peer,
        );
        let err = encode_snapshot(Ipv4Addr::LOCALHOST, max_peers, &[route], &[], 1).unwrap_err();
        assert!(matches!(
            err,
            EncodeError::FieldTooLarge {
                field: "PEER_INDEX_TABLE.peer_count",
                value,
            } if value == usize::from(u16::MAX) + 1
        ));
        let evpn = make_evpn_macip(extra_peer, extra_peer);
        let err = encode_snapshot(Ipv4Addr::LOCALHOST, max_peers, &[], &[evpn], 1).unwrap_err();
        assert!(matches!(
            err,
            EncodeError::FieldTooLarge {
                field: "PEER_INDEX_TABLE.peer_count",
                value,
            } if value == usize::from(u16::MAX) + 1
        ));

        let implicit_peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let implicit_evpn = make_evpn_macip(implicit_peer, implicit_peer);
        let bytes = encode_snapshot(
            Ipv4Addr::LOCALHOST,
            &[],
            &[],
            &[implicit_evpn],
            1_700_000_000,
        )
        .unwrap();
        let reader = crate::reader::SnapshotReader::new(&bytes).unwrap();
        assert_eq!(reader.peers().len(), 1);
        assert_eq!(reader.peers()[0].peer_addr, implicit_peer);
        assert_eq!(reader.peers()[0].peer_asn, 0);
        let entries: Vec<_> = reader.map(Result::unwrap).collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].peer_index, 0);
        assert!(matches!(
            entries[0].nlri,
            crate::reader::SnapshotNlri::Generic {
                afi: 25,
                safi: 70,
                ..
            }
        ));
    }

    #[test]
    fn streaming_unicast_rejects_prefix_group_over_u16_max_entries() {
        let peer = make_peer(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 64_501);
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24));
        let routes: Vec<_> = (0..=u16::MAX)
            .map(|_| make_route(prefix, peer.peer_addr, peer.peer_addr))
            .collect();
        let mut encoder =
            StreamingEncoder::new(Ipv4Addr::LOCALHOST, &[peer], 1_700_000_000, 4096).unwrap();
        let mut bytes = Vec::new();
        let err = encoder.write_unicast(&routes, &mut bytes).unwrap_err();
        assert!(matches!(
            err,
            StreamEncodeError::Encode(EncodeError::FieldTooLarge {
                field: "RIB entry count",
                value,
            }) if value == routes.len()
        ));
        assert_eq!(bytes, [] as [u8; 0]);
        assert_eq!(encoder.next_sequence(), 0);
    }
}
