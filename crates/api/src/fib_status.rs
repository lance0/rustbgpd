//! Compact FIB status rows shared by the runtime reconciler and the API.
//!
//! A row stores its prefix inline and the remaining fields in a shared
//! [`FibStatusValue`]. Adjacent installed rows with equal values share one
//! allocation, and the API projects only the rows it returns to protobuf.

use std::cmp::Ordering;
use std::fmt;
use std::net::IpAddr;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use rustbgpd_rib::route::AspaContextId;
use rustbgpd_wire::Prefix;

use crate::proto;

/// Shared immutable label (table name or reason) for FIB status rows.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FibStatusText(Arc<str>);

impl FibStatusText {
    /// Build one shared label; clone the result per row instead of
    /// allocating a string per row.
    #[must_use]
    pub fn new(text: &str) -> Self {
        Self(Arc::from(text))
    }

    /// The label text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when both labels share the same allocation.
    #[must_use]
    pub fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl From<&str> for FibStatusText {
    fn from(text: &str) -> Self {
        Self::new(text)
    }
}

impl From<String> for FibStatusText {
    fn from(text: String) -> Self {
        Self::new(text.as_str())
    }
}

impl Deref for FibStatusText {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for FibStatusText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for FibStatusText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for FibStatusText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<str> for FibStatusText {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for FibStatusText {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<String> for FibStatusText {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other.as_str()
    }
}

/// High-level install state surfaced through gRPC/CLI and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FibRuntimeState {
    Installed,
    Rejected,
    Failed,
    Unresolved,
}

impl FibRuntimeState {
    /// The numeric enum value in `proto::FibRouteState`.
    #[must_use]
    pub const fn as_proto_i32(self) -> i32 {
        match self {
            Self::Installed => proto::FibRouteState::Installed as i32,
            Self::Rejected => proto::FibRouteState::Rejected as i32,
            Self::Failed => proto::FibRouteState::Failed as i32,
            Self::Unresolved => proto::FibRouteState::Unresolved as i32,
        }
    }

    /// Decode a `proto::FibRouteState` numeric value.
    #[must_use]
    pub fn from_proto_i32(state: i32) -> Option<Self> {
        match proto::FibRouteState::try_from(state) {
            Ok(proto::FibRouteState::Installed) => Some(Self::Installed),
            Ok(proto::FibRouteState::Rejected) => Some(Self::Rejected),
            Ok(proto::FibRouteState::Failed) => Some(Self::Failed),
            Ok(proto::FibRouteState::Unresolved) => Some(Self::Unresolved),
            Ok(proto::FibRouteState::Unspecified) | Err(_) => None,
        }
    }
}

/// Sampling metadata for high-cardinality FIB status reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibRuntimeSampling {
    pub sampled_rows: u64,
    pub suppressed_rows: u64,
    pub total_rows: u64,
    pub max_routes: u32,
    pub sample_limit: u32,
}

/// Canonical next-hop set for a status row.
///
/// Single-path rows keep the address inline; only multipath rows allocate a
/// shared slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FibNextHops {
    None,
    Single(IpAddr),
    Multi(Arc<[IpAddr]>),
}

impl FibNextHops {
    /// The rendered next-hop list.
    #[must_use]
    pub fn as_slice(&self) -> &[IpAddr] {
        match self {
            Self::None => &[],
            Self::Single(next_hop) => std::slice::from_ref(next_hop),
            Self::Multi(next_hops) => next_hops,
        }
    }
}

impl Deref for FibNextHops {
    type Target = [IpAddr];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl AsRef<[IpAddr]> for FibNextHops {
    fn as_ref(&self) -> &[IpAddr] {
        self.as_slice()
    }
}

impl From<Vec<IpAddr>> for FibNextHops {
    fn from(next_hops: Vec<IpAddr>) -> Self {
        let mut iter = next_hops.into_iter();
        match (iter.next(), iter.next()) {
            (None, _) => Self::None,
            (Some(only), None) => Self::Single(only),
            (Some(first), Some(second)) => {
                let mut hops = Vec::with_capacity(2 + iter.len());
                hops.push(first);
                hops.push(second);
                hops.extend(iter);
                Self::Multi(Arc::from(hops))
            }
        }
    }
}

/// Shared non-prefix fields of a FIB status row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibStatusValue {
    /// Table label.
    pub table_name: FibStatusText,
    /// Table identifier within the FIB configuration.
    pub table_id: u32,
    /// Route metric of the table.
    pub metric: u32,
    /// Single representative next-hop, kept for back-compat — the selected best
    /// route's next-hop, a member of `next_hops` for installed rows (not
    /// necessarily `next_hops[0]`, which is canonically sorted). `None` for
    /// drops with no next-hop.
    pub next_hop: Option<IpAddr>,
    /// All equal-cost next-hops for this row (unicast multipath / ECMP),
    /// canonically sorted. One entry == single-path; empty for drops with no
    /// next-hop.
    pub next_hops: FibNextHops,
    /// Source peer address.
    pub peer: Option<IpAddr>,
    /// Interned interface of a scoped (IPv6 link-local) `peer`, recorded with
    /// its route.
    pub peer_scope: AspaContextId,
    /// High-level install state.
    pub state: FibRuntimeState,
    /// Reason for the state.
    pub reason: FibStatusText,
    /// Sampling metadata for high-cardinality drops.
    pub sampling: Option<Box<FibRuntimeSampling>>,
}

/// Operator-visible state for one projected FIB row.
///
/// The prefix stays inline; every other field lives in a shared
/// [`FibStatusValue`] behind an `Arc`, so a full table keeps one small slot
/// per installed row and adjacent equal values share one allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibRuntimeStatus {
    /// Route prefix.
    pub prefix: Prefix,
    value: Arc<FibStatusValue>,
}

impl FibRuntimeStatus {
    /// Build a row that owns a fresh shared value allocation.
    #[must_use]
    pub fn new(prefix: Prefix, value: FibStatusValue) -> Self {
        Self {
            prefix,
            value: Arc::new(value),
        }
    }

    /// Build a row that reuses an existing shared value allocation.
    #[must_use]
    pub fn with_shared_value(prefix: Prefix, value: Arc<FibStatusValue>) -> Self {
        Self { prefix, value }
    }

    /// The shared value allocation storing this row's non-prefix fields.
    #[must_use]
    pub fn shared_value(&self) -> &Arc<FibStatusValue> {
        &self.value
    }

    /// True when both rows reuse the same value allocation.
    #[must_use]
    pub fn shares_value(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.value, &other.value)
    }

    /// Interface of the scoped source peer, if any.
    #[must_use]
    pub fn peer_interface(&self) -> Option<Arc<str>> {
        if self.value.peer_scope == AspaContextId::DEFAULT {
            None
        } else {
            self.value.peer_scope.peer_interface()
        }
    }
}

impl Deref for FibRuntimeStatus {
    type Target = FibStatusValue;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl DerefMut for FibRuntimeStatus {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.value)
    }
}

/// Project one compact FIB status row into the public API row.
#[must_use]
pub fn fib_status_to_proto(status: &FibRuntimeStatus) -> proto::FibRouteStatus {
    #[cfg(test)]
    FIB_STATUS_PROJECTIONS.with(|count| count.set(count.get() + 1));
    let sampling = status.sampling.as_deref();
    proto::FibRouteStatus {
        table_name: status.table_name.as_str().to_owned(),
        table_id: status.table_id,
        metric: status.metric,
        prefix: status.prefix.addr_string(),
        prefix_length: u32::from(status.prefix.prefix_len()),
        next_hop: status
            .next_hop
            .map_or_else(String::new, |ip| ip.to_string()),
        next_hops: status.next_hops.iter().map(ToString::to_string).collect(),
        peer_address: status.peer.map_or_else(String::new, |ip| ip.to_string()),
        peer_interface: status
            .peer_interface()
            .as_deref()
            .unwrap_or_default()
            .to_owned(),
        state: status.state.as_proto_i32(),
        reason: status.reason.as_str().to_owned(),
        sampling_sampled_rows: sampling.map_or(0, |s| s.sampled_rows),
        sampling_suppressed_rows: sampling.map_or(0, |s| s.suppressed_rows),
        sampling_total_rows: sampling.map_or(0, |s| s.total_rows),
        sampling_max_routes: sampling.map_or(0, |s| s.max_routes),
        sampling_sample_limit: sampling.map_or(0, |s| s.sample_limit),
        sampling_complete: sampling.is_some_and(|s| s.suppressed_rows == 0),
    }
}

#[cfg(test)]
thread_local! {
    static FIB_STATUS_PROJECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Reset the per-thread proto projection count (tests).
#[cfg(test)]
pub(crate) fn reset_projection_count() {
    FIB_STATUS_PROJECTIONS.with(|count| count.set(0));
}

/// Rows projected to proto on this thread since the last reset (tests).
#[cfg(test)]
pub(crate) fn projection_count() -> usize {
    FIB_STATUS_PROJECTIONS.with(std::cell::Cell::get)
}

const IP_TEXT_CAPACITY: usize = 46;

struct IpText {
    bytes: [u8; IP_TEXT_CAPACITY],
    len: usize,
}

impl IpText {
    fn new(ip: IpAddr) -> Self {
        use std::io::Write as _;
        let mut bytes = [0; IP_TEXT_CAPACITY];
        let mut rest = &mut bytes[..];
        write!(rest, "{ip}").expect("an IP address fits in 46 bytes");
        let len = IP_TEXT_CAPACITY - rest.len();
        Self { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn cmp_ip_display(a: IpAddr, b: IpAddr) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    IpText::new(a).as_bytes().cmp(IpText::new(b).as_bytes())
}

fn cmp_optional_ip_display(a: Option<IpAddr>, b: Option<IpAddr>) -> Ordering {
    match (a, b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(a), Some(b)) => cmp_ip_display(a, b),
    }
}

fn cmp_optional_ip_display_to_str(a: Option<IpAddr>, other: &str) -> Ordering {
    match a {
        None => "".cmp(other),
        Some(a) => IpText::new(a).as_bytes().cmp(other.as_bytes()),
    }
}

/// Compare two prefixes as their rendered address strings.
pub(crate) fn cmp_prefix_display(a: Prefix, b: Prefix) -> Ordering {
    cmp_ip_display(prefix_addr(a), prefix_addr(b))
}

/// Compare a prefix's rendered address string to a filter value.
pub(crate) fn cmp_prefix_display_to_str(a: Prefix, other: &str) -> Ordering {
    IpText::new(prefix_addr(a)).as_bytes().cmp(other.as_bytes())
}

fn prefix_addr(prefix: Prefix) -> IpAddr {
    match prefix {
        Prefix::V4(prefix) => IpAddr::V4(prefix.addr),
        Prefix::V6(prefix) => IpAddr::V6(prefix.addr),
    }
}

/// Compare two rows by their rendered next-hop strings.
pub(crate) fn cmp_next_hop_display(a: &FibRuntimeStatus, b: &FibRuntimeStatus) -> Ordering {
    cmp_optional_ip_display(a.next_hop, b.next_hop)
}

/// Compare two rows by their rendered peer address strings.
pub(crate) fn cmp_peer_display(a: &FibRuntimeStatus, b: &FibRuntimeStatus) -> Ordering {
    cmp_optional_ip_display(a.peer, b.peer)
}

/// Compare a row's rendered peer address string to a filter value.
pub(crate) fn cmp_peer_display_to_str(a: &FibRuntimeStatus, other: &str) -> Ordering {
    cmp_optional_ip_display_to_str(a.peer, other)
}

/// Compare two rows by their rendered peer-interface strings.
pub(crate) fn cmp_peer_interface_display(a: &FibRuntimeStatus, b: &FibRuntimeStatus) -> Ordering {
    if a.peer_scope == b.peer_scope {
        return Ordering::Equal;
    }
    a.peer_interface()
        .as_deref()
        .unwrap_or_default()
        .cmp(b.peer_interface().as_deref().unwrap_or_default())
}

/// Compare a row's rendered peer-interface string to a filter value.
pub(crate) fn cmp_peer_interface_display_to_str(a: &FibRuntimeStatus, other: &str) -> Ordering {
    if a.peer_scope == AspaContextId::DEFAULT {
        return "".cmp(other);
    }
    let interface = a.peer_scope.peer_interface();
    interface.as_deref().unwrap_or_default().cmp(other)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_status(table_name: FibStatusText, reason: FibStatusText) -> FibRuntimeStatus {
        let prefix = Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(
            "192.0.2.0".parse().unwrap(),
            24,
        ));
        FibRuntimeStatus::new(
            prefix,
            FibStatusValue {
                table_name,
                table_id: 1000,
                metric: 200,
                next_hop: Some("192.0.2.1".parse().unwrap()),
                next_hops: FibNextHops::Single("192.0.2.1".parse().unwrap()),
                peer: Some("198.51.100.1".parse().unwrap()),
                peer_scope: AspaContextId::DEFAULT,
                state: FibRuntimeState::Installed,
                reason,
                sampling: None,
            },
        )
    }

    #[test]
    fn installed_rows_stay_compact_and_share_labels() {
        assert!(
            std::mem::size_of::<FibRuntimeStatus>() <= 40,
            "status row grew past its 40-byte budget: {} bytes",
            std::mem::size_of::<FibRuntimeStatus>()
        );
        let table = FibStatusText::new("edge");
        let reason = FibStatusText::new("owned");
        let first = sample_status(table.clone(), reason.clone());
        let second = sample_status(table, reason);
        assert!(first.table_name.same_allocation(&second.table_name));
        assert!(first.reason.same_allocation(&second.reason));
        let expected: [IpAddr; 1] = ["192.0.2.1".parse().unwrap()];
        assert_eq!(first.next_hops.as_slice(), expected.as_slice());
        let proto = fib_status_to_proto(&first);
        assert_eq!(proto.table_name, "edge");
        assert_eq!(proto.next_hops, vec!["192.0.2.1".to_string()]);
    }

    #[test]
    fn display_helpers_match_std_ip_formatting() {
        let samples: &[IpAddr] = &[
            "0.0.0.0".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "255.255.255.255".parse().unwrap(),
            "::".parse().unwrap(),
            "::1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "2001:db8:0:1:2:3:4:5".parse().unwrap(),
            "::ffff:192.0.2.1".parse().unwrap(),
        ];
        for ip in samples {
            let rendered = IpText::new(*ip);
            let expected = ip.to_string();
            assert_eq!(
                rendered.as_bytes(),
                expected.as_bytes(),
                "display form for {ip}"
            );
        }
    }
}
