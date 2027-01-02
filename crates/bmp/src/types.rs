//! BMP event types, peer info, and client configuration.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Instant, SystemTime};

use bytes::Bytes;
use tokio::sync::oneshot;

/// Exact post-policy Adj-RIB-In path counts by RPKI validation state for one
/// negotiated AFI/SAFI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BmpRpkiValidationCounts {
    /// RPKI origin-invalid paths (RFC 9972 stat type 35).
    pub invalid: u64,
    /// RPKI origin-valid paths (RFC 9972 stat type 36).
    pub valid: u64,
    /// RPKI origin-not-found paths (RFC 9972 stat type 37).
    pub not_found: u64,
}

/// One bounded, explicit outbound replay. This retains only cancellation and
/// enrollment metadata; it never retains routes or historical advertisements.
#[derive(Debug)]
pub struct BmpReplay {
    deadline: std::time::Instant,
    canceled: std::sync::atomic::AtomicBool,
    view_reset: std::sync::atomic::AtomicBool,
    enrollment: std::sync::Mutex<Option<oneshot::Sender<bool>>>,
}

impl BmpReplay {
    /// Create a replay whose completion expires after `timeout`.
    #[must_use]
    pub fn new(timeout: std::time::Duration) -> (std::sync::Arc<Self>, oneshot::Receiver<bool>) {
        let (reply, enrolled) = oneshot::channel();
        (
            std::sync::Arc::new(Self {
                deadline: std::time::Instant::now() + timeout,
                canceled: std::sync::atomic::AtomicBool::new(false),
                view_reset: std::sync::atomic::AtomicBool::new(false),
                enrollment: std::sync::Mutex::new(Some(reply)),
            }),
            enrolled,
        )
    }

    /// Permanently invalidate this operation, including after source repair.
    pub fn cancel(&self) {
        self.canceled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether this operation may still certify completion.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.canceled.load(std::sync::atomic::Ordering::SeqCst) && !self.is_expired()
    }

    /// Whether the operation's time budget is spent, canceled or not.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        std::time::Instant::now() >= self.deadline
    }

    /// Cancel a failed operation, then report whether a collector's view may
    /// have been cleared for it.
    ///
    /// The manager marks the reset before it rechecks the token, so a clear
    /// that follows this call is impossible and an earlier one is reported. A
    /// cancellation between its two steps reports a reset that never happens.
    #[must_use]
    pub fn cancel_and_check_view_reset(&self) -> bool {
        self.cancel_and_check_view_reset_around(|| {})
    }

    /// `between` runs between the two steps, so a test can fix the order.
    fn cancel_and_check_view_reset_around(&self, between: impl FnOnce()) -> bool {
        self.cancel();
        between();
        self.view_reset.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Mark the reset, then report whether the manager may still clear views.
    /// Only the BMP manager starts a reset; transport tests set the mark.
    #[must_use]
    pub fn begin_view_reset(&self) -> bool {
        self.begin_view_reset_around(|| {})
    }

    /// `between` runs between the two steps, so a test can fix the order.
    fn begin_view_reset_around(&self, between: impl FnOnce()) -> bool {
        self.view_reset
            .store(true, std::sync::atomic::Ordering::SeqCst);
        between();
        self.is_valid()
    }

    pub(crate) fn reset_started(&self) -> bool {
        self.view_reset.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn acknowledge(&self, accepted: bool) {
        if !accepted {
            self.cancel();
        }
        if let Some(reply) = self
            .enrollment
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            && reply.send(accepted).is_err()
        {
            self.cancel();
        }
    }
}

/// A Peer Up whose matching Peer Down can be lost on session abort.
/// The event queue may be full, so eviction cannot use that queue.
#[derive(Debug, Default)]
pub struct BmpPeerEpoch {
    /// This Peer Up follows a gap in the live mirror, not a fresh BGP OPEN.
    pub(crate) recover_pre: bool,
    sent: std::sync::Mutex<bool>,
    abandoned: std::sync::atomic::AtomicBool,
    wake: std::sync::OnceLock<Option<std::sync::Arc<tokio::sync::Notify>>>,
    /// Set once the session keeps its pre-policy input, and never taken back:
    /// later changes of this epoch stay in one order with the table rows.
    pre: std::sync::OnceLock<Box<dyn BmpPreSource>>,
}

/// A weak route back to the session that sent Peer Up. The request covers
/// one neighbor and its connection. Admission and reply share a deadline.
pub trait BmpPreSource: std::fmt::Debug + Send + Sync {
    /// Return false if the session no longer accepts requests.
    fn request(
        &self,
        request: BmpPostDumpRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>>;
}

impl BmpPeerEpoch {
    /// Start an epoch after lost mirror events. Existing collectors need the
    /// retained input as well as Peer Up to rebuild their pre-policy view.
    #[must_use]
    pub fn after_loss() -> Self {
        Self {
            recover_pre: true,
            ..Self::default()
        }
    }

    /// Let collectors read the session's pre-policy table from now on. The
    /// session calls this when it starts to keep that input, also under a Peer
    /// Up that it has sent; only the first call counts.
    pub fn attach_pre(&self, source: impl BmpPreSource + 'static) {
        self.pre.get_or_init(|| Box::new(source));
    }

    pub(crate) fn pre(&self) -> Option<&dyn BmpPreSource> {
        self.pre.get().map(|source| &**source)
    }

    /// Serialize cancellation with the enqueue, not just with reservation:
    /// a permit holds capacity, not a FIFO position. No wait for channel
    /// space or collector progress occurs inside this critical section.
    pub fn send_down(&self, permit: tokio::sync::mpsc::Permit<'_, BmpEvent>, event: BmpEvent) {
        let mut sent = self
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.abandoned() {
            permit.send(event);
            *sent = true;
        }
    }

    /// Invalidate just this Peer Up, unless its Down is already in the queue.
    pub fn abandon(&self) -> bool {
        let sent = self
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *sent
            || self
                .abandoned
                .swap(true, std::sync::atomic::Ordering::Release)
        {
            return false;
        }
        drop(sent);
        // Either the manager registered first and gets the wake, or it
        // observes the abandonment when it processes the queued Peer Up.
        if let Some(wake) = self.wake.get_or_init(|| None) {
            wake.notify_one();
        }
        true
    }

    pub(crate) fn register(&self, wake: &std::sync::Arc<tokio::sync::Notify>) {
        self.wake.get_or_init(|| Some(wake.clone()));
    }

    pub(crate) fn abandoned(&self) -> bool {
        self.abandoned.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// BMP event sent from transport to BMP manager.
#[derive(Debug)]
pub enum BmpEvent {
    /// Enroll current outbound-monitoring collector generations before replay.
    OutboundReplayBegin {
        /// Target session identity.
        peer_info: BmpPeerInfo,
        /// Bounded operation cancellation and enrollment token.
        replay: std::sync::Arc<BmpReplay>,
    },
    /// Clear only the generations enrolled before the RIB accepted this replay.
    OutboundReplayReset {
        /// Target session identity.
        peer_info: BmpPeerInfo,
        /// The exact enrollment, canceled on peer replacement.
        replay: std::sync::Arc<BmpReplay>,
        /// One answer: at least one enrolled generation received both reset messages.
        reply: tokio::sync::mpsc::Sender<bool>,
    },
    /// Terminal UPDATE `EoRs` after the replay's local writer completion fence.
    OutboundReplayComplete {
        /// Target session identity, with outbound/post-policy flags.
        peer_info: BmpPeerInfo,
        /// The same operation enrolled before any replay route was emitted.
        replay: std::sync::Arc<BmpReplay>,
        /// Exact terminal UPDATE PDUs successfully written to the BGP socket.
        end_of_rib: Vec<Bytes>,
    },
    /// Peer session established.
    PeerUp {
        /// Local cache lifetime, never encoded.
        epoch: std::sync::Arc<BmpPeerEpoch>,
        /// The BGP connection that this Peer Up reports. A session task can
        /// redial, so its identity is not enough. A synthetic Peer Up keeps it.
        connection_id: u64,
        /// Per-peer header data.
        peer_info: BmpPeerInfo,
        /// Raw local OPEN PDU bytes (including 19-byte BGP header).
        local_open: Bytes,
        /// Raw remote OPEN PDU bytes (including 19-byte BGP header).
        remote_open: Bytes,
        /// Local IP address of the TCP session.
        local_addr: IpAddr,
        /// Local TCP port.
        local_port: u16,
        /// Remote TCP port.
        remote_port: u16,
    },
    /// Peer session went down.
    PeerDown {
        /// Per-peer header data.
        peer_info: BmpPeerInfo,
        /// Reason the session went down.
        reason: PeerDownReason,
    },
    /// UPDATE monitoring. Inbound pre-policy Adj-RIB-In when
    /// `peer_info.is_rib_out` is false; outbound post-policy Adj-RIB-Out
    /// (RFC 8671) when true.
    RouteMonitoring {
        /// Per-peer header data.
        peer_info: BmpPeerInfo,
        /// Raw UPDATE PDU bytes (including 19-byte BGP header).
        update_pdu: Bytes,
    },
    /// RFC 7854 post-policy Adj-RIB-In route monitoring: a synthesized
    /// UPDATE PDU for accepted routes after import policy.
    RibInPostRouteMonitoring {
        /// Process-local neighbor identity matching [`BmpPeerInfo::neighbor`].
        neighbor: u64,
        /// The BGP connection whose Peer Up this change belongs to.
        connection_id: u64,
        /// Synthesized UPDATE PDU bytes (including 19-byte BGP header).
        update_pdu: Bytes,
        /// Timestamp of the event.
        timestamp: SystemTime,
    },
    /// Periodic per-peer statistics report.
    StatsReport {
        /// Per-peer header data.
        peer_info: BmpPeerInfo,
        /// Exact routes in the pre-policy Adj-RIB-In, sent as RFC 7854
        /// type 7 and RFC 9972 type 18. `None` omits both: the count is only
        /// exact for IPv4/IPv6 unicast under authoritative rejected-route
        /// retention, so any other negotiated family makes it unavailable.
        adj_rib_in_routes: Option<u64>,
        /// RFC 9972 type 19: exact pre-policy Adj-RIB-In routes per
        /// negotiated IPv4/IPv6 unicast family. `None` omits the statistic.
        rfc9972_adj_rib_in_pre: Option<Vec<(u16, u8, u64)>>,
        /// RFC 9972 type 20: exact all-family post-policy Adj-RIB-In route
        /// total. `None` omits type 20 when any negotiated family is outside
        /// IPv4/IPv6 unicast or effective unicast Add-Path receive is active.
        rfc9972_adj_rib_in_post_total: Option<u64>,
        /// RFC 9972 types 21/23: post-policy Adj-RIB-In counts for negotiated
        /// IPv4/IPv6 unicast families. `None` omits types 21 and 23, including
        /// when effective Add-Path receive makes unique-prefix gauges inexact.
        rfc9972_adj_rib_in_post: Option<Vec<(u16, u8, u64)>>,
        /// RFC 9972 type 22: current pre-policy Adj-RIB-In routes rejected by
        /// inbound policy, per negotiated IPv4/IPv6 unicast family. `None` means
        /// retention is not authoritative and omits the statistic.
        rfc9972_policy_rejects: Option<Vec<(u16, u8, u64)>>,
        /// RFC 9972 types 35/36/37: exact post-policy Adj-RIB-In RPKI
        /// origin-validation path counts per negotiated IPv4/IPv6 unicast
        /// family. `None` means no authoritative VRP table was available.
        rfc9972_rpki_adj_rib_in_post: Option<Vec<(u16, u8, BmpRpkiValidationCounts)>>,
        /// RFC 8671 post-policy Adj-RIB-Out counts per `(afi, safi)`,
        /// encoded as stat type 17 entries plus their sum as type 15.
        /// `None` means the counts were unavailable this tick — types
        /// 15/17 are omitted rather than reported as a false zero.
        adj_rib_out_post: Option<Vec<(u16, u8, u64)>>,
    },
    /// RFC 9069 Loc-RIB route monitoring: a synthesized UPDATE PDU for a
    /// Loc-RIB best-path change, attributed to the emulated Loc-RIB
    /// instance peer (peer type 3). The manager builds the per-peer
    /// header from its [`BmpLocRibConfig`]; dropped when Loc-RIB
    /// monitoring is not configured.
    LocRibRouteMonitoring {
        /// Synthesized BGP UPDATE PDU (including 19-byte BGP header),
        /// 4-octet-ASN encoded per RFC 9069 §5.4.
        update_pdu: Bytes,
        /// Route install time (RFC 9069 per-peer header timestamp).
        timestamp: SystemTime,
        /// Retained path-status payload for a future non-colliding Path
        /// Marking assignment. `None` on withdrawals and when the RIB
        /// attaches no marking.
        path_status: Option<BmpPathStatus>,
    },
    /// RFC 9069 Loc-RIB statistics: per-AFI/SAFI Loc-RIB route counts.
    /// Encoded as stat type 10 entries plus their sum as type 8.
    LocRibStats {
        /// `(afi, safi, count)` for each monitored Loc-RIB family.
        per_family: Vec<(u16, u8, u64)>,
    },
}

/// Identity of the emulated RFC 9069 Loc-RIB instance peer (peer type 3).
///
/// Built once at startup; the manager uses it for every Loc-RIB per-peer
/// header and for the fabricated Peer Up / Peer Down messages.
#[derive(Debug, Clone)]
pub struct BmpLocRibConfig {
    /// Local (primary) BGP autonomous system number → Peer AS field.
    pub local_asn: u32,
    /// Local BGP router ID → Peer BGP ID field (global instance).
    pub router_id: Ipv4Addr,
    /// Fabricated BGP OPEN PDU (including 19-byte header) carrying the
    /// capabilities for the Loc-RIB view (RFC 9069 §5.2). Used verbatim as
    /// both the sent and received OPEN in the Peer Up notification.
    pub open_pdu: Bytes,
}

/// RFC 9069 VRF/Table Name for the default (global) Loc-RIB instance.
pub const LOC_RIB_TABLE_NAME: &str = "global";

impl BmpLocRibConfig {
    /// Per-peer header identity for the Loc-RIB instance peer at a given
    /// timestamp: peer type 3, zero-filled peer address, distinguisher 0
    /// (global instance), Peer AS = local AS, BGP ID = local router-id.
    #[must_use]
    pub fn peer_info(&self, timestamp: SystemTime) -> BmpPeerInfo {
        BmpPeerInfo {
            peer_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            // The instance peer is never cached by neighbor.
            neighbor: 0,
            peer_asn: self.local_asn,
            peer_bgp_id: self.router_id,
            peer_type: BmpPeerType::LocRib,
            is_ipv6: false,
            is_post_policy: false,
            is_rib_out: false,
            is_as4: true,
            timestamp,
        }
    }
}

/// Sorted VPN dump keys from one bounded pass, carried in the request cursor
/// so the RIB keeps no per-dump state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BmpVpnKeyPage<K> {
    /// Keys from the last pass not yet emitted, ascending.
    pub keys: Vec<K>,
    /// Last key selected by the last pass; the next pass resumes after it.
    pub after: Option<K>,
    /// The last pass filled its page, so more keys may follow `after`.
    pub more: bool,
}

/// Resume position within a resumable Loc-RIB table dump.
///
/// Produced by the RIB manager (the keys it has still to emit) and
/// round-tripped verbatim by the BMP dump forwarder on the
/// next [`BmpDumpRequest`]. Because it names *keys*, not table
/// positions, it stays valid across route insertions and removals
/// between chunks: a surviving route is emitted exactly once and
/// mutations land on the live stream — routes installed after the
/// request's monotonic `started_at` are excluded from dump content (LAN-885).
/// The BMP manager holds a collector's live Loc-RIB messages back
/// while it forwards one chunk, so on the wire a change always
/// follows the dump row that it supersedes.
#[derive(Debug, Clone)]
pub enum BmpDumpCursor {
    /// Resuming the unicast Loc-RIB walk.
    Unicast {
        /// Keys read from the table and not yet emitted, in no order.
        keys: Vec<rustbgpd_wire::Prefix>,
        /// The part of the table whose keys come next; `None` after the last.
        part: Option<usize>,
    },
    /// Unicast walk done; resuming the VPN walk with this key page
    /// (`None` = VPN walk not yet started).
    Vpn(Option<BmpVpnKeyPage<rustbgpd_wire::VpnRouteKey>>),
}

/// One bounded Loc-RIB table-dump chunk request from the BMP manager to
/// the RIB manager: the first is issued when a collector monitoring
/// `loc_rib` (re)connects (`cursor: None`), follow-ups resume from the
/// cursor returned in the previous [`BmpDumpChunk`].
///
/// The RIB manager answers each request with one bounded chunk
/// (synthesized UPDATE PDUs with per-route install timestamps; the
/// final chunk ends with one End-of-RIB PDU per dumped AFI/SAFI) and
/// yields back to live route processing between requests.
#[derive(Debug)]
pub struct BmpDumpRequest {
    /// Resume position; `None` starts a fresh dump.
    pub cursor: Option<BmpDumpCursor>,
    /// Monotonic instant when this collector's connection generation began —
    /// the instant the BMP manager started to accept live Loc-RIB deltas for
    /// it. The dump walk emits only routes installed at or before this
    /// instant; anything newer reaches the collector exclusively as a live
    /// delta (LAN-885).
    pub started_at: Instant,
    /// Reply channel for this chunk.
    pub reply: oneshot::Sender<BmpDumpChunk>,
}

/// One bounded chunk of a Loc-RIB table dump.
#[derive(Debug)]
pub struct BmpDumpChunk {
    /// Synthesized UPDATE PDUs with their route install times and the
    /// Retained path-status payload (`None` on End-of-RIB markers).
    pub messages: Vec<(Bytes, SystemTime, Option<BmpPathStatus>)>,
    /// Where the next request should resume; `None` = dump complete
    /// (this chunk carries the End-of-RIB markers).
    pub next: Option<BmpDumpCursor>,
}

/// Cursor key within one post-policy Adj-RIB-In table dump family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BmpPostDumpKey {
    /// Unicast `(prefix, path-id)` key.
    Unicast(rustbgpd_wire::Prefix, u32),
    /// VPN family slot (2 `VPNv4`, 3 `VPNv6`) and `(RD+prefix key, path-id)`.
    Vpn(u8, rustbgpd_wire::VpnRouteKey, u32),
}

/// Resume position within a per-neighbor post-policy Adj-RIB-In dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BmpPostDumpCursor {
    /// Neighbor identity matching [`BmpPeerInfo::neighbor`].
    pub neighbor: u64,
    /// Family slot: 0 IPv4 unicast, 1 IPv6 unicast, 2 `VPNv4`, 3 `VPNv6`.
    pub family: u8,
    /// Last unicast key emitted in the current family, or `None` at family start.
    pub after: Option<BmpPostDumpKey>,
    /// Next response emits the family End-of-RIB before advancing.
    pub emit_eor: bool,
    /// A row of the current family could not be sent, so the family gets no
    /// End-of-RIB. Pre-policy tables only.
    pub incomplete: bool,
    /// Collected VPN key page not yet emitted; `None` before the first VPN pass.
    pub vpn_page: Option<BmpVpnKeyPage<BmpPostDumpKey>>,
}

/// One bounded per-neighbor post-policy Adj-RIB-In dump chunk request.
#[derive(Debug)]
pub struct BmpPostDumpRequest {
    /// Frozen neighbor identities covered by this dump, in order.
    pub neighbors: std::sync::Arc<[u64]>,
    /// Expected BGP connections aligned with `neighbors`.
    pub connections: std::sync::Arc<[u64]>,
    /// Resume position; `None` starts at the first neighbor/family.
    pub cursor: Option<BmpPostDumpCursor>,
    /// Reply channel for this chunk.
    pub reply: oneshot::Sender<BmpPostDumpChunk>,
}

/// One synthesized post-policy route or End-of-RIB marker in a dump chunk.
#[derive(Debug)]
pub struct BmpPostDumpMessage {
    /// A family End-of-RIB marker, sent after held changes in this chunk.
    pub end_of_rib: bool,
    /// Neighbor whose Peer Up frames this message.
    pub neighbor: u64,
    /// Synthesized UPDATE PDU bytes (including 19-byte BGP header).
    pub update_pdu: Bytes,
    /// When the route was received, or the Unix epoch if that is unknown.
    pub timestamp: SystemTime,
}

/// One bounded chunk of a post-policy Adj-RIB-In table dump.
#[derive(Debug)]
pub struct BmpPostDumpChunk {
    /// Synthesized route monitoring rows or End-of-RIB markers.
    pub messages: Vec<BmpPostDumpMessage>,
    /// Resume position; `None` = dump complete.
    pub next: Option<BmpPostDumpCursor>,
    /// The RIB has not registered the requested session yet; retry `next` shortly.
    pub retry: bool,
}

/// Path Marking candidate payload. Retained internally while emission
/// waits for a non-colliding assignment from the active drafts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BmpPathStatus {
    /// Path Status bitmap (§3.1 of the Path Marking draft).
    pub status: u32,
    /// Optional Reason Code (§3.2 of the Path Marking draft).
    pub reason: Option<u16>,
}

/// Control-plane events sent from BMP clients to the BMP manager.
#[derive(Debug)]
pub enum BmpControlEvent {
    /// A collector connected and successfully completed BMP Initiation.
    CollectorConnected {
        /// Index of the collector in the configuration list.
        collector_id: usize,
        /// TCP socket address of the collector.
        collector_addr: SocketAddr,
        /// Fresh bounded channel for messages belonging to this TCP connection.
        sender: tokio::sync::mpsc::Sender<Bytes>,
        /// Manager acknowledgement and ordered bootstrap payload.
        bootstrap: oneshot::Sender<BmpCollectorBootstrap>,
    },
    /// A collector disconnected after previously being connected.
    CollectorDisconnected {
        /// Index of the collector in the configuration list.
        collector_id: usize,
        /// TCP socket address of the collector.
        collector_addr: SocketAddr,
        /// Connection generation that disconnected.
        generation: u64,
    },
    /// The client has written the ordered bootstrap onto TCP.
    CollectorBootstrapComplete {
        /// Index of the collector in the configuration list.
        collector_id: usize,
        /// Manager-owned connection generation returned in the bootstrap.
        generation: u64,
    },
    /// Coordinated daemon shutdown request.
    ///
    /// The BMP manager stops fan-out and drops collector channels so
    /// per-collector clients can send BMP Termination and exit.
    Shutdown,
}

/// Ordered manager-to-client state required before live BMP fan-out begins.
#[derive(Debug)]
pub struct BmpCollectorBootstrap {
    /// Connection generation this bootstrap was built for.
    pub generation: u64,
    /// Fully framed BMP messages to write before live channel traffic.
    pub messages: Vec<Bytes>,
}

/// Information about a monitored peer, used to build the BMP per-peer header.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool mirrors one RFC 7854/8671 per-peer header flag bit (V/L/A/O)"
)]
#[derive(Debug, Clone)]
pub struct BmpPeerInfo {
    /// Remote peer IP address.
    pub peer_addr: IpAddr,
    /// Process-local identity of the neighbor: the RIB's `PeerId` in raw
    /// form. It keys the manager's per-neighbor state, so two neighbors on
    /// one scoped link-local address never read or clear each other's
    /// cached Peer Up. Never encoded.
    pub neighbor: u64,
    /// Remote peer ASN.
    pub peer_asn: u32,
    /// Remote peer BGP identifier.
    pub peer_bgp_id: Ipv4Addr,
    /// BMP peer type (Global / RD Instance / Local).
    pub peer_type: BmpPeerType,
    /// Whether the peer address is IPv6.
    pub is_ipv6: bool,
    /// Whether this is a post-policy view.
    pub is_post_policy: bool,
    /// Whether this is an Adj-RIB-Out view (RFC 8671 O flag). Under
    /// O=1 the L flag (`is_post_policy`) distinguishes pre/post-policy
    /// Adj-RIB-Out; rustbgpd only emits post-policy (O=1, L=1).
    pub is_rib_out: bool,
    /// Whether the peer uses 4-octet AS numbers.
    pub is_as4: bool,
    /// Timestamp of the event.
    pub timestamp: SystemTime,
}

/// BMP peer type field (RFC 7854 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BmpPeerType {
    /// Global Instance Peer.
    Global = 0,
    /// RD Instance Peer.
    RdInstance = 1,
    /// Local Instance Peer.
    Local = 2,
    /// Loc-RIB Instance Peer (RFC 9069).
    LocRib = 3,
}

/// Reason for peer session going down (RFC 7854 §4.9).
#[derive(Debug)]
pub enum PeerDownReason {
    /// Type 1: Local system sent NOTIFICATION.
    LocalNotification(Bytes),
    /// Type 2: Local system closed session (FSM event code).
    LocalNoNotification(u16),
    /// Type 3: Remote system sent NOTIFICATION.
    RemoteNotification(Bytes),
    /// Type 4: Remote system closed TCP without NOTIFICATION.
    RemoteNoNotification,
    /// Type 5: monitoring for this peer stopped while its BGP session remains up.
    MonitoringStopped,
}

/// BMP wire version a collector receives.
///
/// V3 output is the RFC 7854/8671/9069 encoding, byte-identical to
/// pre-v4 releases. V4 frames per draft-ietf-grow-bmp-tlv-21
/// (pre-IANA; code points may renumber at RFC publication).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BmpVersion {
    /// RFC 7854 BMP version 3 (default).
    #[default]
    V3,
    /// draft-ietf-grow-bmp-tlv-21 BMP version 4.
    V4,
}

impl BmpVersion {
    /// Common-header version byte (§3 of the draft: 4 for every
    /// message type on a v4 session).
    #[must_use]
    pub fn header_byte(self) -> u8 {
        match self {
            Self::V3 => 3,
            Self::V4 => 4,
        }
    }

    /// Dense index for per-version memoization (0 or 1).
    #[must_use]
    pub fn idx(self) -> usize {
        match self {
            Self::V3 => 0,
            Self::V4 => 1,
        }
    }
}

/// Which route-monitoring streams a collector receives.
///
/// Non-monitoring messages (Peer Up/Down, Stats, Initiation,
/// Termination) always go to every collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent monitor view flags mirror the configured monitor selection"
)]
pub struct BmpMonitorFilter {
    /// Pre-policy Adj-RIB-In route monitoring (RFC 7854, O=0).
    pub rib_in_pre: bool,
    /// Post-policy Adj-RIB-In route monitoring (RFC 7854, O=0, L=1).
    pub rib_in_post: bool,
    /// Post-policy Adj-RIB-Out route monitoring (RFC 8671, O=1, L=1).
    pub rib_out_post: bool,
    /// Loc-RIB instance monitoring (RFC 9069, peer type 3). Unlike the
    /// other views, this also scopes the Loc-RIB pseudo-peer's Peer
    /// Up/Down and Stats messages — a collector not monitoring
    /// `loc_rib` never sees the emulated peer at all.
    pub loc_rib: bool,
}

impl BmpMonitorFilter {
    pub(crate) const fn monitors_input(self, post_policy: bool) -> bool {
        if post_policy {
            self.rib_in_post
        } else {
            self.rib_in_pre
        }
    }
}

impl Default for BmpMonitorFilter {
    /// Pre-RFC 8671 behavior: Adj-RIB-In monitoring only.
    fn default() -> Self {
        Self {
            rib_in_pre: true,
            rib_in_post: false,
            rib_out_post: false,
            loc_rib: false,
        }
    }
}

/// Configuration for a single BMP collector.
#[derive(Debug, Clone)]
pub struct BmpClientConfig {
    /// Stable collector index assigned at startup.
    pub collector_id: usize,
    /// Collector TCP socket address.
    pub collector_addr: SocketAddr,
    /// Seconds between reconnection attempts (default: 30).
    pub reconnect_interval: u64,
    /// BMP wire version framed for this collector (default: v3).
    pub version: BmpVersion,
}

/// Desired configuration of one live BMP collector.
///
/// The manager reconciles its active collector set against a complete list
/// of these specs without restarting BGP sessions. `address` is the
/// configured address text that identifies the collector across updates;
/// `identity` carries the serialized full collector configuration so any
/// other configuration change replaces the collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BmpCollectorSpec {
    /// Configured collector address text, parsed as a numeric `SocketAddr`.
    pub address: String,
    /// Route-monitoring views selected for this collector.
    pub filter: BmpMonitorFilter,
    /// BMP wire version framed for this collector.
    pub version: BmpVersion,
    /// Maximum delay between reconnection attempts, in seconds.
    pub reconnect_interval: u64,
    /// `sysName` information TLV sent in this collector's Initiation.
    pub sys_name: String,
    /// `sysDescr` information TLV sent in this collector's Initiation.
    pub sys_descr: String,
    /// Serialized full collector configuration.
    pub identity: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whichever side runs inside the other's two steps, a cleared view must
    /// not go unreported to the caller of the failed replay.
    #[test]
    fn a_cleared_view_is_never_unreported_to_a_canceled_replay() {
        let timeout = std::time::Duration::from_mins(1);

        let (replay, _enrolled) = BmpReplay::new(timeout);
        let mut reported = false;
        let cleared =
            replay.begin_view_reset_around(|| reported = replay.cancel_and_check_view_reset());
        assert!(!cleared, "a canceled replay must not clear the view");
        assert!(reported, "the manager already announced the reset");

        let (replay, _enrolled) = BmpReplay::new(timeout);
        let mut cleared = true;
        let _ = replay.cancel_and_check_view_reset_around(|| cleared = replay.begin_view_reset());
        assert!(!cleared, "a canceled replay must not clear the view");

        let (replay, _enrolled) = BmpReplay::new(timeout);
        assert!(replay.begin_view_reset());
        assert!(replay.cancel_and_check_view_reset());

        let (replay, _enrolled) = BmpReplay::new(timeout);
        assert!(!replay.cancel_and_check_view_reset());
        assert!(!replay.is_valid());
    }

    #[test]
    fn acknowledge_cancels_only_when_the_enrollment_receiver_is_gone() {
        let timeout = std::time::Duration::from_mins(1);

        let (replay, enrolled) = BmpReplay::new(timeout);
        drop(enrolled);
        replay.acknowledge(true);
        assert!(!replay.is_valid());

        let (replay, mut enrolled) = BmpReplay::new(timeout);
        replay.acknowledge(true);
        assert!(enrolled.try_recv().unwrap());
        assert!(replay.is_valid());
    }

    #[tokio::test]
    async fn abandoning_a_registered_peer_epoch_wakes_the_manager() {
        let epoch = BmpPeerEpoch::default();
        let wake = std::sync::Arc::new(tokio::sync::Notify::new());
        epoch.register(&wake);
        epoch.abandon();
        assert!(epoch.abandoned());
        tokio::time::timeout(std::time::Duration::from_millis(100), wake.notified())
            .await
            .expect("abandon did not wake the registered manager");
    }
}
